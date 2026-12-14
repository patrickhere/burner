flake:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.burner;
  burner = "${cfg.package}/bin/burner";
  tools = with pkgs; [ iproute2 nftables conntrack-tools e2fsprogs curl gzip ];

  # firecracker, the jailer and the guest kernel, the versions and checksums install.sh pins.
  # the images still come from `sudo burner setup alpine debian`
  fcVersion = "v1.18.0";
  kernelBuild = "20261111-778a26c0594c-0";
  kernelVersion = "6.1.188";
  arch = lib.head (lib.splitString "-" pkgs.stdenv.hostPlatform.system);
  pins = {
    x86_64 = {
      fc = "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd";
      kernel = "f5735774e2570d9df451fc5665f3525d3baf723fa6a8a413a03591d5742b39a5";
    };
    aarch64 = {
      fc = "2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2";
      kernel = "7e7f3c7073c36e334e33e8a74ae744cea06c914f0ab9303b9e557e4106840da4";
    };
  }.${arch};

  firecracker = pkgs.runCommand "burner-firecracker-${fcVersion}"
    {
      src = pkgs.fetchurl {
        url = "https://github.com/firecracker-microvm/firecracker/releases/download/${fcVersion}/firecracker-${fcVersion}-${arch}.tgz";
        sha256 = pins.fc;
      };
    }
    ''
      tar -xzf $src
      mkdir -p $out
      install -m755 release-${fcVersion}-${arch}/firecracker-${fcVersion}-${arch} $out/firecracker
      install -m755 release-${fcVersion}-${arch}/jailer-${fcVersion}-${arch} $out/jailer
    '';

  kernel = pkgs.fetchurl {
    url = "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/${kernelBuild}/${arch}/vmlinux-${kernelVersion}";
    sha256 = pins.kernel;
  };

  # burner's taps by name, one per slot of the subnet
  tapNames = map (i: "bn${toString i}") (lib.range 0 (cfg.netSlots - 1));
  tapSet = "{ ${lib.concatMapStringsSep ", " (n: ''"${n}"'') tapNames} }";
  tapRules = lib.concatMapStringsSep "\n      " (n: "iptables -w -A burner-fw -i ${n} -j nixos-fw-accept") tapNames;

  # same commands as dist/sudoers.example
  sudoCommands = [
    "run *" "shell" "shell *" "ls" "ls *" "kill *" "images" "images --json"
    "log" "log *" "doctor" "doctor --json" "explain" "explain --json"
  ];
in
{
  options.services.burner = {
    enable = lib.mkEnableOption "burner, throwaway linux VMs";

    package = lib.mkOption {
      type = lib.types.package;
      default = flake.packages.${pkgs.stdenv.hostPlatform.system}.burner;
      description = "the burner package";
    };

    netSlots = lib.mkOption {
      type = lib.types.ints.positive;
      default = 64;
      description = "how many /30 slots net.subnet holds, 64 for the default /24: burner's taps are bn0 to one less than this";
    };

    allowedUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "users who may run burner VMs through sudo, and nothing else as root";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    users.groups.burner-parse = { };
    users.users.burner-parse = {
      isSystemUser = true;
      group = "burner-parse";
    };

    systemd.tmpfiles.rules = [
      "d /etc/burner 0755 root root -"
      "d /var/lib/burner 0755 root root -"
      "d /var/lib/burner/kernel 0755 root root -"
      "d /var/lib/burner/images 0755 root root -"
      # copies, not links into the store: burner hard-links these into each VM's jail, and
      # /nix/store is its own mount. the versioned names make an upgrade a new copy
      "d /var/lib/burner/fc 0755 root root -"
      "C /var/lib/burner/fc/${fcVersion} 0755 root root - ${firecracker}"
      "L+ /var/lib/burner/bin - - - - fc/${fcVersion}"
      "C /var/lib/burner/kernel/vmlinux-${kernelVersion} 0644 root root - ${kernel}"
      "L+ /var/lib/burner/kernel/vmlinux - - - - vmlinux-${kernelVersion}"
    ];

    # the nixos firewall drops what burner's own input chain accepts, since each base chain gets its
    # own verdict. VMs reach the host only for dns, and burner's chain drops everything else from a
    # tap first, so letting the taps through here adds nothing. only the taps, by name: a bluetooth
    # pan or any other link that starts with bn is no tap, burner's chain leaves it alone, and it
    # stays under the nixos firewall.
    networking.firewall.extraCommands = lib.mkIf (!config.networking.nftables.enable) ''
      iptables -w -N burner-fw 2>/dev/null || true
      iptables -w -F burner-fw
      ${tapRules}
      iptables -w -I nixos-fw -i bn+ -j burner-fw
    '';
    networking.firewall.extraStopCommands = lib.mkIf (!config.networking.nftables.enable) ''
      iptables -w -D nixos-fw -i bn+ -j burner-fw 2>/dev/null || true
      iptables -w -F burner-fw 2>/dev/null || true
      iptables -w -X burner-fw 2>/dev/null || true
    '';
    # the nftables firewall refuses extraCommands, so the same rule goes in its own input chain
    networking.firewall.extraInputRules = lib.mkIf config.networking.nftables.enable ''
      iifname ${tapSet} accept
    '';

    systemd.services.burner-net = {
      description = "burner VM network (nft table, forwarding)";
      after = [ "network-online.target" "nftables.service" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      # nftables.service reloads with `flush ruleset`, which takes burner's tables with it, so reload
      # with it. a stop or restart of it must not run net down, which stops every VM that has a network
      unitConfig.ReloadPropagatedFrom = "nftables.service";
      startLimitIntervalSec = 0;
      path = tools;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${burner} net up";
        ExecReload = "${burner} net up";
        ExecStop = "${burner} net down";
        Restart = "on-failure";
        RestartSec = "30s";
      };
    };

    systemd.services.burner-reap = {
      description = "burner: stop VMs past their deadline, clean up after dead runs";
      path = tools;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${burner} reap";
        TimeoutStartSec = "5min";
      };
    };

    systemd.timers.burner-reap = {
      description = "burner reaper, every 30s";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "30s";
        OnUnitActiveSec = "30s";
        AccuracySec = "5s";
      };
    };

    security.sudo.extraRules = lib.mkIf (cfg.allowedUsers != [ ]) [
      {
        users = cfg.allowedUsers;
        runAs = "root";
        commands = map (c: { command = "${burner} ${c}"; options = [ "NOPASSWD" ]; }) sudoCommands;
      }
    ];
  };
}
