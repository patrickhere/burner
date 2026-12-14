{ lib, rustPlatform, iproute2, nftables, conntrack-tools, e2fsprogs, curl, gzip, coreutils, bash, getent, systemd }:

let
  # as root burner resets PATH to /usr/sbin:/usr/bin:/sbin:/bin, so the helpers never come from the
  # caller's PATH. none of those exist on nixos, so point it at the store paths instead
  helpers = lib.makeBinPath [ iproute2 nftables conntrack-tools e2fsprogs curl gzip coreutils bash getent systemd ];
in

rustPlatform.buildRustPackage {
  pname = "burner";
  version = (builtins.fromTOML (builtins.readFile ../../burner/Cargo.toml)).package.version;

  src = lib.cleanSource ../..;
  cargoLock.lockFile = ../../Cargo.lock;

  postPatch = ''
    substituteInPlace burner/src/main.rs \
      --replace-fail '"/usr/sbin:/usr/bin:/sbin:/bin"' '"${helpers}"'
  '';

  cargoBuildFlags = [ "-p" "burnervm" "-p" "burnervm-tui" ];

  # the tests boot VMs, which needs kvm and root
  doCheck = false;

  meta = {
    description = "throwaway linux VMs on your own hardware";
    homepage = "https://burnervm.dev";
    license = with lib.licenses; [ mit asl20 ];
    mainProgram = "burner";
    platforms = [ "x86_64-linux" "aarch64-linux" ];
  };
}
