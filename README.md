<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/svg/lockup-on-dark.svg">
    <img alt="burner" src="brand/svg/lockup-on-light.svg" width="300">
  </picture>
</p>

[![ci](https://github.com/patrickhere/burner/actions/workflows/ci.yml/badge.svg)](https://github.com/patrickhere/burner/actions/workflows/ci.yml) [![vm suites](https://github.com/patrickhere/burner/actions/workflows/vm-suites.yml/badge.svg)](https://github.com/patrickhere/burner/actions/workflows/vm-suites.yml) [![crates.io](https://img.shields.io/crates/v/burnervm)](https://crates.io/crates/burnervm) [![installs](https://get.burnervm.dev/badge)](https://get.burnervm.dev/stats) [![site](https://img.shields.io/badge/site-burnervm.dev-fa794a)](https://burnervm.dev) [![x](https://img.shields.io/badge/x-%40burnervm-black?logo=x)](https://x.com/burnervm) [![bluesky](https://img.shields.io/badge/bluesky-%40burnervm.dev-0285FF?logo=bluesky&logoColor=white)](https://bsky.app/profile/burnervm.dev)

throwaway linux VMs on your own hardware. you ask for a VM, get a root shell or run a command in it, and it's deleted when you're done. each one is a firecracker microVM with its own kernel, and it can reach the internet but not your LAN.

it started as a sandbox on my homelab for running code i don't trust (install scripts, other people's repos, things agents want to run) away from the box that has my keys on it. this is the rebuild in rust so other people can install it. the homelab version stays private, so the history here starts with the rebuild.

status: early, with one maintainer. it's tested on ubuntu 24.04 and 26.04 and debian 13 on x86_64, and on arm in a linux VM on a mac. it hasn't had an outside security review yet, so read [what it protects against](#what-it-protects-against) before trusting it with anything that matters.

```
sudo burner shell                          # root shell in a fresh VM, gone when you exit
sudo burner run -- 'uname -a; exit 3'      # run one thing, get its output and exit code back
```

![burner running commands in fresh VMs: a kernel and alpine version, an exit code coming back, https working, and the LAN blocked](docs/media/demo.gif)

## install

```
curl -fsSL https://get.burnervm.dev | sh
```

![the installer on a fresh aarch64 machine: packages, a checksummed download, firecracker and the units, the alpine image, then a first VM](docs/media/install.gif)

that's linux with kvm (x86_64 or arm), or any apple silicon mac (M1 and newer, macOS 15 or later), where it installs burner through homebrew and runs VMs natively. run it again later to upgrade. [install details](#install-details) has what it does step by step, the manual way, macs, building from source and making more images.

## what it does

- `burner shell [image]` -> a login shell on the VM's console, your terminal size passed in. 60 min by default. exits with the shell's exit code, 125 if the VM crashed under it. `~.` after enter leaves and stops the VM, like ssh. in a bracketed paste it's pasted text, until the paste ends or a second goes by with nothing more of it. `sudo burner kill ID` from another terminal always ends a session, mid-paste too
- `burner run -- cmd` -> boots a VM (~2-3s), runs `cmd` in `sh`, streams the first 64K of output live and prints the rest when it ends (the serial console is slow), returns its exit code, deletes the VM. stdout keeps the first 64K and the last 16M, stderr the first 64K and the last 4M: past that it is the middle that goes, so a tar or base64 stream comes back with a hole in it. anything bigger, or binary, goes in `/out` with `--result tar`
- `--in tar` unpacks a tar from stdin into `/work`, `--in stdin` feeds stdin to the command, `--result tar` hands back whatever the command put in `/out`
- `--net none|web|open` -> no network, http/https plus dns and ping only, or any port but mail. the LAN, the host and other VMs are always blocked
- `--expose PORT` on run -> a web ui in the VM in your browser, for as long as the run lives, see [a web ui in the VM](#a-web-ui-in-the-vm)
- after a run with a network, a few lines on stderr say what it tried: connections out, what was blocked and why, dns lookups. `burner log` keeps your recent runs, with their command, exit and connections, see [what a VM tried](#what-a-vm-tried)
- `burner explain` says what a VM could reach on this host and why the rest is blocked, `burner doctor --probe` boots a VM that tries it for real
- `burner ls`, `burner kill ID`, `burner images`, `burner doctor`, `burner log`, `burner explain`, `burner version`. `--json` on any of them gives one JSON document instead ([docs/json.md](docs/json.md))

```
git archive HEAD | sudo burner run --net web --in tar -- 'apk add -q nodejs npm && npm ci && npm test'
tar -c file.zip | sudo burner run --in tar --result tar -- 'unzip -q file.zip -d /out' > res.tar
```

exit codes and the rest of what a wrapper needs are under [from scripts and agents](#from-scripts-and-agents).

the image is plain alpine with git, curl and bash, so the first example installs node itself. there's a debian 13 image too, `--img debian` or `burner shell debian`, for install scripts and `apt install` steps that expect debian. it has python3, curl, sudo and gpg but no git (`apt-get install -y git` with `--net web`). installers that expect glibc: `--img debian`, alpine has musl. for installers that set up services, `--img debian-systemd` is debian with systemd as pid 1, so `systemctl enable --now` and a package's postinst starting its daemon work as on a real box. it's only fetched when you ask for it: `burner setup debian-systemd`. `--img docker` is debian with docker and compose running, for trying a compose app, fetched the same way (`burner setup docker`, see [docker in a VM](#docker-in-a-vm)). build your own with a package list in `images/NAME/packages` and `tools/build-image NAME`, see [install details](#install-details).

defaults, and the most a run can ask for (`[limits]` in `/etc/burner/config.toml`). an image's `defaults.toml` can change the defaults:

| | default | most |
|---|---|---|
| cpus | 1 | 2 |
| memory | 512M | 3072M per VM, 3072M for all VMs together |
| scratch disk | 2G, 4G on debian and debian-systemd, 12G on docker (up to the most) | 8G |
| time | 10 min for run, 60 min for shell | 30 min for run, 60 for shell |
| network | none for run, web for shell | web, `open` only if you set `net = "open"` |
| VMs at once | | 2, the rest wait |
| bandwidth | 2.5 MB/s each way per VM (`net.rate`), so big installs are slow | |

## trying an install script

the usual `curl ... | bash`, with the script running in a VM instead of on your machine:

```
curl -fsSL https://example.com/install.sh | sudo burner run --net web --in stdin -- bash
```

your machine downloads the script and the VM runs it, with http, https and dns out and nothing else. a download that breaks off halfway hands the VM half a script, which runs that far. to run it only once it's all there, save it first:

```
curl -fsSLo install.sh https://example.com/install.sh && sudo burner run --net web --in stdin -- bash < install.sh
```

or let the VM fetch it too, so the script never lands on your machine at all:

```
sudo burner run --net web -- 'curl -fsSLo /tmp/install.sh https://example.com/install.sh && bash /tmp/install.sh'
```

both images have bash. an installer that expects glibc or apt wants `--img debian`, and a big one `--disk 8 --ttl 30m`. burner exits with the script's exit code, and the summary on stderr says where it went:

```
burner: net web: 14 connections out, 1 blocked (3 attempts), 9 dns lookups (burner log burner-3fa1c2b7d10e for all of it)
burner:   reached: example.com, objects.githubusercontent.com, +3 more
burner:   blocked  tcp 192.168.1.1:80          your lan (192.168.1.0/24 on eth0)   x3
```

`reached` is where it got a connection to: the names it looked up for each address it connected to, in the order it first did. a `blocked` row is something it tried that burner stopped, like your lan, this host or cloud metadata. `sudo burner log ID` has every connection and dns lookup. whatever it installed is gone with the VM. to look at what it wrote, have it copy that to `/out` and add `--result tar > out.tar`.

### what it did: --report

`--report` adds what the script did inside the VM to that summary: the files it created, changed and deleted, the programs it ran, the services it asked for, and where it connected. it prints after the command's output, before the json, and `--json` has it all under `files` and `processes` ([json.md](docs/json.md#the-report)). `sudo burner log ID --report` shows it again later.

```
burner: report on burner-3fa1c2b7d10e: debian, sh with your stdin, exit 0 after 48.2s
burner:   net web: 11 connections out, 2 blocked, 9 dns lookups (burner log burner-3fa1c2b7d10e for all of it)
burner:     reached: tailscale.com, pkgs.tailscale.com, deb.debian.org
burner:   files: 214 created, 6 changed, 0 deleted, 61.3M written (an inspector VM looked after the run)
burner:     created  /usr/sbin/tailscaled  rwxr-xr-x  32.6M  sha256 8d02aa51e6c0...
burner:     created  /etc/systemd/system/multi-user.target.wants/tailscaled.service -> /usr/lib/systemd/system/tailscaled.service  starts at boot
burner:     changed  /var/lib/dpkg/status  rw-r--r--  71.8K  content
burner:     and 207 more: /usr/share/doc 61, /var/lib/dpkg/info 24, /var/lib/apt/lists 18, +9 dirs
burner:   services, the systemctl stand-in (nothing was started):
burner:     systemctl enable --now tailscaled
burner:   processes, as the VM reported them: 412 started, 29 programs (sh, curl, gpg, apt-get, dpkg, ...)
burner:     still running at the end, stopped by burner: none
burner:   limits: this is what it did in this VM, not a sign that it's safe. ...
```

- the files come from a second VM, an inspector, that boots the same image after the run with the job's scratch disk attached read-only and lists what the job left there. the host never mounts the disk: the list comes back on the inspector's own result disk and gets the same hostile parse as a run's. it's as good as the guest kernel's ext4 driver against a disk the job wrote, so a job that breaks that gets a list that lies, from a VM with no network and 90 seconds to live. files in `/dev/shm`, and ones deleted before the end, don't show, and neither does anything under `/dev`, `/proc`, `/sys`, `/run/systemd`, `/run/burner`, `/rom`, `/job` or `/result`: the walk skips those. on debian-systemd all of `/run` is a tmpfs of its own, so nothing in it shows either. `/tmp` stays on the scratch disk with `--report`, so files left there do
- processes come from the VM's own exec listener, so they're the guest's word, as the report says. a fork flood shows up as lost events, never as a short clean list. an exec the listener can't tie to what it read in /proc is shown as `?`, not under another program's name (two narrow races are left, where a job that aims at them can get a row that names another program or process with `complete` still true, see [json.md](docs/json.md)). the count runs from the command's start to its end: on debian-systemd that's where the command's shell's exit message is in the listener's queue. guest init's cleanup always comes after it, but that queue isn't strictly the order things ran in (linux sends the exit message after the shell's parent already knows, and on 2 or more vcpus each cpu sends its own), so an exec by something the command left in the background right around its shell's exit can land on either side, see [json.md](docs/json.md) (if it's still running, it's in the left running list)
- a report costs a second VM boot (about 0.2s under firecracker, about 1s on a mac) and the walk, usually a second or two, 90s at most. without `--report` a run costs what it did before. it never changes the exit code: what it couldn't see is a warning
- an image from before 0.4 gets the network part and a line saying the rest wasn't looked at (`sudo burner setup alpine` gets one that can)

### the systemctl stand-in and --user

images whose pid 1 is burner's own init have no systemd, so installers that call `systemctl enable --now` or `service x start` would fail before the parts you want to see. on 0.4 images `systemctl` and `service` are a stand-in that starts nothing, answers yes, and keeps a pretend state so `systemctl is-active` agrees after `enable --now`. `/run/systemd/system` is there, so debian's package scripts call it too. `systemctl poweroff`, `reboot` and `halt` are the one exception: they run the image's own, so they end the run. every call is written down: `--report` lists them, and a run without it still ends with one line, `burner: the systemctl stand-in got 3 calls and started nothing: ...`, and a `services` warning in the json.

`--user` runs the command (or `burner shell --user` the login shell) as the image's `burner` user, uid 1000, home `/home/burner`, with `/work` and `/out` its own. `sudo` works there without a password: it's for installers that refuse to run as root or branch on `$EUID`, not a sandbox inside the sandbox.

stdout and stderr come back apart on 0.4 images, as they are on your machine: the command's stderr on stderr, then burner's own lines. `--merge-output` gives one stream on stdout, as before 0.4. where both land on stderr (`--json`, `--result tar`) they come line by line in the order the VM sent them: a line of up to 4K that the command writes within 50ms never has the other stream's bytes inside it. a longer one, or one it leaves open longer, can have them between its pieces, as it would on a terminal.


## how it works

```
sudo burner run --net web --in tar --result tar -- cmd
  │
  │  jailer: its own uid, its own cgroup (cpu, memory, pids)
  v
┌────────────────────────────┐    tap, its own /30
│ firecracker microVM        │───────────────────> nft ──nat──> internet
│   its own kernel           │                      │
│   read-only image          │                      └──x──> the host, your LAN,
│   throwaway scratch disk   │                              other VMs, VPNs
└──────┬──────────────┬──────┘
       ^              │
       │ job tar      │ result tar
       │ (raw disk)   v (raw disk, never mounted on the host)
     stdin       the parser ──> /out, rc and log as a tar on stdout
                 (a uid of the VM's own, hard limits, a syscall
                  list, only files and dirs)
```

- every VM runs under firecracker's jailer as its own uid and gid, in its own cgroup with cpu, memory and pid caps. the ids come from `jail.uid_base` in the config (1900000000 up, no account behind them), so a guest that breaks out into firecracker can't open another VM's disks or signal its process. a uid stays taken until its VM is cleaned up, and `burner doctor` fails if an account, a group or a `/etc/subuid` range already uses one
- the image is mounted read-only with an overlay on a throwaway scratch disk. the command goes in as a raw tar on its own disk
- results come back as a raw tar the guest writes to another disk. the host never mounts anything the guest wrote: the tar is read by a separate burner process running as a uid of that VM's own (from `jail.uid_base`, never the VM's), with hard rlimits and a syscall allowlist, and only regular files and directories get through
- each VM gets a tap and its own /30. one nft table only lets those taps out the uplink, minus private ranges and the host's own addresses. bandwidth and disk io are capped per VM
- the same table logs every new connection a VM tries, before and after the filter decides, to an nflog group of the VM's own. a reader running as another uid of the VM's own, under its own syscall list, turns that into the run's connection log. burner's dns and `--net fake` answer at the VM's gateway from a process with a third one. the log rules only log and count, they never decide what happens to a packet
- the time limit is enforced by burner and backed up by a reaper timer, and a VM's slot is only freed once its cgroup is empty

nothing from the host goes into a VM unless you pipe it in. `--net web` means anything that goes in can leave, so don't pipe in secrets.

where to start reading the code:

- `burner/src/run/mod.rs`, the lock order comment at the top. read it before touching anything that takes a lock
- `burner/src/run/launch.rs`, one run from waiting for a slot to teardown
- `burner/src/net.rs`, `ruleset()` is the whole nft table: what a tap can and can't reach
- `burner/src/result.rs`, the parser for the result tar, and `seccomp.rs`, the syscall lists it and the other helpers run under
- `burner/src/netlog.rs` and `nflog.rs`, the connection log: what its producers write, how it's folded, the reader. `netmodel.rs` is the policy as a function, for explain, the log's reasons and the probe
- `guest/init`, pid 1 inside the VM: unpacks the job, runs it, writes the result disk
- `burner-tui/`, the terminal UI, which only runs the burner binary (`$BURNER`, or `burner` on PATH), through `sudo` on linux when not root, and with `env` for the calls it makes behind the screen for a remote host. a name without a slash is looked up on your PATH, or by sudo where it runs through it

## what it protects against

i run it on a box that's only reachable over a VPN. yours might sit on a home LAN or have a public IP. burner assumes the code in the VM is hostile and the host could be any of those.

- burner has no daemon, and listens on no port unless a run asks for one with `--expose`: then that run's burner listens on 127.0.0.1 and ::1 (only 127.0.0.1 on a host with no ::1) on a port the kernel picks, until the run ends however it ends, and takes only connections that name the run's secret (see [a web ui in the VM](#a-web-ui-in-the-vm)). nothing in the config turns that on. it's a command you run as root. if you put it behind a web app, a bot or a shared ssh account, everyone who can reach that can boot VMs, and the limits in `/etc/burner/config.toml` (`max_vms`, memory, disk, time, and `net` for the most network a run may ask for) are the only thing between them and your host. as root, burner only reads a config that root owns in a directory only root can write, and through sudo only one in `/etc/burner`, so a sudo rule for burner can't be used to load some other root-owned file. its state dir and locks are root-only, so other users can't sit on a lock and stall it
- a VM can't reach the host on any address, its LAN, other VMs, or anything behind a route that isn't the default one (VPNs, docker networks, tailnets), except, on linux, routes that go through the uplink's own default gateway, which aren't blocked. VM traffic has its own routing table with only the uplink's default route in it, so a VPN that comes up later never applies to VMs, unless it replaces the default route itself (see [networks that aren't a home LAN](#networks-that-arent-a-home-lan)). the host's own connections to a VM's address go out that VM's tap and never the uplink. on top of that, a blocked list built from the host's own routes and addresses is refreshed every 30s, and if that refresh fails VMs lose their network instead of keeping a stale filter
- guest packets are checked before conntrack: wrong source address, fragments and floods are dropped at the tap. connections a VM leaves behind are cleared before its slot is reused
- no ipv6 in VMs at all
- on a host with a public IP, VM traffic leaves from that IP. whatever a VM does on the internet looks like you did it. `run` has no network unless you ask, `--net open` is off unless you set it in the config and still blocks mail ports, and every VM is rate limited, but that's damage control
- on a home network behind NAT, your router's public address is just "the internet" to burner, and from the inside it often answers with the router's own admin page or ssh, or loops back into your port forwards. set `net.block_public_ip = true` and burner looks that address up every 10 min (from icanhazip.com, ipify.org as a fallback) and blocks it, or put it in `net.block` yourself. `burner doctor` warns when the host looks NATed and nothing public is blocked
- nothing on the LAN or the internet can open a connection into a VM, only replies to what the VM started get back in
- everything the guest sends back is treated as hostile: console output going to a terminal is escaped (piped somewhere else, it's the guest's bytes as they are), the shell goes through a filter that strips terminal tricks (window titles, clipboard writes, escape replies), and the result tar is parsed by a separate process with hard limits. on linux that parser, and the reader that turns the filter's log into rows, each run under a uid of their own per VM (from `jail.uid_base`, up to 4096 uids from there) and a syscall allowlist, so a parser bug in one run can't touch another run's helpers or files. the console stream itself is still read inside `burner run`, by byte-level state machines that are fuzzed
- a VM that hangs, a wrapper that gets killed, a full disk or a crash mid-run all end with the VM stopped and its slot freed by the reaper
- on 0.4 images guest init keeps what it reports back (the exit code, how the job ended, its own logs) out of the job's mount namespace. on alpine, debian and docker it keeps its processes out of the job's pid namespace too, so a root job can't rewrite that state by path. debian-systemd is the exception: the command shares systemd's pid namespace there, and a root one reaches that state through `/proc` (see the debian-systemd text in [install details](#install-details)). on any image a root job can still write the result disk raw, crash the kernel, read the guest's memory or leave a program where guest init runs one after it, which is why `outcome` and `rc` stay the guest's word. a job that isn't root (`--user`, as long as it doesn't take root through sudo, or through the docker socket on the docker image, which the burner user can use) can do none of that
- the command's stderr shares stderr with burner's own lines, so a hostile command can print lines that look like burner's. burner's come after the command's last byte (but for the dns rate line and `--expose`'s address, which come when they happen), and on a terminal they're escaped like everything else, but a script reads the json or `--json-mark`, not the text
- `--report`'s file list is an inspector VM's and its processes the guest's: what a job wanted to hide from either it may manage to. the network log is still the host's own

- `--expose` opens a way in from your side, never one out from the VM's: burner run makes each connection to the VM's port itself, and the VM can only answer it. on linux its socket is bound to the VM's tap and the tap's own address, so it leaves by the tap or not at all, and the filter lets back in only the replies to those: from that port, to that VM's gateway, on a connection whose socket carries burner's mark (`SO_MARK` 0x2062, which only root can set). so another program here that dials the VM's address itself gets nothing back, and the secret is the only way in. on a mac the VM's network isn't reachable from this host at all, macnet only dials for the sockets burner run hands it. what's new is on your side: the page is the VM's, untrusted content, opened in your own browser. from `http://TOKEN.localhost:PORT` it's an origin of its own, so it doesn't get the cookies or storage of what you run on `127.0.0.1` or `localhost`, but like any site you visit it can still send requests to other ports on your loopback (a dev server, a database's web ui, anything that trusts "it's from localhost"), and read the answers of any that allow it. open it in a browser profile of its own if that matters. on this host, anyone who can read the run's stderr has the secret, and the VM has it too, since it's in every request

what it doesn't cover: a bug in firecracker or kvm itself (keep the host kernel and burner's pinned firecracker updated), side channels between VMs on the same cpu, and anything you pipe in yourself.

one thing the shell filter takes on trust: that your terminal decodes utf-8. burner can't ask the terminal, so it goes by the locale (`LC_ALL`, `LC_CTYPE`, `LANG`) and takes utf-8 when none is set. on a terminal that decodes latin-1 or another 8-bit charset and acts on C1 controls (xterm without utf-8, luit, screen with `c1 on`), part of a utf-8 char can be a control like CSI. if that's yours, pass the locale through sudo, `sudo env LC_ALL=en_US.ISO-8859-1 burner shell`, and non-ascii from the guest shows as `?`.

on a mac (see [install details](#install-details)) it's weaker than on linux, and here's how:

- each VM is libkrun on apple's hypervisor.framework. those two and the macOS kernel are the security boundary, where on linux it's firecracker, the jailer and kvm
- the VMM runs as you. there's no uid per VM, no jailer and no chroot, so a guest that breaks out of libkrun can do anything you can, including reading other VMs' disks. the guest gets the cpus and memory you asked for, but nothing caps the VMM's own overhead the way a cgroup does on linux, and disk io isn't capped
- there's no packet filter, and `burner net` has nothing to set up (it exits 2). each VM's network is its own `burner macnet` process, a tcp/ip stack in user space (smoltcp) that only opens the connections the policy allows: the same blocks for the LAN, the host, other VMs and anything off the default route, no mail ports in open mode, `net.block_public_ip` and `net.rate`, which counts only tcp payload here, so dns isn't held to it. it runs under a seatbelt sandbox that allows outbound sockets and route lookups and nothing else, so a bug in it can't read your files or start anything. it can still connect anywhere the mac can, though: the policy runs in that same process, so a guest that took macnet over could reach loopback services, your LAN and VPN routes, the things the policy is there to keep out
- no ping and no udp but dns yet, in any mode
- the connection log is macnet's own record of what it decided, written to a pipe burner run reads. it has the bytes each connection carried once it closed (linux leaves those null, except for a fake connection it caught), and shows ping and other udp as blocked. a log macnet couldn't write in time is marked incomplete, and the VM keeps its network
- `doctor --probe` has no witness counters on a mac: what the host saw is macnet's log, plus a canary listening on the mac's loopback. the probe VM sends 127.0.0.1 out its network, and a connection that ever reached the canary would be a leak
- the result tar is still parsed in a separate process with rlimits, but as you, under a seatbelt profile that allows it nothing past the files it's handed, and without a memory cap (macOS won't set one)
- there's no reaper timer. the VMM stops itself when burner exits or its time is up, and the next `burner run` or `burner ls` cleans up what's left

## what a VM tried

every run and shell with a network ends with a summary on stderr, after the command's output and before the `--json-fd` line:

```
burner: net web: 6 connections out, 2 blocked (5 attempts), 4 dns lookups (burner log burner-3fa1c2b7d10e for all of it)
burner:   reached: github.com, objects.githubusercontent.com, +3 more
burner:   blocked  tcp 192.168.1.1:22          your lan (192.168.1.0/24 on eth0)   x3
burner:   blocked  tcp 169.254.169.254:80      cloud metadata and link-local (169.254.0.0/16)   x2
```

it's recorded on the host, not asked of the guest: on linux the nft table logs every new connection a VM tries, before and after the filter decides, and a reader running under a uid of the VM's own (hard limits, a seccomp list, no files) turns that into rows. on a mac macnet writes down each decision it makes. nothing the guest prints can add, change or hide a row. on a mac the log is only as good as macnet, though: a guest that took macnet over would control the policy and the log both, and a log marked incomplete there doesn't stop the VM.

- `--log summary` is the default, `--log full` prints every row, `--log none` nothing. stdout is never touched, so `--result tar` still works. scripts that read a run's stderr whole want `--log none`, or `--json-fd`, where the log is `result.network`
- `reached` is where the allowed connections went: the names the VM looked up that pointed at each address (the address when there was none), in the order they first happened, three at most. when one address answers for several names, like a CDN, it shows them all, since the log can't tell which one a connection was for
- every run and shell is kept, with a network or without: the command line (escaped, cut at 300 characters), image, net, tag, exit, when it ran, and its whole `--json` result, the connection log included (up to 1 MiB). it survives a reboot. on linux it's in `/var/lib/burner/logs`, root only, on a mac in `~/Library/Application Support/burner/logs`, mode 0600. the command line is kept as `ps` and the sudo log already show it, so keep secrets off it
- each user keeps their newest 200 runs, none older than 30 days and no more than 100 MiB of them (the newest always). `keep_runs`, `keep_days` and `keep_mib` under `[log]` in the config change that, 0 keeps none. a run refused after its flags were fine (an unknown image, a limit, an input that never ended) is kept too, as `refused`, and `log --list` marks a run that has a report with an `r` after its exit. for the copies of `-H` runs it's this machine's own config (`--config` goes to the far end), or the defaults when that one doesn't load
- `sudo burner log --list` shows them newest first: id, when, host, img, net, tag, exit, connections out and blocked, and the start of the command. `--from HOST` shows one `-H` host's (`--from local` this machine's), `--limit N` how many (50 by default). `sudo burner log` prints your last run, `sudo burner log ID` a given one: a line with the date, host, image, exit and command, then its connection log. `--json` has all of it. through sudo you only see your own runs
- a run or shell over `-H` is kept on the far end, and a copy is kept here, with the host in the host column. on a mac it goes in the same place (in `$XDG_STATE_HOME/burner/logs` when that's set), on linux in your own `~/.local/state/burner/logs` (or `$XDG_STATE_HOME`), mode 0600. a far end that says an id it used before doesn't replace that copy, the new one is kept beside it. `burner log ID` finds it here, `burner -H mini log ID` asks mini. the copy holds what the far end said, so it's that host's word
- on linux, `burner log` without sudo shows only your `-H` copies, and says how to see this machine's runs. on a mac every run is yours, no sudo
- a row is a destination and what happened to it: allowed and answered, refused or no answer, or blocked and why (this host, a lan or a route, a special range, net.block, your public address, another VM, a port or protocol the mode doesn't open, mail, a dns server that isn't one of net.resolvers, a rate limit). dns rows have the name and type asked and the answers
- allowed connections are listed until the log's 1 MiB is full, and blocked attempts go first: past 100 a second, or when they don't fit, they're counted, not listed, and the summary says how many. a log too big even without them drops allowed rows too, last first, and says `incomplete`. a log that may be missing something (the kernel dropped messages, counters that couldn't be read) says `incomplete`. an attempt is only called blocked when the slot's counters show the log got every message the filter sent: when one went missing, an attempt with nothing after it is `unknown`, not blocked
- if the reader dies while the VM runs (a parser bug the guest found), the VM is stopped and the run exits 125, so nothing goes unrecorded. the same goes for a reader that's still there but stopped reading: burner reads the slot's counters every 3s, from a starting point read before the VM boots, and when they say messages went out that the reader hasn't passed on, and it passes nothing on for 5s, the VM is stopped. a reader that's stopped outright (SIGSTOP, a tracer) is caught at the next read, traffic or not, and counters burner can't read for 30s stop the VM too. so does a reader that overflowed its 4M socket and lost messages it can't account for, which takes tens of seconds of not reading even at the most the log rules let a VM send. this is for a reader that stopped, not one a guest took over: that one writes the log it likes either way
- the log can't see inside connections: a VM that tunnels everything through one https connection, a vpn or dns over https shows up as that one connection. names come from the dns the guest asked, and a server the guest controls can point any name at any address, so the address and the verdict are the facts, the names are what it resolved
- dns goes through burner: a VM's only nameserver is its own gateway, where burner answers (on linux a `burner __gateway` process per run, with a uid of the VM's own and a seccomp list, on a mac macnet). burner reads the question and asks again in its own words, so the guest's bytes (its options, cookies, anything after the question) never reach your resolver, and every lookup is a row with the gateway as its `dst`. by default it asks the resolvers this host uses (`net.dns = "host"`, the nameserver lines of `/etc/resolv.conf`); `net.dns = "resolvers"` asks `net.resolvers` instead, if you'd rather a pi-hole didn't see what a VM looks up. dns straight to `net.resolvers` still works too, for tools that hard-code one. on linux, if burner's dns goes away under a running VM, the VM is stopped (125), like the reader. answers too big for udp come back cut, and the VM asks again over tcp, but burner asks upstream over udp either way, offering 1232 bytes for a udp question and 4096 for a tcp one, so an answer bigger than that, or cut by an upstream without edns, stays cut over tcp too. an answer never holds an address a VM can't reach: any address the firewall blocks is taken out of what the guest gets, in every section, so a private zone on the host's resolver or a vpn doesn't hand the guest its addresses. only A and AAAA records are looked at: a private name's other records (TXT, SRV, a CNAME that ends nowhere) and an address hint inside an HTTPS or SVCB record still reach the guest, so what a private zone holds besides addresses isn't hidden. that's the private, loopback, link-local (cloud metadata too), cgnat and multicast ranges, this host's own addresses and the networks and routes it has as of when the run starts, and for ipv6 the local and multicast ranges, with a v4-mapped or nat64 address judged by the ipv4 one inside it. a name left with some addresses answers with those, one left with none (a cname chain that ends in a private address too) gets NXDOMAIN, and the log has a blocked row for it. on a mac the list is the special ranges only. a single-label name (`_gateway`, `_outbound`, the host's short name), `.local`, `.localhost`, `.internal`, `home.arpa` and a reverse lookup of a private, link-local or cgnat address are answered NXDOMAIN by burner and never asked upstream, with a blocked row, reason `host`. the host's resolver is still the upstream for everything else and still sees every name asked. burner's dns takes 20 lookups a second per VM, 50 at once, and refuses the rest (on linux the filter in front of it only stops a flood of datagrams, 200 a second, and doesn't see what goes over a tcp stream once it's open, so the limit is burner's own, after its cache, as on a mac. the gateway's cpu use isn't held to the VM's cpu limit). a name asked again while its answer is good (its ttl, 5 min at most, 256 names per VM) is answered from burner's own cache and doesn't count (with what's left of its ttl, so the VM doesn't keep it longer than it should), so docker asking A and AAAA for the registry on every layer doesn't run into it. the first lookup that's refused prints `burner: dns rate limited (20/s), lookups are being refused` on stderr right then, not only in the summary, since tools often show it as something else (docker says `manifest unknown`)
- `--net fake` (and `fake=sni`) lets nothing out and shows what a run would have done with a network: burner answers every name with the VM's own gateway and every tcp connection itself, to any address and port but tcp port 53 of an address other than the gateway's, which is blocked. past 32 connections at once on linux (256 flows on a mac, fake mode's and the other modes' together), or a burst of new ones past a rate limit, the connection is refused on a mac. on linux the two differ: one past the 32 at once is accepted and closed at once, and the log says a record was lost; past the rate limit (50 new a second, burst 100) the redirect doesn't apply and the filter drops the packet, so burner never sees a connection. an http request gets `200 OK` with nothing in it and is logged whole (method, path, headers, the start of the body). https gets the same: a run has its own CA, made for that run, which burner puts in the VM's trust store (the system bundle, `/usr/local/share/ca-certificates`, and `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `PIP_CERT`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`), so burner answers any name and reads what comes inside. burner run makes its key and hands it down a pipe to the process that answers the VM's tls (the gateway on linux, macnet on a mac), wiping its own copy. the key dies with the run, and the run record keeps only the CA's sha256. `fake=sni` adds no CA: a tls connection gets its server name (sni) logged and the handshake refused. so does a client that doesn't use the system's trust store (java's, anything with its own roots built in, pinned certs) and one that only speaks h2. a shell takes the CA too, from an image built for 0.4 (one from before gets the sni only, and burner says so). anything else is read for up to 10s and its first bytes logged. ping and udp stay blocked. on linux the filter drops everything from a fake tap that it would forward and the gateway process holds no socket that leads out; on a mac macnet runs with no network at all in its sandbox. `limits.net = "fake"` allows it and nothing more.
- dns rebinding gets nowhere: the filter goes by address when the VM connects, so a name that resolves to your gateway, the host or cloud metadata is blocked like the address. there's no ipv6 in a VM, and taps drop ipv6 before anything else sees it

`sudo burner explain` says what a VM with `--net web` (or `--net open`) could reach on this host, and what it can't and why: this host's addresses, the lan, other routes, the tailnet, cloud metadata, other VMs, net.block and your public address. as root it checks the loaded filter against this config and exits 1 if it's missing or stale. `--rules` adds the firewall rules, on a mac macnet's checks in the order it makes them. that's this host's network layout, and the sudo rule lets the users it's for (and anyone coming in over `-H` as them) see it. the loaded rules stay root's: through sudo `--rules` is refused for anyone but root, and `burner explain --rules` without sudo shows what would load. leave `explain` out of the rule if the layout is too much.

`sudo burner doctor --probe` boots a VM per mode (web, and open when the config allows it) that tries all of that for real: the gateway, the host, each lan and route, the tailnet, metadata, another VM's address, burner's own dns at the VM's gateway (answered), dns to a server that isn't a resolver, a name that resolves to this host, ipv6, and burnervm.dev on 443 (allowed), 22 and 25. the host decides each row from its own log, and on linux also from counters placed after burner's filter that count anything that got past it. exit 0 is all as expected, 1 is something wasn't, 125 the VM couldn't run. `--target IP:PORT` adds your own, `--internet HOST` tries another host. the only packets that leave the machine are the dns lookup and the connections to that host.

## a web ui in the VM

`--expose PORT` forwards a port on this host's loopback to PORT in the VM, for as long as the run lives. it needs a network (`--net web`, `open` or `fake`), and the app in the VM has to listen on `0.0.0.0`, not `127.0.0.1`:

```
tar -c app | burner run --img debian --net web --in tar --expose 8000 -- 'cd app && python3 -m http.server 8000'
burner: forwarding http://127.0.0.1:52817 -> vm:8000
burner:   open http://3f0c9a1e5b7d2c4a6e8f0b1d.localhost:52817/ (only that address gets through, ...)
```

- open the second address, the one with the secret in it. a request that names anything else, `127.0.0.1` included, gets a 403 and never reaches the VM, so another program on this machine can't use the port without the secret. browsers and curl take any name under `.localhost` as this machine. a client that asks dns for it instead would send the secret to your resolver: connect to `127.0.0.1` and set the `Host` header to the name burner printed
- it's for http and websockets: burner reads the head of each connection's first request for the name and passes everything else through as it is. one port per run, run only (not shell, not `-H`, where the port would open on the far end)
- `burner ls` shows it while it's open (`FORWARD 127.0.0.1:52817->8000`, `expose` in `--json`), and it closes when the run ends, is killed or times out. the secret is only on the run's stderr, never in `ls` or the run log
- the connection comes from the VM's gateway address, and on linux it's not in the connection log (it's not something the VM started). on a mac it goes through macnet, at `net.rate` like the rest
- what it means for your browser and this machine is in [what it protects against](#what-it-protects-against)

## docker in a VM

the docker image is debian with docker, compose and what they need, sized for a compose app: 2 cpus, 2G of memory, a 12G scratch disk and 30 min, all still capped by your `[limits]` (8G of disk on the default config). `burner setup docker` fetches it. dockerd is already up when the command starts, with overlay2 on plain ext4 (`/var/lib/docker` is on the scratch disk outside the overlay) and cgroup2 mounted, and its log is in `/var/log/dockerd.log`:

```
tar -c docker-compose.yml .env | burner run --img docker --net web --in tar -- 'docker compose up -d && sleep 20 && docker compose ps && docker compose logs'
tar -c docker-compose.yml .env | burner run --img docker --net web --in tar --expose 3000 -- 'docker compose up -d && sleep 600'
```

- containers get the VM's network and nothing more: `--net web` means http and https out, so a compose file that pulls images works and one that needs another port out doesn't. nothing new can reach in, `--expose` aside
- pulls are slow at the 2.5 MB/s `net.rate`, and nothing is kept between runs, so every run pulls again
- `--report` can't list what's under `/var/lib/docker` (image layers, volumes), it says `not inspected: /var/lib/docker`. what the containers do counts as processes in the VM, as the VM reported them
- on alpine and debian docker isn't installed, but cgroup2 is mounted on every image, so after `apt-get install docker.io docker-cli` dockerd starts by hand: `dockerd --exec-opt native.cgroupdriver=cgroupfs --storage-driver vfs &` (the systemctl stand-in's `/run/systemd/system` makes it look for systemd otherwise, and overlay2 can't stack on the root's overlay there, so vfs, slowly, or `fuse-overlayfs`)
- no ipv6 in VMs, so no ipv6 for containers. the guest kernel has no nf_tables for ipv6 and no ip_vs, so swarm and its overlay networks don't work

## networks that aren't a home LAN

a VM gets the internet through the host's default route and nothing else, everywhere. on some networks that has effects worth knowing, and `burner doctor` and `burner explain` say which of these applies to the machine they run on.

- a full-tunnel VPN (openvpn's `redirect-gateway def1`, the wireguard app, mullvad, many corporate clients) adds `0.0.0.0/1` and `128.0.0.0/1` routes on its interface: `utun3` on a mac, `tun0` or `wg0` on linux. every address is then behind a route that isn't the default one, burner blocks those, and VMs can't reach anything while the VPN is up. that's on purpose: sending them through it would put what runs in a VM on the network behind the VPN, an employer's included. disconnect, split-tunnel the VPN, or run it on another machine with `-H`
- a VPN that keeps its default route in a table of its own (wg-quick with `AllowedIPs = 0.0.0.0/0`) is linux only and goes the other way when burner's routing rule is the one that applies: VM packets use burner's routing table, so VM traffic leaves outside the VPN, through the uplink, from your real address. a VPN rule with an earlier priority than burner's (the VPN's own policy rules, depending on the client) can catch VM packets first, and then VMs get no network instead. a kill switch in the VPN client can drop it
- a VPN that replaces the default route (some corporate clients, openvpn without `def1`) gets VM traffic like the rest of the machine's. on linux the reaper sees the uplink move within 30s and reloads the filter for it, until then VMs have no way out. on a mac macnet follows the default route for each connection
- a pi-hole, a LAN resolver, split dns or VPN dns on the host, or a network that blocks outbound dns all work: VMs ask burner at their gateway, and burner asks the way the host's own lookups go (a systemd-resolved stub is fine). doctor's dns line says which resolvers burner asks and whether one answers. on a mac that's the primary resolvers configd writes into `/etc/resolv.conf`, ipv4 ones only: a VPN's scoped resolvers aren't followed. a LAN resolver still can't be in `net.resolvers` for VMs to ask straight: VMs can't reach the LAN, so `burner doctor` fails when one is in a blocked range
- behind NAT the router's public address is "the internet" to burner (see [what it protects against](#what-it-protects-against)). `net.block_public_ip = true` blocks it, and doctor warns on linux and on a mac when the host looks NATed and nothing public is blocked
- cgnat and tailscale share `100.64.0.0/10`, which is always blocked, so a VM reaches neither your tailnet nor the carrier's side of the NAT

## install details

burner needs linux on x86_64 or aarch64 with kvm and cgroup v2, and a kernel of 5.3 or newer: from 5.14 a VM is stopped with one write to its cgroup's `cgroup.kill`, before that burner signals each pid in the cgroup through a pidfd (5.3), which is slower and lets a host process that forks inside the cgroup outlast the sweep, and on a kernel with neither it refuses to stop a VM by pid number and `burner doctor` fails. the one-liner from [install](#install) downloads the latest release, checks it against `SHA256SUMS`, installs the packages it needs (apt, dnf or pacman), runs `install.sh` and fetches the alpine image with `burner setup`. it asks whether to fetch debian too, and who may run VMs through sudo without a password (see [letting other users run VMs](#letting-other-users-run-vms)). `sh -s -- --allow alice --debian` answers both up front.

piping a script to `sh` means trusting it, so read it first if you'd rather: `curl -fsSL https://get.burnervm.dev | less`, or it's `get.sh` in this repo. to do the same by hand, grab the tarball for your cpu (x86_64 or aarch64) and `SHA256SUMS` from the [latest release](https://github.com/patrickhere/burner/releases/latest), then:

```
sudo apt install nftables conntrack e2fsprogs iproute2 curl   # debian/ubuntu
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf burner-v*-$(uname -m)-linux.tar.gz
cp SHA256SUMS burner-v*-$(uname -m)-linux/   # install.sh keeps it for burner setup
cd burner-v*-$(uname -m)-linux
sudo ./install.sh                # firecracker, jailer, guest kernel (pinned + checksummed), a user, units
sudo burner setup                # the alpine image from the release, checked against that SHA256SUMS
sudo burner setup debian         # if you want debian too
sudo burner setup debian-systemd # debian with systemd as pid 1, for installers that start services
sudo burner setup docker         # debian with docker and compose, for compose apps
sudo burner doctor
```

`burner setup` only fetches images from the release of the burner that runs it, for this cpu, and checks them against the `SHA256SUMS` `install.sh` kept in `/var/lib/burner`. without one (installed from crates.io or a checkout) it checks them against the release's own `SHA256SUMS` and says so, since that comes from the same place as the images. to build them here instead: `tools/build-image alpine` (uses sudo, no docker), and `tools/build-image debian` or `debian-systemd` with mmdebstrap.

releases after 0.1.0 come with build provenance, so you can also check a tarball was built by this repo's release workflow: `gh attestation verify burner-v*-x86_64-linux.tar.gz -R patrickhere/burner`. the same goes for the mac build homebrew installs, `burner-v*-aarch64-macos.tar.gz`, from 0.2.1 on.

on a mac, burner runs VMs itself with [libkrun](https://github.com/containers/libkrun) on hypervisor.framework, no linux VM in between. that works on any apple silicon mac, M1 and newer, with macOS 15 or later. intel macs aren't supported. the same `curl ... | sh` line does it for you when it sees a mac, or by hand with homebrew, which installs burner as the release workflow built it, signs it for hypervisor.framework and pulls in libkrun and e2fsprogs. no rust needed:

```
brew install burnervm/tap/burner
burner setup                     # the guest kernel and alpine image homebrew fetched with it
burner setup debian              # if you want debian too, fetched from the release
burner setup debian-systemd      # debian with systemd as pid 1, the same way
burner setup docker              # debian with docker and compose, the same way
burner doctor
burner run -- 'uname -m'         # no sudo, VMs run as you
```

0.1.x on a mac ran burner inside a lima VM. upgrading to the native formula leaves that VM behind: `limactl delete burnervm` removes it, and `brew uninstall lima` if nothing else uses lima. on windows 11, WSL2 with nested virtualization should work like a linux box (`/dev/kvm` has to exist inside it), but it hasn't been tried yet.

the formula pins the kernel and the image by sha256 in the tap, which isn't the place the files come from, so `burner setup` installs what brew already checked. `burner setup --version v0.2.0` fetches them from a github release instead: the kernel still has to match the sha256 built into burner (the one `install.sh` pins), but the image is only checked against that release's own `SHA256SUMS`. `--from DIR` takes both from anywhere you point it at and skips the kernel pin. the formula doesn't download the debian images, so a plain `brew install` stays small, but it pins them all the same: `burner setup debian` (or `debian-systemd`) fetches it from burner's own release and checks it against the release's `SHA256SUMS` and the formula's sha256.

the config, kernel and images live in `~/Library/Application Support/burner`, run state in your per-user temp dir. `--net` works as on linux minus ping and non-dns udp, and the [threat model](#what-it-protects-against) is weaker, see the end of that section. `burner-tui` works the same, without sudo.

headless macs work too. burner runs over ssh with nobody logged in at the screen, and from a LaunchDaemon with `UserName` set to the user burner was set up as (a LaunchAgent only loads once someone logs in). give the daemon `<key>ProcessType</key><string>Interactive</string>`: without it launchd throttles the job and boots take about 45% longer. a sleeping mac freezes its VMs and stops answering ssh. burner keeps the mac from idle sleep while its own VMs run, but for a mac you reach over `-H`, turn idle sleep off (`sudo pmset -a sleep 0`). with FileVault on, nothing comes back after a reboot until someone types its password: at the mac, or over ssh on macOS 26 and later. `sudo fdesetup authrestart` skips it once for a planned reboot. `burner doctor` says who's at the console and warns about idle sleep, FileVault on an older macOS and a quarantined burner.

or from source, with rust 1.88 or newer: `cargo build --release` in a checkout, then the same `sudo ./install.sh` and on. the crates are on crates.io as `burnervm` and `burnervm-tui` (the commands are still `burner` and `burner-tui`), but `cargo install` alone isn't enough: burner also needs the firecracker, jailer, guest kernel and units that `install.sh` sets up.

on nixos, the repo is a flake. add it as an input, import `burner.nixosModules.default` and set `services.burner.enable = true` and `services.burner.allowedUsers = [ "you" ]`. the module builds burner from the repo with the helper paths in the store, fetches the pinned firecracker, jailer and kernel, and sets up the burner-net and burner-reap units, a firewall rule so the nixos firewall lets burner's own chain decide for the VMs' dns, and the sudo rule. the images still come from `sudo burner setup alpine debian`.

an image is `images/NAME/packages`, one alpine package per line. `tools/build-image NAME` takes the alpine minirootfs (pinned + checksummed), installs those packages into it with apk in a chroot and writes `/var/lib/burner/images/NAME/rootfs.ext4`. it builds for the host's arch only. give an image of your own a name of its own, since `burner setup` and every upgrade replace `alpine`, `debian` and `debian-systemd`. an `images/NAME/Dockerfile` with no packages file next to it still gets built the old way, through docker.

an image with an `images/NAME/base` file is debian instead, like `images/debian`. `base` names the suite and a snapshot.debian.org timestamp (`debian trixie 20261121T000000Z`), and `tools/build-image NAME` builds it with mmdebstrap from that snapshot: debian's Essential set and apt, plus one debian package per line from `packages`. it needs mmdebstrap on the host, `sudo apt install mmdebstrap` on debian and ubuntu or `sudo dnf install mmdebstrap` on fedora. apt checks the snapshot against the keys in `keys.asc` only, and the build fails unless every package matches `lock-x86_64` or `lock-aarch64`: its version, its arch and the sha256 of its .deb, hashed by build-image itself. so a debian image built anywhere from the same base is made of the same bytes, and a snapshot that served other .debs under a valid signature couldn't change it without a change to the lock in git. a relock only writes .debs the signed snapshot's index names, and `tools/check-lock NAME` checks both arches' locks against that index without building anything (ci runs it when a lock or base changes). the snapshot moves once per burner release: after bumping `base`, `BURNER_RELOCK=1 tools/build-image NAME` writes the lock for that arch. in a VM, apt uses debian's own mirrors and gets today's packages.

with `images/NAME/pid1` saying `systemd` (debian bases only, like `images/debian-systemd`), guest init hands pid 1 to systemd once the overlay is up, and runs the command from a unit when the boot is through. the getty, udev, the image's own timers and anything that would write to the console or leave files at boot are masked (`guest/systemd/masked`). `tools/build-image` runs as root through sudo, and so does what it runs from the same checkout (guest/image-setup, the package scripts in the chroot), so building an image means trusting that checkout with root on the build host.

an image can keep a few dirs off the overlay: `images/NAME/scratch-dirs` lists them, one absolute path a line, 8 at most (the docker image has `/var/lib/docker`, since docker's overlay2 can't stack on an overlay). guest init binds each one from the scratch disk itself, so it's plain ext4, gone with the VM like the rest. `--report` can't list what's in them, since they're not in the overlay's upper dir: it says `not inspected: /var/lib/docker`, and the json has them as `files.not_inspected` with `complete` false.

an `images/NAME/start` script is the image's start hook: guest init runs it as root before the command (in the command's own namespaces, so what it starts ends with the run, and what's still running then shows in `--report`'s left running list; the programs `--report` counts start with the command, after the hook) and before a shell's login shell. it gets the command's stderr and nothing else of it. the docker image starts dockerd from one.

a few things work differently on debian. commands run under the image's `/bin/sh`, which is dash there and busybox ash on alpine, so use `bash -c '...'` when you need bash. an `--in tar` with `../` in a name fails with 125 and `input_error`, since GNU tar refuses it where busybox drops the `../`. what apt installs goes on the scratch disk, which is 4G on debian, so give big installs `--disk 8`.

debian-systemd is debian plus systemd, systemd-sysv and dbus, with systemd as pid 1: guest init sets up the overlay and hands over, and the command runs from `burner.service` once the boot is through, with systemd still pid 1 (`ps -p 1`, `pidof systemd` and `systemctl` all see a normal debian box). services the command starts run on the same network filter and in the same connection log as it, and keep running until the VM ends, which is when the command is done: the run doesn't wait for them. `poweroff`, `reboot`, `halt`, `systemctl poweroff -f` and `systemctl reboot -f` end the run with `poweroff` or `reboot` as on the other images, also when the command is done before systemd gets to stop it. `poweroff -f`, `reboot -f` and `halt -f` call reboot(2) straight away on this image, since the command isn't in a pid namespace of its own here, so they end the VM with no result: 125, `sandbox_error`. so does a command that stops `burner.service`. an arm64 kernel halts by spinning, with no call libkrun sees, so guest init puts a seccomp filter on pid 1 before systemd starts that hands every halt to a watcher, which powers the VM off instead, and that's how burner sees `halt -f` on macOS. a root command that kills the watcher first gets ENOSYS from `halt -f` and goes on, and on a kernel that can't take the filter a halt on macOS runs to the time limit, 124, `timeout`. while the watcher runs, a command here can't add a seccomp filter with a listener of its own. on x86 the kernel's halt line is how burner sees `poweroff -f` and `halt -f` end the VM, so KERN_EMERG messages still reach the console here while the command runs (the other images keep every kernel message off it), and one that comes then lands in the output. a root command can also reach guest init's control state through `/proc` here, which the other images keep out of its mount namespace. that's not a trust boundary on any image (the outcome and exit code are the guest's word, and every check stays on the host), but it is one less layer. that state says where burner goes on with each stream after the live view, and the key stderr's live frames carry is in its reach too, so here which live bytes were stderr (`stderr_live_bytes`) and where each stream goes on after the live view are the guest's word, and so is a `poweroff` or `reboot` outcome, since a root command can replace the `systemctl` guest init asks. that's so on every run here, so the json (`--json`, `--json-fd`) of a run with live output has a warning of kind `output` saying it, and burner prints it only when something it saw itself doesn't agree with the guest (a count that differs, a frame the console cut). a poweroff or reboot gets one of kind `result`, printed too. what it prints after the live view still never repeats or skips more than 64K of a stream, or goes past what burner showed live itself (see [docs/json.md](docs/json.md)).

what systemd costs: about 1.2s more per run on an x86 box (`run -- true`, median of five: 1.04s on debian, 2.27s on debian-systemd, where systemd reaches the job 0.5s into userspace), and about 0.3s more of the guest's own boot on an M4 mac mini. the download is 57M instead of 52M on x86_64 (55M instead of 50M on arm64). the same 512M of memory and 4G scratch disk as debian. `tests/systemd.sh` fails when it's more than 1.5s slower than debian on the same box.

`install.sh` also puts completions for bash, zsh and fish and a man page per command (`man burner-run`) under `/usr/local/share`, made by the burner it installs, and homebrew does the same on a mac. `burner completions SHELL` prints them for anywhere else, elvish and powershell included.

if ufw is on, `burner doctor` prints the one route rule it needs. settings live in `/etc/burner/config.toml`, which starts out empty: put only what you change there. `burner config` shows every setting with the defaults filled in.

## upgrade and uninstall

on linux, run the one-liner again to upgrade. it stops if VMs are running (`sh -s -- --force` goes on anyway), keeps the release it replaced as `/usr/local/share/burner/previous`, so `sudo /usr/local/share/burner/previous/install.sh` goes back to it, and deletes the one before that. when the guest init changed, it brings your alpine, debian and debian-systemd images up to the new release too (debian-systemd only when it's there, it's never fetched new). by hand it's `sudo ./install.sh` from the new release, which stops for running VMs the same way unless you give it `--force`.

an upgrade that fails after it started replacing files (the new burner-net doesn't come up, the reaper's first pass fails, ctrl-c or a kill) is taken back: the old binary, firecracker, kernel, units, completions, man pages and sudo rule go back as they were, and the old burner puts its own network filter back. it exits 1 and says what it put back, or what it couldn't, and then the old release's `install.sh` puts it back whole. no VM starts while install.sh runs: `burner run` waits (`burner is being installed`), `--no-wait` is busy. a doctor FAIL after a good upgrade isn't taken back, doctor only says what to fix. a fresh install that fails halfway stays as it is, for `burner doctor` and the logs, and `sudo ./install.sh --uninstall` takes it off.

on a mac: `brew upgrade burner`, then `burner setup` again (and `burner setup debian` or `debian-systemd` for the ones you have), so the kernel and images are the new burner's. the one-liner does both.

to take it off linux: `curl -fsSL https://get.burnervm.dev | sh -s -- --uninstall` removes burner, firecracker, the kernel, the images, the run log, the units and `/usr/local/share/burner`, and says what it left: `/etc/burner`, the sudo rule, each user's `~/.local/state/burner` and a ufw rule if you added one. `--purge` removes `/etc/burner` and the sudo rule too. by hand it's `sudo ./install.sh --uninstall` (or `--purge`) from the release.

on a mac: `burner setup --remove` takes off the kernel and the images and says what's left in `~/Library/Application Support/burner`, like your config and the run log. then `brew uninstall burner`, and delete that dir if you want the rest gone too. the one-liner with `--uninstall` does both, `--purge` deletes the dir as well.

## letting other users run VMs

anyone who can run `sudo burner` with any arguments can also take the VM network down or reap. to let someone run VMs and nothing else, `sudo ./install.sh --allow alice` writes the rule in `dist/sudoers.example` to `/etc/sudoers.d/burner` and checks it with visudo (get.sh asks who, or takes `--allow alice` too). it allows `run`, `shell`, `ls`, `kill`, `images` and `log`, and `doctor` and `explain` without `--probe` and `--rules`. `--allow` again adds another user, and every upgrade keeps the rule in step with that release for the users in it. a rule you wrote by hand stays as it is until you use `--allow`, which keeps it as `/etc/sudoers.d/burner.old`. through sudo, `--config` only takes files in `/etc/burner`, `burner kill` only stops VMs that caller started, and `[limits]` in the config apply to everyone.

## remote hosts

`burner -H HOST` runs any of `run`, `shell`, `ls`, `log`, `kill`, `images`, `explain`, `config`, `doctor` and `version` on another machine over ssh, with your own keys, agent and `~/.ssh/config`. nothing listens anywhere and nothing new runs as root: the laptop only starts `ssh`, as you, and burner on the far end runs as it would there by hand.

```
burner -H mini shell
burner -H vps run --net web -- 'curl -sI https://example.com'
git archive HEAD | burner -H gaming run --in tar -- 'npm ci && npm test'
```

hosts go in `~/.config/burner/hosts.toml` (`$XDG_CONFIG_HOME/burner/hosts.toml`, on a mac too):

```toml
[hosts.mini]
addrs = ["10.1.0.81", "mini.tail1234.ts.net"]   # tried in this order

[hosts.gaming]
addrs = ["10.1.10.139", "gaming.tail1234.ts.net"]
user = "patrick"              # else your ssh config, else your login name
port = 22                     # else your ssh config
connect_timeout = "2s"        # per address, 1s to 30s, default 3s
burner = "/usr/local/bin/burner"   # where it is there, if not the usual place
```

- an address is an ip, a dns name or a `Host` from your ssh config, so `ProxyJump` and the rest apply. a host's addresses are all tried at once, and the first one in the list that answers wins: once any has, the ones before it get 300ms more. at home the LAN address wins, away the tailnet one does, and nothing is remembered between runs. one behind a ProxyJump can't be tried that way, it's used when everything before it failed
- a `-H` name that isn't in hosts.toml is used as an ssh destination (`user@` too), so `burner -H vps ls` works with only `Host vps` in your ssh config. `BURNER_HOST=mini` does the same as `-H mini` for every command in that shell, and `-H local` means this machine whatever it says
- there's no place for a password or a key in the file, auth is ssh's. burner won't use the file if anyone but you (or root) could have written it or a directory above it
- every connection goes out with agent, X11 and port forwarding off, ssh's own `~` escape off, and host keys checked strictly: a host ssh doesn't know yet, or one whose key changed, is refused and never added to known_hosts. a changed key on the first address stops there, it doesn't quietly move on to the next one. `ssh HOST` once to check and add a new host's key
- on linux the far end runs burner through `sudo -n`, so the user you ssh in as needs a sudo rule for it: `sudo install.sh --allow USER` there writes one (get.sh keeps install.sh in `/usr/local/share/burner/current`), or copy `dist/sudoers.example`. a password prompt never comes up, `burner -H HOST doctor` says what the rule allows, and says to rerun `install.sh --allow` when the rule is from before 0.3.1 and has no `doctor` in it. ssh'd in as root it runs without sudo, and on a mac it runs as you. a mac host only needs Remote Login on, and works with nobody logged in at its screen
- `burner -H HOST doctor` checks the way there (each address, ssh, burner's version on both ends, the sudo rule) and then shows that host's own doctor. `burner hosts` lists the file, `--check` tries every address
- a run's connection log stays on the host it ran on: the summary comes back on stderr like the rest, `--log` and `--json-fd` work as they do here, and `burner -H HOST log ID` shows the whole log. `log` and `explain` need the sudo rule's lines for them there. `explain --rules` runs as the user you ssh in as, so it shows what would load there
- `burner -H` refuses to run as root or through sudo: root has other keys and another known_hosts. `net`, `reap`, `setup` and `doctor --probe` don't go over -H, they're for the machine itself. burner asks the host what it is and says what to type: `ssh mini burner setup debian` for a mac, `ssh -t mini sudo burner setup debian` for linux

a result over `-H` is only as trustworthy as the host it ran on. that host runs the VM and the burner that reports on it, so a compromised one can make up the output, the exit code, the json and the result tar, and burner here has no way to check them against what really happened. what burner does guarantee is that a hostile host can't reach past its own results into your machine:

- a far end on 0.4 sends its stdout and stderr apart over ssh, and makes `--report` there (`burner log ID --report` reads the copy kept here, `burner -H mini log ID --report` asks mini). one older than 0.4 runs as it did: one stream, `--merge-output` dropped, and `--report` or `--user` stop before burner runs there with a message naming its version. a 0.3 client gets split output from a 0.4 far end
- the far end's output is escaped on your terminal like a local run's, and a shell's goes through the same terminal filter: no title, clipboard or query escapes reach your terminal, and it's reset at the end from what was really written to it
- `~.` in a shell is read here and ends the session without asking the far end, and ctrl-c in a run stops ssh here. either way burner there sees ssh go and stops the VM
- a `--result tar` is parsed again here by the same parser a guest's tar gets, so only regular files and directories with clean names reach your `tar -x`. here it runs as you: on a linux client under rlimits and the same syscall list, with no uid of its own, on a mac in a sandbox too
- the exit code comes from a line marked with a nonce the VM never sees, so the VM can't forge it (the host can). the nonce is on the far end's command line, so its process list and sudo log show it. the line has to be schema 1 json whose exit code goes with its outcome, or the run is 125 `remote_error`. a host that doesn't answer, a burner there that doesn't start, and a connection that goes in the middle all end in 125, outcome `unreachable`, `remote_error` or `lost` in `--json-fd`. ssh's own 255 never comes out as burner's: a command that really exits 255 does
- your flags and host keys: what goes over is rebuilt from parsed arguments so nothing becomes a flag there, forwarding is always off, and a host key is never accepted or written
- a different burner version on the far end is fine as long as it takes the arguments, `doctor` warns. one that doesn't is refused with a message saying which one to update

things to know:

- the command line shows up in the far end's process list and in its sudo log, like it would if you typed it there. secrets go in through `--in`, never on the command line
- a laptop that sleeps in the middle of a shell gets `lost` after about a minute (burner sets `ServerAliveInterval` when your ssh config doesn't). the far end only notices when its TCP does, which can take hours, and until then the VM runs to its time limit. `ClientAliveInterval 30` in the host's `sshd_config` makes that a minute too
- every `burner -H` call is a new ssh connection. burner-tui refreshes a remote list every 5s; to make that close to free, share connections in `~/.ssh/config`:

  ```
  Host mini vps gaming
      ControlMaster auto
      ControlPath ~/.ssh/cm-%C
      ControlPersist 60s
  ```

  a call that reuses an open master doesn't do the strict host key check or clear forwards, because ssh did its checks when the master was opened, under your own settings. agent forwarding stays off. use `StrictHostKeyChecking yes` for hosts you share this way

- `BURNER_SSH` runs another ssh program, and `BURNER_BATCH=1` adds `BatchMode=yes` so ssh never asks for anything (burner-tui sets it for its background calls)

## from scripts and agents

- exit codes, the same for every command:

  | code | meaning |
  |---|---|
  | 0 | success. for run and shell: the command exited 0, the shell was left with `~.`, or the shell's VM was powered off |
  | 1 | the command didn't do its job: doctor found a FAIL or doctor --probe something not as expected, explain found the filter missing or stale, log has no such run, kill was refused or the VM is still stopping, net up failed, the config didn't load. never from run or shell |
  | 2 | usage: bad flags or arguments, needs root (or must not be root), no terminal for shell, not on this OS. nothing was started |
  | 124 | run and shell: the time limit stopped it |
  | 125 | run and shell: no result. the sandbox or the VM failed, no free slot, the config or an image's defaults didn't load, the input didn't unpack, the command powered off or rebooted the VM, the result tar wasn't delivered, the network log's reader stopped. doctor --probe: its VM couldn't run. any command over `-H`: the host didn't answer, burner there didn't start, or the connection went |
  | 130 | a signal (ctrl-c, SIGTERM, SIGHUP) stopped burner, or burner kill stopped the VM |
  | other | run and shell: the command's own exit code |

  a command can exit 2, 124, 125 or 130 itself, so for run use `--json-fd` to tell them apart
- `--json` on any command prints one JSON document instead of text, schema in [docs/json.md](docs/json.md): `exit`, `ok`, the command's `result`, and burner's own lines as `errors` and `warnings`. `burner run --json` puts only that on stdout and the command's output on stderr. `--json-fd N` on run and shell writes it to fd N and leaves stdout and stderr alone, so a command that exits 124 itself isn't mistaken for a timeout: `result.outcome` says which. `outcome`, `rc` and `guest_*` are the guest's word, since the job is root in the VM and can write what guest init reports. a `timeout` only counts once the host's clock got to the limit. sudo closes fds above 2, so through sudo use `--json-fd 2` and read the last line of stderr. with `--result tar` the command's output is on stderr too, and if burner was killed before it wrote its line, the last line is the command's. `--json-mark NONCE` closes that gap: the json comes as `burner-NONCE status {...}`, and the VM never sees the nonce, so a line without it isn't burner's
- `--status-fd N` is the older one-line form, kept as it was. it has `outcome`, `rc` (the command's exit code, only when outcome is `exited`), `exit` (what burner exits with), `id` and `secs`. outcome is one of `exited`, `timeout`, `killed`, `interrupted`, `busy`, `sandbox_error`, `input_error` (an `--in tar` that didn't unpack in the VM, so the command never ran), `poweroff` (the command powered off or halted the VM before it exited), `reboot` (the same with a reboot) or `usage`. an image built with an older guest init still reports an input that didn't unpack as `exited` with rc 125, and gets no `poweroff` or `reboot`
- when every slot is taken (`max_vms`, or the memory total), a run waits for one, says `burner: waiting for a slot` on stderr, and gives up after 10 min. `--wait 30s` sets how long (up to 24h), and `--no-wait` fails right away instead. all end with 125 and outcome `busy`. over `-H`, `--wait` needs 0.3.1 or later there
- `burner kill --tag tests` stops every VM of yours with that tag, `burner kill --mine` every VM of yours, and both are fine when there's none. "yours" is the sudo caller's, or the user burner runs as
- `sudo burner ls --json` prints the envelope with `result` holding `vms`, `max_vms`, `total_mem_mib` and `used_mem_mib`. each VM has `id`, `tag` (null without one), `img`, `vcpus`, `mem_mib`, `disk_gib`, `net`, `status` (`preparing`, `running`, `inspecting` while a `--report` inspector VM is up, or `cleanup-failed`), `expose` (null, or `local_port` and `vm_port` while `--expose` is open), `owner`, `started_unix`, `age_secs`, `ttl_secs` and `ttl_left_secs`. before 0.3 that object was the whole output, with `mem`, `disk`, `age`, `ttl` and `ttl_left` and the totals without `_mib`; burner-tui reads both. through sudo `ls` lists only the caller's VMs (root's own `ls` lists every one), and `max_vms` and the memory totals are the machine's. `--tag` on a run makes yours easy to find
- `poweroff -f`, `reboot -f` and `halt -f` (reboot(2) as root) end the run right there with outcome `poweroff` or `reboot`, the output up to the call and `/out` as it was. nothing that waited on the call runs, on any number of vcpus: guest init kills the command's processes while the call still waits. a process of the command's that was already running on another vcpu at that moment can still get bytes out until the kill reaches it. a signal can't make the held call return, only a fatal one can end it, and one the command sends it in that moment lets what waited on it run on as without the guard. an image whose guest init can't hold the call, or a guest kernel before 5.19 where a signal can still make it return, says so in a warning. the hold is a seccomp filter with a listener, so the command can't add a seccomp filter with a listener of its own (what crun or podman use for seccomp notify). on debian-systemd these end the VM instead (see install details)
- `poweroff`, `reboot` and `halt` without -f end the run the same way, with nothing after them: busybox's send the command's pid 1 USR2, TERM or USR1, and guest init takes that as busybox's init would. so do the stand-in's `systemctl poweroff`, `reboot` and `halt`. on debian-systemd they go through systemd (see install details)
- anything the command leaves running in the background (a server started with `&`, a daemon, even one that called setsid) is killed when the command exits, and the run ends there. if the tests need a server, start it and stop it inside the same command

a wrapper that tells a failing test from a timeout or a busy box:

```sh
#!/bin/sh
log=$(mktemp)
mark=$(openssl rand -hex 16)
git archive HEAD | sudo burner run --net web --in tar --tag tests --json-fd 2 --json-mark "$mark" -- 'sh ./test.sh' 2>"$log"
code=$?
outcome=$(sed -n "s/.*burner-$mark status //p" "$log" | jq -r .result.outcome)
case $outcome in
    exited) echo "tests exited $code" ;;
    timeout) echo "tests hit the time limit" ;;
    *) echo "no result ($outcome), see $log" >&2 ;;
esac
exit "$code"
```

## tui

`burner-tui` is a small terminal UI on top of the same commands. pick an image, network, cpus, memory and time limit, see the exact `sudo burner ...` line it'll run, and enter starts the shell or run in your terminal and comes back when it ends. tab shows the running VMs, refreshed every 2s, and `k` kills one after asking.

the command field takes a pasted line, and ignores a paste of more than one: bracketed paste is on, so the terminal says where a paste starts and ends. on a terminal without it enter can't tell a paste from typing, so a launch is refused when more input follows it within 30ms. that's a guess: a paste that comes in pieces more than 30ms apart still looks like typing, and fast typeahead after enter cancels a launch that wasn't a paste. a bracketed paste that stalls for 2s is dropped along with whatever of it comes later.

`burner-tui -H mini` (or `BURNER_HOST`) drives a remote host the same way, with `burner -H` and never through sudo. `h` goes to the next host: local, then the ones in hosts.toml.

it only ever runs `burner` (or `$BURNER`), on linux through sudo when you're not root, so the sudoers rule above covers it. on a mac it runs burner as you, never through sudo. release tarballs have it next to burner, `cargo build --release` builds it too, and `install.sh` puts it in `/usr/local/bin`.

## why not docker, gvisor or a hosted sandbox

- docker and podman containers share the host's kernel. one kernel bug or one careless mount and the code is on your box. every burner VM has its own kernel behind kvm
- gvisor puts its own kernel in front of the host's, in software. it's good, but some programs don't run under it, and it's still your kernel underneath. burner leans on hardware virtualization instead
- hosted sandboxes (e2b, modal and friends) run your code on someone else's machines with your inputs. burner runs on yours, with no account and nothing leaving except what the VM sends
- firecracker on its own is a VM monitor, not a tool. burner is the part around it: networking that can't reach your LAN, cleanup when things die, results back without trusting the guest

## when something breaks

- `sudo burner doctor` first. it checks kvm, the tools, the network setup, the reaper and the install, and says what to fix
- burner logs to syslog under the `burner` tag: `journalctl -t burner`. every run logs a start and an end line with its id, and the reaper says what it cleaned up
- the network: `systemctl status burner-net`, and `sudo burner net show` for the rules. a VM with no internet on a docker host is usually docker's FORWARD drop policy, doctor prints the two lines that fix it
- `cleanup-failed` in `burner ls` means a VM stopped but something of it (its cgroup, tap or jail dir) couldn't be removed yet. the reaper retries every 30s and the slot stays taken until it's gone
- [upgrade and uninstall](#upgrade-and-uninstall) says how to take it all back off
- bugs and requests go in [github issues](https://github.com/patrickhere/burner/issues). the [tangled mirror](https://tangled.org/patrickhere.tngl.sh/burner) gets the same pushes, but issues there aren't watched

## tests

`tests/isolation.sh` (memory and fork bombs, disk and console floods, a hostile result tar, time limits, slots, argument fuzzing) and `tests/network.sh` (what a VM can and can't reach, with targets found on the host it runs on, by address and by a name pointing at them, ipv6, and the connection log: that it has every blocked target, can't be forged, survives hostile dns and floods, and stops the VM when its reader dies or stalls). both boot the alpine image, or the one in `BURNER_TEST_IMG` (`sudo env BURNER_TEST_IMG=debian bash tests/isolation.sh`), need a box with burner installed and that image built, and run as root through sudo.

`tests/remote.sh` tests `burner -H` over ssh to a private sshd on localhost, all of it in a temp dir. `--fake-only` puts a stand-in burner on the far end (hostile records, escapes, tars, a shell that hangs) and runs anywhere, a mac included; without it the real burner runs there too, booting alpine. run it as yourself, not root.

`tests/systemd.sh` is what only debian-systemd does: units the job starts, poweroff and reboot through systemd, strays, a boot that leaves nothing in the overlay, and its boot time against debian (`BURNER_TIMING_GATE=1` makes that a check, not only a number).

every parser that reads bytes from a guest or a far end is fuzzed: result tars, the console and terminal filter, dns, the network log's lines, what `-H` gets back, and macnet's frames. `cargo test` replays every input in `fuzz/seeds` and `fuzz/regressions` on stable, so a crash saved under `fuzz/regressions/TARGET` is a test from then on. github fuzzes each target for ten minutes a night; `tools/fuzz TARGET [MINUTES]` does the same locally, with the nightly named in `fuzz/nightly` and cargo-fuzz installed.

both VM suites run on github's kvm runners on every push to main, once on each image (alpine, debian, debian-systemd, with systemd.sh on the last), and on a dedicated box with a LAN and vpns. `tests/install.sh` runs install.sh and get.sh in a throwaway debian container with a stand-in burner and systemctl: upgrades, the rollback, `--allow`, uninstall. it installs over the machine it runs on, so only ever in a container.

## license

MIT or Apache-2.0, your pick. see `LICENSE-MIT` and `LICENSE-APACHE`. security reports: `SECURITY.md`.

the crates burner is built from keep their own licences. `THIRD-PARTY-NOTICES` has the notice for every one in the release builds, and ships next to the binary.

the logo and the rest of `brand/` are cc-by-4.0, and the name and the `>]` mark come with a short trademark note. both are in `brand/README.md`.
