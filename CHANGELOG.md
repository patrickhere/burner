# changelog

## 0.4.3

- dns never hands a guest an address it can't reach: burner takes those records out of an answer and the log has a blocked dns row with reason `special` for it. the scrub keeps record types it doesn't look into, fails on old ones it can't rewrite, and clears the AD bit
- the host's own names and its lan's are answered by burner's resolver and not asked upstream, the gateway has a message budget for a guest's dns streams, and an answer past 4096 bytes stays cut over tcp too
- guest text (names, link targets, argv, paths, headers) escapes more: the soft hyphen, the arabic letter mark, word joiners and the other zero-width and invisible format characters, the line and paragraph separators and the unicode tags. the line after the output escapes the guest's words and says whose they are, and a far end's older unescaped text is written the way this burner does
- every write to stderr goes through one gate, so a status record can't land inside guest output. a cut frame marker takes none of the job's bytes with it, and bytes and stderr frames after END are dropped however the console read was cut
- the filter is put back when another tool flushes the ruleset, within one deadline, and a VM is stopped when it can't be. a failed log reader, gateway or watchdog stops the VM and drops its network
- the wireserver address of azure is blocked and doctor probes its second port. bluetooth pan interfaces stay out of the tap rules, burner's taps are matched by name and not by every interface that starts with bn, the nix module lets the taps through the nftables firewall with `extraInputRules`, and an nftables restart no longer stops burner-net
- netlog keeps request text to a byte budget while a run goes and counts what each kept request and header costs besides its text. an allowed icmp packet is matched to the attempt of its own type, what the gateway says it lost is added as it says it, and the lost count saturates instead of overflowing
- a VM's pids are signalled by pidfd only, and only while they are still in its cgroup. without `cgroup.kill` the pids in `cgroup.procs` get SIGKILL, the whole sweep has one deadline and burner says when it didn't finish, and doctor looks for `cgroup.kill` instead of guessing from the kernel version
- the log reader, the gateway, the jailer and the result parser each run in a session of their own and are stopped before teardown frees the slot. a shell drops its forward before teardown and gives up on an output sink that stops reading after ten seconds. a run dir is taken for abandoned only when its owner is known gone, and the reaper leaves it alone while its wrapper is alive
- a new VM's uid stays off the helper uids of entries from another `uid_base`, a launch is refused when the old burner-parse account overlaps the vm uids, and a run no longer needs that account to exist. doctor warns, instead of calling a range free, when getent didn't answer or an account file can't be read
- `--expose` listens on ::1 as well as 127.0.0.1 (127.0.0.1 only, on a host with no ::1). a caller that hasn't named the secret gives up its slot, and closing a forward waits for connections still reaching the VM
- the tui turns on bracketed paste, refuses a multi-line paste or a launch with more input behind enter, and throws away the tail of a paste that timed out instead of typing it
- ctrl-\ and ctrl-z count like ctrl-c, `limits.ttl_shell_secs` has the same 10s floor as the others, and `-H` keeps a dash-leading option value with its option and closes the options before a shell's image, so a name like a flag stays an image
- fake mode caps the trailers of a chunked request, the explain meters for ping and direct dns count new flows, and the report says how many rows it left out, also of a list that was already cut
- the readme, `docs/json.md` and a few comments said things the code doesn't do. they say what it does now: fake mode's limits, the tui's path lookup, a vpn rule with an earlier priority, byte counts on a mac, the early end marker
- the nightly fuzz found three crashes, all fixed and saved under `fuzz/regressions`: the lost count overflowing, a read that held END and a stderr frame together, and a guest uptime too big to come back from json. `tests/network.sh` follows the dns and `--expose` changes

## 0.4.2

- as root, burner reads its config through the path it checked instead of opening `--config` again, so a symlink changed in between can no longer hand it a config that was never checked
- as root, burner refuses a `paths.root`, jailer, firecracker, kernel or image that anyone but root can write, at run time and in `doctor`, so a writable file can no longer be swapped in for what burner runs as root

## 0.4.1

- doctor and explain on a mac with two default routes (ethernet and wifi, same router) no longer call the default resolvers blocked. the second default has the scoped flag (`I` in netstat), the kernel doesn't send traffic by it, and it was counted as a blocked 0.0.0.0/0. runs were never affected, only the report (#14)
- `burner images --json` has `stale` on each image: true when its guest init isn't the one this burner ships. `burner images` without `--json` is unchanged, one name per line, since get.sh and other scripts match on it
- the warning for a stale image says what the run loses. a shell may drop keys typed during boot and ctrl-c during boot goes to the VM. on a protocol 1 image stdout and stderr come back merged and `--report` has files and processes as not seen. on any stale image a guest failure before the command, or a poweroff or reboot inside it, comes back as exit 125 instead of its own outcome (#17)
- tests/network.sh waits for the VM to join its cgroup before reading its uid (#16)

## 0.4.0

- `--report` on run: what the command did inside the VM, after its output. the files it created, changed and deleted, the programs it ran, the services it asked for and where it connected. the file list comes from a second VM, an inspector, that boots after the run with the job's scratch disk attached read-only (the host never mounts it), the programs from the guest's own exec listener. `--json` has it as `files` and `processes`, and `sudo burner log ID --report` shows it again later. it costs a second boot and the walk, usually a second or two, 90s at most, and never changes the exit code. on linux and macs
- stdout and stderr come back apart on 0.4 images, the command's stderr on stderr. `--merge-output` gives one stream on stdout, as before
- the systemctl stand-in: on alpine and debian, `systemctl` and `service` start nothing, answer yes and keep a pretend state, so an installer gets to the parts you want to see. every call is written down, and a run that made any ends with one line saying so, `--report` or not
- `--user` runs the command, and `burner shell --user` the login shell, as the image's `burner` user (uid 1000, sudo without a password), for installers that refuse root
- a debian-systemd image: debian with systemd as pid 1, for installers that really start services. `burner setup debian-systemd` fetches it, and get.sh only brings it up on an upgrade when it's there. about 1.2s more per run than debian on an x86 box
- dns goes through burner: a VM asks its own gateway, and burner asks again in its own words, to the resolvers this host uses (`net.dns = "host"`, the default) or to `net.resolvers` (`net.dns = "resolvers"`). so a pi-hole, split dns, a VPN's dns and a network that blocks outbound 53 all work, and the guest's own bytes never reach your resolver. every lookup is a row in the log
- `--net fake` and `--net fake=sni`: nothing leaves the machine. burner answers every name with the VM's gateway and every tcp connection itself, to any address and port but tcp 53 of an address other than the gateway's (blocked), up to 32 at once on linux, and logs what came: http requests whole, and https too with `fake`, through a CA made for that run and put in the VM's trust store. burner run makes its key and hands it down a pipe to the process that answers the VM's tls (the gateway on linux, macnet on a mac), wiping its own copy, and the key dies with the run. `fake=sni` adds no CA and logs the tls server name only. on linux and macs. a shell takes the CA too, on a 0.4 image. `limits.net = "fake"` allows it and nothing more
- on linux the result parser and the connection log's reader run as uids of the VM's own under a syscall allowlist, and so does burner's new gateway process (`burner __gateway`), so a parser bug in one run can't reach another run's helpers or files
- every parser that reads bytes from a guest or a far end has a fuzz target. github fuzzes each one ten minutes a night, and `cargo test` replays every seed and saved crash. the terminal filter's target found a real one: a truecolor color (`38:2:ID:R:G:B`) let DEL and C1 controls through to your terminal inside a sequence the filter allowed, fixed
- a filter reload keeps the counters, so the reader watchdog sees across one: a reader stuck right at a reload gets caught, and a connection flood at that moment no longer stops a healthy VM
- refused runs are kept too (an unknown image, a limit, `--user` on an old image, a stdin spool that went idle), outcome `refused`. `keep_mib` under `[log]` caps each owner's records, 100 MiB by default. `log --list` marks a run that has a report with an `r`
- every .deb in the debian images is checked against a sha256 lock in git (`images/NAME/lock-x86_64`, `lock-aarch64`), and the build fails on anything else. mmdebstrap and libkrun are pinned in `tools/pins`
- an upgrade through install.sh that fails after it started replacing files (burner-net doesn't come up, the reaper's first pass fails, ctrl-c) is taken back, and it says what it put back. no VM starts while install.sh runs: `burner run` waits, `--no-wait` is busy
- `burner images --json` and `burner version --json` say the guest protocol, `ls --json` shows `inspecting` while a run's inspector is up, and doctor warns about each image from before 0.4
- `-H`: a 0.4 far end sends stdout and stderr apart and makes `--report` there, and the copy kept here keeps its report only when it reads back clean. an older far end runs as it did
- the images have a small static helper, `burner-guest`, for the exec events, the file walk and `--user`, and the release has `guest-init`. `THIRD-PARTY-NOTICES` is in the release tarballs, with the licence of every crate in the release builds
- a command can't pass its stdout off as stderr: stderr's frames on the console carry a key made for each run, not the token it can read on `/proc/cmdline`. a guest init that can't make one fails the run with 125 before the command starts
- guest protocol 3: what guest init keeps for the run (the result, the exit code) is out of the command's reach on alpine, debian and docker. an image built from the 0.4 branch before this (protocol 2) is refused before a VM starts, kind `old_image`, with a line saying to rebuild it
- on debian-systemd the command shares init's processes, so a root command can reach what the live split goes by. a run there with live output has a warning of kind `output` in the json saying those counts are the guest's word, printed only when burner sees a disagreement (a count that differs, a frame the console cut). a poweroff or reboot there gets one of kind `result`, always printed

- burner's dns keeps the answers it got, per VM and per name and type, for their ttl (5 min at most, 256 of them, the soonest to expire dropped first when it's full). it keeps an answer or a no-such-name that has records, isn't cut short and is under 4K with a ttl above 0, nothing else, and a lookup it answers from those doesn't count against the rate limit. the limit is the same 20 lookups a second, 50 at once, burner's own after the cache on linux too, where the filter in front of it now only stops a flood (200 packets a second). the first lookup it refuses prints `burner: dns rate limited (20/s), lookups are being refused` on stderr when it happens (#3)
- guest init mounts cgroup2 at `/sys/fs/cgroup` on every image, so dockerd and runc start (#2). it's the VM's own, the host's limits sit outside it
- `images/NAME/scratch-dirs`: dirs an image keeps on the scratch disk outside the overlay, bound there by guest init, like `/var/lib/docker` so docker's overlay2 works. `--report` says they weren't looked at (`not inspected: /var/lib/docker`, `files.not_inspected` in the json) and never calls that list whole
- a docker image: debian with docker.io, compose and iptables, dockerd started before the command (from `images/NAME/start`, a start hook guest init runs as root), overlay2 on `/var/lib/docker` from the scratch disk, 2 cpus, 2G, a 12G disk and 30 min by default, capped by the limits. `burner setup docker` fetches it, and get.sh brings it along on an upgrade when it's there (#4)
- `burner run --expose PORT`: a port on 127.0.0.1 here, one the kernel picks, forwarded to PORT in the VM while the run lives, for a web ui. burner prints `http://TOKEN.localhost:LOCAL/` on stderr, TOKEN a secret per run and LOCAL that port here. a connection's first request has to send `Host: TOKEN.localhost:LOCAL`, and the rest of that connection goes through as it is, needs a network, shows in `burner ls` and closes with the run. on linux and macs (#5)
- on linux a connection the host itself makes to a VM's address goes out the VM's tap. since 0.2.0 burner's routing rule sent it out the uplink instead, masqueraded, toward your LAN (#8)
- on a VM with 2 or more vcpus the command's next line could still print after its `poweroff -f` or `reboot -f`. guest init now holds that reboot(2) until the command's processes are killed, and a signal the command sends itself meanwhile can't make the call return (#10)
- `poweroff`, `reboot` and `halt` without -f did nothing in a run: busybox's send pid 1 a signal, which the command's pid 1 never took, so the command went on and the run ended as a clean exit. they end the run with `poweroff` or `reboot` now, with nothing after them, and so does the stand-in's `systemctl poweroff` and `reboot`, also from a root command that dropped CAP_KILL (#12)
- a root command that unmounted its `/proc` found guest init's under it, with init's processes and, through them, its files. guest init takes that one away before the command starts
- a command stopped at its time limit got a `Terminated` line at the end of its output that it never wrote, from guest init's shell around it. that line goes nowhere now
- a kernel message printed while the command ran (anything at KERN_EMERG, like a soft lockup's `BUG:` line) went into its output, in the middle of a line if it came at the wrong moment. guest init keeps the kernel off the console from the command's start on alpine, debian and docker, and the lines are still in `dmesg`. on debian-systemd KERN_EMERG still gets through, since the kernel's halt line is how burner sees a `poweroff -f` end the VM there. the soft lockup detector is off in every VM: on nested virt it only went off on an idle vcpu
- with `--json` or `--result tar` a line of stdout and one of stderr could mix bytes on a VM with 2 or more vcpus. guest init puts each line on the console in one write, and burner writes both streams in the order they came (#11)
- the command and a shell's commands started with SIGINT, SIGQUIT and SIGPIPE ignored on debian-systemd, so `yes | head -n 1` said Broken pipe. they start at their defaults on every image now
- guest init makes `/dev/fd`, `/dev/stdin`, `/dev/stdout` and `/dev/stderr` as a normal boot does, so bash's process substitution (`<(...)`) works (#6)
- `-H`: the line after a run says what it kept, `a copy of the far end's log is kept here too, as burner log ID`, and a shell no longer says `mini via mini` when the host's address is its own name (#13)
- the isolation suite's stopped wrapper check waits as long as the reaper may take, and the memory bomb checks the longest string it got, so neither fails on timing now and then (#9)
things to know:

- 0.3.x images keep working, as guest protocol 1: one merged stream, `--user` refused, and `--report` gets the network part with a line saying the rest wasn't looked at. `burner setup` on a mac, or `sudo burner setup alpine` (and `debian`) on linux, gets this release's. get.sh brings them up on an upgrade
- scripts that read a run's stderr from its stdout: add `--merge-output`, or read `--json-fd`
- a VM's nameserver is its gateway now, not `net.resolvers`, and `doctor --probe`'s gateway dns row is answered instead of blocked. dns straight to `net.resolvers` still works for tools that hard-code one
- the stand-in starts nothing, so a service an installer "started" isn't running. use debian-systemd when it has to be
- on debian-systemd `poweroff -f`, `reboot -f` and `halt -f` end the run with 125 and no result, `halt -f` on macOS too, since the command isn't in a pid namespace of its own there, and a root command can see init's state through /proc. a command there can't add a seccomp filter with a listener of its own, and on the other images the poweroff guard is a filter with a listener, so the same holds there
- json stays schema 1, additions only: verdict `faked`, kinds `http` and `tls`, `files` (with `files.not_inspected`), `processes`, `network.dns`, `network.fake`, `expose` in `ls --json`. skip kinds and words you don't know
- with `--net fake`, java's keystore, tools with their own roots built in, pinned certs and clients that only speak h2 don't take the CA: they show as tls rows with the name only
- `jail.uid_base` needs 4096 free uids above it now (1024 before) and has to stay under 2^31, and doctor fails when an account or a subuid range has one of them. the parser no longer runs as the `burner-parse` user; install.sh keeps it for this release
- on a mac `--report` doesn't say how long the network ran at `net.rate`: `timing_secs.net_capped` is null there, since macnet doesn't count it yet. that's for 0.4.1
- on a mac burner's dns asks the primary resolvers only, not a VPN's scoped ones
- on a mac, run `burner setup` again after `brew upgrade burner`, and `burner setup debian`, `debian-systemd` or `docker` for the ones you have
- `--expose` listens on 127.0.0.1 for the run's life, the one port burner ever opens. the page it shows is the VM's, in your browser: it can send requests to other services on your loopback like any site can, see the threat model

## 0.3.1

- the run log: every run and shell is kept, with a network or without, and survives a reboot. a record has the command (escaped, cut at 300 characters), image, net, tag, exit, owner, when it ran and the run's whole `--json` result, the connection log included. on linux it's in `/var/lib/burner/logs`, root-only, on a mac in `~/Library/Application Support/burner/logs`
- `burner log --list` shows them newest first: id, when, host, image, net, tag, exit, the out and blocked counts and the start of the command. `--from HOST`, `--limit N` and `--json`. `burner log ID` opens with one line saying when, where, which image, the exit and the command, and `burner log ID --json` adds the record as `run` next to every 0.3.0 field
- each user keeps their newest 200 runs, none older than 30 days: `keep_runs` and `keep_days` under `[log]`. pruned when a run is kept and by the reaper
- `-H` runs and shells are kept here too, with the far end's name in the host column and the summary saying `kept here too, burner log ID`. on a mac they go in the same store, on linux in your own `~/.local/state/burner/logs`, written as you. what the far end sent is read leniently, size-capped and escaped
- through sudo, `burner log` shows the caller's runs only. on linux, `burner log` without sudo shows your `-H` copies and says how to see this machine's runs
- the summary says where a run went: `reached: github.com, objects.githubusercontent.com, +3 more`, every name the VM looked up for an address it connected to, in the order it did
- a run without `--net` whose command fails ends with `burner: this run had no network (--net web for http and https)`, and a `no_net` warning in the json
- `burner: burner-xxxx started` on stderr when it's a terminal, once the run has a slot, so you can `burner kill` it from another one
- `burner ls` has a header row, a blank tag when there's none and ages like `4m12s`. through sudo it shows only the caller's VMs, root through sudo included. on linux `ls` and `kill` without root say they need it, like `log`
- `burner kill --tag T` and `burner kill --mine` stop your VMs in one go. `--wait 30s` on run and shell says how long to queue for a slot (10m by default), `--no-wait` fails right away as before
- `--mem 512M` and `--disk 4G` on run and shell, plain numbers still mean MiB and GiB. `burner shell --img debian`
- `--json-mark NONCE` on run and shell writes the json as one `burner-NONCE status {...}` line, so nothing the guest prints can pass for it
- the log reader has a watchdog on linux: every 3s it reads the slot's counters, and a reader that stops passing messages on for 5s while some are owed stops the VM with 125, the same as a reader that died. so does one that overflowed with messages still owed
- an image built with another guest init warns on runs too, not just in doctor, and says how to fix it. a missing image says the full path to `tools/build-image` when get.sh put it there
- `sudo burner setup [alpine] [debian]` on linux: this release's images from github, checked against the `SHA256SUMS` get.sh verified at install and `install.sh` keeps in `/var/lib/burner` (from a crates.io or source install, against the release's own, and it says so). get.sh uses it and offers debian at the end. the release has an alpine image for x86_64 now too
- alpine has bash, about 1M, so `curl -fsSL URL | sudo burner run --net web --in stdin -- bash` works there too. debian gets a 4G scratch disk by default, apt needs the room
- `burner setup --remove` on a mac takes off the kernel and the images and says what's left (your config, the run log)
- `install.sh` stops when VMs are running unless `--force`, and `--uninstall` and `--purge` take burner off. get.sh keeps the release before as `/usr/local/share/burner/previous`, brings your alpine and debian images to the new release on an upgrade, and `curl -fsSL https://get.burnervm.dev | sh -s -- --uninstall` (or `--purge`) undoes it, on a mac too
- `sudo ./install.sh --allow alice` writes the sudo rule to `/etc/sudoers.d/burner` and checks it with visudo, and get.sh asks who. the rule now lets `doctor` and `doctor --json` through, and `explain` and `explain --json` but not `--rules`: through sudo `explain --rules` is refused for anyone but root
- `burner completions bash|zsh|fish|elvish|powershell` and a man page per command (`man burner-run`). install.sh and the homebrew formula put them in place
- burner-tui doesn't use sudo on a mac, where burner runs VMs as you
- `burner doctor` on a mac: the uplink and router, a warning when the mac is behind NAT and nothing public is blocked, and one line when a full-tunnel VPN is up (VMs can't reach anything while it is). on both: a FAIL when a `net.resolvers` entry is in a range VMs can't reach, a warning when it's behind a full tunnel, and whether each resolver answers from here
- on linux, `burner explain` and doctor say what a VPN means for VMs: a full tunnel's `0.0.0.0/1` routes block them, and one with a routing table of its own (wg-quick) doesn't apply to them when burner's routing rule wins, so their traffic leaves outside it; a VPN rule with an earlier priority can catch it first and leave VMs with no network. the reaper reloads the filter within 30s when a VPN takes over the default route, so VMs follow it instead of losing their network
- `burner doctor` names the cpu when there's no `/dev/kvm` and fails inside a container
- the "run it there" hints for `-H` follow the far end's OS: `ssh mini burner setup debian` for a mac, with `sudo` for linux. `-H HOST doctor` with a sudo rule from before 0.3.1 says to run `install.sh --allow USER` there, and so does a `-H` run that hits a password prompt
- the readme: trying an install script in a VM, and a section on networks that aren't a home LAN (VPNs, pi-hole, NAT)
- the release builds with rust 1.98.1, pinned in `rust-toolchain.toml`, and ci checks debian's `keys.asc` against a pinned fingerprint list

things to know:

- the guest protocol didn't change, so 0.3.0 images keep working. 0.3.0's alpine has no bash: `burner setup` on a mac, or `sudo burner setup alpine` on linux, gets this release's
- the run log starts with 0.3.1. 0.3.0's connection logs in the state dir aren't carried over, and the reaper clears them
- the record keeps the command line, as `ps` and the sudo log already do. keep secrets off it
- scripts that compare a failed run's stderr exactly get one more line when they didn't pass `--net`. pass `--net none`, or read `--json-fd`
- through sudo `ls`, `kill` and `log` only see that user's VMs and runs. root itself, without sudo, sees everyone's
- the sudo rule changed. upgrades through get.sh keep it in step for the users in it; a rule written by hand stays as it was until `install.sh --allow`, and `burner -H HOST doctor` says when it's an old one
- `-H` copies follow this machine's `[log]` settings, since `--config` goes to the far end
- on linux the reader watchdog can't see across a filter reload (the reaper reloads when the uplink moves): a reader that gets stuck right as it happens can go unnoticed until more traffic comes (the end-of-run check still marks the log incomplete), and a connection flood at that same moment can stop a healthy VM with 125. 0.4 hands the old counts over at a reload
- a full-tunnel VPN still blocks every VM while it's up, on a mac and on linux. that's on purpose: sending VM traffic through it would put it on the network behind the VPN
- give an image of your own a name of its own: `burner setup` and upgrades replace `alpine` and `debian`
- on a mac, run `burner setup` again after `brew upgrade burner`, the formula says so too

## 0.3.0

- `--json` on every command: one JSON document with the same envelope everywhere (`exit`, `ok`, the command's `result`, burner's own lines as `errors` and `warnings`), schema in docs/json.md. `burner run --json` puts only that on stdout and the command's output on stderr. `--json-fd N` on run and shell writes it to fd N and leaves stdout and stderr alone, through sudo `--json-fd 2`. `--status-fd` stays byte for byte what it was
- one table of exit codes for every command, in the README and in `--help` for run and shell. a run's json says how it went: the outcome, the VM's settings, time queued, booting and in the command, the output and the result tar
- `burner ls --json` moves under `result` and sizes and times get their units (`mem_mib`, `age_secs`, `started_unix`). burner-tui reads both shapes
- `burner version`, with `--json`: version, backend, json schema and guest protocol, no config needed
- a `--json-fd`, `--status-fd` or `--json` stdout that isn't open for writing is a usage error before anything starts, not a json lost at the end
- the connection log: every connection a VM tried, allowed or blocked and why, and the dns it asked, recorded on the host. on linux nft logs each new connection to a reader running as `burner-parse` with hard limits and a syscall allowlist, on a mac macnet writes down each decision. nothing the guest prints can add, change or hide a row
- a summary on stderr after every run and shell with a network, `--log full` for every row, `--log none` for nothing. `burner log [ID]` shows the last 32 runs, `--json` has all of it, and the run's json has it as `result.network`
- a run whose log reader dies is stopped with 125, so nothing goes unrecorded. on a mac a log macnet couldn't write is marked incomplete
- `burner explain [--net web|open] [--rules]`: what a VM could reach on this host, what it can't and why, and as root whether the loaded filter matches this config
- `burner doctor --probe` boots a VM per mode (alpine, the only image there is, or `--img`) that tries the gateway, the host, each lan and route, the tailnet, metadata, other VMs, dns to another server, a name that resolves to this host and ipv6. the host decides each row from its own log, on linux also from counters after the filter
- the network suite checks dns rebinding (a name that points at a blocked address is blocked like the address), ipv6 (no address or route in a VM, taps drop it), and the log (every blocked target is in it, it can't be forged, it survives hostile dns and floods)
- a filter loaded by an older burner is reloaded by the reaper, and a new run says to run `burner net up` instead of failing on it
- the sudoers example lets `burner log` and `burner explain` through
- remote hosts: `burner -H HOST run`, `shell`, `ls`, `log`, `kill`, `images`, `explain`, `config`, `doctor` and `version` over ssh, as you, with your own keys and ssh config. hosts go in `~/.config/burner/hosts.toml`, each with several addresses tried at once (a LAN one and a tailnet one), or `-H` takes any ssh host. `BURNER_HOST` for a whole shell, `-H local` for here
- what a remote host sends back is checked here: output escaped, a shell's terminal filtered and reset here, `~.` handled here, a result tar parsed again here, and the exit code from a line only burner there can write. remote failures are 125 with outcome `unreachable`, `remote_error` or `lost`, never ssh's 255
- `burner -H HOST doctor` checks the way there and shows that host's own doctor. `burner hosts [--check]` lists hosts.toml
- burner-tui takes `-H HOST` and switches hosts with `h`
- `tests/remote.sh`: burner -H over ssh to localhost, with a stand-in for the far end or the real burner
- a debian 13 image next to alpine, `--img debian` or `burner shell debian`, with python3, curl, sudo and gpg (no git). on linux `tools/build-image debian` builds it with mmdebstrap from a pinned snapshot.debian.org timestamp, and the build fails unless every package matches the lock file for that arch. on a mac `burner setup debian` fetches it, checked against the release and the homebrew formula's pin. the release carries it for x86_64 and aarch64, with its package list
- `burner setup` takes image names, `burner setup alpine debian`. no names is alpine, as before
- `--img debian` (or alpine) on a box that doesn't have it says how to get it: `tools/build-image debian` on linux, `burner setup debian` on a mac
- commands in a run use the image's `/bin/sh`: busybox ash on alpine, dash on debian
- a run ends about a tenth of a second sooner: guest init no longer starts a `cat` for every process when it looks for leftovers after the job
- guest init mounts `/dev/shm`, falls back to `xterm-256color` when the image has no terminfo entry for your terminal (kitty, ghostty), and checks at build time that an image has every tool it needs
- `tools/build-image` writes each image's package list next to it, and cleans up without crossing into anything still mounted
- the test suites run against any image with `BURNER_TEST_IMG`, and github runs them on alpine and debian
- on a mac, a run or shell keeps the mac out of idle sleep while its VM is up, like `caffeinate -i`, and lets go when it ends. a sleeping mac froze its VMs
- `burner doctor` on a mac says when nobody is logged in at it (VMs still run over ssh), and warns when it idle-sleeps, when FileVault is on before macOS 26 (after a reboot nothing comes back until someone types the password at the mac) and when burner or libkrun has a quarantine xattr
- `burner -H HOST doctor` checks the sudo rule's lines for `log` and `explain` too, a warning when they're missing
- `--ttl` in `burner run --help` says the command stops a little before the limit, so its output and `/out` still come back
- images need a rebuild for the new guest init: `tools/build-image alpine` on linux, `burner setup` on a mac

things to know:

- `outcome`, `rc` and `guest_*` in a run's json are the guest's word: the job is root in the VM and can write what guest init reports. a `timeout` it claims only counts once the host's clock got to the limit
- on a mac the connection log and `doctor --probe` are macnet's own account, and a log marked incomplete there doesn't stop the VM
- `burner -H HOST log` and `explain` need the `log` and `explain` lines from `dist/sudoers.example` in the sudo rule there. with them, those users can see the host's network layout through `explain`
- stop running VMs before upgrading: the new filter starts the log's counters over, so a run that spans the upgrade gets an incomplete log
- the debian image stays at its snapshot until the next burner release. `apt-get update && apt-get upgrade` in the VM when you need today's packages
- connection logs (the addresses and dns names of the last 32 runs) are kept in the state dir of the host that ran the VM, root-only on linux. over `-H` they stay on that host

## 0.2.1

- `burner setup` on a mac takes the kernel and image homebrew fetched again. it refused them because homebrew's Cellar is writable by the admin group, whose members can become root anyway. a directory only you, root or the admin group can write counts as safe now, world write and other groups still don't
- on a mac, the check that the kernel, image and config are safe to use follows symlinks to the real file and checks every directory above that, not the ones above the link
- homebrew installs a mac build of burner from the release instead of building it, so `brew install` no longer pulls in rust, llvm and z3. `burner-tui` comes with it
- `poweroff -f`, `halt -f` or `reboot -f` in a run ends it right away, with the output and `/out` up to then, exit 125 and outcome `poweroff` or `reboot`. it used to sit there until the time limit
- an `--in tar` that doesn't unpack in the VM ends with 125 and outcome `input_error`, not as a command that exited 125
- a config that doesn't load ends a run with 125 and a `--status-fd` line, where it was 1 and no line
- giving up after 10 min waiting for a slot is outcome `busy`, the same as `--no-wait`
- `burner net` on a mac exits 2, there's nothing for it to set up there
- the test suites got stricter: the memory bomb has to grow under any awk, and a network probe whose tool is missing fails instead of counting as blocked
- the release tarballs no longer carry the lima wrapper from 0.1.x
- images need a rebuild for the new guest init: `tools/build-image alpine` on linux, `burner setup` on a mac

## 0.2.0

- native on apple silicon: any M1 or newer with macOS 15 or later. no linux VM in between, burner boots each VM itself with libkrun on hypervisor.framework and runs as you, no sudo
- on a mac each VM's network is its own `burner macnet` process: a user-space tcp/ip stack under a seatbelt sandbox, with the same blocks as linux for the LAN, the host, other VMs and anything off the default route. no ping and no udp but dns yet
- `burner setup` on a mac installs the guest kernel and alpine image homebrew fetched, the kernel checked against the sha256 built into burner. `--version TAG` or `--from DIR` to get them elsewhere
- homebrew: `brew install burnervm/tap/burner` builds and signs burner and pulls in libkrun and e2fsprogs. the lima setup from 0.1.x is gone, `limactl delete burnervm` cleans it up
- `get.sh` installs the native version on a mac
- `burner shell` was reviewed from the outside and 32 problems fixed: guest output can't clear your scrollback, change tab stops or leave modes on, and the terminal reset gets through even when your terminal stalls. resizes reach the guest, `exit 3` comes back as 3, a crash or panic is 125, `poweroff`, `halt` and `reboot` end the session, `~.` works when the VM stops reading, a pasted `~.` stays text, and keys typed during boot wait for the shell
- `burner kill` makes the run exit 130 every time, not 125 when the VM died between two checks
- `burner-tui` reads the terminal itself: no held keys after a resize or after the shell, and a killed burner doesn't leave the terminal raw
- release assets: the aarch64 guest kernel, a gzipped alpine image and its package list with versions, all in SHA256SUMS and the build provenance
- images need a rebuild for the new guest init: `tools/build-image alpine` on linux, `burner setup` on a mac

## 0.1.1

- a run ends when its command ends, even with something left running in the background
- a failed filter refresh cuts open connections too, and stops VMs if nft itself fails
- taps don't answer arp for the host's other addresses
- the reaper frees slots held by a stopped wrapper
- job input and VM config are private to root and the VM's uid
- helpers run as root use a fixed PATH
- CRLF and split UTF-8 on a terminal
- help text for run
- leaving a shell shows no guest kernel reboot line, and the prompt comes back below the session
- release tarballs come with build provenance
- `get.sh`: a one-line installer and upgrader
- aarch64 tested: both suites pass on ubuntu 24.04 arm, and the README says how to run burner on a mac through lima
- the crates are burnervm and burnervm-tui on crates.io, published with every release
- ping limits per VM instead of one bucket for all of them
- an image's defaults.toml with a typo is an error, not a quiet fallback
- a fresh install writes a config with only what you change, so new defaults reach it

## 0.1.0

first release.

- `burner shell` gives you a root shell in a fresh VM, `burner run` runs one command and hands back its output and exit code
- `--in tar` or `--in stdin` to pass work in, `--result tar` to get what the command put in `/out` back out
- `--net none|web|open`: no network, http/https plus dns and ping, or any port but mail. the LAN, the host and other VMs are always blocked
- `net.block_public_ip` looks up the host's public address (behind NAT, the router's) and blocks it too
- each VM is a firecracker microVM under the jailer with its own uid, in its own cgroup, on a read-only image with a throwaway scratch disk. result tars are read by a separate user with hard limits, never mounted. a reaper timer cleans up after runs that hang or die
- `burner-tui`: pick an image and settings, start a shell or run, watch and kill running VMs
- `tools/build-image` builds images from the alpine minirootfs and a package list, no docker needed
- `burner doctor` checks kvm, the tools, the network setup and the install, and says what to fix
- `install.sh` fetches a pinned and checksummed firecracker, jailer and guest kernel, creates the user and systemd units. `--uninstall` takes it back off
- static binaries for x86_64 and aarch64 on every release (aarch64 is untested so far)
