#!/bin/bash
# install.sh and get.sh in a throwaway debian container, with a stand-in
# burner and systemctl and fake releases. never on a real host: it installs
# over /usr/local and /var/lib/burner. as ci runs it:
#   docker run --rm --privileged -v "$PWD:/src:ro" debian:trixie bash /src/tests/install.sh /src
# privileged only so a test can make a dir read-only halfway through
set -u
src=${1:?usage: tests/install.sh TREE, as root in a throwaway container}
[ -e /.dockerenv ] || [ -n "${BURNER_INSTALL_TESTS_HERE:-}" ] \
    || { echo "tests/install.sh installs over this machine, run it in a container" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root, in a container" >&2; exit 2; }
# root's, as sudo gives it, wherever this runs (a burner VM's job has less)
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates sudo passwd iproute2 nftables conntrack e2fsprogs >/dev/null 2>&1 \
    || { echo "couldn't install the tools install.sh needs" >&2; exit 1; }
install -m 0755 "$src/tests/install/fake-systemctl" /usr/local/sbin/systemctl
pass=0 fail=0
ok() { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1  ($2)"; fail=$((fail+1)); }
check() { # name, then a command that must succeed
    n=$1; shift
    if "$@" >/tmp/check.out 2>&1; then ok "$n"; else bad "$n" "$(tail -c 300 /tmp/check.out | tr '\n' ' ')"; fi
}
fails() { # name, then a command that must fail
    n=$1; shift
    if "$@" >/tmp/check.out 2>&1; then bad "$n" "it went through: $(tail -c 300 /tmp/check.out | tr '\n' ' ')"; else ok "$n"; fi
}
S=/usr/local/share/burner R=/etc/sudoers.d/burner A=$(uname -m)
get() { BURNER_VERSION=$1 sh /tmp/get.sh "${@:2}" > /tmp/get.log 2>&1; }

sh "$src/tests/install/make-releases.sh" "$src" || { echo "no releases"; exit 1; }
touch /dev/kvm
useradd -m alice; useradd -m bob

# 1 fresh install with --allow
check "fresh install with --allow alice" get v0.3.1 --allow alice
check "the release's SHA256SUMS is kept in /var/lib/burner" cmp /var/lib/burner/SHA256SUMS /rel/v0.3.1/SHA256SUMS
check "current is v0.3.1" test "$(readlink $S/current)" = burner-v0.3.1-$A-linux
check "alpine came from burner setup, against the kept sums" grep -qx kept /var/lib/burner/images/alpine/rootfs.ext4
fails "no debian without asking" test -e /var/lib/burner/images/debian
check "completions for bash, zsh and fish" grep -q 'bash completions for burner 0.3.1' /usr/local/share/bash-completion/completions/burner
check "  zsh and fish" test -s /usr/local/share/zsh/site-functions/_burner -a -s /usr/local/share/fish/vendor_completions.d/burner.fish
check "man pages" test -s /usr/local/share/man/man1/burner.1 -a -s /usr/local/share/man/man1/burner-run.1
check "the rule is install.sh's, for alice" sh -c "head -n 1 $R | grep -qx \"# written by burner's install.sh\" && grep -qx '# users: alice' $R"
check "visudo takes the rule" visudo -cf $R
check "rule mode 0440 root" test "$(stat -c '%a %U' $R)" = "440 root"
for c in "run --img alpine -- true" "shell" "ls" "kill burner-0" "images --json" "log" "doctor" "doctor --json" "explain" "explain --json"; do
    # shellcheck disable=SC2086
    check "alice may: burner $c" sudo -l -U alice /usr/local/bin/burner $c
done
for c in "doctor --probe" "explain --rules" "explain --json --rules" "net down" "reap" "setup debian" "config" "--json explain --rules"; do
    # shellcheck disable=SC2086
    fails "alice may not: burner $c" sudo -l -U alice /usr/local/bin/burner $c
done
fails "bob has no rule" sudo -l -U bob /usr/local/bin/burner ls

# 2 upgrades: running VMs stop it, --force goes on
touch /tmp/fake-vm
fails "get.sh stops with VMs running" get v0.3.2
check "  and says so" grep -q 'VMs are running' /tmp/get.log
check "  and current didn't move" test "$(readlink $S/current)" = burner-v0.3.1-$A-linux
check "  and is whole" test -x "$S/current/install.sh" -a -s "$S/current/SHA256SUMS"
touch /tmp/fake-vm
fails "reinstalling the same release with VMs running" get v0.3.1
check "  leaves it whole" sh -c "test -x $S/current/install.sh && grep -q 0.3.1 $S/current/burner"
check "  and root's temp dir gone" sh -c "! ls -d /tmp/burner-get-* 2>/dev/null | grep -q ."
fails "install.sh stops with VMs running" "$S/current/install.sh"
: > /tmp/fake-burner.calls
check "get.sh --force upgrades anyway" get v0.3.2 --force
fails "  but leaves the images alone while VMs run" grep -qx 'setup alpine' /tmp/fake-burner.calls
check "  says so" grep -q 'VMs are running, so the images stay' /tmp/get.log
check "  and leaves them marked" test -e "$S/.refresh-images"
rm -f /tmp/fake-vm
: > /tmp/fake-burner.calls
check "get.sh again once they've stopped" get v0.3.2
check "  brings alpine up to the new release" grep -qx 'setup alpine' /tmp/fake-burner.calls
check "current v0.3.2, previous v0.3.1" test "$(readlink $S/current) $(readlink $S/previous)" = "burner-v0.3.2-$A-linux burner-v0.3.1-$A-linux"
check "the rule follows the upgrade, alice still in it" grep -qx '# users: alice' $R
touch /tmp/fail-setup
fails "an upgrade whose image fetch fails" get v0.3.3
check "  leaves the images marked for the next run" test -e "$S/.refresh-images"
rm -f /tmp/fail-setup
: > /tmp/fake-burner.calls
touch /usr/local/share/man/man1/burner-gone.1
check "get.sh v0.3.3" get v0.3.3
check "  brings alpine along though it's on v0.3.3 already" grep -qx 'setup alpine' /tmp/fake-burner.calls
check "  and the mark is gone" test ! -e "$S/.refresh-images"
check "  a man page for a command that's gone goes" test ! -e /usr/local/share/man/man1/burner-gone.1
check "  completions are v0.3.3's" grep -q 'burner 0.3.3' /usr/local/share/bash-completion/completions/burner
check "current v0.3.3, previous v0.3.2, v0.3.1 gone" test "$(readlink $S/current) $(readlink $S/previous) $(ls -d $S/burner-v* | wc -l)" = "burner-v0.3.3-$A-linux burner-v0.3.2-$A-linux 2"
check "reinstalling the same release keeps previous" sh -c "BURNER_VERSION=v0.3.3 sh /tmp/get.sh >/tmp/get.log 2>&1 && test \"\$(readlink $S/previous)\" = burner-v0.3.2-$A-linux"
# a get.sh killed between switch's two moves: the next run puts it back
mv -T "$S/burner-v0.3.3-$A-linux" "$S/.old"
check "a release left in .old: get.sh goes through" get v0.3.3
check "  and it came back" test -x "$S/current/install.sh" -a ! -e "$S/.old"
check "--debian fetches debian" get v0.3.3 --debian
check "  from burner setup" grep -qx kept /var/lib/burner/images/debian/rootfs.ext4

# 2b a config the new burner won't take: install.sh stops before the swap
cp /usr/local/bin/burner /tmp/bin-before
# so a swap would show in the cmp below
echo '# not the one installed' >> "$S/current/burner"
touch /tmp/bad-config-0.3.3
fails "install.sh with a config the new burner rejects" "$S/current/install.sh"
cp /tmp/check.out /tmp/bad-config.out
check "  says nothing changed" grep -q 'nothing was changed' /tmp/bad-config.out
check "  and the binary is the old one" cmp /tmp/bin-before /usr/local/bin/burner
rm -f /tmp/bad-config-0.3.3

# 3 --allow on its own and by hand
check "install.sh --allow bob adds bob" "$S/current/install.sh" --allow bob
check "  alice and bob in the rule" grep -qx '# users: alice bob' $R
check "  bob may run" sudo -l -U bob /usr/local/bin/burner run -- true
fails "install.sh --allow root" "$S/current/install.sh" --allow root
fails "install.sh --allow nobody-here" "$S/current/install.sh" --allow nobody-here
fails "install.sh --allow 'a,b'" "$S/current/install.sh" --allow 'a,b'
fails "install.sh --allow 'ALL'" "$S/current/install.sh" --allow ALL
fails "install.sh --allow with no name" "$S/current/install.sh" --allow
check "  the rule didn't change" grep -qx '# users: alice bob' $R
echo 'alice ALL=(root) NOPASSWD: /usr/local/bin/burner *' > $R; chmod 440 $R
check "a hand-written rule stays on an upgrade" sh -c "$S/current/install.sh >/dev/null && grep -q 'burner \*' $R"
check "--allow bob replaces a hand-written rule" "$S/current/install.sh" --allow bob
check "  keeping it as burner.old" grep -q 'burner \*' $R.old
check "  the new one is bob's" grep -qx '# users: bob' $R
fails "  alice has no rule now" sudo -l -U alice /usr/local/bin/burner ls

# 4 uninstall and purge
touch /tmp/fake-vm
fails "--uninstall stops with VMs running" get v0.3.3 --uninstall
rm -f /tmp/fake-vm
check "get.sh --uninstall" get v0.3.3 --uninstall
cp /tmp/get.log /tmp/uninstall.log
check "  binary, share and state gone" sh -c "! test -e /usr/local/bin/burner && ! test -e $S && ! test -e /var/lib/burner"
check "  completions and man pages gone" sh -c "! ls /usr/local/share/man/man1/burner* /usr/local/share/bash-completion/completions/burner /usr/local/share/zsh/site-functions/_burner /usr/local/share/fish/vendor_completions.d/burner.fish 2>/dev/null | grep -q ."
check "  config and rule stay" test -e /etc/burner/config.toml -a -e $R
check "  and it says what's left" grep -q "left: /etc/burner (your config), $R (the sudo rule), --purge removes them" /tmp/get.log
check "reinstall" get v0.3.3 --allow alice
check "get.sh --purge" get v0.3.3 --purge
check "  config and rule gone too" sh -c "! test -e /etc/burner && ! test -e $R && ! test -e $R.old && ! test -e /usr/local/bin/burner"
fails "--uninstall with nothing installed" get v0.3.3 --uninstall
check "  says why" grep -q "wasn't installed by this script" /tmp/get.log

# ---- 0.4: the rollback

# 5 an upgrade that fails after the swap is taken back: 0.4.0 installed,
# 0.4.1 over it fails, and every path the swap touches is as it was
B=/var/lib/burner
manifest() {
    for p in /usr/local/bin/burner /usr/local/bin/burner-tui $B/SHA256SUMS $B/bin $B/kernel/vmlinux \
        /usr/local/share/bash-completion/completions/burner /usr/local/share/zsh/site-functions/_burner \
        /usr/local/share/fish/vendor_completions.d/burner.fish /etc/burner/config.toml \
        /etc/systemd/system/burner-net.service /etc/systemd/system/burner-reap.service \
        /etc/systemd/system/burner-reap.timer $R $R.old $R.new; do
        if [ -L "$p" ]; then echo "l $p $(readlink "$p")"
        elif [ -f "$p" ]; then echo "f $p $(stat -c '%a %u %g' "$p") $(sha256sum < "$p" | cut -c1-64)"
        elif [ -e "$p" ]; then echo "x $p"
        else echo "a $p"; fi
    done
    for d in $B/fc $B/kernel /usr/local/share/man/man1; do
        (cd "$d" 2>/dev/null && find . -name 'burner*' -o -path './v*' -o -name 'vmlinux*' | sort | while read -r f; do
            if [ -f "$f" ]; then echo "$d/$f $(stat -c %a "$f") $(sha256sum < "$f" | cut -c1-64)"; else echo "$d/$f $(stat -c %F "$f")"; fi
        done)
    done
    ls /tmp/units
}
rel() { # version: the release unpacked, as someone runs its install.sh by hand
    rm -rf "/tmp/rel-$1" && mkdir "/tmp/rel-$1" && tar -xzf "/rel/v$1/burner-v$1-$A-linux.tar.gz" -C "/tmp/rel-$1"
    echo "/tmp/rel-$1/burner-v$1-$A-linux/install.sh"
}
i041=$(rel 0.4.1)
gate_free() { flock -n /run/burner/install.lock true; }
inst() { sh "$@" > /tmp/inst.log 2>&1; }
back() { grep -q "install: 0.4.1 didn't go in, putting 0.4.0 back" /tmp/inst.log && grep -q 'install: so burner 0.4.0 is back as it was' /tmp/inst.log; }

check "get.sh v0.4.0" get v0.4.0 --allow alice
manifest > /tmp/m-before
check "  burner-net and the reaper's timer enabled and running" test -e /tmp/units/burner-net.service.active -a -e /tmp/units/burner-reap.timer.enabled

# 5.1 its burner-net reload fails
touch /tmp/fail-net-0.4.1
: > /tmp/fake-systemctl.calls
# the host's rule to the VMs, as a real net up of the new release makes it
check "0.4.1 starts with the host's rule to the VMs in place" ip -4 rule add to 172.29.217.0/24 iif lo lookup main priority 29216
fails "0.4.1 whose burner-net fails to start" inst "$i041"
check "  says it put 0.4.0 back" back
# the old release's net up puts it back if it has one: this stand-in has none
check "  the host's rule to the VMs is the old release's to make" test -z "$(ip -4 rule show priority 29216)"
check "  everything as it was" diff /tmp/m-before <(manifest)
check "  burner-net reloaded again with 0.4.0" sh -c "grep -n 'reload-or-restart burner-net.service @' /tmp/fake-systemctl.calls | tail -n 1 | grep -q '@0.4.0\$'"
check "  after 0.4.1's own reload" grep -q 'reload-or-restart burner-net.service @0.4.1' /tmp/fake-systemctl.calls
check "  install.lock let go" gate_free
check "  0.4.1's new man page gone" test ! -e /usr/local/share/man/man1/burner-new.1

# 5.8 the same through get.sh: current stays the old release
fails "get.sh v0.4.1 whose burner-net fails" get v0.4.1
check "  current still v0.4.0" test "$(readlink $S/current)" = burner-v0.4.0-$A-linux
check "  and the log's tail shows the rollback" grep -q "putting 0.4.0 back" /tmp/get.log
check "  everything as it was" diff /tmp/m-before <(manifest)
rm -f /tmp/fail-net-0.4.1

# 5.2 its reap fails, with a firecracker dir this upgrade makes
mv $B/fc/v1.18.0 /tmp/fc-save
manifest > /tmp/m-nofc
touch /tmp/fail-reap-0.4.1
: > /tmp/fake-burner.vcalls
fails "0.4.1 whose reap fails" inst "$i041"
check "  says it put 0.4.0 back" back
check "  everything as it was, the new firecracker dir gone" diff /tmp/m-nofc <(manifest)
check "  0.4.0's reap ran last, after 0.4.1's" sh -c "grep -A100 '^0.4.1 reap' /tmp/fake-burner.vcalls | tail -n 1 | grep -qx '0.4.0 reap'"
rm -f /tmp/fail-reap-0.4.1
mv /tmp/fc-save $B/fc/v1.18.0
check "  and the manifest is the first one again" diff /tmp/m-before <(manifest)

# 5.3 a failure halfway through the swap: the units can't be written after
# the binary went in
mount --bind /etc/systemd/system /etc/systemd/system && mount -o remount,ro,bind /etc/systemd/system
fails "0.4.1 with /etc/systemd/system read-only" inst "$i041"
umount /etc/systemd/system
check "  failed at the units" grep -q 'burner-net.service.new' /tmp/inst.log
check "  says it put 0.4.0 back" back
check "  everything as it was" diff /tmp/m-before <(manifest)

# 5.4 TERM while it sits in a slow reap, to the whole group as ctrl-c would
touch /tmp/slow-reap-0.4.1
rm -f /tmp/in-reap
setsid sh "$i041" > /tmp/inst.log 2>&1 & ipid=$!
# up to a minute to get there: a slow box (a loaded VM) takes more than 10s
for _ in $(seq 600); do [ -e /tmp/in-reap ] && break; sleep 0.1; done
check "0.4.1 with a slow reap gets to it" test -e /tmp/in-reap
kill -TERM -- "-$ipid"
wait "$ipid"; rc=$?
rm -f /tmp/slow-reap-0.4.1
check "TERM in 0.4.1's reap exits 143" test "$rc" = 143
check "  says it put 0.4.0 back" back
check "  everything as it was" diff /tmp/m-before <(manifest)
check "  install.lock let go" gate_free

# 5.9 the sudo rule: one this release rewrote, and a hand-written one it
# moved to burner.old, both back as they were
touch /tmp/fail-net-0.4.1
fails "0.4.1 --allow bob whose burner-net fails" inst "$i041" --allow bob
check "  the rule is alice's alone again" grep -qx '# users: alice' $R
check "  everything as it was" diff /tmp/m-before <(manifest)
echo 'alice ALL=(root) NOPASSWD: /usr/local/bin/burner *' > $R; chmod 440 $R
manifest > /tmp/m-hand
fails "0.4.1 --allow bob over a hand-written rule" inst "$i041" --allow bob
check "  moved it to burner.old on the way" grep -q 'is in /etc/sudoers.d/burner.old now' /tmp/inst.log
check "  and back: the hand-written rule in place, no burner.old" diff /tmp/m-hand <(manifest)
check "  alice still may run" sudo -l -U alice /usr/local/bin/burner ls
fails "  bob still may not" sudo -l -U bob /usr/local/bin/burner ls

# 5.6 a rollback that can't finish: 0.4.0's net up fails too
touch /tmp/fail-net-0.4.0
fails "0.4.1 fails and 0.4.0's burner-net fails too" inst "$i041"
check "  says what didn't go back" grep -q "install: going back to burner 0.4.0 didn't work for: burner-net.service" /tmp/inst.log
check "  and how to put it back whole" grep -q "its own install.sh puts it back whole" /tmp/inst.log
check "  not that it's back" sh -c "! grep -q 'is back as it was' /tmp/inst.log"
rm -f /tmp/fail-net-0.4.0 /tmp/fail-net-0.4.1
check "0.4.0's install.sh puts it back" inst "$S/current/install.sh"

# 5.7 doctor FAIL after a good upgrade: no rollback
touch /tmp/fail-doctor-0.4.1
fails "0.4.1 whose doctor finds a FAIL" inst "$i041"
check "  says so" grep -q 'burner doctor found problems' /tmp/inst.log
check "  doesn't take it back" sh -c "! grep -q 'putting 0.4.0 back' /tmp/inst.log"
check "  0.4.1 is installed" sh -c "/usr/local/bin/burner --version | grep -qx 'burnervm 0.4.1'"
check "  with its new man page" test -e /usr/local/share/man/man1/burner-new.1
rm -f /tmp/fail-doctor-0.4.1

# 5.10 a burner from before this release, already waiting for the ledger
# when the upgrade starts, doesn't know install.lock: it goes first
# in a session of its own, as a burner someone else started would be
setsid sh -c 'exec 7<> /run/burner/ledger.lock; sleep 5' & w=$!
s=$(date +%s)
check "0.4.1 with an old burner waiting for the ledger" inst "$i041"
e=$(date +%s)
wait "$w"
check "  went on once it was gone ($((e - s))s)" test $((e - s)) -ge 4
check "  and said nothing went wrong" sh -c "! grep -q 'putting' /tmp/inst.log"

# 5.11 an old burner run that started before the swap and hasn't opened the
# ledger yet runs the binary the swap replaces and doesn't know install.lock:
# the upgrade goes back. a real binary stands in for it here (a script's exe
# is its shell), replaced the way the swap replaces burner. it's in this
# script's process group, as one started in the background next to
# install.sh would be. an old ls doesn't count
cp /usr/local/bin/burner /tmp/burner-script
# dash as the binary: argv is what follows -c's script, which keeps it
# running (no exec of a last command) and parses no options
cp "$(command -v dash)" /usr/local/bin/burner
/usr/local/bin/burner -c 'sleep 300; :' run & w=$!
/usr/local/bin/burner -c 'sleep 300; :' ls & w2=$!
# each has exec'd before the binary is replaced under it
for _ in $(seq 100); do
    n=0; for p in $w $w2; do [ "$(readlink /proc/$p/exe)" = /usr/local/bin/burner ] && n=$((n + 1)); done
    [ "$n" = 2 ] && break; sleep 0.1
done
cp /tmp/burner-script /usr/local/bin/burner.new && mv -f /usr/local/bin/burner.new /usr/local/bin/burner
sleep 1
check "  the stand-ins run the replaced binary" sh -c "for p in $w $w2; do readlink /proc/\$p/exe | grep -qx '/usr/local/bin/burner (deleted)' || exit 1; done"
fails "0.4.1 with an old burner run on its way to the ledger" inst "$i041"
check "  names it, and only it" grep -q "a burner run or shell started during the upgrade (pid $w)" /tmp/inst.log
check "  and puts the release back" grep -q 'putting 0.4.1 back' /tmp/inst.log
check "  is back as it was" grep -q 'is back as it was' /tmp/inst.log
kill "$w"; wait "$w" 2>/dev/null
check "0.4.1 again with only an old ls running" inst "$i041"
check "  and said nothing went wrong" sh -c "! grep -q 'putting' /tmp/inst.log"
kill "$w2"; wait "$w2" 2>/dev/null
rm -f /tmp/burner-script

# 5.5 a fresh install that fails after the swap stays, and says how to take
# it off
check "uninstall for a fresh start" inst "$i041" --uninstall
touch /tmp/fail-net-0.4.1
fails "a fresh 0.4.1 whose burner-net fails" inst "$i041"
check "  says --uninstall takes it off" grep -q 'run this again, or sudo ./install.sh --uninstall takes it off' /tmp/inst.log
check "  no rollback" sh -c "! grep -q 'putting' /tmp/inst.log"
check "  0.4.1 stays" sh -c "/usr/local/bin/burner --version | grep -qx 'burnervm 0.4.1'"
check "  --uninstall takes it off" inst "$i041" --uninstall
check "  all of it" sh -c "! test -e /usr/local/bin/burner && ! test -e $B && ! test -e /etc/systemd/system/burner-net.service"
rm -f /tmp/fail-net-0.4.1

# 6 debian-systemd: get.sh never fetches it new, says how to, and brings it
# along on an upgrade once it's here
check "get.sh v0.4.0 again" get v0.4.0
fails "  no debian-systemd without asking" test -e $B/images/debian-systemd
check "  says how to get it" grep -q 'services that need real systemd: sudo burner setup debian-systemd' /tmp/get.log
check "burner setup debian-systemd" /usr/local/bin/burner setup debian-systemd
: > /tmp/fake-burner.calls
check "get.sh v0.4.1" get v0.4.1
check "  brings debian-systemd along" grep -qx 'setup debian-systemd' /tmp/fake-burner.calls
check "  and no longer says how to get it" sh -c "! grep -q 'services that need real systemd' /tmp/get.log"
: > /tmp/fake-burner.calls
check "get.sh v0.4.1 --debian" get v0.4.1 --debian
check "  fetches debian, not debian-systemd again" sh -c "grep -qx 'setup debian' /tmp/fake-burner.calls && ! grep -qx 'setup debian-systemd' /tmp/fake-burner.calls"

[ "$fail" = 0 ] || { echo "---- last get.sh log"; cat /tmp/uninstall.log 2>/dev/null; ls /tmp/burner-install-* 2>/dev/null | while read -r f; do tail -n 20 "$f"; done; }
echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
