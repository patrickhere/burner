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
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates sudo iproute2 nftables conntrack e2fsprogs >/dev/null 2>&1 \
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
S=/usr/local/share/burner R=/etc/sudoers.d/burner
get() { BURNER_VERSION=$1 sh /tmp/get.sh "${@:2}" > /tmp/get.log 2>&1; }

sh "$src/tests/install/make-releases.sh" "$src" || { echo "no releases"; exit 1; }
touch /dev/kvm
useradd -m alice; useradd -m bob

# 1 fresh install with --allow
check "fresh install with --allow alice" get v0.3.1 --allow alice
check "the release's SHA256SUMS is kept in /var/lib/burner" cmp /var/lib/burner/SHA256SUMS /rel/v0.3.1/SHA256SUMS
check "current is v0.3.1" test "$(readlink $S/current)" = burner-v0.3.1-x86_64-linux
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
check "  and current didn't move" test "$(readlink $S/current)" = burner-v0.3.1-x86_64-linux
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
check "current v0.3.2, previous v0.3.1" test "$(readlink $S/current) $(readlink $S/previous)" = "burner-v0.3.2-x86_64-linux burner-v0.3.1-x86_64-linux"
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
check "current v0.3.3, previous v0.3.2, v0.3.1 gone" test "$(readlink $S/current) $(readlink $S/previous) $(ls -d $S/burner-v* | wc -l)" = "burner-v0.3.3-x86_64-linux burner-v0.3.2-x86_64-linux 2"
check "reinstalling the same release keeps previous" sh -c "BURNER_VERSION=v0.3.3 sh /tmp/get.sh >/tmp/get.log 2>&1 && test \"\$(readlink $S/previous)\" = burner-v0.3.2-x86_64-linux"
# a get.sh killed between switch's two moves: the next run puts it back
mv -T "$S/burner-v0.3.3-x86_64-linux" "$S/.old"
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

[ "$fail" = 0 ] || { echo "---- last get.sh log"; cat /tmp/uninstall.log 2>/dev/null; ls /tmp/burner-install-* 2>/dev/null | while read -r f; do tail -n 20 "$f"; done; }
echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
