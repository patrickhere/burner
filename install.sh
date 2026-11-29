#!/bin/sh
# install burner on this machine. run from an unpacked release tarball, or from a
# checkout after `cargo build --release`:
#   sudo ./install.sh
# downloads firecracker, the jailer and a guest kernel (pinned and checksummed),
# creates the burner-parse user, installs the binary, its completions and man
# pages and the systemd units, then runs burner doctor. everything is downloaded and checked before
# anything already installed is replaced. safe to run again to upgrade.
#   --force         upgrade even with VMs running
#   --allow USER    let USER run VMs through sudo with no password, the rule
#                   in /etc/sudoers.d/burner. again for more users
#   --uninstall     take it all back off, except /etc/burner and the sudo rule
#   --purge         --uninstall, and /etc/burner and the sudo rule too
set -eu
umask 022

FC_VERSION=v1.18.0
KERNEL_BUILD=20261111-778a26c0594c-0
KERNEL_VERSION=6.1.188
ROOT=/var/lib/burner
BIN=/usr/local/bin/burner
TUI=/usr/local/bin/burner-tui
# completions and man pages, made by the binary itself
COMP_BASH=/usr/local/share/bash-completion/completions/burner
COMP_ZSH=/usr/local/share/zsh/site-functions/_burner
COMP_FISH=/usr/local/share/fish/vendor_completions.d/burner.fish
MAN1=/usr/local/share/man/man1

RULE=/etc/sudoers.d/burner
# the first line of a rule this script wrote, so it knows to keep it current
MARK="# written by burner's install.sh"

die() { echo "install: $*" >&2; exit 1; }

# dirs root writes into must not be writable by anyone else: every dir above
# the real path, so a symlink can't lead past a dir someone else can write
root_only() { # path
    above "$1"
    real=$(readlink -f "$1" 2>/dev/null) || return 0
    above "$real"
}
# the path and every dir above it, as written: a symlink's own dir included
above() { # path
    p=$1
    while [ -n "$p" ] && [ "$p" != / ] && [ "$p" != . ]; do
        if [ -e "$p" ]; then
            [ "$(stat -c %u "$p")" = 0 ] || die "$p isn't owned by root"
            # a symlink's own mode means nothing, its owner and its dir do
            [ -L "$p" ] || case "$(stat -c %A "$p")" in
                ?????w????|????????w?) die "$p is writable by others than root" ;;
            esac
        fi
        p=$(dirname "$p")
    done
}

force="" remove="" purge="" allow=""
while [ $# -gt 0 ]; do
    case "$1" in
        --force) force=1 ;;
        --uninstall) remove=1 ;;
        --purge) remove=1 purge=1 ;;
        --allow)
            [ $# -ge 2 ] || die "--allow takes a user name"
            allow="$allow $2"
            shift
            ;;
        -h | --help)
            sed -n '2,/^set -eu/p' "$0" | sed '$d; s/^# \{0,1\}//'
            exit 0
            ;;
        *) die "unknown option $1 (--help says what it takes)" ;;
    esac
    shift
done
[ -z "$remove" ] || [ -z "$allow$force" ] || die "--uninstall and --purge take no other options"

# whether burner has VMs running. an older burner without --json says so in
# its text; one that can't say at all counts as running. SUDO_UID goes, so
# ls lists every user's VMs and not only those of whoever ran sudo
vms_running() {
    [ -x "$BIN" ] || return 1
    if out=$(SUDO_UID='' "$BIN" ls --json 2>/dev/null); then
        case "$out" in *'"id"'*) return 0 ;; *) return 1 ;; esac
    fi
    if out=$(SUDO_UID='' "$BIN" ls 2>/dev/null); then
        printf '%s\n' "$out" | grep -q '^burner-' && return 0
        return 1
    fi
    return 0
}

# burner registers every VM in the ledger with this lock held, before it
# starts. held, with the ledger empty, no VM can start until it's let go.
# burner itself (reap, doctor, net) takes it too, so it's let go before those
lock_vms() { # [what to run first when it finds VMs]
    # paths.state, where the installed burner keeps its ledger
    state=""
    if [ -x "$BIN" ]; then
        state=$("$BIN" config 2>/dev/null | sed -n '/^\[paths\]/,/^\[/s/^state = "\(.*\)"$/\1/p')
    fi
    state=${state:-/run/burner}
    # made when it isn't there yet (after a reboot), so a VM that starts now
    # meets the same lock. root's alone, as burner makes it
    install -d -m 0700 "$state"
    root_only "$state"
    if [ -L "$state/ledger.lock" ] || { [ -e "$state/ledger.lock" ] && [ ! -f "$state/ledger.lock" ]; }; then
        die "$state/ledger.lock isn't a plain file"
    fi
    command -v flock >/dev/null 2>&1 || die "needs flock (util-linux)"
    (umask 077 && : >> "$state/ledger.lock")
    exec 9<> "$state/ledger.lock"
    flock -w 60 9 || die "couldn't lock the VM ledger, a burner command seems stuck"
    locked=1
    # a burner from before this one that's already waiting for the ledger
    # doesn't know install.lock. it goes first, starting its VM or giving
    # up, and this goes on once nobody waits. 70 tries is past its own wait
    tries=0
    while [ -n "$(waiters 9>&-)" ]; do
        unlock_vms
        tries=$((tries + 1))
        if [ "$tries" -gt 70 ]; then
            if [ -n "${1:-}" ]; then "$1"; fi
            die "a burner command keeps waiting for the VM ledger, run this again once it's done"
        fi
        sleep 1
        exec 9<> "$state/ledger.lock"
        flock -w 60 9 || die "couldn't lock the VM ledger, a burner command seems stuck"
        locked=1
    done
    if [ -z "$force" ] && [ -n "$(ls -A "$state/vms" 2>/dev/null)" ]; then
        unlock_vms
        if [ -n "${1:-}" ]; then "$1"; fi
        die "VMs are running (sudo burner ls). stop them first, or --force to go on anyway"
    fi
}
unlock_vms() {
    exec 9>&-
    locked=""
}
# the processes with the ledger's lock file open outside this script's own
# process group (its subshells hold fd 9 too): burner commands waiting for it
pgid() { # pid
    st=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
    # shellcheck disable=SC2086 # pid (comm) state ppid pgrp, comm cut off first
    set -- ${st##*) }
    echo "$3"
}
waiters() {
    me=$(pgid $$)
    find /proc/[0-9]*/fd -lname "$state/ledger.lock" 2>/dev/null | cut -d/ -f3 | sort -u | while read -r p; do
        [ "$(pgid "$p")" != "$me" ] && echo "$p"
    done
    # and a run or shell of the burner there now that hasn't got to the
    # ledger yet: it goes first too, and then it's a VM like any other
    old_runs "$BIN" || echo unknown
}
# the burner run and shell commands whose binary /proc shows as $1: the
# words before -- name run or shell. an -H run counts too (-H local is this
# box, and the words can't be told from the command's own without burner's
# parser). the VMs the ledger already has (--force) don't count. one that
# started before the swap but hasn't opened the ledger yet doesn't know
# install.lock. fails when a live process can't be looked at, so that's
# never taken for none
old_runs() { # exe
    # each VM's burner as "pid start boot", the start /proc/PID/stat's 22nd
    # field, as burner checks it: a pid a dead one left, this boot or an
    # earlier one, isn't taken for a new run that got it
    boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || boot=""
    owners=$(cat "$state"/vms/* 2>/dev/null | grep -o '"pid": *[0-9]*, *"start": *[0-9]*, *"boot": *"[^"]*"' \
        | sed 's/^[^0-9]*\([0-9]*\)[^0-9]*\([0-9]*\)[^"]*"boot": *"\([^"]*\)"$/\1 \2 \3/') || owners=""
    for d in /proc/[0-9]*; do
        p=${d#/proc/}
        if ! x=$(readlink "$d/exe" 2>/dev/null); then
            # gone by now, a zombie or a kernel thread: no exe and no argv
            n=$(wc -c 2>/dev/null < "$d/cmdline") || { [ -e "$d" ] || continue; return 1; }
            [ "$n" -gt 0 ] || continue
            [ -e "$d" ] || continue
            return 1
        fi
        [ "$x" = "$1" ] || continue
        c=$(tr '\0' '\n' 2>/dev/null < "$d/cmdline") || { [ -e "$d" ] || continue; return 1; }
        # no argv at all from a live one is nothing to go by: it counts
        if [ -n "$c" ]; then
            printf '%s\n' "$c" | sed '/^--$/,$d' | grep -qxE 'run|shell' || continue
        else
            [ -e "$d" ] || continue
        fi
        st=$(sed 's/.*) //' "$d/stat" 2>/dev/null | cut -d' ' -f20) || st=""
        [ -n "$boot" ] && printf '%s\n' "$owners" | grep -qxF "$p $st $boot" && continue
        echo "$p"
    done
}
# held from the swap until this script exits: burner run and shell don't
# start a VM while it is, so none starts on a release that's about to be
# taken back. taken with the ledger locked, which is when burner checks it.
# a killed install.sh lets it go with its last fd
gate() {
    if [ -L "$state/install.lock" ] || { [ -e "$state/install.lock" ] && [ ! -f "$state/install.lock" ]; }; then
        die "$state/install.lock isn't a plain file"
    fi
    exec 8<> "$state/install.lock"
    # a burner run checking it holds a shared lock for a moment, another
    # install.sh holds it for good
    flock -w 10 8 || die "another install.sh is running"
}
services_back() {
    systemctl enable --now burner-net.service burner-reap.timer >/dev/null 2>&1 || true
}

# sudo ./install.sh --uninstall: everything this script put on the machine, except
# /etc/burner (your config), the sudo rule and the docker images tools/build-image
# left behind. --purge takes /etc/burner and the rule too
uninstall() {
    [ "$(id -u)" = 0 ] || die "run as root (sudo ./install.sh --uninstall)"
    if vms_running; then
        die "VMs are running (sudo burner ls), stop them first"
    fi
    # a paths.root of its own stays: said below, never removed blind
    other_root=""
    if [ -x "$BIN" ]; then
        other_root=$("$BIN" config 2>/dev/null | sed -n '/^\[paths\]/,/^\[/s/^root = "\(.*\)"$/\1/p')
    fi
    [ "$other_root" != "$ROOT" ] && [ -d "$other_root" ] || other_root=""
    # from here until it's locked, any way out (a die, set -e, a signal)
    # lets the ledger go and brings burner-net and the reaper back
    trap 'exec 9>&- 8>&-; services_back' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    systemctl disable --now burner-reap.timer burner-net.service 2>/dev/null || true
    if [ -x "$BIN" ]; then "$BIN" net down >/dev/null 2>&1 || true; fi
    # checked again with the ledger locked: nothing may start from here on. a
    # VM that started since gets its services back and stops the uninstall.
    # burner goes first, so nothing can start a VM once the lock file goes
    lock_vms services_back
    gate
    trap - EXIT
    rm -f /etc/systemd/system/burner-net.service /etc/systemd/system/burner-reap.service \
        /etc/systemd/system/burner-reap.timer
    systemctl daemon-reload
    rm -f "$BIN" "$TUI"
    rm -rf "$ROOT" /run/burner
    rm -f "$COMP_BASH" "$COMP_ZSH" "$COMP_FISH" "$MAN1/burner.1" "$MAN1"/burner-*.1
    for u in burner-parse burner; do
        if id "$u" >/dev/null 2>&1; then userdel "$u"; fi
    done
    if [ -n "$purge" ]; then
        rm -rf /etc/burner
        rm -f "$RULE" "$RULE.new" "$RULE.old"
    fi
    left=""
    [ -e /etc/burner ] && left="/etc/burner (your config)"
    [ -e "$RULE" ] && left="${left:+$left, }$RULE (the sudo rule)"
    [ -n "$left" ] && left="$left, --purge removes them. also "
    [ -n "$other_root" ] && left="${left}$other_root (your paths.root, with its images and run log), "
    echo "removed burner and $ROOT (its images and this machine's run log). left in place: ${left}the ufw rule if you added one, docker images named burner-img-*," \
        "and each user's ~/.local/state/burner"
    exit 0
}
[ -z "$remove" ] || uninstall

[ "$(id -u)" = 0 ] || die "run as root (sudo ./install.sh)"
[ "$(uname -s)" = Linux ] || die "burner only runs on linux"
# an upgrade swaps firecracker, the kernel and burner itself under them
if [ -z "$force" ] && vms_running; then
    die "VMs are running (sudo burner ls). stop them first, or --force to upgrade anyway"
fi
case "$(uname -m)" in
    x86_64)
        FC_SHA=1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd
        KERNEL_SHA=f5735774e2570d9df451fc5665f3525d3baf723fa6a8a413a03591d5742b39a5 ;;
    aarch64)
        FC_SHA=2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2
        KERNEL_SHA=7e7f3c7073c36e334e33e8a74ae744cea06c914f0ab9303b9e557e4106840da4 ;;
    *) die "unsupported cpu $(uname -m), firecracker needs x86_64 or aarch64" ;;
esac
ARCH=$(uname -m)

src=$(cd "$(dirname "$0")" && pwd)
# a release tarball has the binary next to this script, a checkout has burner/ (the crate) there
if [ -f "$src/burner" ] && [ -x "$src/burner" ]; then
    bin="$src/burner" tui="$src/burner-tui"
else
    bin="$src/target/release/burner" tui="$src/target/release/burner-tui"
fi
[ -x "$bin" ] || die "no $bin, build it first: cargo build --release"
for t in curl tar sha256sum ip nft mkfs.ext4 conntrack systemctl useradd; do
    command -v "$t" >/dev/null 2>&1 || die "missing $t"
done
for f in burner-net.service burner-reap.service burner-reap.timer; do
    [ -f "$src/dist/$f" ] || die "missing dist/$f in the checkout"
done

# a service account burner can trust: exists or gets created, never root, never
# a login account someone else already uses
account() { # name
    if ! id "$1" >/dev/null 2>&1; then
        echo "creating the $1 user"
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$1"
    fi
    uid=$(id -u "$1")
    [ "$uid" != 0 ] || die "user $1 is root, burner needs an unprivileged account"
    max=$(awk '$1 == "SYS_UID_MAX" {print $2}' /etc/login.defs 2>/dev/null)
    [ "$uid" -le "${max:-999}" ] || die "user $1 (uid $uid) looks like a person's account, not a system one"
    case "$(getent passwd "$1" | cut -d: -f7)" in
        */nologin|*/false) ;;
        *) die "user $1 has a login shell, burner wants an account nobody logs in as" ;;
    esac
}

fetch() { # url sha256 dest
    curl -fsSL --proto '=https' --retry 3 -o "$3" "$1" || die "download failed: $1"
    echo "$2  $3" | sha256sum -c --quiet - || die "checksum mismatch for $1"
}

work=$(mktemp -d)

# an upgrade can be taken back: keep() copies what the swap is about to
# replace into $undo, root's own temp dir, and a failure from the swap up to
# the reaper's first pass (a failed step, die, ctrl-c, TERM) puts all of it
# back. a fresh install has nothing to go back to, so it stays as it is
undo="" swapping="" finished="" locked="" kept=0 old=""
keep() { # path
    kept=$((kept + 1))
    if [ -L "$1" ]; then
        readlink "$1" > "$undo/$kept"
        k=l
    elif [ -f "$1" ]; then
        cp -p "$1" "$undo/$kept"
        k=f
    elif [ -e "$1" ]; then
        die "$1 isn't a file or a link, so this upgrade couldn't be taken back. nothing was changed"
    else
        k=a
    fi
    # the path last, so read takes it whole
    printf '%s %s %s\n' "$k" "$kept" "$1" >> "$undo/list"
}
keep_dir() { # dir, removed again on the way back when this run makes it
    [ -e "$1" ] || printf 'd 0 %s\n' "$1" >> "$undo/list"
}
# newest first, every step tried, and only what changed: what didn't go
# back is said, never a success that wasn't
take_back() {
    left=""
    if [ -z "$locked" ]; then
        exec 9<> "$state/ledger.lock"
        flock -w 60 9 || left=" the VM ledger lock"
    fi
    sed -n '1!G;h;$p' "$undo/list" > "$undo/back"
    while read -r k i p; do
        # only into a dir that's root's alone now, so nobody else's link or
        # .new can be in the way
        if [ -d "$(dirname "$p")" ] && ! (root_only "$(dirname "$p")") 2>/dev/null; then
            left="$left $p"
            continue
        fi
        case $k in
            f)
                if [ -f "$p" ] && [ ! -L "$p" ] && cmp -s "$undo/$i" "$p" \
                    && [ "$(stat -c '%a %u %g' "$undo/$i")" = "$(stat -c '%a %u %g' "$p")" ]; then
                    :
                else
                    cp -p "$undo/$i" "$p.new" && mv -f "$p.new" "$p"
                fi ;;
            l)
                if [ -L "$p" ] && [ "$(readlink "$p")" = "$(cat "$undo/$i")" ]; then
                    :
                else
                    ln -sfn "$(cat "$undo/$i")" "$p.new" && mv -fT "$p.new" "$p"
                fi ;;
            a) if [ -e "$p" ] || [ -L "$p" ]; then rm -f "$p"; fi ;;
            d) if [ -d "$p" ]; then rmdir "$p"; fi ;;
        esac || left="$left $p"
        # what a put() cut off halfway left
        if [ -e "$p.new" ] || [ -L "$p.new" ]; then rm -f "$p.new" || left="$left $p.new"; fi
    done < "$undo/back"
    exec 9>&-
    locked=""
    systemctl daemon-reload || left="$left daemon-reload"
    # the rule that keeps the host's own packets to the VMs on their taps
    # (burner net up's, ahead of the VM table's) goes too: a release from
    # before it would never take it off. one that has it puts it back below
    while ip -4 rule del priority 29216 2>/dev/null; do :; done
    while read -r u en act; do
        if [ "$en" = enabled ]; then
            systemctl enable "$u" >/dev/null 2>&1 || left="$left $u"
        elif [ -e "/etc/systemd/system/$u" ]; then
            systemctl disable "$u" >/dev/null 2>&1 || left="$left $u"
        fi
        # the old burner's net up puts its own table back
        if [ "$act" = active ]; then
            systemctl reload-or-restart "$u" || left="$left $u"
        elif [ -e "/etc/systemd/system/$u" ]; then
            systemctl stop "$u" || left="$left $u"
        fi
    done < "$undo/units"
    "$BIN" reap 8>&- || left="$left reap"
    if [ -z "$left" ]; then
        echo "install: so burner $old is back as it was: its binary, firecracker, kernel, units, completions and sudo rule" >&2
    else
        echo "install: going back to burner $old didn't work for:$left" >&2
        echo "install: its own install.sh puts it back whole (get.sh keeps it in /usr/local/share/burner/current)" >&2
    fi
}
finish() {
    status=$?
    trap - EXIT
    # a rollback that's started is finished
    trap '' INT TERM HUP
    set +e
    if [ -n "$swapping" ] && [ -z "$finished" ]; then
        if [ -n "$undo" ]; then
            echo "install: $ver didn't go in, putting $old back" >&2
            take_back
        else
            echo "install: burner is half installed. run this again, or sudo ./install.sh --uninstall takes it off" >&2
        fi
        [ "$status" != 0 ] || status=1
    fi
    rm -rf "$work"
    exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# 1. stage: download and check everything first
echo "firecracker $FC_VERSION"
fetch "https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VERSION/firecracker-$FC_VERSION-$ARCH.tgz" \
    "$FC_SHA" "$work/fc.tgz"
tar -xzf "$work/fc.tgz" -C "$work"
fc="$work/release-$FC_VERSION-$ARCH/firecracker-$FC_VERSION-$ARCH"
jailer="$work/release-$FC_VERSION-$ARCH/jailer-$FC_VERSION-$ARCH"
"$fc" --version >/dev/null 2>&1 || die "the downloaded firecracker doesn't run here"
"$jailer" --version >/dev/null 2>&1 || die "the downloaded jailer doesn't run here"

echo "guest kernel $KERNEL_VERSION"
fetch "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/$KERNEL_BUILD/$ARCH/vmlinux-$KERNEL_VERSION" \
    "$KERNEL_SHA" "$work/vmlinux"

# a config this burner won't take stops it here, before anything changes
if [ -s /etc/burner/config.toml ]; then
    "$bin" config >/dev/null || die "the new burner doesn't take /etc/burner/config.toml (above), nothing was changed"
else
    "$bin" --version >/dev/null 2>&1 || die "$bin doesn't run here"
fi
ver=$("$bin" --version | awk '{print $2}')

# the SHA256SUMS get.sh checked this release against, kept for burner setup:
# the images it fetches have to match it. it has to be this release's
sums=""
if [ -f "$src/SHA256SUMS" ]; then
    grep -q "^[0-9a-f]\{64\}  burner-v$ver-$ARCH-linux\.tar\.gz\$" "$src/SHA256SUMS" \
        || die "$src/SHA256SUMS has no burner-v$ver-$ARCH-linux.tar.gz, it's from another release"
    sums="$src/SHA256SUMS"
fi

# who --allow names, checked before anything changes
for u in $allow; do
    case "$u" in
        [a-z_]*) ;;
        *) die "--allow $u: not a user name burner takes" ;;
    esac
    case "$u" in
        *[!a-z0-9_-]*) die "--allow $u: not a user name burner takes" ;;
    esac
    [ "${#u}" -le 32 ] || die "--allow $u: not a user name burner takes"
    id "$u" >/dev/null 2>&1 || die "--allow $u: no such user"
    [ "$(id -u "$u")" != 0 ] || die "--allow $u: that's root, who needs no rule"
done
if [ -n "$allow" ]; then
    command -v visudo >/dev/null 2>&1 || die "--allow needs sudo installed (visudo checks the rule)"
fi

# completions and man pages from this release's burner, so they have its flags
extras=""
mkdir "$work/comp"
if "$bin" completions bash > "$work/comp/bash" 2>/dev/null && "$bin" completions zsh > "$work/comp/zsh" 2>/dev/null \
    && "$bin" completions fish > "$work/comp/fish" 2>/dev/null && "$bin" __man "$work/man" >/dev/null 2>&1 \
    && [ -s "$work/man/burner.1" ]; then
    extras=1
else
    echo "$bin made no completions or man pages, so they're left out"
fi

# VMs run as uids from jail.uid_base, no account needed. a burner user from an
# older install stays until --uninstall: VMs started before the upgrade run as it
account burner-parse

# the sudo rule, written and checked now and put in place at the end. --allow
# adds users to it, and a rule this script wrote gets this release's commands
# on every upgrade. one written by hand is left alone, unless --allow replaces it
rule_users=""
if [ -f "$RULE" ] && [ "$(head -n 1 "$RULE")" = "$MARK" ]; then
    rule_users=$(sed -n 's/^# users: //p' "$RULE")
fi
for u in $allow; do
    case " $rule_users " in
        *" $u "*) ;;
        *) rule_users="${rule_users:+$rule_users }$u" ;;
    esac
done
if [ -n "$rule_users" ] && ! command -v visudo >/dev/null 2>&1; then
    echo "sudo isn't installed any more, so $RULE stays as it was"
    rule_users=""
fi
if [ -n "$allow" ] && ! grep -Eq '^[#@]includedir[[:space:]]+/etc/sudoers\.d/?[[:space:]]*$' /etc/sudoers 2>/dev/null; then
    echo "warning: /etc/sudoers doesn't read /etc/sudoers.d, so the rule there does nothing until it does"
fi
if [ -n "$rule_users" ]; then
    b=$BIN
    # sudo skips files in sudoers.d with a dot in the name, so .new never counts
    {
        echo "$MARK"
        echo "# and rewritten on every upgrade. sudo ./install.sh --allow USER adds a user,"
        echo "# deleting this file takes the rule away. dist/sudoers.example says what it allows"
        echo "# users: $rule_users"
        echo "$(echo "$rule_users" | sed 's/ /, /g') ALL=(root) NOPASSWD: $b run *, $b shell, $b shell *, \\"
        echo "    $b ls, $b ls *, $b kill *, $b images, $b images --json, $b log, $b log *, \\"
        echo "    $b doctor, $b doctor --json, $b explain, $b explain --json"
    } > "$RULE.new"
    chmod 0440 "$RULE.new"
    if ! visudo -cqf "$RULE.new" >/dev/null; then
        rm -f "$RULE.new"
        die "visudo didn't take the sudo rule, nothing in $RULE changed"
    fi
fi

# 2. install: each file goes in under a temp name and is renamed into place,
# with no VM able to start until the units are in
lock_vms
gate
# what an upgrade replaces, kept from a burner that runs. an install from
# before versioned firecracker dirs (a real dir at $ROOT/bin) isn't
if [ -x "$BIN" ]; then old=$("$BIN" --version 2>/dev/null | awk '{print $2}') || old=""; fi
if [ -n "$old" ] && { [ -L "$ROOT/bin" ] || [ ! -e "$ROOT/bin" ]; }; then
    undo="$work/undo"
    mkdir "$undo"
    : > "$undo/list"
    keep "$BIN"
    keep "$TUI"
    keep "$ROOT/SHA256SUMS"
    keep_dir "$ROOT/fc/$FC_VERSION"
    keep "$ROOT/fc/$FC_VERSION/firecracker"
    keep "$ROOT/fc/$FC_VERSION/jailer"
    keep "$ROOT/bin"
    keep "$ROOT/kernel/vmlinux-$KERNEL_VERSION"
    keep "$ROOT/kernel/vmlinux"
    # in dirs that are root's alone, as extra() puts them: one anybody else
    # can write gets nothing from here, on the way in or back
    for f in "$COMP_BASH" "$COMP_ZSH" "$COMP_FISH" "$MAN1"/burner.1 "$MAN1"/burner-*.1; do
        case "$f" in *'*'*) continue ;; esac
        [ ! -d "$(dirname "$f")" ] || (root_only "$(dirname "$f")") 2>/dev/null || continue
        keep "$f"
    done
    if [ -n "$extras" ]; then
        for f in "$work/man"/burner*.1; do
            [ ! -d "$MAN1" ] || (root_only "$MAN1") 2>/dev/null || continue
            [ -e "$MAN1/${f##*/}" ] || keep "$MAN1/${f##*/}"
        done
    fi
    keep /etc/burner/config.toml
    for f in burner-net.service burner-reap.service burner-reap.timer; do keep "/etc/systemd/system/$f"; done
    keep "$RULE"
    keep "$RULE.old"
    for u in burner-net.service burner-reap.timer; do
        printf '%s %s %s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null)" "$(systemctl is-active "$u" 2>/dev/null)"
    done > "$undo/units"
fi
swapping=1
install -d -m 0755 "$ROOT" "$ROOT/fc" "$ROOT/kernel" "$ROOT/images"
for d in "$ROOT" "$ROOT/fc" "$ROOT/kernel" "$ROOT/images" /etc/burner "$(dirname "$BIN")"; do
    root_only "$d"
done
put() { # mode src dest
    install -m "$1" "$2" "$3.new"
    mv -f "$3.new" "$3"
}
# firecracker and the jailer go in a directory per release, and $ROOT/bin is a
# symlink switched with one rename: a launch never pairs two different versions
rel="$ROOT/fc/$FC_VERSION"
install -d -m 0755 "$rel"
put 0755 "$fc" "$rel/firecracker"
put 0755 "$jailer" "$rel/jailer"
if [ -d "$ROOT/bin" ] && [ ! -L "$ROOT/bin" ]; then
    mv "$ROOT/bin" "$ROOT/fc/pre-$FC_VERSION.old"   # an install from before versioned dirs
fi
ln -sfn "fc/$FC_VERSION" "$ROOT/bin.new"
mv -fT "$ROOT/bin.new" "$ROOT/bin"
put 0644 "$work/vmlinux" "$ROOT/kernel/vmlinux-$KERNEL_VERSION"
ln -sfn "vmlinux-$KERNEL_VERSION" "$ROOT/kernel/vmlinux.new"
mv -fT "$ROOT/kernel/vmlinux.new" "$ROOT/kernel/vmlinux"
put 0755 "$bin" "$BIN"
if [ -n "$sums" ]; then
    put 0644 "$sums" "$ROOT/SHA256SUMS"
else
    # one from an earlier install is another release's
    rm -f "$ROOT/SHA256SUMS"
fi
# the tui is optional, it only runs the burner binary
if [ -f "$tui" ] && [ -x "$tui" ]; then
    put 0755 "$tui" "$TUI"
fi
# every user's shell reads these, so only into dirs nobody else can write
extra() { # src dest
    # made when it isn't there, never chmod'ed when it is
    [ -d "$(dirname "$2")" ] || install -d -m 0755 "$(dirname "$2")"
    if (root_only "$(dirname "$2")") 2>/dev/null; then
        put 0644 "$1" "$2"
    else
        echo "left out $2: $(dirname "$2") isn't root's alone"
    fi
}
if [ -n "$extras" ]; then
    extra "$work/comp/bash" "$COMP_BASH"
    extra "$work/comp/zsh" "$COMP_ZSH"
    extra "$work/comp/fish" "$COMP_FISH"
    # a page for a command this release doesn't have goes
    if [ -d "$MAN1" ] && (root_only "$MAN1") 2>/dev/null; then
        rm -f "$MAN1/burner.1" "$MAN1"/burner-*.1
    fi
    for f in "$work/man"/burner*.1; do
        extra "$f" "$MAN1/$(basename "$f")"
    done
fi

install -d -m 0755 /etc/burner
if [ -s /etc/burner/config.toml ]; then
    "$BIN" config >/dev/null || die "/etc/burner/config.toml has errors (above), fix it and run this again"
else
    # only what you change goes in here, so a later release's new defaults
    # still reach this box
    printf '%s\n' "# burner settings. anything not set here uses the default," \
        "# burner config prints them all with the defaults filled in" > /etc/burner/config.toml.new
    mv -f /etc/burner/config.toml.new /etc/burner/config.toml
fi

for f in burner-net.service burner-reap.service burner-reap.timer; do
    put 0644 "$src/dist/$f" "/etc/systemd/system/$f"
done

if [ -n "$rule_users" ]; then
    if [ -f "$RULE" ] && [ "$(head -n 1 "$RULE")" != "$MARK" ]; then
        mv -f "$RULE" "$RULE.old"
        echo "the sudo rule that was in $RULE is in $RULE.old now, sudo ignores it there"
    fi
    mv -f "$RULE.new" "$RULE"
    echo "sudo rule: $rule_users can run burner VMs, $RULE"
fi
# one of those would start its VM the moment the ledger is let go, on what
# this release is about to check. it goes back to the release it came from
if [ -n "$undo" ]; then
    stale=$(old_runs "$BIN (deleted)" 9>&-) || die "couldn't look at every process for a burner run of the old release"
    [ -z "$stale" ] || die "a burner run or shell started during the upgrade (pid $(printf '%s' "$stale" | tr '\n' ' ')), run this again once it's done"
fi
unlock_vms
systemctl daemon-reload
systemctl enable burner-net.service burner-reap.timer >/dev/null
# reload, not restart: a restart runs net down first, which stops networked VMs
systemctl reload-or-restart burner-net.service || die "burner-net failed to start, see: journalctl -u burner-net"
systemctl start burner-reap.timer
# one pass now, so networked runs don't wait for the timer's first tick.
# burner gets no copy of the gate, nothing it leaves running could hold it
"$BIN" reap 8>&- || die "burner reap failed, see journalctl -t burner"
# in use from here. doctor only says what to fix, it never takes this back
finished=1

echo
"$BIN" doctor 8>&- || die "burner doctor found problems, see the FAIL lines above"
echo
# how to get an image: from this release when it has it, else built here
fix() { # image
    if [ -n "$sums" ] && grep -q "  $1-$ARCH\.ext4\.gz\$" "$sums"; then
        echo "sudo burner setup $1"
    else
        echo "tools/build-image $1"
    fi
}
[ -n "$(ls "$ROOT/images" 2>/dev/null)" ] || echo "no images yet: $(fix alpine)"
# a changed guest/init only reaches VMs through a new image
for img in "$ROOT"/images/*/; do
    [ -d "$img" ] || continue
    name=$(basename "$img")
    cmp -s "$src/guest/init" "$img/init" || echo "rebuild $name to pick up the new guest init: $(fix "$name")"
done
