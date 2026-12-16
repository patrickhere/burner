#!/bin/bash
# isolation tests: what a hostile VM can and can't do to the host. run as a sudoer. prints PASS/FAIL per test.
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
cd /tmp || exit 1
# the image every VM here boots: BURNER_TEST_IMG=debian sudo -E bash tests/isolation.sh
IMG=${BURNER_TEST_IMG:-alpine}
T=$(mktemp -d /tmp/burner-test-XXXX)
trap 'rm -rf "$T"' EXIT
# the size of each VM in the tests that need two or more at once: alpine's
# and debian's own defaults, given so an image that asks for more (docker's
# 2 vcpus and 2048M, two of which don't fit limits.total_mem_mib) runs them
# at the same size
SMALL=(--cpus 1 --mem 512)
pass=0; fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1  ($2)"; fail=$((fail+1)); }
# the outcome in a --status-fd 2 line, the last one of FILE
st() { tail -n 1 "$1" | grep -o '"outcome":"[a-z_]*"' | cut -d'"' -f4; }
clean_state() {
    sleep 1
    [ -z "$(sudo ls /var/lib/burner/jail/firecracker/ 2>/dev/null)" ] && [ -z "$(sudo ls /run/burner/vms/ 2>/dev/null)" ] \
      && ! sudo ls /sys/fs/cgroup/burner/ | grep -q '^burner-'
}

# 0 the VMs here boot the image the suite says they do, by the name
# build-image writes in it (debian, debian-systemd and docker all say debian
# in os-release)
id=$(sudo burner run --img "$IMG" -- 'cat /usr/lib/burner/image' </dev/null 2>&1)
[ "$id" = "$IMG" ] && ok "VMs boot $IMG" || bad "image" "asked for $IMG, the image says $id"

# 0b what every image gives a run: bash, for install scripts piped to it, and
# the scratch disk its defaults.toml asks for (debian's is 4G, apt needs room,
# docker's 12G), as far as limits.disk_gib lets it
gib=$(sudo sed -n 's/^disk_gib *= *\([0-9]*\).*/\1/p' "/var/lib/burner/images/$IMG/defaults.toml" 2>/dev/null)
gib=${gib:-2}
asked=$gib
cap=$(sudo burner config | awk '$1 == "disk_gib" {print $3}')
[ -n "$cap" ] && [ "$cap" -lt "$gib" ] && gib=$cap
case $IMG in debian|debian-systemd) want=4 ;; docker) want=12 ;; *) want=$asked ;; esac
out=$(sudo burner run --img "$IMG" -- 'bash -c "echo bash \${BASH_VERSINFO[0]}"; df -Pm / | awk "NR == 2 { print \$2 }"' </dev/null 2>&1); rc=$?
mb=$(echo "$out" | tail -n 1)
[ "$rc" = 0 ] && [[ "$(echo "$out" | head -n 1)" =~ ^bash\ [0-9]+$ ]] && [[ "$mb" =~ ^[0-9]+$ ]] \
  && [ "$mb" -gt $((gib * 1024 * 9 / 10)) ] && [ "$mb" -le $((gib * 1024)) ] && [ "$asked" = "$want" ] \
  && ok "$IMG has bash and a ${gib}G scratch disk (it asks for ${asked}G)" \
  || bad "image contents" "rc=$rc gib=$gib asked=$asked out=$(echo "$out" | tr '\n' ' ' | tail -c 200)"

# 1 exit code + live output. with --net given nothing else is said; a run
# left without one whose command fails gets one line saying it had no network
out=$(sudo burner run --img "$IMG" --net none -- 'echo hi; exit 7' </dev/null 2>&1); rc=$?
[ "$rc" = 7 ] && [ "$out" = hi ] && ok "exit code and output" || bad "exit code and output" "rc=$rc out=$out"
o1=$(sudo burner run --img "$IMG" -- 'echo hi; exit 7' </dev/null 2>"$T/hint.err"); r1=$?
o2=$(sudo burner run --img "$IMG" -- 'echo hi' </dev/null 2>&1); r2=$?
[ "$r1" = 7 ] && [ "$o1" = hi ] && [ "$(wc -l < "$T/hint.err")" = 1 ] && grep -q '^burner: this run had no network' "$T/hint.err" \
  && [ "$r2" = 0 ] && [ "$o2" = hi ] \
  && ok "a failed run without --net says it had no network, a good one says nothing" \
  || bad "no-network hint" "r=$r1,$r2 out=$o1 err=$(head -c 200 "$T/hint.err") ok-run=$o2"

# 2 --in tar
mkdir -p "$T/proj"; echo 'print me' > "$T/proj/a.txt"
out=$(tar -C "$T/proj" -c . | sudo burner run --img "$IMG" --in tar -- 'cat /work/a.txt' 2>&1); rc=$?
[ "$rc" = 0 ] && [ "$out" = "print me" ] && ok "--in tar" || bad "--in tar" "rc=$rc out=$out"

# 2b an --in tar with a ../ member. busybox tar drops the ../ and goes on,
# GNU tar refuses the member and fails, and then the command doesn't run:
# 125 and input_error. each image's own result, so neither drifts unseen.
# debian-systemd and docker have debian's tar
python3 -I - "$T/dotdot.tar" <<'EOF'
import io, sys, tarfile
t = tarfile.open(sys.argv[1], "w")
for n in ["ok.txt", "../up.txt"]:
    ti = tarfile.TarInfo(n); ti.size = 3; t.addfile(ti, io.BytesIO(b"hi\n"))
t.close()
EOF
out=$(sudo burner run --img "$IMG" --in tar --status-fd 2 -- 'ls /work' < "$T/dotdot.tar" 2>"$T/dotdot.err"); rc=$?
st=$(tail -n 1 "$T/dotdot.err" | grep -o '"outcome":"[a-z_]*"' | cut -d'"' -f4)
case $IMG in
    debian|debian-systemd|docker) [ "$rc" = 125 ] && [ "$st" = input_error ] && [ "$out" != "${out#burner: input tar did not unpack}" ] ;;
    *) [ "$rc" = 0 ] && [ "$st" = exited ] && [ "$out" = "$(printf 'ok.txt\nup.txt')" ] ;;
esac && ok "--in tar with a ../ member: rc $rc, $st" || bad "../ in --in tar" "rc=$rc outcome=$st out=$out $(head -c 200 "$T/dotdot.err")"

# 3 memory bomb: guest OOMs inside itself, firecracker survives and returns a result.
# a string that doubles grows under any awk (mawk refuses a big sprintf at once,
# exit 2, without allocating anything), and says each length it got to. the
# longest has to be 16M or more, so it really grew, and under 256M: a 256M
# string and the 128M one it's made from don't fit in a 256M VM, so getting
# there would mean the cap didn't hold. where it stops between those depends
# on what else the guest holds, so neither end is a matter of luck. stdout
# alone: the shell's "Killed" goes to stderr, and burner writes the two
# streams from threads of their own, so merged it can land inside a line
out=$(sudo burner run --img "$IMG" --mem 256 -- 'awk "BEGIN{s=\"x\"; for(;;){s=s s; printf \"len %d\\n\", length(s); fflush()}}"; echo after=$?' </dev/null 2>"$T/mbomb.err"); rc=$?
mlen=$(echo "$out" | sed -n 's/^len \([0-9]*\)$/\1/p' | sort -n | tail -n 1)
[ "${mlen:-0}" -ge 16777216 ] && [ "$mlen" -lt 268435456 ] && echo "$out" | grep -qE '^after=(137|1|2)$' && [ "$rc" = 0 ] \
  && ok "memory bomb contained (guest OOM at a ${mlen}-byte string, VM survived)" \
  || bad "memory bomb" "rc=$rc longest=${mlen:-none} out=$(echo "$out" | tail -2 | tr '\n' ' ') err=$(tail -c 200 "$T/mbomb.err" | tr '\n' ' ')"

# 4 fork bomb + busy loops: a 1 vcpu VM's cgroup stays within 1 core and the run ends
# by the TTL. a bomb that brings the guest kernel down ends it early with 125,
# which is just as contained. `wait` keeps the job going: on a fast box the shell
# could get out of f and exit 0 before the bomb takes over
s=$(date +%s)
( sudo burner run --img "$IMG" --cpus 1 --ttl 25s --tag forkbomb -- 'for i in 1 2 3 4; do (while :; do :; done) & done; f(){ f|f& }; f; wait' </dev/null >/dev/null 2>&1; echo $? > "$T/fork.rc" ) &
sleep 4
vid=$(sudo burner ls | awk '/forkbomb/{print $1}')
# usage and the uptime it was read at, in one process: on a busy host each sudo
# takes a while, so the time between two reads is longer than the sleep
cpu_at() { sudo awk '/usage_usec/{u=$2} END{if (u == "") exit 1; getline t < "/proc/uptime"; split(t, a, " "); print u, a[1]}' "/sys/fs/cgroup/burner/$1/cpu.stat"; }
read -r u1 t1 < <(cpu_at "$vid"); sleep 4
read -r u2 t2 < <(cpu_at "$vid")
cores=$(awk -v a="$u1" -v b="$u2" -v s="$t1" -v e="$t2" 'BEGIN{if (e > s) printf "%.2f", (b-a)/1e6/(e-s)}')
wait
e=$(date +%s); rc=$(cat "$T/fork.rc")
[ -n "$vid" ] && [ -n "$u1" ] && [ -n "$u2" ] && [ -n "$cores" ] && awk -v c="$cores" 'BEGIN{exit !(c <= 1.05)}' \
  && { [ "$rc" = 124 ] || [ "$rc" = 125 ]; } && [ $((e-s)) -le 40 ] \
  && ok "fork bomb + busy loops: VM held to ${cores} cores, ended after $((e-s))s (rc $rc)" \
  || bad "fork bomb" "rc=$rc cores=$cores secs=$((e-s))"

# 5 disk flood: scratch fills, job sees ENOSPC, host disk untouched
before=$(df --output=used -B1M / | tail -1)
out=$(sudo burner run --img "$IMG" --disk 1 -- 'dd if=/dev/zero of=/var/tmp/fill bs=1M count=3000 2>&1; echo dd_done' </dev/null 2>&1); rc=$?
after=$(df --output=used -B1M / | tail -1)
echo "$out" | grep -q dd_done && echo "$out" | grep -qiE 'no space|space left|I/O error' && [ $((after-before)) -lt 200 ] \
  && ok "disk flood capped at scratch size (host delta $((after-before))M after run)" \
  || bad "disk flood" "rc=$rc delta=$((after-before)) out=$(echo "$out" | tr '\n' ' ' | tail -c 200)"

# 6 hostile result tar written straight to the result disk
python3 -I - "$T/evil.tar" <<'EOF'
import io, sys, tarfile
t = tarfile.open(sys.argv[1], "w", format=tarfile.GNU_FORMAT)
def add(name, data=b"x", **kw):
    ti = tarfile.TarInfo(name); ti.size = len(data)
    for k, v in kw.items(): setattr(ti, k, v)
    t.addfile(ti, io.BytesIO(data) if ti.isreg() else None)
add("result/rc", b"0\n")
add("../escape.txt"); add("/etc/evil.txt"); add("out/../../up.txt")
add("out/link", type=tarfile.SYMTYPE, linkname="/etc/shadow", size=0)
add("out/hard", type=tarfile.LNKTYPE, linkname="/etc/shadow", size=0)
add("out/dev", type=tarfile.CHRTYPE, devmajor=1, devminor=3, size=0)
add("out/suid", b"#!/bin/sh\n", mode=0o4755)
add("out/fine.txt", b"ok\n")
for i in range(3): add(f"out/deep/{'x' * 200}/{i}", b"y")
ti = tarfile.TarInfo("out/nan"); ti.size = 0; ti.pax_headers = {"mtime": "nan"}; t.addfile(ti, io.BytesIO(b""))
t.close()
EOF
# sysrq b stops the kernel itself: reboot -f in the job ends only the job's
# pid namespace, and guest init would then write a real result over this one
sudo burner run --img "$IMG" --in stdin --result tar -- 'cat > /dev/vdd; sync; echo b > /proc/sysrq-trigger' < "$T/evil.tar" > "$T/res.tar" 2>"$T/res.err"; rc=$?
list=$(tar -tvf "$T/res.tar" 2>&1)
if echo "$list" | grep -q 'out/fine.txt' && ! echo "$list" | grep -qE 'escape|evil|up\.txt|link|hard|dev|^-rws|^c|^l|^h'; then
  ok "hostile result tar: only safe entries passed through (rc=$rc)"
else bad "hostile result tar" "rc=$rc list=$(echo "$list" | tr '\n' ';')"; fi
ls /tmp/escape.txt /escape.txt /etc/evil.txt /up.txt 2>/dev/null && bad "hostile tar wrote on host" "files exist"

# 6b a long name and a symlink in /out: the file comes back through the
# result tar's long-name records, the symlink doesn't come back at all
long=$(printf 'd%.0s' $(seq 150))
sudo burner run --img "$IMG" --result tar -- "mkdir -p /out/x && echo far > /out/x/$long && ln -s /etc/passwd /out/link" \
  </dev/null > "$T/long.tar" 2>"$T/long.err"; rc=$?
[ "$rc" = 0 ] && [ "$(tar -xOf "$T/long.tar" "out/x/$long" 2>/dev/null)" = far ] && ! tar -tf "$T/long.tar" | grep -q 'out/link' \
  && ok "/out: a 156-char path comes back, a symlink doesn't" \
  || bad "long name in /out" "rc=$rc list=$(tar -tf "$T/long.tar" 2>&1 | tr '\n' ' ' | head -c 300) $(head -c 200 "$T/long.err")"

# 7 garbage in the result disk
sudo burner run --img "$IMG" -- 'head -c 5000000 /dev/urandom > /dev/vdd; sync; echo b > /proc/sysrq-trigger' </dev/null >/dev/null 2>"$T/g.err"; rc=$?
[ "$rc" = 125 ] && ok "random bytes on the result disk -> clean sandbox error" || bad "garbage result" "rc=$rc $(cat "$T/g.err")"

# 8 big output: first 64K live, the rest from the log, last 16M kept
s=$(date +%s)
bytes=$(sudo burner run --img "$IMG" --ttl 120s -- 'head -c 50000000 /dev/zero | tr "\0" "a"' </dev/null 2>"$T/big.err" | wc -c); e=$(date +%s)
[ "$bytes" = $((65536 + 16777216)) ] && grep -q 'not kept' "$T/big.err" && ok "50M output: 64K live + last 16M, notice on stderr ($((e-s))s)" \
  || bad "big output" "bytes=$bytes secs=$((e-s)) err=$(head -c 200 "$T/big.err")"

# 8b hostile direct console flood: capped at 1M, killed at TTL
sudo burner run --img "$IMG" --ttl 12s -- 'cat /dev/zero > /dev/console' </dev/null 2>/dev/null > "$T/flood.out"; rc=$?; bytes=$(wc -c < "$T/flood.out")
[ "$bytes" -le $((1 << 20)) ] && [ "$rc" = 124 ] && ok "direct console flood capped ($bytes bytes, rc $rc)" || bad "console flood" "bytes=$bytes rc=$rc"

# 8c byte-exact output: no trailing newline, CRLF, binary
out=$(sudo burner run --img "$IMG" -- 'printf abc' </dev/null | od -An -tx1 | tr -d ' \n')
[ "$out" = 616263 ] && ok "no trailing newline kept exact" || bad "no trailing newline" "$out"
out=$(sudo burner run --img "$IMG" -- 'printf "a\r\nb\n"' </dev/null | od -An -tx1 | tr -d ' \n')
[ "$out" = 610d0a620a ] && ok "CRLF kept exact" || bad "CRLF" "$out"
head -c 300000 /dev/urandom > "$T/proj/bin"
want=$(sha256sum < "$T/proj/bin" | cut -c1-64)
got=$(tar -C "$T/proj" -c bin | sudo burner run --img "$IMG" --in tar -- 'cat /work/bin' | sha256sum | cut -c1-64)
[ "$want" = "$got" ] && ok "300K binary round trip byte-exact" || bad "binary round trip" "sha differs"

# 9 ttl
s=$(date +%s); sudo burner run --img "$IMG" --ttl 15s -- 'sleep 300' </dev/null >/dev/null 2>&1; rc=$?; e=$(date +%s)
[ "$rc" = 124 ] && [ $((e-s)) -le 25 ] && ok "ttl kill at 15s (took $((e-s))s)" || bad "ttl" "rc=$rc secs=$((e-s))"

# this box's limits: the tests that fill every slot or the memory budget size
# their runs to these, and skip when no run of theirs could
cfgj=$(sudo burner config --json)
max_vms=$(jq -r '.result.limits.max_vms' <<<"$cfgj")
total_mem=$(jq -r '.result.limits.total_mem_mib' <<<"$cfgj")
max_mem=$(jq -r '.result.limits.mem_mib' <<<"$cfgj")
small_mem=${SMALL[3]}

# 10 concurrency: max_vms run, the next one waits
if [ "$max_vms" -ge 1 ] && [ "$max_vms" -le 8 ] && [ $((max_vms * small_mem)) -le "$total_mem" ]; then
    s=$(date +%s)
    for i in $(seq $((max_vms + 1))); do ( sudo burner run --img "$IMG" "${SMALL[@]}" --tag t$i -- 'sleep 12' </dev/null >/dev/null 2>"$T/c$i.err"; echo $? > "$T/c$i.rc" ) & sleep 0.5; done
    sleep 6; running=$(sudo burner ls | grep -c '^burner-'); wait; e=$(date +%s)
    grep -q 'waiting for a slot' "$T"/c*.err && [ "$running" = "$max_vms" ] && [ "$(cat "$T"/c*.rc | sort -u)" = 0 ] && [ $((e-s)) -ge 24 ] \
      && ok "concurrency: $max_vms ran, the next queued, all finished (${running} at once, $((e-s))s)" \
      || bad "concurrency" "max_vms=$max_vms running=$running rcs=$(cat "$T"/c*.rc | tr '\n' ' ') secs=$((e-s))"
else
    echo "SKIP  concurrency  (limits.max_vms is $max_vms and total_mem_mib $total_mem: needs 1 to 8 slots that ${small_mem}M VMs fill)"
fi

# 10b two VMs at once: each firecracker runs as its own uid out of jail.uid_base
for i in 1 2; do ( sudo burner run --img "$IMG" "${SMALL[@]}" --tag u$i -- 'sleep 10' </dev/null >/dev/null 2>&1 ) & done
sleep 6
uids=$(for p in $(cat /sys/fs/cgroup/burner/burner-*/cgroup.procs 2>/dev/null); do awk '/^Uid:/{print $3}' "/proc/$p/status"; done | sort -u | tr '\n' ' ')
wait
base=$(sudo burner config | awk '$1 == "uid_base" {print $3}')
[ -n "$base" ] && echo "$uids" | awk -v b="$base" '{ for (i = 1; i <= NF; i++) if ($i < b || $i >= b + 1024) exit 1; exit NF != 2 }' \
  && ok "two VMs run as two uids from the VM range ($uids)" || bad "VM uids" "uids=$uids base=$base"

# 11 total memory budget: two VMs of just over half of it cannot run together
half=$((total_mem / 2 + 1))
if [ "$max_vms" -ge 2 ] && [ "$half" -le "$max_mem" ]; then
    ( sudo burner run --img "$IMG" --mem "$half" -- 'sleep 8' </dev/null >/dev/null 2>&1 ) & sleep 3
    sudo burner run --img "$IMG" --mem "$half" -- 'true' </dev/null >/dev/null 2>"$T/m.err"; wait
    grep -q 'waiting for a slot' "$T/m.err" && ok "${total_mem}M total memory budget enforced" || bad "memory budget" "$(cat "$T/m.err")"
else
    echo "SKIP  memory budget  (limits.max_vms is $max_vms, and two VMs of ${half}M need limits.mem_mib $max_mem to allow that)"
fi

# 12 sudo burner kill: the killed run exits 130, whether the kill lands while the
# job runs or while the VM is still booting (the VM can die before burner's own
# check of the kill flag comes around)
( sudo burner run --img "$IMG" --tag victim -- 'sleep 300' </dev/null >/dev/null 2>"$T/k.err"; echo $? > "$T/k.rc" ) & sleep 5
vid=$(sudo burner ls | awk '/victim/{print $1}'); sudo burner kill "$vid" >/dev/null; wait
[ -n "$vid" ] && [ "$(cat "$T/k.rc")" = 130 ] && grep -q 'killed by burner kill' "$T/k.err" \
  && ok "sudo burner kill stops a running VM (rc 130)" || bad "kill" "vid=$vid rc=$(cat "$T/k.rc") err=$(tr '\n' ' ' < "$T/k.err")"
( sudo burner run --img "$IMG" --tag victim2 -- 'sleep 300' </dev/null >/dev/null 2>"$T/k2.err"; echo $? > "$T/k2.rc" ) &
vid=""
for _ in $(seq 40); do vid=$(sudo burner ls | awk '$2 == "victim2" && /running/ {print $1}'); [ -n "$vid" ] && break; sleep 0.25; done
[ -n "$vid" ] && sudo burner kill "$vid" >/dev/null; wait
[ -n "$vid" ] && [ "$(cat "$T/k2.rc")" = 130 ] && grep -q 'killed by burner kill' "$T/k2.err" && ! grep -q 'VM ended before' "$T/k2.err" \
  && ok "sudo burner kill during boot: rc 130, no console dump" || bad "kill during boot" "vid=$vid rc=$(cat "$T/k2.rc") err=$(tr '\n' ' ' < "$T/k2.err" | head -c 300)"

# 12b ls and kill: root's, like log, so without sudo they say so with exit 2.
# through sudo ls shows only the caller's VMs, under a header row; root sees
# every one, and a VM another user started can't be killed by this one
# the suite itself may run as root (sudo bash tests/isolation.sh): nobody
# is a user that surely isn't
sudo -u nobody burner ls >/dev/null 2>"$T/nr.ls"; r1=$?
sudo -u nobody burner kill burner-000000000000 >/dev/null 2>"$T/nr.kill"; r2=$?
( sudo env SUDO_UID=4242 burner run --img "$IMG" --tag elses -- 'sleep 300' </dev/null >/dev/null 2>&1 ) &
ov=""
for _ in $(seq 40); do ov=$(sudo env -u SUDO_UID burner ls | awk '$2 == "elses" {print $1}'); [ -n "$ov" ] && break; sleep 0.25; done
mine=$(sudo burner ls); minej=$(sudo burner ls --json)
sudo burner kill "$ov" >/dev/null 2>&1; rk=$?
head=$(sudo env -u SUDO_UID burner ls | head -n 1)
[ -n "$ov" ] && sudo env -u SUDO_UID burner kill "$ov" >/dev/null; wait
[ "$r1" = 2 ] && grep -q 'burner ls needs root' "$T/nr.ls" && [ "$r2" = 2 ] && grep -q 'burner kill needs root' "$T/nr.kill" \
  && [ -n "$ov" ] && ! grep -q "$ov" <<<"$mine$minej" && [ "$rk" = 1 ] \
  && [ "$(echo "$head" | awk '{print $1, $2, $NF}')" = "ID TAG LEFT" ] \
  && ok "ls and kill need root (2); through sudo ls lists only yours and kill won't stop another user's VM" \
  || bad "ls and kill owners" "noroot=$r1,$r2 other=$ov kill=$rk head=$head mine=$(head -c 200 <<<"$mine")"

# 12c kill --tag and --mine stop the caller's VMs and nobody else's, and
# --wait gives up queueing when it says. every slot has to be taken for that:
# the two grp VMs and, on a box with more than 2, other users' fillers
if [ "$max_vms" -ge 2 ] && [ $((max_vms * small_mem)) -le "$total_mem" ]; then
    ( sudo burner run --img "$IMG" "${SMALL[@]}" --tag grp -- 'sleep 300' </dev/null >/dev/null 2>"$T/g1.err"; echo $? > "$T/g1.rc" ) &
    ( sudo env SUDO_UID=4242 burner run --img "$IMG" "${SMALL[@]}" --tag grp -- 'sleep 300' </dev/null >/dev/null 2>&1; echo $? > "$T/g2.rc" ) &
    for _ in $(seq $((max_vms - 2))); do ( sudo env SUDO_UID=4242 burner run --img "$IMG" "${SMALL[@]}" --tag fill -- 'sleep 300' </dev/null >/dev/null 2>&1 ) & done
    for _ in $(seq 40); do [ "$(sudo env -u SUDO_UID burner ls | grep -c '^burner-')" = "$max_vms" ] && break; sleep 0.25; done
    ws=$(date +%s); sudo burner run --img "$IMG" "${SMALL[@]}" --wait 3s -- true </dev/null >/dev/null 2>"$T/w.err"; rw=$?; we=$(date +%s)
    kt=$(sudo burner kill --tag grp --json); rt=$?
    left=$(sudo env -u SUDO_UID burner ls | grep -c ' grp ')
    km=$(sudo burner kill --mine); rm_=$?
    sudo env SUDO_UID=4242 burner kill --mine >/dev/null; wait
    [ "$rw" = 125 ] && grep -q 'no free slot after 3s' "$T/w.err" && [ $((we - ws)) -le 15 ] \
      && [ "$rt" = 0 ] && printf '%s' "$kt" | jq -e '(.result.vms | length) == 1 and .result.vms[0].state == "gone"' >/dev/null && [ "$left" = 1 ] \
      && [ "$rm_" = 0 ] && [ "$km" = "no VMs of yours running" ] && [ "$(cat "$T/g1.rc")" = 130 ] && [ "$(cat "$T/g2.rc")" = 130 ] \
      && ok "kill --tag and --mine stop only the caller's VMs, --wait 3s gives up (125)" \
      || bad "kill --tag/--mine, --wait" "wait=$rw $((we - ws))s tag=$rt left=$left mine=$rm_ '$km' rcs=$(cat "$T/g1.rc" "$T/g2.rc" | tr '\n' ' ') $(head -c 200 <<<"$kt")"
else
    echo "SKIP  kill --tag/--mine, --wait  (limits.max_vms is $max_vms and total_mem_mib $total_mem: needs 2 or more slots that ${small_mem}M VMs fill)"
fi

# 13 argument fuzzing: all must be refused with rc 2 before any VM starts
fz=0
for a in "--img ../alpine" "--img alpine/../x" "--img ALPINE" "--tag A_B" "--tag $(printf 'x%.0s' {1..40})" \
         "--cpus 99" "--cpus 0" "--mem 99999" "--mem 1" "--mem 2T" "--disk 1500M" "--ttl 2h" "--ttl 1s" "--ttl 5x" "--disk 0" "--disk 50" \
         "--net lan" "--in auto" "--result zip" "--bogus 1"; do
  # shellcheck disable=SC2086
  sudo burner run $a -- true </dev/null >/dev/null 2>&1; r=$?
  [ "$r" = 2 ] || { fz=1; echo "      not refused: $a (rc=$r)"; }
done
sudo burner run -- </dev/null >/dev/null 2>&1; [ $? = 2 ] || { fz=1; echo "      empty command not refused"; }
sudo burner kill ../../etc >/dev/null 2>&1; [ $? = 2 ] || { fz=1; echo "      bad kill id not refused"; }
sudo burner kill --tag A_B >/dev/null 2>&1; [ $? = 2 ] || { fz=1; echo "      bad kill tag not refused"; }
sudo burner run --wait 2d -- true </dev/null >/dev/null 2>&1; [ $? = 2 ] || { fz=1; echo "      bad --wait not refused"; }
[ "$fz" = 0 ] && ok "argument fuzzing: all refused" || bad "argument fuzzing" "see above"

# 14 stdin cap is not tested here (512M); oversized command:
sudo burner run -- "$(head -c 70000 /dev/zero | tr '\0' a)" </dev/null >/dev/null 2>&1; [ $? = 2 ] && ok "oversized command refused" || bad "oversized command" "accepted"

# 15 argv mode keeps argument boundaries
out=$(sudo burner run --img "$IMG" -- printf '%s|' 'a b' c </dev/null)
[ "$out" = "a b|c|" ] && ok "several args are quoted as-is" || bad "argv mode" "$out"

# 16 a stdin pipe that never closes: refused once it's idle too long, no slot held
# meanwhile. a test config with a 10s limit instead of the default 60s
sudo burner config | sed 's/^stdin_idle_secs = .*/stdin_idle_secs = 10/' | sudo tee /etc/burner/tests.toml >/dev/null
s=$(date +%s)
( sleep 15 | sudo burner --config /etc/burner/tests.toml run --img "$IMG" --in stdin -- cat >/dev/null 2>"$T/idle.err"; echo $? > "$T/idle.rc" ) &
sleep 5; held=$(sudo burner ls | grep -c '^burner-'); wait; e=$(date +%s)
sudo rm -f /etc/burner/tests.toml
[ "$(cat "$T/idle.rc")" = 2 ] && [ "$held" = 0 ] && grep -q 'no input for' "$T/idle.err" \
  && ok "idle stdin refused after $((e-s))s without holding a slot" || bad "idle stdin" "rc=$(cat "$T/idle.rc") held=$held"

# 17 a reader that never reads: the VM still ends and the slot is freed
# shellcheck disable=SC2216
( sudo burner run --img "$IMG" --ttl 60s -- 'head -c 30000000 /dev/zero' | sleep 100 ) >/dev/null 2>&1 &
bg=$!
# the VM ends on its own once its output is written; poll instead of a fixed wait
for _ in $(seq 30); do held=$(sudo burner ls | grep -c '^burner-'); [ "$held" = 0 ] && break; sleep 2; done
pkill -P "$bg" 2>/dev/null; kill "$bg" 2>/dev/null; wait 2>/dev/null
[ "$held" = 0 ] && ok "stuck reader: VM done and slot freed while output waits" || bad "stuck reader" "slots held=$held"
sleep 2

# 18 live output: a line printed early shows up while the command is still running
first=""; last=""
while read -r l; do
    case "$l" in early) first=$(date +%s) ;; late) last=$(date +%s) ;; esac
done < <(sudo burner run --img "$IMG" -- 'echo early; sleep 8; echo late' </dev/null 2>/dev/null)
[ -n "$first" ] && [ -n "$last" ] && [ $((last - first)) -ge 6 ] \
  && ok "output streams live ($((last - first))s between early and late lines)" \
  || bad "live output" "early=$first late=$last"

# 19 a wrapper killed with SIGKILL: the reaper stops its VM and frees the slot
( sudo burner run --tag sigkill --img "$IMG" -- 'sleep 300' </dev/null >/dev/null 2>&1 & )
vid=""
for _ in $(seq 30); do vid=$(sudo burner ls | awk '/ sigkill /{print $1}'); [ -n "$vid" ] && break; sleep 1; done
sleep 3
sudo pkill -KILL -f '^burner run --tag sigkill'
s=$(date +%s)
for _ in $(seq 45); do sudo burner ls | grep -q ' sigkill ' || break; sleep 2; done
e=$(date +%s)
[ -n "$vid" ] && ! sudo burner ls | grep -q ' sigkill ' && ! sudo test -d "/sys/fs/cgroup/burner/$vid" \
  && ok "SIGKILLed wrapper: reaper stopped the VM and freed the slot in $((e - s))s" \
  || bad "sigkill wrapper" "vid=$vid still=$(sudo burner ls | grep -c ' sigkill ')"

# 20 something left running in the background doesn't hold the run open: the
# run ends with the job, with the job's own exit code, its output and /out
s=$(date +%s)
a=$(sudo burner run --img "$IMG" -- 'sleep 300 & echo ok' </dev/null 2>&1); ra=$?
b=$(sudo burner run --img "$IMG" -- 'setsid sleep 300 & echo ok' </dev/null 2>&1); rb=$?
sudo burner run --img "$IMG" -- 'sleep 300 & exit 7' </dev/null >/dev/null 2>&1; rc7=$?
sudo burner run --img "$IMG" --result tar -- 'sleep 300 & echo hi > /out/f' </dev/null > "$T/bg.tar" 2>/dev/null; rt=$?
e=$(date +%s)
[ "$a" = ok ] && [ "$ra" = 0 ] && [ "$b" = ok ] && [ "$rb" = 0 ] && [ "$rc7" = 7 ] && [ "$rt" = 0 ] \
  && tar -tf "$T/bg.tar" 2>/dev/null | grep -qx 'out/f' && [ $((e - s)) -le 60 ] \
  && ok "background processes don't hold a run open (4 runs in $((e - s))s)" \
  || bad "background processes" "a=$ra:$a b=$rb:$b rc7=$rc7 tar=$rt secs=$((e - s))"
s=$(date +%s); out=$(sudo burner run --img "$IMG" --ttl 20s -- 'echo before; sleep 300' </dev/null 2>/dev/null); rc=$?; e=$(date +%s)
# the job's shell prints "Terminated" after it when the watchdog stops it
[ "$rc" = 124 ] && [ "$(echo "$out" | head -n 1)" = before ] && [ $((e - s)) -le 30 ] \
  && ok "a job that really runs on still ends at the ttl with its output (rc $rc)" \
  || bad "ttl with output" "rc=$rc out=$out secs=$((e - s))"
# the job can write guest init's timed_out itself. before the limit, by the
# host's clock, it doesn't count: the run is the command's own exit 3
sudo burner run --img "$IMG" --ttl 60s --json-fd 2 -- ': > /result/timed_out; exit 3' </dev/null >/dev/null 2>"$T/fake-to.err"; rc=$?
oc=$(tail -n 1 "$T/fake-to.err" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["result"]["outcome"])' 2>/dev/null)
[ "$rc" = 3 ] && [ "$oc" = exited ] && ok "a timed_out the job wrote before the limit is ignored (rc $rc, $oc)" \
  || bad "a forged timed_out" "rc=$rc outcome=$oc"

# 20b a stray that renames itself to look like the start of a stat line: a
# newline, then a * that /work is full of files for. guest init's own sid()
# runs in the VM under the image's /bin/sh and has to call it a stray ("?"),
# not some session it would spare. the stray holds the output pipe, and the
# run still ends with the job, not at the ttl
crafted=$(sed -n '/^sid() {$/,/^}$/p' "$SRC/guest/init"; cat <<'EOF'
cd /work && for i in $(seq 60); do : > "0$i"; done; : > 0
sh -c 'echo ") S 1 1 *" > /proc/$$/comm; while :; do sleep 1; done' </dev/null &
p=$!; sleep 1
[ "$(head -n 1 "/proc/$p/comm")" = ") S 1 1 *" ] && echo crafted
sid "$$"; echo "own=$s"
sid "$p"; echo "stray=$s"
EOF
)
s=$(date +%s); out=$(sudo burner run --img "$IMG" --ttl 40s -- "$crafted" </dev/null 2>&1); rc=$?; e=$(date +%s)
[ "$(echo "$out" | head -n 1)" = crafted ] && echo "$out" | grep -qx 'own=[0-9][0-9]*' && echo "$out" | grep -qx 'stray=?' \
  && [ "$rc" = 0 ] && [ $((e - s)) -le 20 ] \
  && ok "a stray with a crafted name is still a stray, and the run ends with the job ($((e - s))s)" \
  || bad "crafted stray" "rc=$rc out=$(echo "$out" | tr '\n' ' ') secs=$((e - s))"

# 21 a stopped wrapper (ctrl-z) doesn't hold its slot: a minute past the
# deadline the reaper kills it, and the pass after that frees the VM. it's
# stopped once the VM runs, so the deadline is the ttl's (while it prepares,
# it would be the 180s setup limit's). the wait is that worst case: the
# ttl, the reaper's minute, and two passes each up to the timer's interval
# and its accuracy late, with a minute on top for slow passes
ttl=15
reap_timer=$(systemctl cat burner-reap.timer 2>/dev/null || cat "$SRC/dist/burner-reap.timer")
tick=$(echo "$reap_timer" | sed -n 's/^OnUnitActiveSec=\([0-9]*\)s$/\1/p' | tail -n 1)
acc=$(echo "$reap_timer" | sed -n 's/^AccuracySec=\([0-9]*\)s$/\1/p' | tail -n 1)
limit=$((ttl + 60 + 2 * (${tick:-30} + ${acc:-5}) + 60))
( sudo burner run --ttl "${ttl}s" --tag stopme --img "$IMG" -- 'sleep 300' </dev/null >/dev/null 2>&1 & )
vid="" st=""
for _ in $(seq 60); do
    read -r vid st <<< "$(sudo burner ls | awk '$2 == "stopme" { print $1, $8 }')"
    [ "$st" = running ] && break
    sleep 0.5
done
sudo pkill -STOP -f "^burner run --ttl ${ttl}s --tag stopme"
s=$(date +%s)
while sudo burner ls | grep -q ' stopme ' && [ $(($(date +%s) - s)) -le "$limit" ]; do sleep 2; done
e=$(date +%s)
# sudo stops itself along with its stopped child, wake it so it can exit
sudo pkill -CONT -f "[s]udo burner run --ttl ${ttl}s --tag stopme"
[ -n "$vid" ] && [ "$st" = running ] && ! sudo burner ls | grep -q ' stopme ' && ! sudo test -d "/sys/fs/cgroup/burner/$vid" \
  && ! sudo test -e "/var/lib/burner/jail/firecracker/$vid" \
  && ok "stopped wrapper: slot freed $((e - s))s after it stopped (${limit}s at most)" \
  || bad "stopped wrapper" "vid=$vid status=$st still=$(sudo burner ls | grep -c ' stopme ') after $((e - s))s of ${limit}s"

# 22 other users on the host can't read a run's input or config
printf 'secret-input\n' > "$T/in.txt"
( while :; do sudo -u nobody cat /var/lib/burner/jail/firecracker/*/root/job.tar /var/lib/burner/jail/firecracker/*/root/vm.json 2>/dev/null; done > "$T/peek" ) &
peeker=$!
for _ in 1 2 3; do tar -C "$T" -cf - in.txt | sudo burner run --img "$IMG" --in tar -- 'cat in.txt' >/dev/null 2>&1; done
sudo burner run --img "$IMG" -- 'sleep 10' </dev/null >/dev/null 2>&1 &
sleeper=$!
sleep 5
nobody_ls=$(sudo -u nobody ls /var/lib/burner/jail 2>/dev/null; echo "rc=$?")
kill "$peeker" 2>/dev/null; wait "$peeker" 2>/dev/null
wait "$sleeper"
[ ! -s "$T/peek" ] && [ "${nobody_ls##*rc=}" != 0 ] \
  && ok "job input and VM config unreadable to other users" \
  || bad "jail permissions" "peek=$(wc -c < "$T/peek") ls=$nobody_ls"

# 23 as root, helpers never come from the caller's PATH
mkdir -p "$T/evil"
printf '#!/bin/sh\ntouch %s/pwned\nexit 1\n' "$T" > "$T/evil/mkfs.ext4"
chmod 755 "$T/evil" "$T/evil/mkfs.ext4"
bin=$(command -v burner)
out=$(sudo env PATH="$T/evil:$PATH" "$bin" run --img "$IMG" -- 'echo fine' </dev/null 2>&1); rc=$?
[ "$rc" = 0 ] && [ "$out" = fine ] && [ ! -e "$T/pwned" ] \
  && ok "a PATH passed through sudo isn't used for helpers" \
  || bad "PATH" "rc=$rc out=$out pwned=$([ -e "$T/pwned" ] && echo yes)"

# 24 leaving a shell: back at the caller's prompt with no guest kernel line
( sleep 8; printf 'echo shell-$((6*7))\r'; sleep 2; printf 'exit\r'; sleep 8 ) \
  | script -qfec "sudo burner shell $IMG" "$T/shell.out" >/dev/null 2>&1
grep -q 'shell-42' "$T/shell.out" && ! grep -q 'reboot:\|BURNER-' "$T/shell.out" \
  && ok "shell exit shows no kernel reboot line" \
  || bad "shell exit" "$(tr -d '\r' < "$T/shell.out" | tail -n 4 | tr '\n' ' ')"

# 25 a shell passes on its exit code, poweroff -f in it ends it right away (not
# at the ttl), and a guest kernel panic under it is a sandbox error
sh_end() {
    ( sleep 8; printf '%s\r' "$1"; sleep 6 ) \
      | script -qfec "sudo burner shell --net none --ttl 30s $IMG" "$T/sh-$2.out" >/dev/null 2>&1
    echo $?
}
s=$(date +%s)
r1=$(sh_end 'exit 3' a); r2=$(sh_end 'poweroff -f' b); r3=$(sh_end 'echo c > /proc/sysrq-trigger' c)
e=$(date +%s)
[ "$r1" = 3 ] && [ "$r2" = 0 ] && grep -q 'powered off' "$T/sh-b.out" && ! grep -q 'reboot:' "$T/sh-b.out" \
  && [ "$r3" = 125 ] && grep -q 'crash' "$T/sh-c.out" \
  && ok "shell exit code 3, poweroff -f ends it, a panic is 125 ($((e - s))s)" \
  || bad "shell endings" "exit3=$r1 poweroff=$r2 panic=$r3 $(tr -d '\r' < "$T/sh-b.out" | tail -n 2 | tr '\n' ' ')"

# 25a poweroff and reboot without -f signal the shell's pid 1 instead of
# calling reboot(2): both end the session, with the shell's ending
s=$(date +%s)
r1=$(sh_end 'poweroff' d); r2=$(sh_end 'reboot' e)
e=$(date +%s)
[ "$r1" = 0 ] && grep -q 'powered off' "$T/sh-d.out" && [ "$r2" = 0 ] && grep -q 'rebooted' "$T/sh-e.out" \
  && ! grep -q 'reboot:' "$T/sh-d.out" "$T/sh-e.out" \
  && ok "poweroff and reboot without -f end the shell ($((e - s))s)" \
  || bad "shell poweroff/reboot" "poweroff=$r1 reboot=$r2 $(tr -d '\r' < "$T/sh-d.out" | tail -n 2 | tr '\n' ' ') $(tr -d '\r' < "$T/sh-e.out" | tail -n 2 | tr '\n' ' ')"

# 25b poweroff -f, halt -f and reboot -f in a run end it right away (not at the
# ttl) with their own outcome and 125, with the output and /out up to then and
# nothing after, on 2 vcpus too. a mount the job made on /out still comes
# back, and a command's own exit 130 isn't taken for a poweroff
# debian-systemd's job has no pid namespace around it, so there -f is
# reboot(2): the VM ends with no result (125), each run well before its ttl.
# systemd.sh has the rest
if [ "$IMG" = debian-systemd ]; then
    late=""
    for c in 'poweroff -f' 'halt -f' 'reboot -f'; do
        s=$(date +%s)
        o=$(sudo burner run --img "$IMG" --ttl 60s --status-fd 2 -- "echo before; $c; sleep 30; echo after" </dev/null 2>"$T/off.err"); r=$?
        e=$(date +%s)
        got=$(tail -n 1 "$T/off.err" | grep -o '"outcome":"[a-z_]*"' | cut -d'"' -f4)
        { [ "$r" = 125 ] && [ "$got" = sandbox_error ] && [ "$(printf '%s\n' "$o" | head -n 1)" = before ] && [ $((e - s)) -le 20 ]; } \
          || late="$late $c=$r:$got:$((e - s))s"
    done
    [ -z "$late" ] && ok "poweroff, halt and reboot -f end a run right away, with no result on $IMG" \
      || bad "run poweroff" "$late"
else
    s=$(date +%s)
    sudo burner run --img "$IMG" --ttl 60s --result tar --status-fd 2 -- 'echo before; mount -t tmpfs t /out; echo kept > /out/f; poweroff -f; echo after' \
      </dev/null > "$T/off.tar" 2>"$T/off.err"; r1=$?
    sudo burner run --img "$IMG" --ttl 60s --status-fd 2 -- 'halt -f' </dev/null >/dev/null 2>"$T/halt.err"; r2=$?
    o3=$(sudo burner run --img "$IMG" --ttl 60s --status-fd 2 -- 'echo before; reboot -f; echo after' </dev/null 2>"$T/rb.err"); r3=$?
    o4=$(sudo burner run --img "$IMG" --ttl 60s --status-fd 2 -- 'echo own; exit 130' </dev/null 2>"$T/own.err"); r4=$?
    e=$(date +%s)
    # on 2 vcpus the shell's next command could run on the other one before
    # the kernel's kill got to it. 5 of each, none may print after
    after=""
    for i in 1 2 3 4 5; do
        for c in reboot poweroff; do
            o=$(sudo burner run --img "$IMG" --cpus 2 --ttl 60s --status-fd 2 -- "echo before; $c -f; echo after" </dev/null 2>"$T/smp.err"); r=$?
            { [ "$r" = 125 ] && [ "$(st "$T/smp.err")" = "$c" ] && [ "$o" = before ]; } \
              || after="$after $c$i=$r:$(st "$T/smp.err"):$(printf '%s' "$o" | tr '\n' '|')"
        done
    done
    [ "$r1" = 125 ] && [ "$(st "$T/off.err")" = poweroff ] && grep -q 'powered the VM off' "$T/off.err" \
      && [ "$(tar -xOf "$T/off.tar" out/f 2>/dev/null)" = kept ] && [ "$(tar -xOf "$T/off.tar" log.txt 2>/dev/null)" = before ] \
      && [ "$r2" = 125 ] && [ "$(st "$T/halt.err")" = poweroff ] \
      && [ "$r3" = 125 ] && [ "$(st "$T/rb.err")" = reboot ] && [ "$o3" = before ] \
      && [ "$r4" = 130 ] && [ "$(st "$T/own.err")" = exited ] && [ "$o4" = own ] && [ $((e - s)) -le 40 ] \
      && [ -z "$after" ] \
      && ok "poweroff, halt and reboot -f end a run right away, /out comes back ($((e - s))s), nothing after them on 2 vcpus" \
      || bad "run poweroff" "off=$r1:$(st "$T/off.err") halt=$r2:$(st "$T/halt.err") reboot=$r3:$(st "$T/rb.err"):$o3 own=$r4:$(st "$T/own.err") secs=$((e - s)) smp:${after:- ok} $(tr '\n' ' ' < "$T/off.err" | head -c 200)"
fi

# 25d poweroff and reboot without -f, and the stand-in's systemctl poweroff
# and reboot with -f or not, end a run with their outcome and nothing after
# them, on 2 vcpus. busybox's send the job's pid 1 USR2 or TERM, which guest
# init takes as its init would. debian-systemd's go through systemd, so
# systemd.sh has them
if [ "$IMG" != debian-systemd ]; then
    wrong=""
    for c in poweroff:poweroff reboot:reboot 'systemctl poweroff:poweroff' 'systemctl reboot:reboot' \
        'systemctl poweroff -f:poweroff' 'systemctl reboot -f:reboot'; do
        cmd=${c%:*} want=${c##*:}
        for i in 1 2 3; do
            o=$(sudo burner run --img "$IMG" --cpus 2 --ttl 60s --status-fd 2 -- "echo before; $cmd; echo after" </dev/null 2>"$T/pw.err"); r=$?
            { [ "$r" = 125 ] && [ "$(st "$T/pw.err")" = "$want" ] && [ "$o" = before ]; } \
              || wrong="$wrong [$cmd]$i=$r:$(st "$T/pw.err"):$(printf '%s' "$o" | tr '\n' '|')"
        done
    done
    [ -z "$wrong" ] && ok "poweroff and reboot without -f, and systemctl's, end a run with their outcome, nothing after" \
      || bad "run poweroff without -f" "$wrong"
fi

# 25e the same without CAP_KILL: root's uid matches the job's pid 1, so the
# kernel lets its signal through all the same and it must end the run. a
# --user job's is refused by the kernel and the job goes on. without a
# setpriv that drops from the bounding set (busybox's can't) the first half
# is skipped
if [ "$IMG" != debian-systemd ]; then
    wrong="" skip=""
    if sudo burner run --img "$IMG" -- 'setpriv --bounding-set -kill true' </dev/null >/dev/null 2>&1; then
        for c in poweroff reboot; do
            o=$(sudo burner run --img "$IMG" --cpus 2 --ttl 60s --status-fd 2 -- "echo before; setpriv --bounding-set -kill -- sh -c 'grep CapEff /proc/self/status >&2; $c'; echo after" </dev/null 2>"$T/nk.err"); r=$?
            { [ "$r" = 125 ] && [ "$(st "$T/nk.err")" = "$c" ] && [ "$o" = before ]; } \
              || wrong="$wrong [$c]=$r:$(st "$T/nk.err"):$(printf '%s' "$o" | tr '\n' '|')"
        done
    else
        skip=" (no setpriv --bounding-set here, root half skipped)"
    fi
    o=$(sudo burner run --img "$IMG" --user --cpus 2 --ttl 60s --status-fd 2 -- 'echo before; poweroff; echo after' </dev/null 2>"$T/nk.err"); r=$?
    { [ "$(st "$T/nk.err")" = exited ] && [ "$o" = "$(printf 'before\nafter')" ]; } \
      || wrong="$wrong [user]=$r:$(st "$T/nk.err"):$(printf '%s' "$o" | tr '\n' '|')"
    [ -z "$wrong" ] && ok "poweroff and reboot from root without CAP_KILL end the run, a --user one is refused$skip" \
      || bad "poweroff without CAP_KILL" "$wrong"
fi

# 25c a signal can't make a held poweroff(2) return: the caller has a handler
# without SA_RESTART, and a child signals it nonstop from 0 to 200us after the
# call is in the kernel. a call that comes back (the signal came before guest
# init had it) prints after and is no poweroff. a poweroff has before only.
# 20 runs on 2 vcpus, on an image with python3
sigjob='command -v python3 >/dev/null || exit 77; echo before; python3 -I -c "
import ctypes, os, random, signal, sys, time
libc = ctypes.CDLL(None, use_errno=True)
signal.signal(signal.SIGUSR1, lambda *a: None)
signal.siginterrupt(signal.SIGUSR1, True)
nr = {\"x86_64\": 169, \"aarch64\": 142}[os.uname().machine]
me = os.getpid()
if os.fork() == 0:
    while not open(\"/proc/%d/syscall\" % me).read().startswith(\"%d \" % nr):
        pass
    time.sleep(random.random() * 0.0002)
    while True:
        os.kill(me, signal.SIGUSR1)
L = ctypes.c_long
r = libc.syscall(L(nr), L(0xfee1dead), L(672274793), L(0x4321fedc), L(0))
print(\"after\", r, ctypes.get_errno(), flush=True)
sys.exit(3)
" 2>/dev/null; echo shell-after'
if [ "$IMG" != debian-systemd ]; then
    sig="" held=0 none=0
    for i in $(seq 20); do
        o=$(sudo burner run --img "$IMG" --cpus 2 --ttl 60s --status-fd 2 -- "$sigjob" </dev/null 2>"$T/sig.err"); r=$?
        got=$(tail -n 1 "$T/sig.err" | grep -o '"outcome":"[a-z_]*"' | cut -d'"' -f4)
        if [ "$r" = 77 ]; then none=1; break; fi
        if [ "$got" = poweroff ]; then
            { [ "$r" = 125 ] && [ "$o" = before ]; } && held=$((held + 1)) || sig="$sig $i=$r:$(printf '%s' "$o" | tr '\n' '|')"
        else
            case $o in before*after*shell-after) ;; *) sig="$sig $i=$r:$got:$(printf '%s' "$o" | tr '\n' '|')" ;; esac
        fi
    done
    if [ "$none" = 1 ]; then
        ok "a signal can't end a held poweroff(2): no python3 on $IMG, not tried"
    else
        [ -z "$sig" ] && [ "$held" -gt 0 ] \
          && ok "a signal can't end a held poweroff(2): $held of 20 powered off with nothing after, the rest came back before it was held" \
          || bad "signalled poweroff" "held=$held${sig:- none held}"
    fi
fi

# 26 ctrl-c while a shell's VM is set up or boots stops it, instead of reaching
# a guest console with nothing on it yet. early: a fast box boots in under 1s
( sleep 0.3; printf '\003'; sleep 6 ) | script -qfec "sudo burner shell --net none --tag bootcc $IMG" "$T/cc.out" >/dev/null 2>&1; rc=$?
[ "$rc" = 130 ] && ! sudo burner ls | grep -q ' bootcc ' && grep -q 'interrupted' "$T/cc.out" && ! grep -q 'burner:.*#' "$T/cc.out" \
  && ok "ctrl-c during a shell's boot stops it (rc $rc)" \
  || bad "ctrl-c during boot" "rc=$rc $(tr -d '\r' < "$T/cc.out" | tail -n 3 | tr '\n' ' ')"

# 27 --json: stdout is only the json, the command's output goes to stderr. a
# command's own exit 124 is exited, the time limit is a timeout, an input that
# doesn't unpack is input_error, --result tar with --json is refused before a
# VM, and with --json-fd 2 the json is the last line on stderr, after the
# status line, next to a tar on stdout
jq_is() { printf '%s' "$1" | jq -e "$2" >/dev/null 2>&1; }
j1=$(sudo burner run --img "$IMG" --json -- 'echo hi; exit 7' </dev/null 2>"$T/j1.err"); r1=$?
j2=$(sudo burner run --img "$IMG" --json -- 'exit 124' </dev/null 2>/dev/null); r2=$?
j3=$(sudo burner run --img "$IMG" --json --ttl 10s -- 'sleep 60' </dev/null 2>/dev/null); r3=$?
j4=$(printf 'not a tar' | sudo burner run --img "$IMG" --json --in tar -- true 2>/dev/null); r4=$?
j5=$(sudo burner run --img "$IMG" --json --result tar -- true </dev/null 2>/dev/null); r5=$?
sudo burner run --img "$IMG" --result tar --status-fd 2 --json-fd 2 -- 'echo x > /out/f' </dev/null >"$T/j6.tar" 2>"$T/j6.err"; r6=$?
j6=$(tail -n 1 "$T/j6.err"); s6=$(tail -n 2 "$T/j6.err" | head -n 1)
[ "$r1" = 7 ] && jq_is "$j1" '.schema == 1 and .command == "run" and .exit == 7 and .ok and .result.outcome == "exited" and .result.rc == 7' \
  && [ "$(cat "$T/j1.err")" = hi ] \
  && [ "$r2" = 124 ] && jq_is "$j2" '.result.outcome == "exited" and .result.rc == 124' \
  && [ "$r3" = 124 ] && jq_is "$j3" '.result.outcome == "timeout" and .result.rc == null and .errors[0].kind == "timeout" and (.ok | not)' \
  && [ "$r4" = 125 ] && jq_is "$j4" '.result.outcome == "input_error" and .result.rc == null and .errors[0].kind == "input"' \
  && [ "$r5" = 2 ] && jq_is "$j5" '.result == null and .errors[0].kind == "usage"' \
  && [ "$r6" = 0 ] && jq_is "$j6" '.result.result_tar.delivered and .ok' && [ "$(tar -xOf "$T/j6.tar" out/f 2>/dev/null)" = x ] \
  && jq_is "$s6" 'keys_unsorted == ["exit","id","outcome","rc","secs"]' \
  && ok "--json: exited 7, own 124, timeout, input_error, tar refused, --json-fd 2 with a tar" \
  || bad "--json" "r=$r1,$r2,$r3,$r4,$r5,$r6 $(printf '%s' "$j3$j4" | head -c 300)"

# 28 the other commands' json: ls with the envelope, kill of an unknown id,
# images, doctor and config
jl=$(sudo burner ls --json); jk=$(sudo burner kill --json burner-000000000000); rk=$?
ji=$(sudo burner images --json); jd=$(sudo burner doctor --json); jc=$(sudo burner config --json)
jq_is "$jl" '.command == "ls" and (.result.vms | type) == "array" and .result.max_vms > 0' \
  && [ "$rk" = 1 ] && jq_is "$jk" '.errors[0].kind == "not_found" and .result == null' \
  && jq_is "$ji" "[.result.images[].name] | index(\"$IMG\") != null" \
  && jq_is "$jd" '.command == "doctor" and (.result.checks | length) > 0' \
  && jq_is "$jc" '.result.limits.max_vms > 0' \
  && ok "--json: ls, kill, images, doctor, config" \
  || bad "--json commands" "kill=$rk $(printf '%s' "$jk" | head -c 200)"

# 29 the json's fd has to be open for writing before a VM starts: a stdout or
# stderr opened read-only is a usage error, not a run whose json goes nowhere
sudo burner run --img "$IMG" --tag rofd --json -- 'sleep 20' </dev/null 1</dev/null 2>"$T/ro1.err"; r1=$?
sudo burner run --img "$IMG" --tag rofd --json-fd 2 -- 'sleep 20' </dev/null >/dev/null 2</dev/null; r2=$?
[ "$r1" = 2 ] && grep -q 'stdout open for writing' "$T/ro1.err" && [ "$r2" = 2 ] && ! sudo burner ls | grep -q ' rofd ' \
  && ok "--json and --json-fd refuse an fd that isn't writable" \
  || bad "json fd not writable" "json=$r1 json-fd=$r2 $(head -c 200 "$T/ro1.err")"

# 30 the network log's reader parses packets the guest sent: it runs as
# the VM's reader uid (the VM's own plus 1024), never root, never the VM's
# own uid and never another run's, and goes with the run
if jq_is "$(sudo burner doctor --json)" '[.result.checks[] | select(.name == "vm network" and .level == "ok")] | length == 1'; then
    ( sudo burner run --img "$IMG" --net web --ttl 60s --tag netlog -- 'sleep 15' </dev/null >/dev/null 2>&1 ) &
    for _ in $(seq 30); do pgrep -f -- '__read-netlog' >/dev/null && break; sleep 1; done
    rpid=$(pgrep -f -- '__read-netlog' | head -n 1)
    uids=$(ps -o uid= -p "$(pgrep -d, -f -- '__read-netlog')" 2>/dev/null | sort -u | tr -d ' ')
    gids=$(ps -o gid= -p "$(pgrep -d, -f -- '__read-netlog')" 2>/dev/null | sort -u | tr -d ' ')
    base=$(sudo burner config | awk '$1 == "uid_base" {print $3}')
    # the VM's uid: what runs in this run's cgroup once the jailer has
    # dropped root, which can be a moment after the reader is up. waited for
    # up to 15s; the last uids seen are what's checked
    vid=""; vmuids=""
    for _ in $(seq 30); do
        [ -n "$vid" ] || vid=$(sudo burner ls | awk '/ netlog /{print $1}')
        [ -n "$vid" ] && vmuids=$(for p in $(cat "/sys/fs/cgroup/burner/$vid/cgroup.procs" 2>/dev/null); do awk '/^Uid:/{print $3}' "/proc/$p/status" 2>/dev/null; done | sort -u)
        [ -n "$vmuids" ] && ! printf '%s\n' "$vmuids" | grep -qx 0 && break
        sleep 0.5
    done
    vmuid=$(printf '%s\n' "$vmuids" | head -n 1)
    # its syscall filter is on: nothing past the few it needs, no new privileges
    filt=$(sudo grep -E '^(Seccomp|NoNewPrivs|CapEff):' "/proc/$rpid/status" 2>/dev/null | tr -s '\t ' ' ' | tr '\n' ' ')
    [ -n "$vid" ] && sudo burner kill "$vid" >/dev/null
    wait
    sleep 1
    [ -n "$uids" ] && [ -n "$vmuid" ] && [ -n "$base" ] && [ "$uids" = $((vmuid + 1024)) ] && [ "$gids" = "$uids" ] \
      && [ "$vmuid" -ge "$base" ] && [ "$vmuid" -lt $((base + 1024)) ] && [ -z "$(pgrep -f -- '__read-netlog')" ] \
      && [[ "$filt" == *"NoNewPrivs: 1"* ]] && [[ "$filt" == *"Seccomp: 2"* ]] && [[ "$filt" == *"CapEff: 0000000000000000"* ]] \
      && ok "the network log's reader runs as its VM's reader uid ($uids for VM $vmuid), no capabilities, under its syscall filter, and goes with its run" \
      || bad "network log reader" "uids=$uids gids=$gids vm=$vmuid base=$base $filt left=$(pgrep -f -- '__read-netlog' | tr '\n' ' ')"
else
    echo "SKIP  network log reader  (no burner net up)"
fi

# ---- 0.4, one place per part so their blocks never meet: each part adds
# its blocks under its own line, and only the part named for an existing
# block changes that block

# ---- 0.4: the parser's and the reader's sandbox (block 30 is this part's)

# 30b the result parser reads the tar the guest wrote: as its VM's parser
# uid (the VM's own plus 3072), under a syscall filter of its own. a result
# with plenty in it comes back whole, so the filter has every call it needs
cat > "$T/parser-watch.sh" <<'SH'
while :; do
    for p in $(pgrep -f -- '__parse-result'); do
        u=$(awk '/^Uid:/{print $3}' "/proc/$p/status" 2>/dev/null)
        f=$(grep -E '^(Seccomp|NoNewPrivs):' "/proc/$p/status" 2>/dev/null | tr -s '\t ' ' ' | tr '\n' ' ')
        [ -n "$u" ] && echo "$u $f"
    done
    sleep 0.01
done
SH
# sudo closes every fd past 2, so --json-fd 3 gets its fd from a root shell
# that opens it and runs the command: json3 FILE CMD...
json3() { local j=$1; shift; sudo sh -c 'j=$1; shift; exec "$@" 3>"$j"' sh "$j" "$@"; }
# the parser can be done before the watcher's next look, so a run that never
# showed it is run again: up to 10 tries, the first run that shows one is
# the one checked
for try in $(seq 10); do
    sudo bash "$T/parser-watch.sh" > "$T/parser-seen" 2>/dev/null &
    pw=$!
    json3 "$T/parser.json" burner run --img "$IMG" --result tar --json-fd 3 -- 'mkdir -p /out/d/e; for i in $(seq 200); do echo "$i" > /out/d/e/f$i; done; head -c 40000000 /dev/urandom > /out/big; echo done' </dev/null > "$T/parser.tar" 2>/dev/null; prc=$?
    sudo kill "$pw" 2>/dev/null; wait "$pw" 2>/dev/null
    [ -s "$T/parser-seen" ] || [ "$prc" != 0 ] && break
done
base=$(sudo burner config | awk '$1 == "uid_base" {print $3}')
pu=$(awk '{print $1}' "$T/parser-seen" | sort -u | tr '\n' ' ')
n=$(tar -tf "$T/parser.tar" 2>/dev/null | grep -c '^out/d/e/f')
[ "$prc" = 0 ] && [ "$n" = 200 ] && [ "$(tar -xOf "$T/parser.tar" out/big | wc -c)" = 40000000 ] && [ -n "$base" ] \
  && [ "$(echo "$pu" | wc -w)" = 1 ] && [ "${pu% }" -ge $((base + 3072)) ] && [ "${pu% }" -lt $((base + 4096)) ] \
  && grep -q 'Seccomp: 2' "$T/parser-seen" && grep -q 'NoNewPrivs: 1' "$T/parser-seen" \
  && ok "the result parser runs as its VM's parser uid ($pu), under its syscall filter, and parses a full result" \
  || bad "result parser" "tries=$try rc=$prc files=$n uids=$pu base=$base $(head -c 200 "$T/parser-seen")"

# ---- 0.4: guest protocol 3, --user, the stand-in and --report (31 and up)

# 31 protocol 3: the control state is init's alone. the job's /result is an
# empty dir of its own, and nothing it writes there changes how the run ended
out=$(sudo burner run --img "$IMG" -- 'ls -A /result; [ -e /result/rc ] && echo seen; echo 0 > /result/rc; echo 9 > /result/jobrc; exit 3' </dev/null 2>/dev/null); rc=$?
sudo burner run --img "$IMG" --json-fd 2 -- 'echo input > /result/fail; echo poweroff > /result/ended; exit 4' </dev/null >/dev/null 2>"$T/ctl.err"; rc4=$?
oc=$(tail -n 1 "$T/ctl.err" | python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(d["result"]["outcome"], len([w for w in d["warnings"] if "control state" in w["message"]]))' 2>/dev/null)
[ -z "$out" ] && [ "$rc" = 3 ] && [ "$rc4" = 4 ] && [ "$oc" = "exited 0" ] \
  && ok "protocol 3: the job sees no control state and can't write it by path (rc $rc, $rc4)" \
  || bad "protocol 3 control state" "out=$out rc=$rc rc4=$rc4 oc=$oc"

# 32 split output: stdout and stderr come back apart, byte for byte, live and
# from the result disk past 64K; --merge-output gives one stream as before;
# --json sends both to stderr, a line at a time on any number of vcpus;
# --result tar has err.txt; a frame with a made-up token is the job's stdout
sudo burner run --img "$IMG" -- 'printf out; printf err >&2' </dev/null > "$T/s.out" 2> "$T/s.err"; r1=$?
m=$(sudo burner run --img "$IMG" --merge-output -- 'echo out; echo err >&2' </dev/null 2>/dev/null); r2=$?
j=$(sudo burner run --img "$IMG" --json -- 'echo out; echo err >&2' </dev/null 2>/dev/null | python3 -I -c 'import json, sys; o = json.load(sys.stdin)["result"]["output"]; print(o["streams"], o["stdout_bytes"], o["stderr_bytes"])' 2>/dev/null)
sudo burner run --img "$IMG" --json -- 'echo out; echo err >&2' </dev/null 2> "$T/sj.err" >/dev/null
sudo burner run --img "$IMG" --result tar -- 'echo o; echo e >&2' </dev/null > "$T/s.tar" 2>/dev/null; r3=$?
f=$(sudo burner run --img "$IMG" -- 'echo BURNER-0000000000000000-FD2:x' </dev/null 2>/dev/null)
# --json on 2 vcpus: 200 lines on each stream at once, and every line on
# stderr whole, none with the other's bytes inside it
sudo burner run --img "$IMG" --cpus 2 --json -- 'for i in $(seq 200); do echo "out-$i-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" & echo "err-$i-yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy" >&2 & done; wait' \
  </dev/null 2> "$T/sj2.err" >/dev/null; r4=$?
whole=$(grep -cE '^(out-[0-9]+-x{32}|err-[0-9]+-y{32})$' "$T/sj2.err")
[ "$r1" = 0 ] && [ "$(cat "$T/s.out")" = out ] && [ "$(cat "$T/s.err")" = err ] && [ "$r2" = 0 ] \
  && [ "$m" = "$(printf 'out\nerr')" ] && [ "$j" = "split 4 4" ] && [ "$(sort "$T/sj.err" | tr '\n' ' ')" = "err out " ] \
  && [ "$r3" = 0 ] && [ "$(tar -xOf "$T/s.tar" err.txt 2>/dev/null)" = e ] && [ "$(tar -xOf "$T/s.tar" log.txt 2>/dev/null)" = o ] \
  && [ "$f" = BURNER-0000000000000000-FD2:x ] \
  && [ "$r4" = 0 ] && [ "$whole" = 400 ] && [ "$(wc -l < "$T/sj2.err")" -eq 400 ] \
  && ok "split output: stdout and stderr apart, --merge-output, --json, err.txt in the tar, whole lines on 2 vcpus" \
  || bad "split output" "r1=$r1 out=$(cat "$T/s.out") err=$(cat "$T/s.err") r2=$r2 m=$m j=$j r3=$r3 f=$f smp=$r4:$whole/$(wc -l < "$T/sj2.err") $(grep -vE '^(out-[0-9]+-x{32}|err-[0-9]+-y{32})$' "$T/sj2.err" | head -n 2 | tr '\n' '|')"
# 6M of stderr in short lines and a long one: the first 64K live, the rest
# from err.txt, which keeps its last 4M; what's past that is counted
# the json is the last line on stderr, after the 5M of e's and a newline
sudo burner run --img "$IMG" --json-fd 2 -- 'seq 1 300000 >&2; head -c 5000000 /dev/zero | tr "\0" e >&2; echo >&2; echo fin' \
  </dev/null > "$T/big.out" 2> "$T/big.err"; rb=$?
sk=$(tail -n 1 "$T/big.err" | python3 -I -c 'import json, sys; o = json.load(sys.stdin)["result"]["output"]; print(o["stderr_bytes"], o["stderr_skipped_bytes"] > 0, o["stderr_live_bytes"])' 2>/dev/null)
want=$(( $(seq 1 300000 | wc -c) + 5000001 ))
[ "$rb" = 0 ] && [ "$(cat "$T/big.out")" = fin ] && [ "$sk" = "$want True 65536" ] \
  && head -c 65536 "$T/big.err" | cmp -s - <(seq 1 300000 | head -c 65536) \
  && [ "$(sed '$d' "$T/big.err" | tail -c 100 | tr -d 'e\n' | wc -c)" = 0 ] \
  && ok "6M of stderr: the first 64K live, the last 4M after, the rest counted ($sk)" \
  || bad "6M of stderr" "rc=$rb out=$(head -c 50 "$T/big.out") sk=$sk want=$want"

# 33 an image from before 0.4: alpine031, a 0.3.1 build the box keeps a copy
# of. it runs as it always did, merged; --user is refused before a VM; a
# copy that says protocol 3 over that rootfs fails closed, never falls back;
# and one that says 2 (a 0.4 tree's before release) is refused before a VM
OLD=/var/lib/burner/images/alpine031
if [ -f "$OLD/rootfs.ext4" ]; then
    out=$(sudo burner run --img alpine031 -- 'echo out; echo err >&2' </dev/null 2>/dev/null); rc=$?
    # its own init's /dev, without the links a 0.4 init makes
    odev=$(sudo burner run --img alpine031 -- '[ -e /dev/fd ] && echo fd || echo nofd' </dev/null 2>/dev/null)
    sudo burner run --img alpine031 --user --json-fd 2 -- true </dev/null >/dev/null 2>"$T/old.err"; ru=$?
    kind=$(tail -n 1 "$T/old.err" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["errors"][0]["kind"])' 2>/dev/null)
    over=/var/lib/burner/images/alpine031-says2
    sudo rm -rf "$over"; sudo mkdir -p "$over"
    sudo ln "$OLD/rootfs.ext4" "$over/rootfs.ext4"
    sudo install -m 0644 "$SRC/guest/init" "$over/init"
    msg=$(sudo burner run --img alpine031-says2 -- true </dev/null 2>&1); r2=$?
    # the same rootfs under a copy that says 2: no VM, old_image
    sudo sed -i 's/^PROTO=3$/PROTO=2/' "$over/init"
    sudo burner run --img alpine031-says2 --json-fd 2 -- true </dev/null >/dev/null 2>"$T/p2.err"; r3=$?
    k3=$(tail -n 1 "$T/p2.err" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["errors"][0]["kind"])' 2>/dev/null)
    sudo rm -rf "$over"
    [ "$rc" = 0 ] && [ "$out" = "$(printf 'out\nerr')" ] && [ "$odev" = nofd ] && [ "$ru" = 2 ] && [ "$kind" = old_image ] \
      && [ "$r2" = 125 ] && echo "$msg" | grep -q 'says protocol 3 but its init speaks 1' \
      && [ "$r3" = 2 ] && [ "$k3" = old_image ] && grep -q 'guest protocol 2' "$T/p2.err" \
      && ok "an image from before 0.4: merged as before, --user refused (old_image), a copy that says 3 fails 125, one that says 2 is refused" \
      || bad "an image from before 0.4" "rc=$rc out=$out dev=$odev ru=$ru kind=$kind r2=$r2 msg=$msg r3=$r3 k3=$k3"
else
    echo "SKIP  an image from before 0.4  (no $OLD on this box)"
fi

# 34 the systemctl stand-in: it says yes and keeps a pretend state, so the
# check after enable --now agrees, and a run it answered says so at the end
# with a services warning, without --report too. an image with systemd as
# pid 1 has no stand-in: systemd itself answers (no unit foo), and the run
# says nothing about a stand-in (systemd.sh checks systemd's own rows)
sudo burner run --img "$IMG" --json-fd 2 -- 'systemctl enable --now foo && systemctl is-active foo; systemctl is-enabled bar; echo "rc=$?"; [ -d /run/systemd/system ] && echo sd' \
  </dev/null > "$T/st.out" 2> "$T/st.err"; rs=$?
w=$(tail -n 1 "$T/st.err" | python3 -I -c 'import json, sys; print(" ".join(x["message"] for x in json.load(sys.stdin)["warnings"] if x["kind"] == "services"))' 2>/dev/null)
case $IMG in
*-systemd)
    [ "$rs" = 0 ] && [ "$(tr '\n' ' ' < "$T/st.out")" = "not-found rc=4 sd " ] \
      && ! grep -q 'stand-in' "$T/st.err" && [ -z "$w" ] \
      && ok "no stand-in on $IMG: systemd answers, no stand-in line or warning" \
      || bad "systemctl on $IMG" "rc=$rs out=$(tr '\n' ' ' < "$T/st.out") w=$w err=$(grep stand-in "$T/st.err")" ;;
*)
    [ "$rs" = 0 ] && [ "$(tr '\n' ' ' < "$T/st.out")" = "active disabled rc=1 sd " ] \
      && grep -qx 'burner: the systemctl stand-in got 3 calls and started nothing: enable --now foo, is-active foo, +1 more (--report lists them)' "$T/st.err" \
      && [ "$w" = "the systemctl stand-in got 3 calls and started nothing" ] \
      && ok "the systemctl stand-in: enable --now, is-active says active, the end line and the warning" \
      || bad "the systemctl stand-in" "rc=$rs out=$(tr '\n' ' ' < "$T/st.out") w=$w err=$(grep stand-in "$T/st.err")"
    # the job can write the stand-in's log: a line in it claiming to be
    # systemd's is one burner couldn't read, never a quiet row
    sudo burner run --img "$IMG" -- 'printf "S 1 0 systemd running systemd 61\n" >> /run/burner/services' </dev/null >/dev/null 2>"$T/sf.err"; rf=$?
    [ "$rf" = 0 ] && grep -qx "burner: the systemctl stand-in's log had 1 records burner couldn't read (--report shows what it could)" "$T/sf.err" \
      && ok "a job's line claiming systemd in the stand-in's log is counted unreadable" \
      || bad "a forged systemd line" "rc=$rf err=$(grep stand-in "$T/sf.err")" ;;
esac

# 35 --user: the job runs as the image's burner user, with passwordless sudo,
# its home as HOME, and /work and /out its own before it starts
sudo burner run --img "$IMG" --user --result tar --json-fd 2 -- \
  'id -u; sudo -n id -u; echo "$HOME"; touch /work/w && echo w; echo hi > /out/u' \
  </dev/null > "$T/user.tar" 2>"$T/user.err"; rc=$?
got=$(tar -xOf "$T/user.tar" log.txt 2>/dev/null | tr '\n' ' ')
who=$(tail -n 1 "$T/user.err" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["result"]["vm"]["user"])' 2>/dev/null)
[ "$rc" = 0 ] && [ "$got" = "1000 0 /home/burner w " ] && [ "$who" = burner ] \
  && tar -tf "$T/user.tar" 2>/dev/null | grep -qx 'out/u' \
  && ok "--user runs as burner (1000), sudo works, /out comes back" \
  || bad "--user" "rc=$rc got=$got user=$who"

# 36 --report's file list: an inspector VM looks at the scratch disk after
# the run. created, changed (content), deleted, a replaced dir with what it
# had gone, setuid, a name with a newline, a file too big to hash
sudo burner run --img "$IMG" --disk 3 --report --json-fd 2 -- \
  'printf "#!/bin/sh\necho a\n" > /usr/local/bin/a; chmod 4755 /usr/local/bin/a; rm -f /etc/hostname; echo "# x" >> /etc/profile; rm -rf /etc/ssl && mkdir /etc/ssl; : > "/root/new
line"; head -c 70000000 /dev/zero > /var/tmp/big' </dev/null > "$T/f.out" 2> "$T/f.err"; rf=$?
fl=$(tail -n 1 "$T/f.err" | python3 -I -c '
import json, sys
f = json.load(sys.stdin)["result"]["files"]
e = {x["path"]: x for x in f["entries"] or []}
a = e.get("/usr/local/bin/a", {})
ok = [f["seen"], f["by"] == "inspector", a.get("notable") == "setuid", a.get("mode") == "4755", a.get("change") == "created",
      e.get("/etc/hostname", {}).get("change") == "deleted", "content" in e.get("/etc/profile", {}).get("what", []),
      e.get("/etc/ssl", {}).get("change") == "replaced", "/root/new\\x0aline" in e,
      e.get("/var/tmp/big", {}).get("sha256", "x") is None, f["deleted"] >= 2]
print(" ".join("1" if o else "0" for o in ok))' 2>/dev/null)
[ "$rf" = 0 ] && [ "$fl" = "1 1 1 1 1 1 1 1 1 1 1" ] && grep -q '^burner: report on burner-' "$T/f.err" \
  && grep -q '^burner:   files: .* (an inspector VM looked after the run)' "$T/f.err" \
  && ok "--report lists files: created, changed, deleted, replaced, setuid, odd names, unhashed big ones" \
  || bad "--report files" "rc=$rf checks=$fl $(grep '^burner:   files' "$T/f.err")"

# 37 the inspector's lifecycle: ls shows it inspecting, burner kill during it
# ends the run 130, and its cgroup and jail go with the run's. ls is asked
# until the run ends, however long the job's writes take on this box (10
# minutes at most); the statuses it saw say where it got to if it fails
rm -f "$T/insp.rc"
( sudo burner run --img "$IMG" --disk 4 --report --tag insp --json-fd 2 -- \
    'for i in $(seq 280); do head -c 8000000 /dev/urandom > /var/tmp/f$i; done' </dev/null >/dev/null 2>"$T/insp.err"; echo $? > "$T/insp.rc" ) &
seen=""; saw=""; s0=$(date +%s)
while [ ! -s "$T/insp.rc" ] && [ $(($(date +%s) - s0)) -lt 600 ]; do
    st=$(sudo burner ls 2>/dev/null | awk '$2 == "insp" { print $8 }')
    case "$saw " in *" ${st:-none}@"*) ;; *) saw="$saw ${st:-none}@$(($(date +%s) - s0))s" ;; esac
    [ "$st" = inspecting ] && { seen=1; break; }
    sleep 0.5
done
[ -n "$seen" ] && sudo burner kill --tag insp >/dev/null 2>&1
wait
left=$(sudo sh -c 'ls -d /sys/fs/cgroup/burner/*-i /var/lib/burner/jail/firecracker/*-i 2>/dev/null' | wc -l)
tm=$(tail -n 1 "$T/insp.err" | python3 -I -c 'import json, sys; t = json.load(sys.stdin)["result"]["timing_secs"]; print(t["command"], t["inspect"])' 2>/dev/null)
[ -n "$seen" ] && [ "$(cat "$T/insp.rc")" = 130 ] && [ "$left" = 0 ] \
  && ok "the inspector shows as inspecting, burner kill during it is 130, nothing of it is left" \
  || bad "the inspector's lifecycle" "seen=$seen rc=$(cat "$T/insp.rc") left=$left ls:$saw command,inspect=$tm"

# 38 processes from the guest's exec listener: what ran, what was left
# running and stopped, an argv with a newline escaped. complete on a plain
# run, with nothing of guest init's own setup or the start hook's counted,
# and nothing of its cleanup after the job (on debian-systemd the count ends
# at guest init's end mark, before jobend and the strays scan)
sudo burner run --img "$IMG" --report --json-fd 2 -- 'ls -R /etc /usr > /dev/null; true; sleep 300 & printf "a\nb" | xargs -0 echo > /dev/null' \
  </dev/null > /dev/null 2> "$T/p.err"; rp=$?
pl=$(tail -n 1 "$T/p.err" | python3 -I -c '
import json, sys
p = json.load(sys.stdin)["result"]["processes"]
exes = [x["exe"] for x in p["execs"]]
args = [a for x in p["execs"] for a in x["argv"]]
left = [l["exe"] + " " + " ".join(l["argv"]) for l in p["left_running"]]
# guest inits own setup and the start hook come before the count starts:
# none of their execs is a row, and what the hook left running (dockerd on
# the docker image) is in left_running
own = [x for x in p["execs"] if any(w in " ".join(x["argv"]) for w in ("burner-init", "/usr/lib/burner/start", "dockerd", "procs-end", "procs-mark"))]
hook = sys.argv[1] != "docker" or any("dockerd" in l for l in left)
# guest inits cleanup after the job (jobend, the strays scan, the captures
# last chunks) touches /result, /proc/self and the cgroup tree, which the
# job above does not: none of it is a row, and none is a ? row either
after = [x for x in p["execs"] if any(w in " ".join(x["argv"]) for w in ("/result/", "/proc/self/", "/sys/fs/cgroup", "/proc/[0-9]"))]
unread = [x for x in p["execs"] if x["exe"] == "?"]
ok = [p["seen"], p["by"] == "guest", any(e.endswith(("/ls", "/busybox")) for e in exes),
      any("sleep" in l for l in left), "a\\x0ab" in args,
      p["started"] >= 3, p["lost"] == 0, not own, hook, not after, not unread]
print(" ".join("1" if o else "0" for o in ok))' "$IMG" 2>/dev/null)
[ "$rp" = 0 ] && [ "$pl" = "1 1 1 1 1 1 1 1 1 1 1" ] && grep -q '^burner:   processes, as the VM reported them: ' "$T/p.err" \
  && ok "--report lists processes from exec events and what was left running" \
  || bad "--report processes" "rc=$rp checks=$pl"

# 38b 1M on each stream with --report: the output kept byte for byte, the
# counts as ever, and nothing of capture's (its chunks past the first 64K)
# a row. on debian-systemd anything init execs while the job runs is in
# the job's pid namespace, so capture execs nothing then
sudo burner run --img "$IMG" --report --json-fd 2 -- '{ yes 0123456789abcde | head -c 1048576; } & yes fedcba987654321 | head -c 1048576 >&2; wait' \
  </dev/null > "$T/pb.out" 2> "$T/pb.err"; rpb=$?
pb=$(tail -n 1 "$T/pb.err" | python3 -I -c '
import json, sys
r = json.load(sys.stdin)["result"]
p, o = r["processes"], r["output"]
base = lambda s: s.rsplit("/", 1)[-1]
cap = [x for x in p["execs"] if x["exe"] == "?" or {base(x["exe"]), base((x["argv"] or [""])[0])} & {"dd", "wc", "rm", "tee", "cat"}
       or any("/result/" in a for a in x["argv"])]
print(p["complete"], len(cap), o["stdout_bytes"], o["stderr_bytes"], o["skipped_bytes"], o["stderr_skipped_bytes"])' 2>/dev/null)
[ "$rpb" = 0 ] && [ "$pb" = "True 0 1048576 1048576 0 0" ] \
  && cmp -s "$T/pb.out" <(yes 0123456789abcde | head -c 1048576) \
  && grep -v '^burner:' "$T/pb.err" | sed '$d' | cmp -s - <(yes fedcba987654321 | head -c 1048576) \
  && ok "--report with 1M on each stream: both kept whole, nothing of capture's counted" \
  || bad "--report with 1M of output" "rc=$rpb checks=$pb out=$(wc -c < "$T/pb.out") err=$(wc -c < "$T/pb.err")"

# 38c the job starts with SIGINT, SIGQUIT and SIGPIPE at their defaults, as
# a process's first exec would: none of the three in its SigIgn, and yes
# in a pipe ends without a word. debian-systemd's guest init has them
# ignored (systemd's IgnoreSIGPIPE, and a background subshell's INT and QUIT)
sg=$(sudo burner run --img "$IMG" -- 'sed -n "s/^SigIgn:[[:space:]]*//p" /proc/self/status; yes | head -n 1' \
  </dev/null 2> "$T/sg.err"); rsg=$?
sg_ign=$(printf '%s\n' "$sg" | sed -n 1p)
[ "$rsg" = 0 ] && [ -n "$sg_ign" ] && [ $(( 0x$sg_ign & 0x1006 )) = 0 ] \
  && [ "$(printf '%s\n' "$sg" | sed -n 2p)" = y ] && ! grep -qv '^burner:' "$T/sg.err" \
  && ok "the job starts with SIGINT, SIGQUIT and SIGPIPE at their defaults" \
  || bad "the job's signal dispositions" "rc=$rsg SigIgn=$sg_ign stderr=$(head -c 200 "$T/sg.err")"

# 38d the same in a shell: what its login shell runs has none of the three
# ignored either (debian-systemd's shell runs under burner.service, which
# has SIGPIPE ignored), and yes in a pipe ends without a word
( sleep 8; printf '%s\r' 'echo SIG=$(sed -n "s/^SigIgn:[[:space:]]*//p" /proc/self/status)=; yes | head -n 1; echo ends-$((6*7))'
  sleep 3; printf 'exit\r'; sleep 8 ) \
  | script -qfec "sudo burner shell --net none $IMG" "$T/shsig.out" >/dev/null 2>&1
# grep -o: bash puts its bracketed-paste switch in front of the line
shs=$(grep -ao 'SIG=[0-9a-f]\{16\}=' "$T/shsig.out" | head -n 1 | tr -dc '0-9a-f')
[ -n "$shs" ] && [ $(( 0x$shs & 0x1006 )) = 0 ] && grep -q 'ends-42' "$T/shsig.out" \
  && ! grep -q 'Broken pipe' "$T/shsig.out" \
  && ok "a shell's commands start with SIGINT, SIGQUIT and SIGPIPE at their defaults" \
  || bad "the shell's signal dispositions" "SigIgn=$shs $(tr -d '\r' < "$T/shsig.out" | tail -n 4 | tr '\n' ' ')"

# 38e the time limit stops the job and nothing but the job writes its
# stderr: no shell's Terminated after its last line. both streams' last
# lines are whole and the job's own
json3 "$T/tt.st" burner run --img "$IMG" --cpus 2 --ttl 10s --status-fd 3 -- 'i=0; while :; do echo "o$i"; echo "e$i" >&2; i=$((i + 1)); sleep 0.05; done' \
  </dev/null >"$T/tt.out" 2>"$T/tt.err"; rtt=$?
odd=$(grep -v '^burner:' "$T/tt.err" | grep -cv '^e[0-9]*$')
oodd=$(grep -cv '^o[0-9]*$' "$T/tt.out")
[ "$rtt" = 124 ] && [ "$odd" = 0 ] && [ "$oodd" = 0 ] && [ -s "$T/tt.out" ] \
  && ok "the time limit leaves no line in the job's streams that the job didn't write" \
  || bad "the time limit's stderr" "rc=$rtt odd_stderr=$odd odd_stdout=$oodd $(grep -v '^[oe][0-9]*$' "$T/tt.err" "$T/tt.out" | head -n 3 | tr '\n' ' ')"

# 38f the job knows the token (it's on /proc/cmdline) and writes frames,
# a SYNC and a frame that never ends with it to stdout: all of it is
# stdout, byte for byte, stderr is only what it wrote there, and burner
# says nothing about the live view. a root job that unmounts /proc finds
# nothing of guest init's under it
if [ "$IMG" != debian-systemd ]; then
    fj='t=$(sed -n "s/.*burner\.token=\([A-Za-z0-9]*\).*/\1/p" /proc/cmdline); printf "o1 BURNER-%s-FD2:5:fake!\nBURNER-%s-SYNC\no2\nBURNER-%s-FD2:99:never\n" "$t" "$t" "$t"; echo e1 >&2; printf "BURNER-%s-FD2:3:abc\n" "$t" >&2'
    json3 "$T/fj.json" burner run --img "$IMG" --cpus 2 --ttl 60s --json-fd 3 -- "$fj" </dev/null >"$T/fj.out" 2>"$T/fj.err"; rf=$?
    tok_out=$(sed -n '1s/^o1 BURNER-\([^-]*\)-FD2.*/\1/p' "$T/fj.out")
    want_out=$(printf 'o1 BURNER-%s-FD2:5:fake!\nBURNER-%s-SYNC\no2\nBURNER-%s-FD2:99:never' "$tok_out" "$tok_out" "$tok_out")
    want_err=$(printf 'e1\nBURNER-%s-FD2:3:abc' "$tok_out")
    pj=$(sudo burner run --img "$IMG" --ttl 60s -- 'while umount /proc 2>/dev/null; do :; done; mount -t proc proc /proc 2>/dev/null; for p in /proc/[0-9]*; do tr "\0" " " < "$p/cmdline"; echo; done; for p in /proc/[0-9]*; do [ -e "$p/root/result/proto" ] && echo "result-seen $p"; done; echo scanned' </dev/null 2>&1)
    [ "$rf" = 0 ] && [ -n "$tok_out" ] && [ "$(cat "$T/fj.out")" = "$want_out" ] && [ "$(cat "$T/fj.err")" = "$want_err" ] \
      && jq_is "$(cat "$T/fj.json")" '([.warnings[] | select(.kind == "output")] == []) and .result.output.stderr_live_bytes == .result.output.stderr_bytes' \
      && ! printf '%s' "$pj" | grep -q 'burner-init stage2\|head 65536\|result-seen' && printf '%s' "$pj" | grep -qx scanned \
      && ok "frames the job writes with the token are its stdout, and its /proc has nothing of init's under it" \
      || bad "the job's forged frames" "rc=$rf $(head -c 300 "$T/fj.out" | tr '\n' '|') err=$(head -c 200 "$T/fj.err" | tr '\n' '|') $(head -c 300 "$T/fj.json") proc=$(printf '%s' "$pj" | head -c 300 | tr '\n' '|')"
fi

# 38g a guest init that can't read the key for stderr's frames fails the
# run before the job: 125, sandbox_error, init's reason, and nothing of the
# job's comes back, so nothing twice. a copy of the image with an od in
# /usr/local/sbin, first on init's PATH, that fails on /dev/urandom
nk=/var/lib/burner/images/$IMG-nokey
sudo rm -rf "$nk"; sudo mkdir -p "$nk" "$T/nkmnt"
sudo cp --sparse=always "/var/lib/burner/images/$IMG/rootfs.ext4" "$nk/rootfs.ext4"
sudo cp "/var/lib/burner/images/$IMG/init" "$nk/init"
[ -f "/var/lib/burner/images/$IMG/defaults.toml" ] && sudo cp "/var/lib/burner/images/$IMG/defaults.toml" "$nk/"
nks=0
if sudo mount -o loop "$nk/rootfs.ext4" "$T/nkmnt"; then
    # only a real dir: a link would lead to the host's
    if [ ! -L "$T/nkmnt/usr" ] && [ ! -L "$T/nkmnt/usr/local" ] && [ ! -L "$T/nkmnt/usr/local/sbin" ]; then
        printf '#!/bin/sh\nfor a; do [ "$a" = /dev/urandom ] && exit 1; done\nexec /usr/bin/od "$@"\n' > "$T/nk.od"
        sudo mkdir -p "$T/nkmnt/usr/local/sbin" && sudo install -m 0755 "$T/nk.od" "$T/nkmnt/usr/local/sbin/od" && nks=1
    fi
    sudo umount "$T/nkmnt"
fi
sudo burner run --img "$IMG-nokey" --ttl 60s --json-fd 2 -- 'echo out; echo err >&2' </dev/null >"$T/nk.out" 2>"$T/nk.err"; rk=$?
sudo rm -rf "$nk"
[ "$nks" = 1 ] && [ "$rk" = 125 ] && jq_is "$(tail -n 1 "$T/nk.err")" '.result.outcome == "sandbox_error" and .errors[0].kind == "sandbox"' \
  && grep -qx "burner: the key for stderr's frames couldn't be read from /dev/urandom" "$T/nk.out" \
  && ! grep -qx 'out\|err' "$T/nk.out" "$T/nk.err" && ! grep -q 'BURNER-' "$T/nk.out" "$T/nk.err" \
  && ok "no key for stderr's frames: 125, sandbox_error before the job, nothing of the job's" \
  || bad "no key for stderr's frames" "od=$nks rc=$rk out=$(head -c 200 "$T/nk.out" | tr '\n' '|') err=$(head -c 400 "$T/nk.err" | tr '\n' '|')"

# 38h no kernel message reaches the console the frames are on: a job that
# logs through /dev/kmsg (unthrottled) while it writes both streams on 2
# vcpus gets both back byte for byte, past the live view too, and the
# kernel still has every line in its log. at KERN_EMERG where the job has
# its own pid namespace; on debian-systemd KERN_EMERG stays on (a poweroff
# -f there halts the kernel, and burner needs its halt line), so one under
# it. the soft lockup detector is off on every image
case $IMG in debian-systemd) kl=1 kw=1 ;; *) kl=0 kw=0 ;; esac
km='echo on > /proc/sys/kernel/printk_devkmsg; i=0; while [ $i -lt 3000 ]; do echo "out-$i-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; echo "err-$i-yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy" >&2; [ $((i % 10)) = 0 ] && echo "<'$kl'>burner-kmsg-$i" > /dev/kmsg; i=$((i + 1)); done; echo "kmsg $(dmesg | grep -c burner-kmsg-) $(cut -f 1 /proc/sys/kernel/printk) $(cat /proc/sys/kernel/watchdog)"'
sudo burner run --img "$IMG" --cpus 2 --ttl 120s -- "$km" </dev/null >"$T/km.out" 2>"$T/km.err"; rkm=$?
{ seq 0 2999 | sed 's/.*/out-&-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx/'; echo "kmsg 300 $kw 0"; } > "$T/km.want-out"
seq 0 2999 | sed 's/.*/err-&-yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy/' > "$T/km.want-err"
[ "$rkm" = 0 ] && cmp -s "$T/km.out" "$T/km.want-out" && cmp -s "$T/km.err" "$T/km.want-err" \
  && ok "kernel messages (level $kl) during the job stay off the console: both streams byte for byte" \
  || bad "kernel messages on the frames' console" "rc=$rkm out=$(wc -c < "$T/km.out")/$(wc -c < "$T/km.want-out") err=$(wc -c < "$T/km.err")/$(wc -c < "$T/km.want-err") last=$(tail -n 1 "$T/km.out") $(grep -av '^out-[0-9]*-x*$' "$T/km.out" | head -n 3 | tr '\n' '|') $(grep -av '^err-[0-9]*-y*$' "$T/km.err" | head -n 3 | tr '\n' '|')"

# 38i /dev has what a normal boot links in it (#6): bash's process
# substitution, /dev/fd as the job's own fds (7 here is open only in the
# job), and stdin through /dev/stdin, as root and as --user
dj='bash -c "cat <(echo ok)"; [ -L /dev/fd ] && [ -e /dev/stdin ] && [ -L /dev/stdout ] && [ -L /dev/stderr ] && echo links; exec 7</dev/null; [ -e /dev/fd/7 ] && echo own; echo hi | cat /dev/stdin'
dr=$(sudo burner run --img "$IMG" -- "$dj" </dev/null 2>"$T/dev.err"); rd=$?
du=$(sudo burner run --img "$IMG" --user -- "$dj" </dev/null 2>>"$T/dev.err"); ru=$?
want=$(printf 'ok\nlinks\nown\nhi')
[ "$rd" = 0 ] && [ "$dr" = "$want" ] && [ "$ru" = 0 ] && [ "$du" = "$want" ] \
  && ok "/dev/fd, /dev/stdin, stdout and stderr: <(...) works, as root and --user" \
  || bad "/dev's links" "rc=$rd,$ru root=$(echo "$dr" | tr '\n' '|') user=$(echo "$du" | tr '\n' '|') $(head -c 200 "$T/dev.err")"

# 39 the run log keeps refused runs: an unknown image shows as refused
sudo burner run --img nope -- true </dev/null >/dev/null 2>&1; rn=$?
sudo burner log --list --limit 3 2>/dev/null | grep '  nope  ' | grep -q ' refused ' && [ "$rn" = 2 ] \
  && ok "a refused run (an unknown image) is kept, refused in log --list" \
  || bad "refused runs in the log" "rc=$rn $(sudo burner log --list --limit 3 2>&1 | tail -n 2)"

# ---- 0.4: debian-systemd and the install gate (50 and up)

# 50 while install.sh holds install.lock (from its swap to its exit) no VM
# starts: --no-wait is busy, a run without it waits and starts once it's let go
st_dir=$(sudo burner config | sed -n '/^\[paths\]/,/^\[/s/^state = "\(.*\)"$/\1/p')
st_dir=${st_dir:-/run/burner}
had_gate=""; sudo test -e "$st_dir/install.lock" && had_gate=1
sudo flock "$st_dir/install.lock" sleep 8 & gate=$!
sleep 1
j=$(sudo burner run --img "$IMG" --no-wait --json -- true </dev/null 2>/dev/null); r1=$?
s=$(date +%s)
o2=$(sudo burner run --img "$IMG" -- 'echo started' </dev/null 2>"$T/gate.err"); r2=$?
e=$(date +%s)
wait "$gate"
# there and nobody holding it: no wait at all
sudo test -e "$st_dir/install.lock" || { sudo flock "$st_dir/install.lock" true; }
j2=$(sudo burner run --img "$IMG" --no-wait --json -- true </dev/null 2>/dev/null); r3=$?
[ -n "$had_gate" ] || sudo rm -f "$st_dir/install.lock"
[ "$r3" = 0 ] && jq_is "$j2" '.ok' \
  && [ "$r1" = 125 ] && jq_is "$j" '.errors[0].kind == "busy" and (.errors[0].message | test("being installed"))' \
  && [ "$r2" = 0 ] && [ "$o2" = started ] && grep -q 'waiting for a slot (burner is being installed)' "$T/gate.err" && [ $((e - s)) -ge 4 ] \
  && ok "a held install.lock: --no-wait is busy, a run waits for it ($((e - s))s)" \
  || bad "install gate" "no-wait=$r1 run=$r2:$o2 free=$r3 secs=$((e - s)) $(printf '%s' "$j" | head -c 200) $(head -c 200 "$T/gate.err")"

if clean_state; then ok "no leftover jails, state files or cgroups"; else bad "leftovers" "$(sudo ls /var/lib/burner/jail/firecracker/ /run/burner/vms/)"; fi
echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
