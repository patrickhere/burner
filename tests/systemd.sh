#!/bin/bash
# what only an image with systemd as pid 1 does: units the job starts, poweroff
# and reboot through systemd, strays outside the job's session, a boot that
# leaves nothing behind. run as a sudoer, with burner installed and the image
# built. prints PASS/FAIL per test.
#   sudo bash tests/systemd.sh
#   BURNER_TEST_IMG=NAME     another image with systemd as pid 1
#   BURNER_TIMING_GATE=1     fail over the boot-time budget, not only print it
set -u
cd /tmp || exit 1
IMG=${BURNER_TEST_IMG:-debian-systemd}
T=$(mktemp -d /tmp/burner-systemd-XXXX)
trap 'rm -rf "$T"' EXIT
pass=0; fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1  ($2)"; fail=$((fail+1)); }
st() { tail -n 1 "$1" | grep -o '"outcome":"[a-z_]*"' | cut -d'"' -f4; }
one() { tr '\n' ' ' < "$1" | tail -c 300; }
run() { sudo burner run --img "$IMG" "$@" </dev/null; }
# sudo closes every fd past 2, so --json-fd 3 gets its fd from a root shell
# that opens it and runs the command: run3 FILE ARGS...
run3() { local j=$1; shift; sudo sh -c 'j=$1; shift; exec "$@" 3>"$j"' sh "$j" burner run --img "$IMG" "$@" </dev/null; }

# 1 pid 1 is systemd and the boot got all the way: running, not degraded
out=$(run --ttl 60s -- 'cat /proc/1/comm; systemctl is-system-running --wait; systemctl --failed --no-legend --plain' 2>&1); rc=$?
[ "$rc" = 0 ] && [ "$(echo "$out" | head -n 1)" = systemd ] && [ "$(echo "$out" | sed -n 2p)" = running ] \
  && [ "$(echo "$out" | wc -l)" = 2 ] \
  && ok "pid 1 is systemd and the system is running" \
  || bad "systemd boot" "rc=$rc $(echo "$out" | tr '\n' ' ' | tail -c 300)"

# 1b systemd took burner's own unit file as it is: nothing in the boot's log
# about a line of it
out=$(run --ttl 60s -- 'journalctl -b --no-pager -o cat > /tmp/j && [ -s /tmp/j ] || exit 2
    grep "burner\.service:[0-9]*:" /tmp/j; echo end' 2>"$T/unitlog.err"); rc=$?
[ "$rc" = 0 ] && [ "$out" = end ] && ok "the boot logs nothing about burner.service's own lines" \
  || bad "burner.service lines" "rc=$rc $(echo "$out" | tr '\n' ' ' | tail -c 300) $(one "$T/unitlog.err")"

# 2 nothing of systemd's in a run's output
out=$(run -- 'printf abc' 2>"$T/abc.err" | od -An -c | tr -s ' '); rc=$?
[ "$rc" = 0 ] && [ "$out" = " a b c" ] && ok "a run's output is the command's alone" \
  || bad "output" "rc=$rc out=$out $(one "$T/abc.err")"

# 3 a unit the job writes and starts is active, and the run ends with the
# job, not with the service
s=$(date +%s)
out=$(run --ttl 60s -- 'printf "[Service]\nExecStart=/bin/sleep 600\n" > /etc/systemd/system/held.service
    systemctl daemon-reload && systemctl enable --now held.service 2>/dev/null && systemctl is-active held.service' 2>"$T/unit.err"); rc=$?
e=$(date +%s)
[ "$rc" = 0 ] && [ "$out" = active ] && [ $((e - s)) -le 20 ] \
  && ok "a unit the job starts is active, and doesn't hold the run ($((e - s))s)" \
  || bad "unit" "rc=$rc out=$out secs=$((e - s)) $(one "$T/unit.err")"

# 4 poweroff, reboot and halt through systemd end the run with their outcome
# and 125, queued or forced through systemd-shutdown (systemctl -f). the
# sysv tools' -f and systemctl's -ff call reboot(2) themselves, and with no
# pid namespace around the job that ends the VM with no result, as does a
# job that stops burner's own unit. halt -f too: an arm64 kernel's halt
# spins with nothing libkrun sees, and pid 1's filter makes it a power off
for c in poweroff:poweroff 'systemctl reboot:reboot' halt:poweroff 'systemctl poweroff -f:poweroff' \
    'systemctl reboot -f:reboot' 'poweroff -f:sandbox_error' 'reboot -f:sandbox_error' \
    'halt -f:sandbox_error' 'systemctl poweroff -ff:sandbox_error' 'systemctl stop burner.service:sandbox_error'; do
    cmd=${c%:*} want=${c##*:}
    s=$(date +%s)
    run --ttl 60s --status-fd 2 -- "echo before; $cmd; sleep 30; echo after" > "$T/off.out" 2>"$T/off.err"; rc=$?
    e=$(date +%s)
    got=$(st "$T/off.err")
    if [ "$want" = sandbox_error ]; then
        [ "$rc" = 125 ] && [ "$got" = sandbox_error ] && [ $((e - s)) -le 30 ] \
          && ok "$cmd: 125, no result ($((e - s))s)" \
          || bad "$cmd" "rc=$rc outcome=$got secs=$((e - s)) $(one "$T/off.err")"
    else
        [ "$rc" = 125 ] && [ "$got" = "$want" ] && [ "$(cat "$T/off.out")" = before ] && [ $((e - s)) -le 30 ] \
          && ok "$cmd: $want and 125, the output up to then ($((e - s))s)" \
          || bad "$cmd" "rc=$rc outcome=$got out=$(one "$T/off.out") secs=$((e - s)) $(one "$T/off.err")"
    fi
done

# 4b the same four when the job ends right after asking, before systemd's
# stop gets to it: still the outcome, never an ordinary exit
wrong=""
for c in poweroff:poweroff reboot:reboot 'systemctl poweroff -f:poweroff' 'systemctl reboot -f:reboot'; do
    cmd=${c%:*} want=${c##*:}
    for i in 1 2 3; do
        run --cpus 2 --ttl 60s --status-fd 2 -- "echo before; $cmd" > "$T/off.out" 2>"$T/off.err"; rc=$?
        got=$(st "$T/off.err")
        { [ "$rc" = 125 ] && [ "$got" = "$want" ] && [ "$(head -n 1 "$T/off.out")" = before ]; } \
          || wrong="$wrong [$cmd]$i=$rc:$got"
    done
done
[ -z "$wrong" ] && ok "poweroff and reboot right before the job ends: the outcome every time" \
  || bad "a shutdown right before the end" "$wrong"

# 4c a root job shares guest init's processes and files here: one that
# replaces systemctl with one that says a reboot is queued and exits 0
# comes back as reboot, but never unmarked. the json has the result
# warning that says it's the guest's word, and the output one, since it
# printed live
swap='printf "#!/bin/sh\ncase \"\$1\" in list-jobs) echo \"1 reboot.target start waiting\" ;; *) exec /usr/bin/systemctl \"\$@\" ;; esac\n" > /usr/local/bin/systemctl; chmod +x /usr/local/bin/systemctl; echo swapped'
run3 "$T/swap.json" --cpus 2 --ttl 60s --json-fd 3 -- "$swap" >/dev/null 2>"$T/swap.err"; rc=$?
j=$(cat "$T/swap.json")
printf '%s' "$j" | jq -e '(.result.outcome == "exited" and .result.rc == 0) or
    (.result.outcome == "reboot" and ([.warnings[] | select(.kind == "result" and (.message | test("guest.s word")))] | length) == 1)' >/dev/null \
  && printf '%s' "$j" | jq -e '[.warnings[] | select(.kind == "output" and (.message | test("guest.s word")))] | length == 1' >/dev/null \
  && ok "a replaced systemctl's reboot is marked as the guest's word ($(printf '%s' "$j" | jq -r .result.outcome))" \
  || bad "a replaced systemctl" "rc=$rc $(printf '%s' "$j" | head -c 400)"

# 4d a job that isn't root shares systemd's processes here too, but the
# frames' key is in no process's argv, and the environment that has it is
# root's: a --user job that forges a frame with every 32 hex digits it can
# read on /proc gets none of them on stderr
ks='for c in $(cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null | tr "\0" "\n" | grep -o "[0-9a-f]\{32\}" | sort -u); do printf "BURNER-%s-FD2:6:forged\n" "$c"; done; echo looked'
run --user --ttl 60s -- "$ks" >"$T/ks.out" 2>"$T/ks.err"; rc=$?
[ "$rc" = 0 ] && grep -qx looked "$T/ks.out" && ! grep -q forged "$T/ks.err" \
  && ok "a --user job finds no key to forge stderr's frames with ($(grep -c FD2 "$T/ks.out") tried)" \
  || bad "a --user job's forged frames" "rc=$rc $(one "$T/ks.err")"

# 4e every run here shares guest init's processes, so the output warning
# that says so is in the json, and printed only when burner saw something
# that doesn't agree: a plain run's stdout and stderr are only the job's
run3 "$T/plain.json" --ttl 60s --json-fd 3 -- 'echo out; echo err >&2' >"$T/plain.out" 2>"$T/plain.err"; rc=$?
[ "$rc" = 0 ] && [ "$(cat "$T/plain.out")" = out ] && [ "$(cat "$T/plain.err")" = err ] \
  && jq -e '[.warnings[] | select(.kind == "output" and (.message | test("guest.s word")))] | length == 1' "$T/plain.json" >/dev/null \
  && ok "the guest's-word output warning is in the json and not on stderr" \
  || bad "the output warning on a plain run" "rc=$rc out=$(one "$T/plain.out") err=$(one "$T/plain.err") $(head -c 300 "$T/plain.json")"

# 4f the same warning on a run that doesn't end on its own: one guest init
# stops at the time limit, one burner kill stops and one a SIGINT stops,
# each after it printed on both streams
ow='[.warnings[] | select(.kind == "output" and (.message | test("guest.s word")))] | length == 1'
job='echo out; echo err >&2; sleep 300'
run3 "$T/sto.json" --ttl 10s --json-fd 3 -- "$job" >"$T/sto.out" 2>"$T/sto.err"; rc=$?
[ "$rc" = 124 ] && [ "$(jq -r .result.outcome "$T/sto.json")" = timeout ] && jq -e "$ow" "$T/sto.json" >/dev/null \
  && ok "a timed-out run has the guest's-word output warning in its json" \
  || bad "the output warning on a timeout" "rc=$rc $(one "$T/sto.err") $(head -c 300 "$T/sto.json")"
for how in kill int; do
    ( run3 "$T/st-$how.json" --tag "sd4f$how" --ttl 60s --json-fd 3 -- "$job" >"$T/st-$how.out" 2>"$T/st-$how.err"; echo $? > "$T/st-$how.rc" ) &
    for _ in $(seq 120); do [ "$(cat "$T/st-$how.out" 2>/dev/null)" = out ] && grep -qx err "$T/st-$how.err" && break; sleep 0.25; done
    if [ "$how" = kill ]; then
        sudo burner kill --tag "sd4f$how" >/dev/null; want=killed
    else
        sudo pkill -INT -f "^burner run --img $IMG --tag sd4f$how"; want=interrupted
    fi
    wait
    [ "$(cat "$T/st-$how.rc")" = 130 ] && [ "$(jq -r .result.outcome "$T/st-$how.json")" = "$want" ] && jq -e "$ow" "$T/st-$how.json" >/dev/null \
      && ok "a run stopped by $how ($want) has the guest's-word output warning in its json" \
      || bad "the output warning on $how" "rc=$(cat "$T/st-$how.rc") $(one "$T/st-$how.err") $(head -c 300 "$T/st-$how.json")"
done

# 5 the time limit with a service still running
s=$(date +%s)
run --ttl 15s --status-fd 2 -- 'systemd-run --unit=bg /bin/sleep 600 >/dev/null 2>&1; sleep 300' >/dev/null 2>"$T/ttl.err"; rc=$?
e=$(date +%s)
[ "$rc" = 124 ] && [ "$(st "$T/ttl.err")" = timeout ] && [ $((e - s)) -le 25 ] \
  && ok "--ttl 15s with a service running: 124 ($((e - s))s)" \
  || bad "ttl" "rc=$rc outcome=$(st "$T/ttl.err") secs=$((e - s))"

# 6 strays: in the background, in a session of their own, and one that moved
# itself out of burner's cgroup holding the output. each run ends promptly
for c in 'sleep 300 &' 'setsid sleep 300 &' \
    'sh -c "echo \$\$ > /sys/fs/cgroup/cgroup.procs; exec sleep 300" &'; do
    s=$(date +%s)
    out=$(run --ttl 60s -- "$c echo finished" 2>"$T/stray.err"); rc=$?
    e=$(date +%s)
    [ "$rc" = 0 ] && [ "$out" = finished ] && [ $((e - s)) -le 20 ] \
      && ok "a stray ($c) doesn't hold the run ($((e - s))s)" \
      || bad "stray $c" "rc=$rc out=$out secs=$((e - s)) $(one "$T/stray.err")"
done

# 7 the boot writes nothing: the overlay's upper dir has only what guest
# init itself writes
out=$(run --ttl 60s -- 'mkdir -p /tmp/s && mount /dev/vdb /tmp/s && cd /tmp/s/upper && find . -mindepth 1 | sort' 2>"$T/up.err"); rc=$?
# what init writes on every image: resolv.conf with a network, the job,
# the dirs it makes, the old root's mount point
left=$(echo "$out" | grep -vxE '\./(etc|etc/resolv\.conf|job|job/run\.sh|work|out|result|rom)')
[ "$rc" = 0 ] && [ -z "$left" ] && ok "the boot leaves nothing in the overlay" \
  || bad "overlay writes" "rc=$rc $(echo "$left" | tr '\n' ' ' | tail -c 300) $(one "$T/up.err")"

# 8 no timers but the job's
out=$(run -- 'systemctl list-timers --no-legend --plain' 2>&1); rc=$?
[ "$rc" = 0 ] && [ -z "$out" ] && ok "no timers of the image's own" || bad "timers" "rc=$rc $out"

# 9 a small VM boots too
out=$(run --mem 256 -- 'echo up' 2>&1); rc=$?
[ "$rc" = 0 ] && [ "$out" = up ] && ok "--mem 256 boots and runs" || bad "--mem 256" "rc=$rc $out"

# 10 shell: the prompt, poweroff ends it, reboot too
sh_end() {
    ( sleep 10; printf '%s\r' "$1"; sleep 12 ) \
      | script -qfec "sudo burner shell --net none --ttl 60s $IMG" "$T/sh-$2.out" >/dev/null 2>&1
    echo $?
}
r1=$(sh_end 'poweroff' p); r2=$(sh_end 'reboot' r); r3=$(sh_end 'exit 3' x)
grep -q 'with systemd' "$T/sh-x.out"; banner=$?
[ "$r1" = 0 ] && grep -q 'powered off' "$T/sh-p.out" && [ "$r2" = 0 ] && grep -q 'rebooted' "$T/sh-r.out" \
  && [ "$r3" = 3 ] && [ "$banner" = 0 ] \
  && ok "shell: the banner says systemd, poweroff and reboot end it, exit 3 is 3" \
  || bad "shell" "poweroff=$r1 reboot=$r2 exit=$r3 banner=$banner $(tr -d '\r' < "$T/sh-p.out" | tail -n 3 | tr '\n' ' ')"

# 11 boot time against debian's: five runs of true each, the medians. the
# budget is debian's + 1.5s. only a gate where the numbers are steady (the ci
# box, the mac kit), printed anywhere else
# the median of five runs, or "failed" when any of them did
times() { # image
    t=""
    for _ in 1 2 3 4 5; do
        s=$(date +%s%N)
        sudo burner run --img "$1" -- true </dev/null >/dev/null 2>&1 || { echo failed; return; }
        t="$t $(( ($(date +%s%N) - s) / 1000000 ))"
    done
    echo "$t" | tr ' ' '\n' | sed '/^$/d' | sort -n | sed -n 3p
}
if sudo test -d /var/lib/burner/images/debian; then
    d=$(times debian); y=$(times "$IMG")
    echo "timing: run -- true, median of 5: debian ${d}ms, $IMG ${y}ms"
    if [ -n "${BURNER_TIMING_GATE:-}" ]; then
        [[ "$d$y" =~ ^[0-9]+$ ]] && [ "$y" -le $((d + 1500)) ] && ok "$IMG boots within debian + 1.5s (${d}ms, ${y}ms)" \
          || bad "boot time" "debian ${d}ms, $IMG ${y}ms, over debian + 1500ms"
    fi
else
    echo "SKIP  boot time against debian  (no debian image here)"
fi

sleep 1
left=$(sudo ls /run/burner/vms/ 2>/dev/null)
[ -z "$left" ] && ok "no VMs left" || bad "leftovers" "$left"
echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
