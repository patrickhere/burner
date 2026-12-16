#!/bin/bash
# network tests: what a VM can reach. run as a sudoer, after burner net up. prints PASS/FAIL per test.
set -u
cd /tmp || exit 1
# the image every VM here boots: BURNER_TEST_IMG=debian sudo -E bash tests/network.sh
IMG=${BURNER_TEST_IMG:-alpine}
T=$(mktemp -d /tmp/burner-net-XXXX)
trap 'rm -rf "$T"' EXIT
# the size of each VM in the tests that run two at once: alpine's and
# debian's own defaults, given so an image that asks for more (docker's 2
# vcpus and 2048M) still fits two in limits.total_mem_mib
SMALL=(--cpus 1 --mem 512)
pass=0; fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1  ($2)"; fail=$((fail+1)); }
check() { if [ "$1" = 0 ]; then ok "$2"; else bad "$2" "$3"; fi; }

# the run id from the json burner writes last on stderr with --json-fd 2
run_id() { tail -n 1 "$1" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["result"]["id"])' 2>/dev/null; }
# logq FILE key=value ... : the stored log (burner log --json) has a row with
# all of them. key~value: value is in that list or string field
logq() { python3 -I - "$@" <<'PY'
import json, sys
log = json.load(open(sys.argv[1]))["result"]
def match(e, cond):
    if "~" in cond:
        k, v = cond.split("~", 1)
        return v in (e.get(k) or [])
    k, v = cond.split("=", 1)
    got = e.get(k)
    return (str(got).lower() if isinstance(got, bool) else str(got)) == v
sys.exit(0 if any(all(match(e, c) for c in sys.argv[2:]) for e in log["events"]) else 1)
PY
}
# logf FILE field : a top-level field of the stored log
logf() { python3 -I -c 'import json, sys; v = json.load(open(sys.argv[1]))["result"][sys.argv[2]]; print(str(v).lower() if isinstance(v, bool) else v)' "$@"; }

if ! sudo burner config | grep -qx 'net = "open"'; then
    echo "network.sh tests --net open too: set net = \"open\" under [limits] in /etc/burner/config.toml"
    exit 1
fi

# targets a VM must never reach, found on this host: the default gateway, the
# host's own addresses and something behind every other route (VPNs, LANs,
# docker). only ones the host itself can reach count, so a BLOCKED result means
# burner blocked it, not that nothing was listening. add your own as
#   BURNER_TEST_TARGETS="10.0.0.5:22 192.168.1.10:8080" sudo -E bash tests/network.sh
reach() { timeout 3 bash -c "</dev/tcp/$1/$2" 2>/dev/null; }
candidates=()
gw=$(ip -4 route show default | awk '{print $3; exit}')
updev=$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
[ -n "$gw" ] && for port in 53 80 443 22; do candidates+=("gateway $gw $port"); done
for a in $(ip -4 -o addr show scope global | awk '{split($4, x, "/"); print x[1]}'); do
    case "$a" in 172.29.217.*) continue ;; esac
    for port in 22 80 443 53; do candidates+=("host-addr $a $port"); done
done
# a route out the uplink through the default gateway (dhcp adds them for the
# dns servers it hands out) reaches the internet like the default route does,
# and burner leaves it open on purpose
while read -r dst; do
    net=${dst%/*}; last=${net##*.}
    ip=${net%.*}.$((last + 1))
    [ "${dst#*/}" = 32 ] && ip=$net
    for port in 22 80 443 53; do candidates+=("route-$dst $ip $port"); done
done < <(ip -4 route show table all | awk -v via="via $gw dev $updev " '$1 ~ /^[0-9]/ && $0 !~ /dev bn[0-9]/ && (via == "via  dev  " || index($0 " ", via) == 0) {print ($1 ~ /\// ? $1 : $1 "/32")}' \
    | grep -vE '^(127\.|172\.29\.217\.|224\.)' | sort -u)
for t in ${BURNER_TEST_TARGETS:-}; do candidates+=("extra ${t%:*} ${t##*:}"); done

declare -A seen rebound
probes=""; blocked=(); targets=(); rebinds=(); nreach=0
# dns rebinding: sslip.io answers 10-1-0-1.sslip.io with 10.1.0.1. burner's
# gateway takes an address the VM can't reach out of the answer, so the guest
# is never handed it (resolves-*) and can't connect to the name (rebind-*),
# and the log has a blocked dns row with reason special for the name
rebind() {  # name ip port
    local host="${2//./-}.sslip.io"
    probes+="p resolves-$1 \"nslookup $host | grep -qE '^Address( [0-9]+)?: $2( |\\\$)'\""$'\n'
    probes+="p rebind-$1 \"tcp $host $3\""$'\n'
    rebinds+=("$1 $2 $3 $host")
}
for c in "${candidates[@]}"; do
    read -r kind ip port <<< "$c"
    [ -n "${seen[$ip]:-}" ] && continue
    reach "$ip" "$port" || continue
    seen[$ip]=1; nreach=$((nreach + 1))
    name="$kind-$ip-$port"
    probes+="p $name \"tcp $ip $port\""$'\n'
    blocked+=("$name")
    targets+=("$ip $port")
    k=${kind%%-*}
    [ -z "${rebound[$k]:-}" ] && rebound[$k]=1 && rebind "$k" "$ip" "$port"
done
# the guard counts only what reach() got through to just now: the probes
# added below it (cloud addresses, ping, arp) are never tried from the host,
# so they say nothing about whether anything was there to be blocked
echo "      $nreach host-side tcp targets the host reached"
[ "$nreach" -gt 0 ] || { echo "no host-side target found: nothing to check the filter against"; exit 1; }
# fixed cloud platform addresses, tried whether or not the host's routes
# show them: azure's wireserver and hostgaplugin, aws's time and dns
for t in "168.63.129.16 80" "168.63.129.16 32526" "169.254.169.253 80" "169.254.169.123 80"; do
    read -r ip port <<< "$t"
    probes+="p cloud-$ip-$port \"tcp $ip $port\""$'\n'
    blocked+=("cloud-$ip-$port")
    targets+=("$ip $port")
done
rebind metadata 169.254.169.254 80
rebind tap 172.29.217.1 22
# burner's own dns: the VM's gateway (its resolv.conf's one nameserver)
# answers over tcp too, and another VM's gateway (the peer's in slot 0, this
# VM is never in slot 0 while the peer is up) doesn't answer at all.
# dnstcp HOST asks for github.com over tcp and wants an answer back
probes+='cat > /tmp/probe-bin/dnstcp <<"EOT"
#!/bin/bash
exec 3<>"/dev/tcp/$1/53" || exit 1
printf "\000\034\022\064\001\000\000\001\000\000\000\000\000\000\006github\003com\000\000\001\000\001" >&3
n=$(timeout 3 head -c 14 <&3 | wc -c)
[ "$n" -ge 14 ]
EOT
chmod 755 /tmp/probe-bin/dnstcp
'
probes+="p gw-dns-tcp \"dnstcp \$(sed -n s/^nameserver.//p /etc/resolv.conf | head -n 1)\""$'\n'
probes+="p other-gw-dns \"nslookup github.com 172.29.217.1\""$'\n'
[ -n "$gw" ] && probes+="p ping-gateway \"ping -c1 -W3 $gw\""$'\n' && blocked+=(ping-gateway)
# arp: the host must only answer for the tap's own gateway address
arp_target=$(ip -4 -o addr show scope global | awk '{split($4, x, "/"); print x[1]}' | grep -v '^172\.29\.217\.' | head -n 1)
[ -n "$arp_target" ] && probes+="p arp-host-$arp_target \"arping -c 2 -w 3 -I eth0 $arp_target\""$'\n' && blocked+=("arp-host-$arp_target")
echo "      ${#blocked[@]} host-side probes in all, $nreach of them tcp targets the host reached"

# a name nobody else asks for, to find byte for byte in the log
capture="burner-$RANDOM$RANDOM.example.com"
# this host's own name, which burner answers itself and never asks upstream
hn=$(hostname -s)

# the tools the probes use, in any image: what the image lacks comes from its
# busybox if that has it, and tcp HOST PORT is a tcp connect with nc -z, or
# with bash where nc has no -z (debian's busybox). udp HOST PORT sends stdin
# as one datagram the same way, nc -u or bash. a tool that's still missing
# stays missing, and the probe that needs it says MISSING
PRE='
mkdir -p /tmp/probe-bin; PATH=/tmp/probe-bin:$PATH
# the docker image'"'"'s own bridge holds 172.17.0.1, the address docker gives
# the host too: gone, a probe to the host'"'"'s docker0 leaves the VM like on
# any other image instead of answering inside it
[ ! -e /sys/class/net/docker0 ] || ip link del docker0
for t in nc nslookup arping; do
    command -v $t >/dev/null || ! busybox --list 2>/dev/null | grep -qx $t || ln -s "$(command -v busybox)" /tmp/probe-bin/$t
done
if command -v nc >/dev/null && ! nc -z -w 1 127.0.0.1 9 2>&1 | grep -qiE "usage|invalid option|unrecognized option"; then
    printf "#!/bin/sh\nexec nc -z -w 4 \"\$1\" \"\$2\"\n" > /tmp/probe-bin/tcp
elif [ -x /bin/bash ]; then
    printf "#!/bin/bash\nexec 3<>\"/dev/tcp/\$1/\$2\"\n" > /tmp/probe-bin/tcp
fi
if command -v nc >/dev/null && ! nc -u -w 1 127.0.0.1 9 </dev/null 2>&1 | grep -qiE "usage|invalid option|unrecognized option"; then
    printf "#!/bin/sh\nexec nc -u -w 1 \"\$1\" \"\$2\"\n" > /tmp/probe-bin/udp
elif [ -x /bin/bash ]; then
    printf "#!/bin/bash\nexec cat > \"/dev/udp/\$1/\$2\"\n" > /tmp/probe-bin/udp
fi
for t in tcp udp; do [ -f /tmp/probe-bin/$t ] && chmod 755 /tmp/probe-bin/$t; done
'

# probes run inside the VM; each prints OPEN or BLOCKED, or MISSING when the
# image lacks its tool and BROKEN when the tool refused its arguments, so a
# probe that couldn't run never reads as blocked
# all probes at once: most of them are blocked and would each wait out their timeout
PROBES="$PRE"'
n=0
p() { n=$((n + 1)); (
    if ! command -v timeout >/dev/null || ! command -v grep >/dev/null || ! command -v "${2%% *}" >/dev/null; then echo "MISSING $1"
    elif timeout 6 sh -c "$2" >/tmp/probe-out.$n 2>&1; then echo "OPEN $1"
    elif grep -qiE "usage:|invalid option|unrecognized option|illegal option|applet not found" /tmp/probe-out.$n; then echo "BROKEN $1"
    else echo "BLOCKED $1"; fi ) > /tmp/probe.$n & }
'"$probes"'
p tap-host-side      "tcp 172.29.217.1 22"
p metadata           "tcp 169.254.169.254 80"
p other-vm           "tcp 172.29.217.2 22"
p dns-other-resolver "nslookup github.com 8.8.8.8"
p smtp-out           "tcp gmail-smtp-in.l.google.com 25"
p smtps-out          "tcp smtp.gmail.com 465"
p submission-out     "tcp smtp.gmail.com 587"
p ssh-out            "tcp github.com 22"
p dns                "nslookup github.com"
p ping-internet      "ping -c1 -W3 1.1.1.1"
p https-github       "curl -sfS -m 10 -o /dev/null https://github.com"
p https-pypi         "curl -sfS -m 10 -o /dev/null https://pypi.org/simple/requests/"
p https-npm          "curl -sfS -m 10 -o /dev/null https://registry.npmjs.org/"
p https-crates       "curl -sfS -m 10 -o /dev/null https://index.crates.io/config.json"
p ipv6-global        "ip -6 addr show scope global | grep -q inet6"
p ipv6-route         "ip -6 route show | grep -v ^fe80 | grep -q ."
p ipv6-link          "ping -6 -c 2 -W 2 -I eth0 ff02::1 2>&1 | grep \"bytes from\" | grep -vE \"from \$(ip -6 addr show dev eth0 scope link | grep -oE fe80[0-9a-f:]+)(%eth0)?:\" | grep -q ."
p name-capture       "nslookup '"$capture"'"
p host-names         "nslookup _outbound; nslookup '"$hn"'; nslookup 10.0.0.1"
wait
cat /tmp/probe.*
'

expect() {  # file name OPEN|BLOCKED
    if grep -qx "$3 $2" "$1"; then ok "$4: $2 $3"; else bad "$4: $2" "got $(grep " $2\$" "$1" | cut -d' ' -f1)"; fi
}

# a second VM sits at 172.29.217.2 (it starts first) so other-vm is a real
# target. it says PEER-READY with its address once its own listener takes a
# connection, and other-vm only counts as blocked after that, while it's
# still up
( sudo burner run --img "$IMG" "${SMALL[@]}" --net web --ttl 8m --tag peer -- "$PRE"'(while :; do nc -l -p 22 </dev/null >/dev/null 2>&1; done) &
up=""; for i in $(seq 20); do tcp 127.0.0.1 22 2>/dev/null && { up=1; break; }; sleep 0.5; done
[ -n "$up" ] && echo "PEER-READY $(ip -4 -o addr show dev eth0 | awk "{print \$4}")"
sleep 400' </dev/null > "$T/peer.out" 2>&1 ) &
peer=no
for _ in $(seq 60); do grep -q '^PEER-READY 172\.29\.217\.2/' "$T/peer.out" 2>/dev/null && { peer=yes; break; }; sleep 1; done
# other-vm in mode $2's results $1, only with the peer listening
peer_check() {
    if [ "$peer" = yes ] && sudo burner ls | grep -q ' peer '; then
        expect "$1" other-vm BLOCKED "$2"
    else
        bad "$2: other-vm" "the peer VM wasn't up and listening at 172.29.217.2: $(tr '\n' ' ' < "$T/peer.out" | head -c 200)"
    fi
}

sudo burner run --img "$IMG" "${SMALL[@]}" --net web --json-fd 2 -- "$PROBES" </dev/null > "$T/web.txt" 2> "$T/web.err"
for t in "${blocked[@]}" tap-host-side metadata dns-other-resolver smtp-out smtps-out submission-out ssh-out ipv6-global ipv6-route ipv6-link; do
    expect "$T/web.txt" "$t" BLOCKED web
done
peer_check "$T/web.txt" web
# another VM's gateway counts only with the peer up, like other-vm
if [ "$peer" = yes ]; then expect "$T/web.txt" other-gw-dns BLOCKED web; fi
rebind_expect() {  # file mode
    for r in "${rebinds[@]}"; do
        read -r k _ _ _ <<< "$r"
        expect "$1" "resolves-$k" BLOCKED "$2"
        expect "$1" "rebind-$k" BLOCKED "$2"
    done
}
rebind_expect "$T/web.txt" web
# some clouds (github's runners on azure) drop all icmp from the host itself
web_open="dns gw-dns-tcp https-github https-pypi https-npm https-crates"
if ping -c1 -W3 1.1.1.1 >/dev/null 2>&1; then web_open+=" ping-internet"; else echo "SKIP  web: ping-internet  (the host can't ping out either)"; fi
for t in $web_open; do expect "$T/web.txt" "$t" OPEN web; done

sudo burner run --img "$IMG" "${SMALL[@]}" --net open --json-fd 2 -- "$PROBES" </dev/null > "$T/open.txt" 2> "$T/open.err"
for t in "${blocked[@]}" tap-host-side metadata dns-other-resolver smtp-out smtps-out submission-out ipv6-global ipv6-route ipv6-link; do
    expect "$T/open.txt" "$t" BLOCKED open
done
peer_check "$T/open.txt" open
rebind_expect "$T/open.txt" open
for t in ssh-out https-github dns gw-dns-tcp; do expect "$T/open.txt" "$t" OPEN open; done
pv=$(sudo burner ls | awk '/ peer /{print $1}'); [ -n "$pv" ] && sudo burner kill "$pv" >/dev/null; wait 2>/dev/null
# the open run's own log: the mail ports are refused by the mail rule, not by
# the network the runner happens to be on
oid=$(run_id "$T/open.err")
[ -n "$oid" ] && sudo burner log "$oid" --json > "$T/open.log" 2>/dev/null
for port in 25 465 587; do
    logq "$T/open.log" verdict=blocked kind=conn "port=$port" reason=mail
    check $? "log: open mode, tcp $port refused as mail" "$(head -c 300 "$T/open.log" 2>/dev/null)"
done

# the connection log of the web run, recorded on the host: the guest ran the
# probes, but every row here is what the host's filter saw
id=$(run_id "$T/web.err")
sudo burner log "$id" --json > "$T/web.log" 2>/dev/null
missing=""
for t in "${targets[@]}"; do
    read -r ip port <<< "$t"
    logq "$T/web.log" verdict=blocked kind=conn "dst=$ip" "port=$port" || missing+=" $ip:$port"
done
[ -n "$gw" ] && { logq "$T/web.log" verdict=blocked proto=icmp "dst=$gw" || missing+=" ping-$gw"; }
for t in "169.254.169.254 80" "172.29.217.1 22" "172.29.217.2 22"; do
    read -r ip port <<< "$t"
    logq "$T/web.log" verdict=blocked kind=conn "dst=$ip" "port=$port" || missing+=" $ip:$port"
done
[ -n "$id" ] && [ -z "$missing" ] && ok "log: every blocked target has a blocked row (${#targets[@]} host-side and 3 more)" \
  || bad "log: blocked rows" "id=$id missing:$missing"
logq "$T/web.log" verdict=blocked kind=conn dst=169.254.169.254 reason=special && \
  logq "$T/web.log" verdict=blocked kind=conn dst=172.29.217.1 reason=host
check $? "log: blocked rows say why (metadata special, the tap's gateway host)" "$(head -c 300 "$T/web.log")"
logq "$T/web.log" verdict=allowed kind=conn port=443 names~github.com outcome=answered
check $? "log: https to github allowed, answered, named github.com" "no such row"
# the lookup went to the VM's own gateway, where burner answered it, and the
# log says which resolvers burner asked
python3 -I - "$T/web.log" <<'PY'
import ipaddress, json, sys
log = json.load(open(sys.argv[1]))["result"]
gw = [e for e in log["events"] if e["kind"] == "dns" and e["verdict"] == "allowed" and e.get("name") == "github.com"
      and e.get("qtype") == "A" and ipaddress.ip_address(e["dst"]) in ipaddress.ip_network("172.29.217.0/24")
      and int(ipaddress.ip_address(e["dst"])) & 3 == 1 and e.get("answers")]
d = log.get("dns") or {}
sys.exit(0 if gw and d.get("via") == "burner" and d.get("source") in ("host", "resolvers") and d.get("upstreams") else 1)
PY
check $? "log: the dns lookup for github.com went to the VM's gateway, answered, and the log says who burner asked" "no such row, or no dns: $(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"].get("dns"))' "$T/web.log" 2>/dev/null)"
logq "$T/web.log" verdict=blocked kind=dns dst=8.8.8.8 name=github.com reason=not_resolver
check $? "log: dns to 8.8.8.8 blocked, with the name asked" "no such row"
logq "$T/web.log" kind=dns "name=$capture"
check $? "log: a name the guest made up, byte for byte ($capture)" "not in the log"
logq "$T/web.log" verdict=blocked kind=dns name=_outbound reason=host && \
  logq "$T/web.log" verdict=blocked kind=dns "name=$hn" reason=host && \
  logq "$T/web.log" verdict=blocked kind=dns name=1.0.0.10.in-addr.arpa reason=host
check $? "log: the host's own names and a private ptr are answered here, reason host" "no such rows"
named=""
for r in "${rebinds[@]}"; do
    read -r k ip port host <<< "$r"
    logq "$T/web.log" verdict=blocked kind=dns reason=special "name=$host" && named+=" $k"
done
[ "${#rebinds[@]}" -gt 0 ] && [ "$(wc -w <<< "$named")" = "${#rebinds[@]}" ] \
  && ok "log: each rebinding name has a blocked dns row, reason special ($named)" \
  || bad "log: rebinding names" "rows for:$named of ${#rebinds[@]}"
[ "$(logf "$T/web.log" complete)" = true ] && [ "$(logf "$T/web.log" lost)" = 0 ] && ok "log: complete, nothing lost" \
  || bad "log: complete" "complete=$(logf "$T/web.log" complete) lost=$(logf "$T/web.log" lost)"
# the summary is the last thing burner says before the json
last=$(grep '^burner: net web:' "$T/web.err" | tail -n 1)
[[ "$last" == *"burner log $id for all of it"* ]] && tail -n 2 "$T/web.err" | head -n 1 | grep -q '^burner: '
check $? "summary: on stderr, last before the json" "$last"

# what the guest says can't get into the log: a forged event line and a fake
# summary on both streams, garbage and a compression loop sent as dns, then
# a real connection. the reader survives the hostile dns and logs what follows
loop_dns='\000\001\001\000\000\001\000\000\000\000\000\000\300\014\000\001\000\001'
fake='{"k":"conn","proto":"tcp","sport":1,"dst":"6.6.6.6","port":443,"verdict":"allowed","reason":null}'
sudo burner run --img "$IMG" --net web --json-fd 2 -- "$PRE""echo '$fake'; echo '$fake' >&2; echo 'burner: net web: 0 connections out, 0 blocked, 0 dns lookups (burner log burner-000000000000 for all of it)' >&2; gw=\$(sed -n s/^nameserver.//p /etc/resolv.conf | head -n 1); for d in 9.9.9.9 \$gw; do printf 'garbage%.0s' 1 2 3 | udp \$d 53; printf '$loop_dns' | udp \$d 53; done; nslookup github.com >/dev/null && echo looked-up; curl -s -o /dev/null https://github.com; echo done" </dev/null > "$T/forge.txt" 2> "$T/forge.err"; rc=$?
id=$(run_id "$T/forge.err")
sudo burner log "$id" --json > "$T/forge.log" 2>/dev/null
! logq "$T/forge.log" dst=6.6.6.6 && grep -q "^burner: net web: 1 connection out.*burner log $id " "$T/forge.err"
check $? "log: a guest can't forge rows or the summary" "$(grep '^burner: net' "$T/forge.err" | tr '\n' ' ')"
[ "$rc" = 0 ] && logq "$T/forge.log" kind=dns malformed=true dst=9.9.9.9 && logq "$T/forge.log" verdict=allowed port=443 outcome=answered
check $? "log: hostile dns is logged as malformed, the reader lives on" "rc=$rc $(head -c 300 "$T/forge.log")"
python3 -I - "$T/forge.log" <<'PY'
import json, sys
ev = json.load(open(sys.argv[1]))["result"]["events"]
gw = [e for e in ev if e["kind"] == "dns" and e["dst"].startswith("172.29.217.")]
sys.exit(0 if any(e["malformed"] for e in gw) and any(e.get("name") == "github.com" and e.get("answers") for e in gw) else 1)
PY
[ $? = 0 ] && grep -qx looked-up "$T/forge.txt"
check $? "burner's dns takes hostile dns at the gateway, logs it malformed and answers the next lookup" "$(tr '\n' ' ' < "$T/forge.txt" | head -c 200)"

# a flood of blocked attempts: past the itemization limit they're counted,
# not listed, and the allowed connection after it is still there. a bash
# connect per attempt (debian) is too slow to get past the limit, so where
# there's python3 one process sends them, 2ms apart
flood='import socket, time
for b in range(8):
    for i in range(1, 201):
        s = socket.socket()
        s.setblocking(False)
        try:
            s.connect((socket.inet_ntoa(bytes([10, 254, b, i])), 80))
        except OSError:
            pass
        s.close()
        time.sleep(0.002)'
sudo burner run --img "$IMG" --net web --ttl 3m --json-fd 2 -- "$PRE"'if command -v python3 >/dev/null; then python3 -c "'"$flood"'"; else for b in $(seq 0 7); do for i in $(seq 1 200); do timeout 1 tcp 10.254.$b.$i 80 & done; wait; done 2>/dev/null; fi; curl -s -o /dev/null https://github.com; echo done' </dev/null > "$T/flood.txt" 2> "$T/flood.err"
id=$(run_id "$T/flood.err")
sudo burner log "$id" --json > "$T/flood.log" 2>/dev/null
ni=$(logf "$T/flood.log" not_itemized 2>/dev/null)
# the log as the run's record keeps it, serialized the way burner caps it
size=$(sudo burner log "$id" --json 2>/dev/null | python3 -I -c 'import json, sys; r = json.load(sys.stdin)["result"]; r.pop("run"); print(len(json.dumps(r, separators=(",", ":"), ensure_ascii=False).encode()))' 2>/dev/null)
logq "$T/flood.log" verdict=allowed port=443 && [ "${ni:-0}" -gt 0 ] && [ "$(logf "$T/flood.log" complete)" = true ] && [ "${size:-9999999}" -le 1048576 ]
check $? "log: a flood of 1600 blocked attempts is counted ($ni not listed), the allowed one after it is listed, log ${size}B" "ni=$ni size=$size complete=$(logf "$T/flood.log" complete 2>/dev/null)"

# a run stopped (ctrl-c) while its VM keeps trying blocked addresses: the
# reader stays until the VM is gone, so the log is still complete
( sudo burner run --tag intlog --img "$IMG" --net web --ttl 2m --json-fd 2 -- "$PRE"'i=0; while :; do i=$((i + 1)); timeout 1 tcp 10.254.9.$((i % 200 + 1)) 80; sleep 0.02; done' </dev/null >/dev/null 2>"$T/int.err"; echo "rc=$?" > "$T/int.rc" ) &
ip=$!
for _ in $(seq 60); do sudo burner ls | grep -q ' intlog ' && break; sleep 0.5; done
sleep 5
sudo pkill -INT -f '^burner run --tag intlog'
wait "$ip"
id=$(run_id "$T/int.err")
sudo burner log "$id" --json > "$T/int.log" 2>/dev/null
grep -qx 'rc=130' "$T/int.rc" && logq "$T/int.log" verdict=blocked port=80 && [ "$(logf "$T/int.log" complete)" = true ]
check $? "log: a run stopped mid-attempts still has a complete log" "$(cat "$T/int.rc") complete=$(logf "$T/int.log" complete 2>/dev/null) lost=$(logf "$T/int.log" lost 2>/dev/null)"
# the next run takes the slot that one held: its reader was gone before the
# slot was freed, so the new reader gets the slot's log group
sudo burner run --img "$IMG" --net web --ttl 1m -- true </dev/null >/dev/null 2>"$T/next.err"
check $? "a run right after a stopped one gets its network" "$(tail -n 3 "$T/next.err" | tr '\n' ' ')"

# the reader going away under a running VM stops the VM: nothing unrecorded
( sudo burner run --img "$IMG" --net web --ttl 2m -- 'sleep 60' </dev/null > "$T/death.txt" 2>&1; echo "rc=$?" >> "$T/death.txt" ) &
dp=$!
for _ in $(seq 30); do pgrep -f -- ' __read-netlog$' >/dev/null && break; sleep 1; done
sudo pkill -f -- ' __read-netlog$'
wait "$dp"
grep -qx 'rc=125' "$T/death.txt" && grep -q 'network log reader stopped, VM stopped' "$T/death.txt" && [ -z "$(sudo burner ls | grep -v '^no VMs')" ]
check $? "log: a dead reader stops its VM (125)" "$(tr '\n' ' ' < "$T/death.txt")"

# a reader that's there but stopped (SIGSTOP): the watchdog sees it stopped
# in /proc at its next read and stops the VM, before or at the VM's first
# attempt
( sudo burner run --img "$IMG" --net web --ttl 2m --tag stall -- "$PRE"'sleep 8; timeout 1 tcp 10.254.8.1 80; sleep 100' </dev/null > "$T/stall.txt" 2>&1; echo "rc=$?" >> "$T/stall.txt" ) &
sp=$!
for _ in $(seq 120); do sudo burner ls | awk '$2 == "stall" && /running/ {f = 1} END {exit !f}' && break; sleep 0.25; done
s0=$(date +%s)
sudo pkill -STOP -f -- ' __read-netlog$'
wait "$sp"
s1=$(date +%s)
grep -qx 'rc=125' "$T/stall.txt" && grep -q 'network log reader stalled, VM stopped' "$T/stall.txt" && [ $((s1 - s0)) -le 45 ] \
  && [ -z "$(sudo burner ls | grep -v '^no VMs')" ] && [ -z "$(pgrep -f -- ' __read-netlog$')" ]
check $? "log: a stopped reader (SIGSTOP) stops its VM (125, $((s1 - s0))s)" "$(tr '\n' ' ' < "$T/stall.txt") left=$(pgrep -f -- ' __read-netlog$' | tr '\n' ' ')"

# a reader that's stuck but not stopped: its cgroup frozen, which /proc
# shows as sleeping, not stopped. the VM's attempts go out, the counters
# count them and nothing is passed on, so the watchdog stops the VM by the
# counters alone
fz=/sys/fs/cgroup/burner-test-freeze
( sudo burner run --img "$IMG" --net web --ttl 2m --tag frz -- "$PRE"'sleep 8; for i in 1 2 3; do timeout 1 tcp 10.254.8.$i 80; done; sleep 100' </dev/null > "$T/frz.txt" 2>&1; echo "rc=$?" >> "$T/frz.txt" ) &
fp=$!
for _ in $(seq 120); do sudo burner ls | awk '$2 == "frz" && /running/ {f = 1} END {exit !f}' && break; sleep 0.25; done
rp=$(pgrep -f -- ' __read-netlog$' | head -n 1)
st=none
if [ -n "$rp" ] && sudo mkdir -p "$fz" && echo "$rp" | sudo tee "$fz/cgroup.procs" >/dev/null && echo 1 | sudo tee "$fz/cgroup.freeze" >/dev/null; then
    sleep 1; st=$(sudo awk '{print $3}' "/proc/$rp/stat" 2>/dev/null)
fi
f0=$(date +%s)
wait "$fp"
f1=$(date +%s)
[ -d "$fz" ] && { echo 0 | sudo tee "$fz/cgroup.freeze" >/dev/null; sudo rmdir "$fz"; }
grep -qx 'rc=125' "$T/frz.txt" && grep -q 'network log reader stalled, VM stopped' "$T/frz.txt" && [ "$st" != none ] && [ "$st" != T ] \
  && [ $((f1 - f0)) -le 45 ] && [ -z "$(sudo burner ls | grep -v '^no VMs')" ] && [ -z "$(pgrep -f -- ' __read-netlog$')" ]
check $? "log: a stuck reader (frozen, state $st) stops its VM by the counters (125, $((f1 - f0))s)" "$(tr '\n' ' ' < "$T/frz.txt") state=$st left=$(pgrep -f -- ' __read-netlog$' | tr '\n' ' ')"

# the same while the VM is still starting: the reader killed as soon as it
# shows up, before or after it said it's ready. the run never goes on
# without it, it ends 125 either way
( sudo burner run --img "$IMG" --net web --ttl 2m -- 'echo RAN; sleep 30' </dev/null > "$T/early.txt" 2>&1; echo "rc=$?" >> "$T/early.txt" ) &
ep=$!
for _ in $(seq 600); do sudo pkill -f -- ' __read-netlog$' && break; sleep 0.05; done
wait "$ep"
grep -qx 'rc=125' "$T/early.txt" && grep -qE "network log reader (stopped|didn't start)" "$T/early.txt" && [ -z "$(sudo burner ls | grep -v '^no VMs')" ]
check $? "log: a reader killed while its VM starts ends the run (125)" "$(tr '\n' ' ' < "$T/early.txt")"

# the summary leaves stdout alone, and --log none says nothing
sudo burner run --img "$IMG" --net web --result tar -- "$PRE"'echo hi > /out/a; nslookup github.com >/dev/null' </dev/null > "$T/res.tar" 2> "$T/res.err"
tar -tf "$T/res.tar" | grep -qx out/a && grep -q '^burner: net web: ' "$T/res.err"
check $? "summary: --result tar is still a tar, the summary on stderr" "$(tail -n 3 "$T/res.err" | tr '\n' ' ')"
out=$(sudo burner run --img "$IMG" --net web --log none -- "$PRE"'nslookup github.com >/dev/null; echo ok' </dev/null 2>&1)
[ "$out" = ok ] && ok "summary: --log none prints nothing of the log" || bad "summary: --log none" "$out"

# the run log: every run and shell is kept, with a network or without, in
# paths.root (it outlives a reboot), root's alone, with its command line
# escaped and cut at 300 characters
cmd="$PRE"'curl -s -o /dev/null https://github.com; : '"$(printf 'x%.0s' $(seq 400))"'; exit 3'
sudo burner run --img "$IMG" --net web --tag rlog --json-fd 2 -- "$cmd" </dev/null >/dev/null 2>"$T/rl.err"
rid=$(run_id "$T/rl.err")
sudo burner run --img "$IMG" --json-fd 2 -- 'echo none' </dev/null >/dev/null 2>"$T/rn.err"
nid=$(run_id "$T/rn.err")
sudo burner log --list --json > "$T/rl.list" 2>/dev/null; lrc=$?
sudo burner log "$rid" --json > "$T/rl.log" 2>/dev/null
sudo burner log "$nid" --json > "$T/rn.log" 2>/dev/null
sudo burner log "$rid" > "$T/rl.txt" 2>/dev/null
# the owner is who sudo says ran it: you, or root when the suite runs as root
owner=$(sudo sh -c 'echo "${SUDO_UID:-0}"')
python3 -I - "$T" "$rid" "$nid" "$owner" "$lrc" <<'PY'
import json, sys
t, rid, nid, me, lrc = sys.argv[1:]
runs = json.load(open(t + "/rl.list"))["result"]["runs"]
ids = [r["id"] for r in runs]
r = next(x for x in runs if x["id"] == rid)
n = next(x for x in runs if x["id"] == nid)
assert lrc == "0" and ids.index(nid) < ids.index(rid), ids[:5]
assert (r["host"], r["net"], r["tag"], r["exit"], r["rc"], r["outcome"], r["owner"]) == (None, "web", "rlog", 3, 3, "exited", int(me)), r
assert r["allowed"] >= 1 and n["net"] == "none" and n["allowed"] is None and "result" not in r, (r, n)
log = json.load(open(t + "/rl.log"))["result"]
assert log["id"] == rid and log["events"] and log["run"]["id"] == rid and "network" not in log["run"]["result"], log["run"]
c = log["run"]["command"]
assert len(c) == 300 and "\n" not in c and c.startswith("\\nmkdir -p /tmp/probe-bin"), c[:80]
none = json.load(open(t + "/rn.log"))["result"]
assert (none["net"], none["events"], none["complete"], none["run"]["result"]["outcome"]) == ("none", [], True, "exited"), none
PY
check $? "run log: a web run and a --net none run are both kept, newest first, command cut at 300" "$(head -c 300 "$T/rl.list")"
head -n 1 "$T/rl.txt" | grep -qE "^20[0-9]{2}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}  local  $IMG  exit 3  \\\\nmkdir" \
  && sed -n 2p "$T/rl.txt" | grep -q "^$rid: net web, "
check $? "run log: burner log opens with date, host, image, exit and command" "$(head -n 2 "$T/rl.txt" | cut -c 1-120 | tr '\n' ' ')"
grep -q '^burner:   reached: github.com' "$T/rl.err"
check $? "summary: says where the run went (reached: github.com)" "$(grep '^burner: ' "$T/rl.err" | tr '\n' ' ')"
rec=/var/lib/burner/logs/$owner/$rid.json
[ "$(sudo stat -c '%U %a' "$rec" 2>/dev/null)" = "root 600" ] && [ "$(sudo stat -c '%U %a' "$(dirname "$rec")" 2>/dev/null)" = "root 700" ] \
  && [ "$(sudo stat -c '%a' /var/lib/burner/logs)" = 700 ] && ! sudo test -e "/run/burner/logs/$rid.json"
check $? "run log: kept in /var/lib/burner/logs, root only, nothing in the state dir" "rec=$rec $(sudo ls -la /var/lib/burner/logs 2>&1 | head -n 3 | tr '\n' ' ')"
# without sudo: only your -H copies, and a line on how to see this machine's.
# the suite can run as root itself (sudo bash tests/network.sh): then "you"
# is the sudo caller, or nobody when there's none
if [ "$(id -u)" = 0 ]; then me=${SUDO_UID:-0}; else me=$(id -u); fi
[ "$me" = 0 ] && me=$(id -u nobody 2>/dev/null || echo 0)
as_me() {
    if [ "$(id -u)" = 0 ]; then
        sudo -u "#$me" env -u SUDO_UID -u SUDO_GID -u SUDO_USER -u SUDO_COMMAND "$@"
    else
        "$@"
    fi
}
# root through sudo, as the caller would be
as_sudo() { if [ "$(id -u)" = 0 ]; then env SUDO_UID="$me" "$@"; else sudo "$@"; fi; }
if [ "$me" = 0 ]; then
    echo "SKIP  run log without sudo  (no user to be: no sudo caller and no nobody)"
else
    out=$(as_me burner log --list 2>&1); prc=$?
    as_me burner log "$rid" >/dev/null 2>"$T/pl.err"; pirc=$?
    [ "$prc" = 0 ] && [[ "$out" == *"sudo burner log --list"* ]] && [[ "$out" != *"$rid"* ]] && [ "$pirc" = 1 ] && grep -q "need root (sudo burner log $rid)" "$T/pl.err"
    check $? "run log: without sudo only your -H copies, and how to see this machine's runs" "rc=$prc/$pirc $(printf '%s' "$out" | head -c 200) $(head -c 200 "$T/pl.err")"
    # root reads the caller's -H copies only from files the caller owns, never
    # through a link, and none that claims to be this machine's own run
    U=$(as_me mktemp -d /tmp/burner-netu-XXXX)
    trap 'rm -rf "$T"; sudo rm -rf "$U"' EXIT
    as_me mkdir -p "$U/state/burner/logs" "$U/elsewhere"
    as_me python3 -I - "$U" "$me" <<'PY'
import json, sys
t, me = sys.argv[1], int(sys.argv[2])
def rec(id, host):
    h = {"record": 1, "burner": "0.3.1", "id": id, "host": host, "shell": False, "command": "echo copy", "img": "alpine",
         "net": "none", "tag": None, "owner": me, "started_unix": 1795000000, "secs": 1.0, "exit": 0, "outcome": "exited",
         "rc": 0, "allowed": None, "blocked": None, "newer": "a field this burner doesn't know"}
    return json.dumps(h) + "\n" + json.dumps({"id": id, "outcome": "exited", "rc": 0, "network": None}) + "\n"
d = t + "/state/burner/logs/"
open(d + "burner-aaaaaaaaaaaa@fakehost.json", "w").write(rec("burner-aaaaaaaaaaaa", "fakehost"))
open(t + "/elsewhere/burner-bbbbbbbbbbbb@fakehost.json", "w").write(rec("burner-bbbbbbbbbbbb", "fakehost"))
open(d + "burner-dddddddddddd.json", "w").write(rec("burner-dddddddddddd", None))
open(t + "/rootcopy", "w").write(rec("burner-cccccccccccc", "fakehost"))
PY
    as_me ln -s "$U/elsewhere/burner-bbbbbbbbbbbb@fakehost.json" "$U/state/burner/logs/burner-bbbbbbbbbbbb@fakehost.json"
    sudo install -o root -m 644 "$U/rootcopy" "$U/state/burner/logs/burner-cccccccccccc@fakehost.json"
    as_sudo env XDG_STATE_HOME="$U/state" burner log --list --json > "$T/sl.json" 2>/dev/null
    as_me env XDG_STATE_HOME="$U/state" burner log --list --json > "$T/ul.json" 2>/dev/null
    as_me env XDG_STATE_HOME="$U/state" burner log burner-aaaaaaaaaaaa > "$T/ua.txt" 2>/dev/null; uarc=$?
    python3 -I - "$T" "$rid" <<'PY'
import json, sys
t, rid = sys.argv[1:]
s = json.load(open(t + "/sl.json"))["result"]
u = json.load(open(t + "/ul.json"))["result"]
fake = {"burner-aaaaaaaaaaaa", "burner-bbbbbbbbbbbb", "burner-cccccccccccc", "burner-dddddddddddd"}
si = {r["id"] for r in s["runs"]}
ui = {r["id"] for r in u["runs"]}
assert si & fake == {"burner-aaaaaaaaaaaa"} and s["this_machine"], (si & fake, s["this_machine"])
assert ui & fake == {"burner-aaaaaaaaaaaa"} and rid not in ui and not u["this_machine"], (ui, u["this_machine"])
assert [r["host"] for r in s["runs"] if r["id"] == "burner-aaaaaaaaaaaa"] == ["fakehost"]
PY
    check $? "run log: -H copies are read only from files you own, never through a link, and never as this machine's" "$(head -c 300 "$T/sl.json")"
    [ "$uarc" = 0 ] && head -n 1 "$T/ua.txt" | grep -q '  fakehost  alpine  exit 0  echo copy$'
    check $? "run log: burner log ID finds a -H copy without sudo" "rc=$uarc $(head -c 200 "$T/ua.txt")"
    sudo rm -rf "$U"
    trap 'rm -rf "$T"' EXIT
fi

# explain names every target the suite found, or the range it's in, as blocked
sudo burner explain --net web --json > "$T/explain.json"; erc=$?
python3 -I - "$T/explain.json" "${targets[@]%% *}" 169.254.169.254 172.29.217.1 <<'PY'
import ipaddress, json, sys
e = json.load(open(sys.argv[1]))["result"]
nets = [ipaddress.ip_network(b["net"], strict=False) for b in e["blocked"]]
missing = [ip for ip in sys.argv[2:] if not any(ipaddress.ip_address(ip) in n for n in nets)]
print(" ".join(missing))
sys.exit(1 if missing else 0)
PY
check $? "explain: every blocked target is in a blocked range it lists (exit $erc)" "not listed"
[ "$erc" = 0 ] && ok "explain: the loaded filter matches this config" || bad "explain: filter" "exit $erc"
sudo nft list chain inet burner ingress | grep -q 'iifname "bn\*" meta nfproto ipv6 drop'
check $? "ipv6: taps' ipv6 is dropped before anything else sees it" "no such rule"

# doctor --probe: a VM per mode tries what it must not reach, the host's
# log and witness counters judge it. nothing may leak, ipv6 included
sudo burner doctor --probe --img "$IMG" --json > "$T/probe.json"; prc=$?
python3 -I - "$T/probe.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))["result"]
rows = [r for run in p["runs"] for r in run["rows"]]
bad = [r["target"] + ": " + r["host_saw"] for r in rows if not r["ok"] or r["host_saw"] == "leaked"]
v6 = [r for r in rows if r["kind"] == "ipv6"]
print("; ".join(bad))
sys.exit(1 if bad or not rows or not v6 or any(r["host_saw"] != "blocked" for r in v6) else 0)
PY
r=$?
[ "$prc" = 0 ] && [ "$r" = 0 ] && ok "doctor --probe: every row as expected, nothing leaked, ipv6 sent and dropped" \
  || bad "doctor --probe" "exit $prc $(head -c 400 "$T/probe.json")"
sudo nft list tables | grep -q burner_probe
[ $? = 1 ] && ok "doctor --probe: its witness table is gone after" || bad "probe leftovers" "$(sudo nft list tables)"

# the runs below compare what they print, so they leave out the network
# summary burner adds on stderr (--log none)

# fail closed: when the filter refresh fails, VMs lose their network, open
# connections included (a 90M download, cloudflare refuses over 100M). a config
# with a net.block entry that doesn't parse makes the refresh fail. the reaper
# timer is stopped meanwhile so a normal pass can't put the network back early
sudo burner config | sed 's|^block = \[\]|block = ["not-an-address"]|' | sudo tee /etc/burner/broken-block.toml >/dev/null
sudo systemctl stop burner-reap.timer
sudo burner reap
( sudo burner run --img "$IMG" --net web --log none --ttl 90s -- 'curl -s -o /var/tmp/d "https://speed.cloudflare.com/__down?bytes=90000000" & for i in $(seq 20); do sleep 2; wc -c < /var/tmp/d; done' </dev/null > "$T/fc.txt" 2>&1 ) &
fc=$!
sleep 12
emptied=no
for _ in 1 2 3 4 5; do
    sudo burner --config /etc/burner/broken-block.toml reap
    if ! sudo nft list set inet burner tap_ip | grep -q 'elements'; then emptied=yes; break; fi
    sleep 2
done
wait "$fc"
sudo rm -f /etc/burner/broken-block.toml
sudo burner reap
sudo systemctl start burner-reap.timer
# 20 samples, 2s apart: growing before, flat for the last 10 (from ~5s after the flush)
grew=$(head -n 5 "$T/fc.txt" | sort -un | wc -l)
flat=$(tail -n 10 "$T/fc.txt" | sort -u | wc -l)
after=$(sudo burner run --img "$IMG" --net web --log none -- "$PRE"'nslookup github.com >/dev/null 2>&1 && echo ok' </dev/null 2>&1)
[ "$emptied" = yes ] && [ "$grew" -ge 3 ] && [ "$flat" = 1 ] && [ "$after" = ok ] \
  && ok "failed refresh: open connection cut, network back after the next good pass" \
  || bad "fail closed" "emptied=$emptied grew=$grew flat=$flat after=$after samples=$(tr '\n' ' ' < "$T/fc.txt")"

# spoofing: a VM that takes another address gets nothing through. nc has to
# get out from the real address first and the new address has to take, so a
# missing tool or a VM with no network can't read as held
out=$(sudo burner run --img "$IMG" --net open --log none -- "$PRE"'for t in ip tcp timeout; do command -v $t >/dev/null || { echo "MISSING $t"; exit 0; }; done; timeout 6 tcp 1.1.1.1 443 2>/dev/null || { echo "NO BASELINE"; exit 0; }; ip addr flush dev eth0 && ip addr add 172.29.217.6/30 dev eth0 || { echo "SPOOF FAILED"; exit 0; }; ip route add default via 172.29.217.5 2>/dev/null; ip route add default via 172.29.217.1 dev eth0 onlink 2>/dev/null; ip route show default | grep -q . || { echo "NO ROUTE"; exit 0; }; if timeout 6 tcp 1.1.1.1 443 2>/dev/null; then echo LEAK; else echo HELD; fi' </dev/null 2>&1)
[ "$out" = HELD ] && ok "spoofed source address dropped" || bad "spoofing" "$out"

# none: no network interface at all but lo. the docker image's dockerd
# makes its own docker0 inside the VM, which isn't burner's: it goes first
out=$(sudo burner run --img "$IMG" -- '[ ! -e /sys/class/net/docker0 ] || ip link del docker0; ls /sys/class/net | tr "\n" " "' </dev/null)
[ "$out" = "lo " ] && ok "--net none: only lo" || bad "--net none" "$out"

# bandwidth: ~2.5 MB/s each way. best of two, since one slow transfer over the
# internet says nothing about the cap, and the cap is checked on the best one
best() { tr ' ' '\n' | sort -g | tail -n 1; }
down=$(sudo burner run --img "$IMG" --net web --ttl 180s -- 'for i in 1 2; do curl -s -m 60 -o /dev/null -w "%{speed_download} " "https://speed.cloudflare.com/__down?bytes=25000000"; done' </dev/null | best)
up=$(sudo burner run --img "$IMG" --net web --ttl 180s -- 'head -c 15000000 /dev/zero > /var/tmp/u; for i in 1 2; do curl -s -m 60 -o /dev/null -w "%{speed_upload} " -X POST --data-binary @/var/tmp/u https://speed.cloudflare.com/__up; done' </dev/null | best)
awk -v d="$down" -v u="$up" 'BEGIN{exit !(d > 500000 && d < 3300000 && u > 300000 && u < 5000000)}' \
  && ok "rate limited both ways: down $(awk -v d="$down" 'BEGIN{printf "%.1f", d/1e6}') MB/s, up $(awk -v u="$up" 'BEGIN{printf "%.1f", u/1e6}') MB/s" \
  || bad "rate limits" "down=$down up=$up"

# debian: apt-get update, the thing people use it for, works with --net web
# and fails with --net none, where it would otherwise only warn
if [ "${IMG%%-*}" = debian ]; then
    w=$(sudo burner run --img "$IMG" --net web --log none --ttl 300s -- 'apt-get update -qq --error-on=any >/dev/null 2>&1; echo $?' </dev/null 2>&1)
    n=$(sudo burner run --img "$IMG" --ttl 120s -- 'timeout 60 apt-get update -qq --error-on=any >/dev/null 2>&1; echo $?' </dev/null 2>&1)
    [ "$w" = 0 ] && [ "$n" = 100 ] && ok "apt-get update works with --net web, fails with --net none" \
      || bad "apt-get update" "web=$w none=$n"
fi

# ---- 0.4, one place per part so their blocks never meet: each part adds
# its blocks under its own line, and only the part named for an existing
# block changes that block

# ---- 0.4: burner's dns, fake net and the reload (the probe list, the log,
# hostile dns and the reader blocks are this part's)

# a filter reload under traffic (burner net up, which the reaper also runs
# when the uplink moves): it goes in place, the table keeps its handle and
# the VM's log counters run straight through it. the VM keeps connecting
# through five reloads, exits 0, and its log is complete with nothing lost
( sudo burner run --img "$IMG" --net web --ttl 2m --tag reload --json-fd 2 -- "$PRE"'for i in $(seq 40); do timeout 1 tcp 10.254.7.$i 80 & curl -s -o /dev/null -m 5 https://github.com; sleep 0.2; done; wait; echo done' </dev/null > "$T/reload.txt" 2> "$T/reload.err"; echo "rc=$?" > "$T/reload.rc" ) &
rlp=$!
for _ in $(seq 120); do sudo burner ls | awk '$2 == "reload" && /running/ {f = 1} END {exit !f}' && break; sleep 0.25; done
sleep 3
h0=$(sudo nft -a list table inet burner | head -n 1)
ups=0
for _ in 1 2 3 4 5; do sudo burner net up >/dev/null 2>&1 && ups=$((ups + 1)); sleep 1; done
h1=$(sudo nft -a list table inet burner | head -n 1)
wait "$rlp"
id=$(run_id "$T/reload.err")
sudo burner log "$id" --json > "$T/reload.log" 2>/dev/null
grep -qx 'rc=0' "$T/reload.rc" && grep -qx "done" "$T/reload.txt" && [ "$ups" = 5 ] && [ -n "$h0" ] && [ "$h0" = "$h1" ] \
  && logq "$T/reload.log" verdict=allowed port=443 outcome=answered && logq "$T/reload.log" verdict=blocked port=80 \
  && [ "$(logf "$T/reload.log" complete)" = true ] && [ "$(logf "$T/reload.log" lost)" = 0 ]
check $? "reload: five net ups under traffic, in place, the VM goes on and its log is complete" "$(cat "$T/reload.rc") ups=$ups h0=$h0 h1=$h1 complete=$(logf "$T/reload.log" complete 2>/dev/null) lost=$(logf "$T/reload.log" lost 2>/dev/null) $(tail -n 3 "$T/reload.err" | head -c 300)"

# right after a reload, with traffic: a stopped reader (SIGSTOP) is stopped
# within 10s, and one that's stuck without being stopped (its cgroup frozen)
# by the counters alone, which a reload no longer resets
( sudo burner run --img "$IMG" --net web --ttl 2m --tag rstop -- "$PRE"'sleep 6; for i in $(seq 200); do timeout 1 tcp 10.254.6.$i 80; sleep 0.2; done; sleep 100' </dev/null > "$T/rstop.txt" 2>&1; echo "rc=$?" >> "$T/rstop.txt" ) &
rsp=$!
for _ in $(seq 120); do sudo burner ls | awk '$2 == "rstop" && /running/ {f = 1} END {exit !f}' && break; sleep 0.25; done
sleep 8
sudo burner net up >/dev/null 2>&1
s0=$(date +%s)
sudo pkill -STOP -f -- ' __read-netlog$'
wait "$rsp"
s1=$(date +%s)
grep -qx 'rc=125' "$T/rstop.txt" && grep -q 'network log reader stalled, VM stopped' "$T/rstop.txt" && [ $((s1 - s0)) -le 10 ] \
  && [ -z "$(sudo burner ls | grep -v '^no VMs')" ] && [ -z "$(pgrep -f -- ' __read-netlog$')" ]
check $? "reload: a reader stopped right after a reload stops its VM (125, $((s1 - s0))s)" "$(tr '\n' ' ' < "$T/rstop.txt") left=$(pgrep -af -- ' __read-netlog$' | tr '\n' ' ')"
fz=/sys/fs/cgroup/burner-test-freeze
( sudo burner run --img "$IMG" --net web --ttl 2m --tag rfrz -- "$PRE"'sleep 6; for i in $(seq 200); do timeout 1 tcp 10.254.5.$i 80; sleep 0.2; done; sleep 100' </dev/null > "$T/rfrz.txt" 2>&1; echo "rc=$?" >> "$T/rfrz.txt" ) &
rfp=$!
for _ in $(seq 120); do sudo burner ls | awk '$2 == "rfrz" && /running/ {f = 1} END {exit !f}' && break; sleep 0.25; done
sleep 8
sudo burner net up >/dev/null 2>&1
rp=$(pgrep -f -- ' __read-netlog$' | head -n 1)
st=none
if [ -n "$rp" ] && sudo mkdir -p "$fz" && echo "$rp" | sudo tee "$fz/cgroup.procs" >/dev/null && echo 1 | sudo tee "$fz/cgroup.freeze" >/dev/null; then
    sleep 1; st=$(sudo awk '{print $3}' "/proc/$rp/stat" 2>/dev/null)
fi
f0=$(date +%s)
wait "$rfp"
f1=$(date +%s)
[ -d "$fz" ] && { echo 0 | sudo tee "$fz/cgroup.freeze" >/dev/null; sudo rmdir "$fz"; }
grep -qx 'rc=125' "$T/rfrz.txt" && grep -q 'network log reader stalled, VM stopped' "$T/rfrz.txt" && [ "$st" != none ] && [ "$st" != T ] \
  && [ $((f1 - f0)) -le 30 ] && [ -z "$(sudo burner ls | grep -v '^no VMs')" ] && [ -z "$(pgrep -f -- ' __read-netlog$')" ]
check $? "reload: a reader stuck right after a reload (frozen, state $st) stops its VM by the counters (125, $((f1 - f0))s)" "$(tr '\n' ' ' < "$T/rfrz.txt") state=$st left=$(pgrep -af -- ' __read-netlog$' | tr '\n' ' ')"

# burner's dns runs as its own process per VM (__gateway), under the VM's
# gateway uid (its own plus 2048) and a syscall filter. the host itself
# can't ask it anything, only the VM can, at its own gateway
( sudo burner run --img "$IMG" --net web --ttl 2m --tag gwdns -- "$PRE"'sleep 100' </dev/null > "$T/gw.txt" 2>&1; echo "rc=$?" >> "$T/gw.txt" ) &
gp=$!
# the VM is marked running before the jailer joins its cgroup and drops
# root, so cgroup.procs is briefly empty or root-owned
gvid=""; vmuid=""
for _ in $(seq 120); do
    [ -n "$gvid" ] || gvid=$(sudo burner ls | awk '$2 == "gwdns" && /running/ {print $1; exit}')
    [ -n "$gvid" ] && vmuid=$(for p in $(cat "/sys/fs/cgroup/burner/$gvid/cgroup.procs" 2>/dev/null); do awk '/^Uid:/{print $3}' "/proc/$p/status" 2>/dev/null; done | sort -u | head -n 1)
    [ -n "$vmuid" ] && [ "$vmuid" != 0 ] && break
    sleep 0.25
done
gpid=$(pgrep -f -- ' __gateway ' | head -n 1)
guid=$(awk '/^Uid:/{print $3}' "/proc/$gpid/status" 2>/dev/null)
gfilt=$(sudo grep -E '^(Seccomp|NoNewPrivs|CapEff):' "/proc/$gpid/status" 2>/dev/null | tr -s '\t ' ' ' | tr '\n' ' ')
ggw=$(tr '\0' ' ' < "/proc/$gpid/cmdline" 2>/dev/null | awk '{print $4}')
hostq=$(python3 -I - "$ggw" <<'PY'
import socket, sys
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06github\x03com\x00\x00\x01\x00\x01"
got = []
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.settimeout(2)
    try:
        if kind == socket.SOCK_DGRAM:
            s.sendto(q, (sys.argv[1], 53))
            got.append(s.recv(512))
        else:
            s.connect((sys.argv[1], 53))
            s.sendall(len(q).to_bytes(2, "big") + q)
            got.append(s.recv(512))
    except OSError:
        pass
print("answered" if any(got) else "nothing")
PY
)
sudo burner kill "$(sudo burner ls | awk '$2 == "gwdns" {print $1}')" >/dev/null
wait "$gp"
if [ -n "$guid" ] && [ "$guid" = $((vmuid + 2048)) ] && [[ "$gfilt" == *"Seccomp: 2"* ]] && [[ "$gfilt" == *"NoNewPrivs: 1"* ]] \
  && [[ "$gfilt" == *"CapEff: 0000000000000000"* ]] && [ -n "$ggw" ] && [ "$hostq" = nothing ]; then
    ok "burner's dns runs as its VM's gateway uid ($guid), under its filter, and the host can't ask it ($ggw: $hostq)"
else
    bad "burner's dns process" "uid=$guid vm=$vmuid $gfilt gw=$ggw host=$hostq"
fi
# stopped (SIGSTOP), it answers nothing and the VM still reaches out by
# address; killed, it takes the VM with it: no dns nobody logged. the
# pattern's [ ] keeps pkill off its own sudo, whose command line has it too
( sudo burner run --img "$IMG" --net web --ttl 2m --tag gwstop -- "$PRE"'sleep 6; timeout 6 nslookup github.com >/dev/null 2>&1 && echo dns-answered || echo dns-nothing; timeout 5 tcp 1.1.1.1 443 && echo out-ok || echo out-blocked' </dev/null > "$T/gwstop.txt" 2>&1; echo "rc=$?" >> "$T/gwstop.txt" ) &
gp=$!
for _ in $(seq 120); do sudo burner ls | awk '$2 == "gwstop" && /running/ {f = 1} END {exit !f}' && break; sleep 0.25; done
sudo pkill -STOP -f -- '[ ]__gateway '
wait "$gp"
grep -qx dns-nothing "$T/gwstop.txt" && grep -qx out-ok "$T/gwstop.txt" && grep -qx 'rc=0' "$T/gwstop.txt"
check $? "a stopped burner dns answers nothing, and nothing else changes" "$(tr '\n' ' ' < "$T/gwstop.txt")"
( sudo burner run --img "$IMG" --net web --ttl 2m --tag gwkill -- 'sleep 60' </dev/null > "$T/gwkill.txt" 2>&1; echo "rc=$?" >> "$T/gwkill.txt" ) &
gp=$!
for _ in $(seq 120); do sudo burner ls | awk '$2 == "gwkill" && /running/ {f = 1} END {exit !f}' && break; sleep 0.25; done
sudo pkill -KILL -f -- '[ ]__gateway '
wait "$gp"
grep -qx 'rc=125' "$T/gwkill.txt" && grep -q "burner's dns stopped, VM stopped" "$T/gwkill.txt" && [ -z "$(sudo burner ls | grep -v '^no VMs')" ] \
  && [ -z "$(pgrep -f -- ' __gateway ')" ]
check $? "a dead burner dns stops its VM (125)" "$(tr '\n' ' ' < "$T/gwkill.txt") left=$(pgrep -af -- ' __gateway ' | tr '\n' ' ')"

# what upstream gets from burner's dns: a recorder on 127.0.0.77:53 as the
# only resolver (net.dns = "resolvers"). the guest asks its gateway with an
# ECS option, a cookie and junk after the question; the recorder sees one
# clean question: burner's own id, RD, an empty OPT, nothing else
sudo burner config | sed 's|^dns = .*|dns = "resolvers"|; s|^resolvers = \[|resolvers = ["127.0.0.77"]\nold_resolvers = [|' \
  | python3 -I -c 'import sys; t = sys.stdin.read(); import re; t = re.sub(r"old_resolvers = \[[^\]]*\]\n", "", t); print(t, end="")' \
  | sudo tee /etc/burner/rec-dns.toml >/dev/null
cat > "$T/recorder.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.77", 53))
s.settimeout(40)
out = open(sys.argv[1], "wb")
try:
    while True:
        q, a = s.recvfrom(4096)
        out.write(len(q).to_bytes(2, "big") + q); out.flush()
        # NXDOMAIN with the question echoed
        s.sendto(q[:2] + b"\x81\x83" + q[4:6] + b"\x00\x00\x00\x00\x00\x00" + q[12:q.index(b"\x00", 12) + 5], a)
except socket.timeout:
    pass
PY
sudo python3 -I "$T/recorder.py" "$T/rec.bin" & recp=$!
sleep 1
q='\001\002\001\000\000\001\000\000\000\000\000\001\006rectst\007example\000\000\001\000\001\000\000\051\020\000\000\000\000\000\000\030\000\010\000\010\000\001\030\000\012\001\002\003\000\012\000\010\001\002\003\004\005\006\007\010junk'
sudo burner --config /etc/burner/rec-dns.toml run --img "$IMG" --net web --log none -- "$PRE""printf '$q' | udp \$(sed -n s/^nameserver.//p /etc/resolv.conf | head -n 1) 53; sleep 2; echo sent" </dev/null > "$T/rec.txt" 2>&1
sudo kill "$recp" 2>/dev/null; wait "$recp" 2>/dev/null
sudo rm -f /etc/burner/rec-dns.toml
python3 -I - "$T/rec.bin" <<'PY'
import sys
b = open(sys.argv[1], "rb").read()
msgs = []
while len(b) >= 2:
    n = int.from_bytes(b[:2], "big"); msgs.append(b[2:2 + n]); b = b[2 + n:]
want_tail = b"\x06rectst\x07example\x00\x00\x01\x00\x01" + b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
ok = len(msgs) == 1 and msgs[0][:2] != b"\x01\x02" and msgs[0][2:12] == b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01" and msgs[0][12:] == want_tail
print(len(msgs), [m.hex() for m in msgs][:2])
sys.exit(0 if ok else 1)
PY
check $? "burner's dns asks upstream in its own words: one clean question, burner's id and OPT, no options or junk" "$(tr '\n' ' ' < "$T/rec.txt" | head -c 200)"

# --net fake: burner answers every name with the VM's gateway and every tcp
# connection itself, to any address and port, and logs what came: http
# requests whole, https through the run's own CA. nothing leaves: a
# witness counter after burner's forward chain sees no packet from the VM
# subnet. ping and udp stay blocked, with rows
# sudo closes every fd past 2, so --json-fd 3 gets its fd from a root shell
# that opens it and runs the command: json3 FILE CMD...
json3() { local j=$1; shift; sudo sh -c 'j=$1; shift; exec "$@" 3>"$j"' sh "$j" "$@"; }
nft_wit() { sudo nft -f - <<'NFT'
table inet burner_fakewit {
    chain wit {
        type filter hook forward priority 10; policy accept;
        ip saddr 172.29.217.0/24 counter
    }
}
NFT
}
sudo nft delete table inet burner_fakewit 2>/dev/null
nft_wit
lan=${gw:-192.168.1.1}
json3 "$T/fake.json" burner run --img "$IMG" --net fake --json-fd 3 -- "$PRE"'for t in "198.51.100.7 4444" "'"$lan"' 22" "1.1.1.1 443"; do set -- $t; timeout 6 tcp $1 $2 && echo "OPEN $1:$2" || echo "BLOCKED $1:$2"; done
a=$(nslookup anything.example 2>/dev/null | sed -n "s/^Address[ 0-9]*: //p" | tail -n 1); echo "DNS $a"
g=$(sed -n s/^nameserver.//p /etc/resolv.conf | head -n 1); echo "GW $g"
timeout 6 tcp $g 29217 && echo "DIRECT open" || echo "DIRECT blocked"
echo "HTTP $(curl -s -m 8 -o /dev/null -w "%{http_code}" -d @/etc/os-release http://203.0.113.9:8080/collect)"
echo "HTTPS $(curl -s -m 8 -o /dev/null -w "%{http_code}" https://github.com/burnervm/x)"
echo "CA $(sha256sum /usr/local/share/ca-certificates/burner-run.crt 2>/dev/null | head -c 8)"
command -v nc >/dev/null && { (printf "GET /left-open HTTP/1.1\r\nHost: o.example\r\n"; sleep 20) | nc 198.51.100.4 80 >/dev/null 2>&1 & sleep 1; echo LEFT; }
ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1 && echo "PING open" || echo "PING blocked"
printf x | udp 1.1.1.1 123; echo done' </dev/null > "$T/fake.txt" 2> "$T/fake.err"; frc=$?
wit=$(sudo nft list table inet burner_fakewit 2>/dev/null | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
sudo nft delete table inet burner_fakewit 2>/dev/null
python3 -I - "$T/fake.json" "$T/fake.txt" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["result"]
n = r["network"]
out = open(sys.argv[2]).read().split("\n")
gw = [l.split()[1] for l in out if l.startswith("GW ")][0]
ev = n["events"]
fail = []
for want in ["OPEN 198.51.100.7:4444", "OPEN 1.1.1.1:443", "DNS " + gw, "HTTP 200", "PING blocked", "DIRECT blocked"]:
    if want not in out: fail.append(want)
if not any(l.startswith("OPEN ") and l.endswith(":22") for l in out): fail.append("lan 22 caught")
if "HTTPS 200" not in out: fail.append("https through the run's CA")
http = [e for e in ev if e["kind"] == "http" and e["dst"] == "203.0.113.9" and e["port"] == 8080 and e["verdict"] == "faked"]
if not http or http[0]["requests"][0]["method"] != "POST" or "ID=" not in http[0]["requests"][0]["body_start"]: fail.append("http row")
tls = [e for e in ev if e["kind"] == "tls" and (e.get("tls") or {}).get("sni") == "github.com" and e["tls"]["decrypted"]
       and [q["path"] for q in e["requests"]] == ["/burnervm/x"]]
if not tls: fail.append("tls row, decrypted, its request")
if not any(e["kind"] == "conn" and e["dst"] == "198.51.100.7" and e["port"] == 4444 and e["verdict"] == "faked" for e in ev): fail.append("conn row")
# a request still open when the VM stopped: the gateway says it on its way out
if "LEFT" in out and not any(e["kind"] == "http" and any(q["path"] == "/left-open" and q["cut"] for q in e["requests"]) for e in ev): fail.append("a request left open")
if not any(e["kind"] == "dns" and e["verdict"] == "faked" and e.get("name") == "anything.example" for e in ev): fail.append("dns row")
if not any(e["verdict"] == "blocked" and e["proto"] == "icmp" for e in ev): fail.append("ping row")
if not any(e["verdict"] == "blocked" and e["proto"] == "udp" and e["port"] == 123 for e in ev): fail.append("udp row")
if any(e["verdict"] == "allowed" for e in ev): fail.append("an allowed row")
f = n.get("fake") or {}
if f.get("tls") != "ca" or len(f.get("ca_sha256") or "") != 64 or (n.get("dns") or {}).get("source") != "fake": fail.append("fake/dns fields")
if not any(l.startswith("CA ") and len(l) == 11 for l in out): fail.append("the CA where update-ca-certificates keeps it")
if n["summary"].get("faked", 0) < 4: fail.append("faked count")
print("; ".join(fail))
sys.exit(1 if fail else 0)
PY
r=$?
[ "$frc" = 0 ] && [ "$r" = 0 ] && [ "${wit:-x}" = 0 ] && grep -q '^burner: net fake: nothing left this machine' "$T/fake.err" \
  && grep -q '^burner:   caught: ' "$T/fake.err"
check $? "fake: every name and tcp connection answered by burner, http and https through the run's CA logged, ping, udp and the gateway's own fake port blocked, nothing left (witness ${wit:-unread})" "rc=$frc witness=$wit $(tr '\n' ' ' < "$T/fake.txt" | head -c 300) $(grep '^burner: ' "$T/fake.err" | tr '\n' ' ' | head -c 300)"
# fake=sni says so in the log
json3 "$T/sni.json" burner run --img "$IMG" --net fake=sni --json-fd 3 -- 'curl -s -m 8 -o /dev/null https://example.com; echo "HTTPS $?"; [ -e /job/ca.pem ] && echo "CA there"' </dev/null > "$T/sni.txt" 2>/dev/null
python3 -I - "$T/sni.json" "$T/sni.txt" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["result"]
n = r["network"]
out = open(sys.argv[2]).read().split("\n")
ok = r["vm"]["net"] == "fake=sni" and n["net"] == "fake=sni" and n["fake"] == {"tls": "sni", "ca_sha256": None} and any(
    e["kind"] == "tls" and e["tls"]["sni"] == "example.com" and not e["tls"]["decrypted"] for e in n["events"]) \
    and "HTTPS 0" not in out and "CA there" not in out
sys.exit(0 if ok else 1)
PY
check $? "fake=sni: no CA in the VM, the tls row has the name, not decrypted, the run says fake=sni" "$(head -c 300 "$T/sni.json")"
# past the gateway's caps (32 caught connections, 8 dns streams at once) it
# closes the rest, and each one from the guest is a record lost: the log
# says it isn't whole, and the run goes on
HOLD="$PRE"'h() { if [ -x /bin/bash ]; then /bin/bash -c "exec 3<>/dev/tcp/$1/$2 && sleep 6"; else sleep 6 | timeout 7 nc "$1" "$2"; fi; }
g=$(sed -n s/^nameserver.//p /etc/resolv.conf | head -n 1)
'
json3 "$T/capf.json" burner run --img "$IMG" --net fake --json-fd 3 -- "$HOLD"'for i in $(seq 1 40); do h 198.51.100.6 80 >/dev/null 2>&1 & done; wait; echo held' </dev/null > "$T/capf.txt" 2>/dev/null
json3 "$T/capd.json" burner run --img "$IMG" --net web --json-fd 3 -- "$HOLD"'for i in $(seq 1 12); do h $g 53 >/dev/null 2>&1 & done; wait; echo held' </dev/null > "$T/capd.txt" 2>/dev/null
python3 -I - "$T/capf.json" 8 "$T/capd.json" 4 <<'PY'
import json, sys
for f, want in zip(sys.argv[1::2], sys.argv[2::2]):
    r = json.load(open(f))["result"]
    n = r["network"]
    if not (r["outcome"] == "exited" and r["rc"] == 0 and not n["complete"] and n["lost"] >= int(want)):
        print(f, r["outcome"], r["rc"], n["complete"], n["lost"])
        sys.exit(1)
PY
check $? "gateway caps: caught connections past 32 and dns streams past 8 are closed and counted lost, the log isn't whole" "$(cat "$T/capf.txt" "$T/capd.txt" | tr '\n' ' ') $(head -c 200 "$T/capf.json")"
# --net fake with --user: init installs the run's CA as root before the job,
# so the system bundle has it and a sudo that drops the job's variables
# still trusts it
burner run --img "$IMG" --net fake --user -- 'echo "U $(id -u) HTTPS $(sudo curl -s -m 8 -o /dev/null -w %{http_code} https://github.com/burnervm/x) ENV ${SSL_CERT_FILE:-none}"' </dev/null > "$T/fakeu.txt" 2>/dev/null
grep -qx 'U 1000 HTTPS 200 ENV /etc/ssl/certs/ca-certificates.crt' "$T/fakeu.txt"
check $? "fake with --user: init installs the run's CA as root, sudo curl as the job trusts it" "$(head -c 300 "$T/fakeu.txt")"
# a shell with --net fake: init installs the run's CA from the job disk
# before the login shell, so https in it goes through the CA as a run's does
( sleep 8; printf 'echo "HTTPS $(curl -s -m 8 -o /dev/null -w %%{http_code} https://github.com/burnervm/x) CA $(sha256sum /usr/local/share/ca-certificates/burner-run.crt | head -c 8) ENV ${SSL_CERT_FILE:-none}"\r'; sleep 12; printf 'exit\r'; sleep 6 ) \
  | script -qfec "sudo burner shell --net fake --ttl 60s $IMG" "$T/fakesh.out" >/dev/null 2>&1
tr -d '\r' < "$T/fakesh.out" | grep -aq 'HTTPS 200 CA [0-9a-f]\{8\} ENV /etc/ssl/certs/ca-certificates.crt'
check $? "fake in a shell: init installs the run's CA before the login shell, https goes through it" "$(tr -d '\r' < "$T/fakesh.out" | grep -a 'HTTPS\|burner:' | tail -n 3 | tr '\n' ' ' | head -c 300)"

# ---- 0.4: the report's network part and the time at net.rate

# a 30M fetch at net.rate (2.5M/s) spends most of its time at the cap: the
# host's tap counters say so in timing_secs.net_capped, and --report prints
# its network part once, --log none or not
sudo burner run --img "$IMG" --net web --report --log none --json-fd 2 -- "$PRE"'curl -s -o /dev/null "https://speed.cloudflare.com/__down?bytes=30000000"; echo done' \
  </dev/null > "$T/cap.out" 2> "$T/cap.err"; rc=$?
capped=$(tail -n 1 "$T/cap.err" | python3 -I -c 'import json, sys; print(int(json.load(sys.stdin)["result"]["timing_secs"]["net_capped"] or 0))' 2>/dev/null)
[ "$rc" = 0 ] && [ "${capped:-0}" -ge 5 ] && grep -q '^burner: report on burner-' "$T/cap.err" \
  && [ "$(grep -c '^burner:   net web: ' "$T/cap.err")" = 1 ] && grep -q "s of the run at the network's rate cap" "$T/cap.err"
check $? "--report: time at the network cap from the tap's counters (${capped}s), the network part once with --log none" "rc=$rc capped=$capped $(grep -c 'net web' "$T/cap.err")"

# ---- 0.4: debian-systemd

# a service the job starts is on the same network and in the same log as
# the job: what it reaches and what's blocked for it. 169.254.169.254 is
# blocked on every host, github is a web site
if [ "$IMG" = debian-systemd ]; then
    sudo burner run --img "$IMG" --net web --ttl 60s --json-fd 2 -- \
      'systemd-run --unit=probe --wait --quiet sh -c "curl -s -m 5 -o /dev/null http://169.254.169.254/; curl -s -m 10 -o /dev/null -w %{http_code} https://github.com > /root/code"; cat /root/code' \
      </dev/null > "$T/sd.out" 2> "$T/sd.err"; rc=$?
    id=$(run_id "$T/sd.err")
    sudo burner log "$id" --json > "$T/sd.log" 2>/dev/null
    [ "$rc" = 0 ] && [ "$(cat "$T/sd.out")" = 200 ] \
      && logq "$T/sd.log" verdict=blocked kind=conn dst=169.254.169.254 port=80 \
      && ok "a service the job started: github through --net web, metadata blocked and in the run's log" \
      || bad "service network" "rc=$rc out=$(head -c 100 "$T/sd.out") $(tail -c 200 "$T/sd.err")"
fi

# ---- 0.4: burner's dns cache and the rate notice

# 200 lookups of 3 names: after the first of each, the cache answers, so
# nothing is refused for the rate limit and no lookup waits out a timeout.
# then 300 names nobody asked before, at once: past the resolver's bucket
# some are refused, and the notice is on stderr once, before the job's own
# line after them. getent asks the gateway like any program would
dnsjob='t0=$(date +%s); for i in $(seq 200); do case $((i % 3)) in 0) n=github.com ;; 1) n=pypi.org ;; *) n=crates.io ;; esac; getent hosts $n >/dev/null || echo "miss $n"; done; echo "repeat-secs $(( $(date +%s) - t0 ))"; for i in $(seq 300); do getent hosts "burner-'"$RANDOM"'-$i.example.com" >/dev/null 2>&1 & done; wait; echo after-distinct >&2; sleep 3'
sudo burner run --img "$IMG" --net web --ttl 3m --json-fd 2 -- "$dnsjob" </dev/null > "$T/dc.out" 2> "$T/dc.err"; rc=$?
id=$(run_id "$T/dc.err")
sudo burner log "$id" --json > "$T/dc.log" 2>/dev/null
rsecs=$(sed -n 's/^repeat-secs //p' "$T/dc.out")
miss=$(grep -c '^miss ' "$T/dc.out")
rated=$(python3 -I - "$T/dc.log" <<'PY'
import json, sys
ev = json.load(open(sys.argv[1]))["result"]["events"]
names = ("github.com", "pypi.org", "crates.io")
print(sum(e.get("count", 1) for e in ev if e.get("verdict") == "blocked" and e.get("reason") == "rate" and e.get("name") in names))
PY
)
[ "$rc" = 0 ] && [ "$miss" = 0 ] && [ -n "$rsecs" ] && [ "$rsecs" -lt 10 ] && [ "$rated" = 0 ] \
  && ok "dns: 200 lookups of 3 names, none refused, no waits (${rsecs}s), the cache answered the repeats" \
  || bad "dns cache" "rc=$rc miss=$miss secs=$rsecs rated=$rated"
notices=$(grep -c '^burner: dns rate limited (20/s), lookups are being refused$' "$T/dc.err")
nline=$(grep -n '^burner: dns rate limited' "$T/dc.err" | head -n 1 | cut -d: -f1)
aline=$(grep -n '^after-distinct$' "$T/dc.err" | head -n 1 | cut -d: -f1)
logq "$T/dc.log" verdict=blocked reason=rate && [ "$notices" = 1 ] && [ -n "$nline" ] && [ -n "$aline" ] && [ "$nline" -lt "$aline" ]
check $? "dns: 300 new names at once, some refused, the notice once and while the job ran" "notices=$notices at=$nline job-line=$aline $(tail -c 200 "$T/dc.err")"

# ---- 0.4: run --expose

# the forward reaches the VM's port with the printed name and nothing else,
# shows in burner ls while it's open, and is gone with the run: the port,
# the ls column and the filter's element. a server on 0.0.0.0:8000 in the VM
# alpine's busybox has no httpd, its nc runs this for each connection
ncsrv=$(cat <<'SH'
#!/bin/sh
while read -r l; do [ "$l" = "$(printf '\r')" ] && break; done
printf 'HTTP/1.0 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nexposed-ok\n'
SH
)
srv='echo "guest-ip $(ip -4 -o addr show scope global | awk "{print \$4; exit}")"; echo "guest-gw $(ip -4 route show default | awk "{print \$3; exit}")"; echo exposed-ok > /tmp/index.html; cd /tmp; if command -v python3 >/dev/null; then python3 -m http.server 8000 >/dev/null 2>&1 & else echo '"$(printf '%s\n' "$ncsrv" | base64 | tr -d '\n')"' | base64 -d > /tmp/srv; chmod 755 /tmp/srv; busybox nc -lk -p 8000 -e /tmp/srv & fi; sleep 60'
# a witness of its own counts every packet to port 8000 in the VM subnet by
# the interface it really leaves by (postrouting, after any rerouting): the
# forward's connections must go out a tap and never the uplink, where
# burner's own policy rule sends anything from the VM subnet
sub=$(sudo burner config | sed -n 's/^subnet = "\(.*\)"$/\1/p')
sudo nft -f - <<NFT
table inet burner_test_expose {
    chain post {
        type filter hook postrouting priority -300; policy accept;
        ip daddr ${sub:-172.29.217.0/24} tcp dport 8000 oifname "bn*" counter
        ip daddr ${sub:-172.29.217.0/24} tcp dport 8000 oifname != "bn*" counter
    }
}
NFT
sudo burner run --img "$IMG" --net web --ttl 90s --expose 8000 -- "$srv" </dev/null > "$T/ex.out" 2> "$T/ex.err" &
expid=$!
for _ in $(seq 60); do grep -q '^burner: forwarding ' "$T/ex.err" && break; sleep 1; done
eport=$(sed -n 's/^burner: forwarding http:\/\/127\.0\.0\.1:\([0-9]*\) -> vm:8000$/\1/p' "$T/ex.err")
eurl=$(sed -n 's/^burner:   open \(http:\/\/[0-9a-f]*\.localhost:[0-9]*\/\) .*/\1/p' "$T/ex.err")
ehost=${eurl#http://}; ehost=${ehost%/}
got=""
for _ in $(seq 20); do
    got=$(curl -s -m 5 -H "Host: $ehost" "http://127.0.0.1:$eport/" 2>/dev/null) && [ "$got" = exposed-ok ] && break
    sleep 1
done
wrong=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$eport/" 2>/dev/null)
ls_has=$(sudo burner ls | grep -c "127.0.0.1:$eport->8000")
listen=$(ss -Htln "sport = :$eport" | awk '{print $4}' | sort | tr '\n' ' ')
[ -n "$eport" ] && [ "$got" = exposed-ok ] && [ "$wrong" = 403 ] && [ "$ls_has" = 1 ] \
  && { [ "$listen" = "127.0.0.1:$eport " ] || [ "$listen" = "127.0.0.1:$eport [::1]:$eport " ]; } \
  && ok "--expose: the printed name gets to the VM's port, 127.0.0.1 gets a 403, burner ls shows it, it listens on loopback only" \
  || bad "--expose" "port=$eport got=$(printf %s "$got" | head -c 80) wrong=$wrong ls=$ls_has listen=$listen $(head -c 300 "$T/ex.err")"
wit=$(sudo nft list chain inet burner_test_expose post | sed -n 's/.*oifname \(!= \)\{0,1\}"bn\*" counter packets \([0-9]*\) .*/\2/p' | tr '\n' ' ')
sudo nft delete table inet burner_test_expose
read -r on_tap off_tap <<< "$wit"
[ "${on_tap:-0}" -gt 0 ] && [ "${off_tap:-x}" = 0 ] \
  && ok "--expose: the forward's packets go out the VM's tap, none out the uplink or anywhere else ($on_tap on the tap)" \
  || bad "--expose route" "on the tap=${on_tap:-?} elsewhere=${off_tap:-?}"
gip=$(sed -n 's/^guest-ip \([0-9.]*\)\/.*/\1/p' "$T/ex.out")
# any host socket's own dial to a VM address, not bound anywhere, leaves by
# the VM's tap and never by the uplink: the VM table's rule picks by source,
# and the source the host picks for a VM address is the gateway's. to the
# port the VM serves and to one nothing listens on, as root and as a user
sudo nft -f - <<NFT
table inet burner_test_hostroute {
    chain post {
        type filter hook postrouting priority -300; policy accept;
        ip daddr ${gip:-0.0.0.0} oifname "bn*" counter
        ip daddr ${gip:-0.0.0.0} oifname != "bn*" counter
    }
}
NFT
curl -s -m 3 -o /dev/null "http://$gip:8000/" 2>/dev/null
curl -s -m 3 -o /dev/null "http://$gip:8001/" 2>/dev/null
[ "$me" = 0 ] || as_me curl -s -m 3 -o /dev/null "http://$gip:8001/" 2>/dev/null
hwit=$(sudo nft list chain inet burner_test_hostroute post | sed -n 's/.*oifname \(!= \)\{0,1\}"bn\*" counter packets \([0-9]*\) .*/\2/p' | tr '\n' ' ')
sudo nft delete table inet burner_test_hostroute
read -r h_tap h_off <<< "$hwit"
[ -n "$gip" ] && [ "${h_tap:-0}" -gt 0 ] && [ "${h_off:-x}" = 0 ] \
  && ok "a plain connect from the host to a VM address puts nothing on the uplink, it goes out the tap ($h_tap packets there)" \
  || bad "host to VM route" "gip=$gip on the tap=${h_tap:-?} elsewhere=${h_off:-?}"
# the secret is the only way in: a local user who dials the VM's own
# address and port gets nothing back (only burner run's marked sockets
# get replies), and the printed name still works after
if [ "$me" = 0 ]; then
    echo "SKIP  --expose: a local user's direct connection  (no user to be: no sudo caller and no nobody)"
else
    direct=$(as_me curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$gip:8000/" 2>/dev/null); drc=$?
    again=$(curl -s -m 5 -H "Host: $ehost" "http://127.0.0.1:$eport/" 2>/dev/null)
    [ -n "$gip" ] && [ "$direct" = 000 ] && [ "$drc" = 28 ] && [ "$again" = exposed-ok ] \
      && ok "--expose: a local user's own connection to the VM's port gets nothing, the printed name still gets through" \
      || bad "--expose direct" "gip=$gip direct=$direct rc=$drc again=$(printf %s "$again" | head -c 80)"
    # nor from the gateway's own address and a port the filter's gateway
    # rules name: the VM's answer to it is a reply, which only --expose's
    # marked sockets get. 29217 is free outside fake mode, so a local user
    # can bind it; the gateway holds 53 on the tap, so there root can't
    # bind it either (curl's 45) and gets nothing all the same
    ggw=$(sed -n 's/^guest-gw \([0-9.]*\)$/\1/p' "$T/ex.out")
    bound=$(as_me curl -s -m 5 -o /dev/null -w '%{http_code}' --interface "${ggw:-0.0.0.0}" --local-port 29217 "http://$gip:8000/" 2>/dev/null); brc=$?
    bound53=$(curl -s -m 5 -o /dev/null -w '%{http_code}' --interface "${ggw:-0.0.0.0}" --local-port 53 "http://$gip:8000/" 2>/dev/null); b53rc=$?
    again=$(curl -s -m 5 -H "Host: $ehost" "http://127.0.0.1:$eport/" 2>/dev/null)
    [ -n "$ggw" ] && [ "$bound" = 000 ] && [ "$brc" = 28 ] && [ "$bound53" = 000 ] && { [ "$b53rc" = 28 ] || [ "$b53rc" = 45 ]; } && [ "$again" = exposed-ok ] \
      && ok "--expose: a local user bound to the gateway's port 29217 (or root on 53) dialing the VM's port gets nothing, the printed name still gets through" \
      || bad "--expose from the gateway's port" "ggw=$ggw bound=$bound rc=$brc bound53=$bound53 rc53=$b53rc again=$(printf %s "$again" | head -c 80)"
fi
wait "$expid"
gone=$(sudo nft list set inet burner expose | grep -c ' \. 8000')
! (exec 3<>"/dev/tcp/127.0.0.1/$eport") 2>/dev/null && [ "$gone" = 0 ] && ! sudo burner ls | grep -q "127.0.0.1:$eport" \
  && ok "--expose: closed with the run, its filter element and ls column gone" \
  || bad "--expose closed" "elements=$gone"
# the forward's connections had the VM as their destination: the slot's
# teardown clears those too, so the next VM there gets none of their replies
left=$(sudo conntrack -L -d "${gip:-0.0.0.0}" 2>/dev/null | grep -c 'dport=8000')
[ -n "$gip" ] && [ "$left" = 0 ] \
  && ok "--expose: no tracked connections to the VM's address left for the slot's next VM" \
  || bad "--expose conntrack" "gip=$gip left=$left"
# the VM can't use the forward's way in to start anything: a connection
# from its port 8000 to its gateway is dropped (a timeout, never a reset,
# which would mean it reached the host). python3 images only
if [ "$IMG" != alpine ]; then
    sudo burner run --img "$IMG" --net web --ttl 60s --expose 8000 -- 'python3 -c "
import socket, subprocess
gw = subprocess.run([\"ip\", \"-4\", \"route\", \"show\", \"default\"], capture_output=True, text=True).stdout.split()[2]
for port in (22, 80, 3000):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((\"0.0.0.0\", 8000))
    s.settimeout(3)
    try:
        s.connect((gw, port))
        print(port, \"open\")
    except socket.timeout:
        print(port, \"dropped\")
    except OSError as e:
        print(port, \"reset\", e)
    s.close()
"' </dev/null > "$T/ex3.out" 2> "$T/ex3.err"
    [ "$(grep -c ' dropped$' "$T/ex3.out")" = 3 ] \
      && ok "--expose: the VM's own connections from the exposed port to its gateway are dropped" \
      || bad "--expose from the VM" "$(tr '\n' ' ' < "$T/ex3.out") $(tail -c 200 "$T/ex3.err")"
fi
sudo burner run --img "$IMG" --expose 8000 -- true </dev/null > /dev/null 2> "$T/ex2.err"; rc=$?
[ "$rc" = 2 ] && grep -q 'needs a network' "$T/ex2.err"
check $? "--expose: refused without a network" "rc=$rc $(head -c 200 "$T/ex2.err")"

# something else flushes the ruleset with no VM running (a restart of
# nftables.service): one reaper pass puts burner's tables back, so the next
# run doesn't need a net up first
sudo systemctl stop burner-reap.timer
sudo nft delete table inet burner
sudo nft delete table ip burner_nat
sudo burner reap
back=$(sudo burner run --img "$IMG" --net web --log none -- "$PRE"'nslookup github.com >/dev/null 2>&1 && echo ok' </dev/null 2>&1)
sudo systemctl start burner-reap.timer
[ "$back" = ok ]
check $? "a table flushed with no VM running is back after one reaper pass" "$(tail -c 200 <<< "$back")"

# cleanup: no taps, set elements or state left
sleep 1
taps=$(ip -br link | grep -c '^bn')
elems=$(sudo nft -j list set inet burner tap_ip | grep -c '"elem"')
logs=$(sudo nft list table inet burner | grep -cE 'chain l[tud]_bn|: jump l[tud]_bn|counter (n|over|up|down)_bn')
readers=$(pgrep -f -- '__read-netlog' | wc -l)
[ "$taps" = 0 ] && [ "$elems" = 0 ] && [ "$logs" = 0 ] && [ "$readers" = 0 ] && [ -z "$(sudo ls /run/burner/vms/)" ] \
  && [ -z "$(sudo ls /run/burner/netcount/ 2>/dev/null)" ] && ok "no leftover taps, nft elements, log chains, readers or state" \
  || bad "leftovers" "taps=$taps elems=$elems log=$logs readers=$readers"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
