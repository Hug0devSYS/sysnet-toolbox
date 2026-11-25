#!/usr/bin/env bash
# Interoperability lab for rogue-dhcp: real dnsmasq servers in network
# namespaces joined by a bridge. Needs root (ip netns), dnsmasq and python3.
# Nothing outside the lab namespaces is touched; everything is removed on exit.
#
#   sudo lab/dhcp-lab.sh            run the scenarios
#   KEEP=1 sudo lab/dhcp-lab.sh     leave the lab up for manual testing
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
P="rdlab$$"
SW="${P}sw" LEGIT="${P}ok" LEGIT2="${P}ok2" ROGUE="${P}bad" MON="${P}mon"
RUN="$(mktemp -d)"
FAIL=0

# shellcheck disable=SC2317 # called through the EXIT trap
cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then
    echo "lab kept: namespaces ${P}*, state in $RUN"
    return
  fi
  for f in "$RUN"/*.pid; do
    if [ -e "$f" ]; then kill "$(cat "$f")" 2>/dev/null || true; fi
  done
  for ns in "$SW" "$LEGIT" "$LEGIT2" "$ROGUE" "$MON"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$RUN"
}
trap cleanup EXIT

for tool in ip dnsmasq python3; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 3; }
done

ip netns add "$SW"
ip -n "$SW" link add br0 type bridge
ip -n "$SW" link set br0 up

# attach NS PORT MAC: eth0 in NS, wired to bridge port PORT.
attach() {
  ip netns add "$1"
  ip link add "${P}t" address "$3" type veth peer name "$2" netns "$SW"
  ip link set "${P}t" netns "$1"
  ip -n "$1" link set "${P}t" name eth0
  ip -n "$SW" link set "$2" master br0 up
  ip -n "$1" link set lo up
  ip -n "$1" link set eth0 up
}

attach "$LEGIT" port1 52:54:00:00:00:01
attach "$LEGIT2" port2 52:54:00:00:00:02
attach "$ROGUE" port3 02:00:00:00:00:66
attach "$MON" port4 52:54:00:00:00:99

ip -n "$LEGIT" addr add 10.20.0.1/24 dev eth0
ip -n "$LEGIT2" addr add 10.20.0.2/24 dev eth0
ip -n "$ROGUE" addr add 10.20.0.66/24 dev eth0
# DHCPv6 scenarios need a kernel with IPv6 (some sandboxes have none).
V6=()
ROGUE_V6=()
FAM=(-4)
ROGUE6="."
if [ -e /proc/net/if_inet6 ]; then
  ip -n "$LEGIT" addr add fd00:20::1/64 dev eth0 nodad
  ip -n "$ROGUE" addr add fd00:20::66/64 dev eth0 nodad
  V6=('--dhcp-range=fd00:20::100,fd00:20::1ff,64,600' '--dhcp-option=option6:dns-server,[fd00:20::53]')
  ROGUE_V6=('--dhcp-range=fd00:20::300,fd00:20::3ff,64,120' '--dhcp-option=option6:dns-server,[fd00:20::66]')
  ROGUE6="rogue-server: unauthorised DHCPv6 server"
  FAM=()
  sleep 2 # link-local addresses leave the tentative state
else
  echo "note: no IPv6 in this kernel, DHCPv6 scenarios skipped"
fi

# dnsmasq NS NAME ARGS...: DHCP only (no DNS), leases in the run directory.
dnsmasq_in() {
  local ns="$1" name="$2"
  shift 2
  ip netns exec "$ns" dnsmasq --port=0 --interface=eth0 --bind-interfaces \
    --dhcp-leasefile="$RUN/$name.leases" --pid-file="$RUN/$name.pid" \
    --log-facility="$RUN/$name.log" --log-dhcp "$@"
}

rd() {
  ip netns exec "$MON" env PYTHONPATH="$HERE/src" python3 -m rogue_dhcp -i eth0 "$@"
}

# expect NAME CODE [grep-pattern...] -- ARGS...
expect() {
  local name="$1" want="$2"
  shift 2
  local patterns=()
  while [ "$1" != "--" ]; do
    patterns+=("$1")
    shift
  done
  shift
  local out code=0
  out="$(rd "$@" 2>&1)" || code=$?
  local ok=1
  [ "$code" = "$want" ] || ok=0
  for pat in "${patterns[@]}"; do
    grep -qE -- "$pat" <<<"$out" || ok=0
  done
  if [ "$ok" = 1 ]; then
    echo "PASS $name (exit $code)"
  else
    echo "FAIL $name (exit $code, want $want)"
    printf '    %s\n' "${out//$'\n'/$'\n'    }"
    FAIL=1
  fi
}

dnsmasq_in "$LEGIT" legit --dhcp-range=10.20.0.100,10.20.0.150,255.255.255.0,600 \
  --dhcp-option=option:router,10.20.0.254 --dhcp-option=option:dns-server,10.20.0.53 \
  --dhcp-option=option:domain-name,corp.example "${V6[@]}"

expect "single legit server, allow-listed" 0 "DHCPv4 10.20.0.1 +\[authorized\]" "answered probe" -- \
  --probe -d 4 --allow 10.20.0.1 --allow fe80::/10 "${FAM[@]}"
expect "no allow-list, one server per family" 0 "OK: no finding" -- --probe -d 4 "${FAM[@]}"
expect "silent authorised failover peer" 1 "authorized-silent: .*10.20.0.2" -- \
  --probe -4 -d 4 --allow 10.20.0.1 --allow 10.20.0.2

dnsmasq_in "$LEGIT2" legit2 --dhcp-range=10.20.0.151,10.20.0.199,255.255.255.0,600 \
  --dhcp-option=option:router,10.20.0.253 --dhcp-option=option:dns-server,10.20.0.53 \
  --dhcp-option=option:domain-name,corp.example
expect "failover pair with different routers" 1 "inconsistent-options: .*router" -- \
  --probe -4 -d 4 --allow 10.20.0.1 --allow 10.20.0.2

dnsmasq_in "$ROGUE" rogue --dhcp-range=10.20.0.200,10.20.0.220,255.255.255.0,120 \
  --dhcp-option=option:router,10.20.0.66 --dhcp-option=option:dns-server,10.20.0.66 \
  --dhcp-option=121,0.0.0.0/1,10.20.0.66,128.0.0.0/1,10.20.0.66 \
  --dhcp-option=252,http://10.20.0.66/wpad.dat "${ROGUE_V6[@]}"
expect "rogue DHCPv4 and DHCPv6 servers" 2 "rogue-server: unauthorised DHCPv4 server 10.20.0.66" \
  "$ROGUE6" "wide-static-routes: .*0.0.0.0/1" "wpad-offered" -- \
  --probe -d 4 "${FAM[@]}" --allow 10.20.0.1 --allow 10.20.0.2 --allow mac:52:54:00:00:00:01 \
  --allow mac:52:54:00:00:00:02 --allow fe80::5054:ff:fe00:1
expect "no allow-list: several servers" 1 "multiple-servers: 3 DHCPv4 servers" -- --probe -4 -d 4
expect "spoofed server identifier" 2 "spoofed-server|rogue-server" -- \
  --probe -4 -d 4 --allow 10.20.0.0/24 --allow mac:52:54:00:00:00:01 --allow mac:52:54:00:00:00:02
expect "JSON output" 2 '"code": "rogue-server"' '"exit_code": 2' -- --probe -4 -d 4 --allow 10.20.0.1 --json

# Passive capture: a DHCP client in the monitoring namespace triggers the
# servers while rogue-dhcp only listens, and the capture is saved as pcap.
(
  sleep 1
  ip netns exec "$MON" python3 - "$HERE/src" <<'EOF'
import socket, sys
sys.path.insert(0, sys.argv[1])
from rogue_dhcp import dhcp4, packet
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("eth0", 0))
mac = bytes.fromhex(open("/sys/class/net/eth0/address").read().strip().replace(":", ""))
s.send(packet.build_ipv4_udp_frame(mac, b"\xff" * 6, "0.0.0.0", "255.255.255.255", 68, 67,
                                   dhcp4.build_discover(0x1234, mac)))
EOF
) &
expect "passive listen + pcap" 2 "rogue-server: unauthorised DHCPv4 server 10.20.0.66" -- \
  -4 -d 3 --allow 10.20.0.1 --allow 10.20.0.2 --write "$RUN/capture.pcap"
wait
out="$(PYTHONPATH="$HERE/src" python3 -m rogue_dhcp --pcap "$RUN/capture.pcap" --allow 10.20.0.1 \
  --allow 10.20.0.2 2>&1)" && code=0 || code=$?
if [ "$code" = 2 ] && grep -q "10.20.0.66" <<<"$out"; then
  echo "PASS offline analysis of the saved capture (exit 2)"
else
  echo "FAIL offline analysis of the saved capture (exit $code)"
  FAIL=1
fi
if command -v tcpdump >/dev/null; then
  if tcpdump -nr "$RUN/capture.pcap" 2>/dev/null | grep -q "BOOTP/DHCP, Reply"; then
    echo "PASS tcpdump reads the saved capture"
  else
    echo "FAIL tcpdump cannot read the saved capture"
    FAIL=1
  fi
fi

exit "$FAIL"
