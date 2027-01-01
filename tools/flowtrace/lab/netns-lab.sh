#!/usr/bin/env bash
# End-to-end lab for flowtrace: a load-balanced diamond built from network
# namespaces and Linux multipath routing (L4 hash policy):
#
#                      .-- r2a (10.98.1.2 | 10.98.3.1) --.
#   cli 10.98.0.2 -- r1                                    r3 -- srv 10.98.5.2
#                      '-- r2b (10.98.2.2 | 10.98.4.1) --'
#
# flowtrace runs from "cli" against "srv" in several scenarios (healthy
# ECMP, dead member, filtering member, silent PMTUD black hole on one
# member, working PMTUD, default ICMP rate limiting, routing loop), and the
# JSON output and exit code are asserted.
#
# Requires root (ip netns), iproute2, nftables, python3 and Go. It only
# touches the namespaces it creates (prefix "ftlab-") and removes them on
# exit. Usage: sudo lab/netns-lab.sh   (FTLAB_SHOW=1 also prints text reports)
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
nss=(ftlab-cli ftlab-r1 ftlab-r2a ftlab-r2b ftlab-r3 ftlab-srv)

cleanup() {
	for ns in "${nss[@]}"; do
		ip netns del "$ns" 2>/dev/null || true
	done
	rm -rf "$work"
}
trap cleanup EXIT

for bin in ip nft python3 go; do
	command -v "$bin" >/dev/null || { echo "missing $bin" >&2; exit 3; }
done
if [ "$(id -u)" -ne 0 ]; then
	echo "run as root (needs ip netns)" >&2
	exit 3
fi

(cd "$here" && go build -o "$work/flowtrace" .)

for ns in "${nss[@]}"; do
	ip netns add "$ns"
	ip -n "$ns" link set lo up
done
in_ns() { local ns="$1"; shift; ip netns exec "ftlab-$ns" "$@"; }

# link <ns1> <if1> <addr1/len> <ns2> <if2> <addr2/len>
link() {
	ip link add "$2" netns "ftlab-$1" type veth peer name "$5" netns "ftlab-$4"
	in_ns "$1" ip addr add "$3" dev "$2"
	in_ns "$4" ip addr add "$6" dev "$5"
	in_ns "$1" ip link set "$2" up
	in_ns "$4" ip link set "$5" up
}
link cli c0 10.98.0.2/24 r1 r1c 10.98.0.1/24
link r1 r1a 10.98.1.1/24 r2a a0 10.98.1.2/24
link r1 r1b 10.98.2.1/24 r2b b0 10.98.2.2/24
link r2a a1 10.98.3.1/24 r3 r3a 10.98.3.2/24
link r2b b1 10.98.4.1/24 r3 r3b 10.98.4.2/24
link r3 r3s 10.98.5.1/24 srv s0 10.98.5.2/24

for ns in r1 r2a r2b r3; do
	in_ns "$ns" sysctl -qw net.ipv4.ip_forward=1
	in_ns "$ns" sysctl -qw net.ipv4.conf.all.rp_filter=0
	in_ns "$ns" sysctl -qw net.ipv4.conf.default.rp_filter=0
	# Deterministic ICMP for most scenarios; the rate-limit scenario
	# restores the Linux default.
	in_ns "$ns" sysctl -qw net.ipv4.icmp_ratelimit=0
done
in_ns srv sysctl -qw net.ipv4.icmp_ratelimit=0
in_ns cli sysctl -qw net.ipv4.ping_group_range="0 2147483647"

in_ns cli ip route add default via 10.98.0.1
in_ns r1 sysctl -qw net.ipv4.fib_multipath_hash_policy=1
in_ns r1 ip route add 10.98.5.0/24 nexthop via 10.98.1.2 nexthop via 10.98.2.2
in_ns r1 ip route add 10.98.3.0/24 via 10.98.1.2
in_ns r1 ip route add 10.98.4.0/24 via 10.98.2.2
in_ns r2a ip route add default via 10.98.1.1
in_ns r2a ip route add 10.98.5.0/24 via 10.98.3.2
in_ns r2b ip route add default via 10.98.2.1
in_ns r2b ip route add 10.98.5.0/24 via 10.98.4.2
in_ns r3 ip route add default via 10.98.3.1
in_ns srv ip route add default via 10.98.5.1

fails=0
ft() { in_ns cli "$work/flowtrace" --timeout 300ms --max-gaps 3 --verify 2 "$@"; }

# scenario <name> <expected exit> <python assertion on report r> -- <flowtrace args>
scenario() {
	local name="$1" want="$2" check="$3"
	shift 4
	local out code=0
	out="$(ft --json "$@" 10.98.5.2)" || code=$?
	if [ "${FTLAB_SHOW:-}" = 1 ]; then ft --color never "$@" 10.98.5.2 || true; fi
	if [ "$code" != "$want" ]; then
		echo "FAIL $name: exit $code, want $want"
		echo "$out" | head -c 4000
		fails=$((fails + 1))
		return
	fi
	if ! printf '%s' "$out" | python3 -c '
import json, sys
r = json.load(sys.stdin)[0]
codes = {f["code"]: f for f in r["findings"]}
paths = r["paths"]
ok = '"$check"'
if not ok:
    print(json.dumps({"summary": r["summary"], "findings": r["findings"],
        "paths": [{k: p.get(k) for k in ("id", "reached", "last_address", "mtu", "flows")} for p in paths]}, indent=1))
    sys.exit(1)
'; then
		echo "FAIL $name: assertion failed"
		fails=$((fails + 1))
		return
	fi
	echo "ok   $name"
}

scenario "healthy ECMP (udp)" 0 \
	'len(paths) == 2 and all(p["reached"] and p["target_ttl"] == 4 for p in paths) and "10.98.1.2" in str(paths) and "10.98.2.2" in str(paths)' \
	-- --flows 16
scenario "healthy (icmp)" 0 \
	'all(p["reached"] for p in paths) and r["method"] == "icmp"' \
	-- --method icmp --flows 8
scenario "pinned source ports" 0 \
	'[f["key"] for f in r["flows"]] == list(range(41000, 41008))' \
	-- --flows 8 --sport-base 41000

in_ns r2b nft add table ip lab
in_ns r2b nft add chain ip lab forward_chain '{ type filter hook forward priority 0; policy accept; }'
in_ns r2b nft add rule ip lab forward_chain ip daddr 10.98.5.2 drop
scenario "dead member drops silently" 2 \
	'"partial-reach" in codes and any((not p["reached"]) and p["last_address"] == "10.98.2.2" for p in paths) and any(p["reached"] for p in paths)' \
	-- --flows 16
in_ns r2b nft flush chain ip lab forward_chain
in_ns r2b nft add rule ip lab forward_chain ip daddr 10.98.5.2 reject with icmp type admin-prohibited
scenario "filtering member rejects" 2 \
	'codes.get("rejected", {}).get("severity") == "critical" and "hop 2 (10.98.2.2), which refuses to forward" in codes["rejected"]["message"]' \
	-- --flows 16
in_ns r2b nft flush chain ip lab forward_chain

# r2b's link towards r3 has MTU 1400; r2b does not send fragmentation needed.
# (r3 answers from 10.98.3.2 on both paths: Linux sources ICMP errors from
# the interface of the route back to the sender unless
# net.ipv4.icmp_errors_use_inbound_ifaddr=1.)
in_ns r2b ip link set b1 mtu 1400
in_ns r2b nft add chain ip lab output_chain '{ type filter hook output priority 0; policy accept; }'
in_ns r2b nft add rule ip lab output_chain icmp type destination-unreachable icmp code frag-needed drop
scenario "PMTUD black hole on one member" 2 \
	'"black-hole" in codes and "mtu-mismatch" in codes and any(p["mtu"] and p["mtu"]["state"] == "black-hole" and p["mtu"]["pmtu"] == 1400 and p["mtu"]["black_hole"]["after_address"] == "10.98.2.2" and p["mtu"]["black_hole"]["before_ttl"] == 3 for p in paths) and any(p["mtu"] and p["mtu"]["pmtu"] == 1500 for p in paths)' \
	-- --flows 16 --mtu
in_ns r2b nft flush chain ip lab output_chain
scenario "PMTUD working on one member" 1 \
	'"black-hole" not in codes and "mtu-mismatch" in codes and any(p["mtu"]["state"] == "working" and p["mtu"]["signalled_by"] == "10.98.2.2" and p["mtu"]["signalled_mtu"] == 1400 for p in paths)' \
	-- --flows 16 --mtu
in_ns r2b ip link set b1 mtu 1500

# Linux default ICMP rate limiting (burst 6, then 1/s per source) on every
# router and on the target: silent hops must not become unreachability.
for ns in r1 r2a r2b r3 srv; do in_ns "$ns" sysctl -qw net.ipv4.icmp_ratelimit=1000; done
scenario "default ICMP rate limiting" 0 \
	'all(p["reached"] for p in paths) and "partial-reach" not in codes and 1 <= len(paths) <= 3' \
	-- --flows 16 --timeout 1s --max-gaps 4
for ns in r1 r2a r2b r3 srv; do in_ns "$ns" sysctl -qw net.ipv4.icmp_ratelimit=0; done

# Routing loop behind r2b: r3 sends srv traffic arriving from r2b back to r2b.
in_ns r3 ip route replace 10.98.5.0/24 via 10.98.4.1
in_ns r2b ip route replace 10.98.5.0/24 via 10.98.4.2
scenario "routing loop" 2 \
	'"loop" in codes' \
	-- --flows 4 --max-ttl 12
in_ns r3 ip route replace 10.98.5.0/24 dev r3s

if [ "$fails" -gt 0 ]; then
	echo "$fails scenario(s) failed"
	exit 1
fi
echo "all scenarios passed"
