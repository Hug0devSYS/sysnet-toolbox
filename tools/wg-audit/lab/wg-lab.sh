#!/usr/bin/env bash
# Runs wg-audit against a real WireGuard tunnel between two network
# namespaces (kernel module, or wireguard-go when it is not available).
# Needs root, wireguard-tools, iproute2, nftables and python3. Everything is
# created in two throw-away namespaces and removed at exit.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
export PYTHONPATH="$here/src:$here/../nftlint/src"
tmp=$(mktemp -d)
umask 077
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  ip netns del wgaA 2>/dev/null || true
  ip netns del wgaB 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
audit() { python3 -m wg_audit "$@"; }
# expect CODE STATUS ARGS...: finding CODE is present and the exit status matches
expect() {
  local code=$1 status=$2 out rc=0
  shift 2
  out=$(audit --json "$@") || rc=$?
  [ "$rc" = "$status" ] || fail "$code: exit $rc, expected $status: $out"
  [ "$code" = none ] || grep -q "\"code\": \"$code\"" <<<"$out" || fail "$code not reported: $out"
  for f in "$tmp"/*.key "$tmp"/psk; do
    if grep -qF "$(cat "$f")" <<<"$out"; then fail "secret printed"; fi
  done
  echo "ok: $code"
}

for h in A B X; do
  wg genkey >"$tmp/$h.key"
  wg pubkey <"$tmp/$h.key" >"$tmp/$h.pub"
done
wg genpsk >"$tmp/psk"

ip netns add wgaA
ip netns add wgaB
ip link add wgaVA netns wgaA type veth peer name wgaVB netns wgaB
ip -n wgaA addr add 192.0.2.1/24 dev wgaVA
ip -n wgaB addr add 192.0.2.2/24 dev wgaVB
ip -n wgaA link set wgaVA up
ip -n wgaB link set wgaVB up

device() { # namespace interface
  if ! ip -n "$1" link add "$2" type wireguard 2>/dev/null; then
    ip netns exec "$1" wireguard-go -f "$2" >/dev/null 2>&1 &
    pids+=($!)
    for _ in $(seq 50); do [ -S "/run/wireguard/$2.sock" ] && return; sleep 0.1; done
    fail "wireguard-go did not start"
  fi
}
device wgaA wgaudA
device wgaB wgaudB

cat >"$tmp/wgaudA.conf" <<EOF
[Interface]
PrivateKey = $(cat "$tmp/A.key")
ListenPort = 51820
Address = 10.99.0.1/24

# site-b
[Peer]
PublicKey = $(cat "$tmp/B.pub")
PresharedKey = $(cat "$tmp/psk")
AllowedIPs = 10.99.0.2/32

[Peer] # laptop
PublicKey = $(cat "$tmp/X.pub")
AllowedIPs = 10.99.0.3/32
EOF
cat >"$tmp/wgaudB.conf" <<EOF
[Interface]
PrivateKey = $(cat "$tmp/B.key")
Address = 10.99.0.2/24

[Peer]
PublicKey = $(cat "$tmp/A.pub")
PresharedKey = $(cat "$tmp/psk")
AllowedIPs = 10.99.0.0/24
Endpoint = 192.0.2.1:51820
PersistentKeepalive = 25
EOF
strip() { grep -v '^Address' "$1"; }
ip netns exec wgaA wg setconf wgaudA <(strip "$tmp/wgaudA.conf")
ip netns exec wgaB wg setconf wgaudB <(strip "$tmp/wgaudB.conf")
ip -n wgaA addr add 10.99.0.1/24 dev wgaudA
ip -n wgaB addr add 10.99.0.2/24 dev wgaudB
ip -n wgaA link set wgaudA up
ip -n wgaB link set wgaudB up
# Any packet starts the handshake.
ip netns exec wgaB bash -c 'echo hello >/dev/udp/10.99.0.1/9'
for _ in $(seq 50); do
  ip netns exec wgaB wg show wgaudB latest-handshakes | grep -qv $'\t0$' && break
  sleep 0.1
done
ip netns exec wgaB wg show wgaudB latest-handshakes | grep -qv $'\t0$' || fail "tunnel does not work"

dump() { ip netns exec "$1" wg show "$2" dump >"$tmp/$2.txt"; }
dump wgaA wgaudA
dump wgaB wgaudB

# The public key computed from the private key is the one wg computes.
audit --json "$tmp/wgaudA.conf" | grep -qF "\"public_key\": \"$(cat "$tmp/A.pub")\"" || fail "public key"
expect none 0 "$tmp/wgaudA.conf" --dump "$tmp/wgaudA.txt" --expect-up site-b
expect none 0 "$tmp/wgaudB.conf" --dump "$tmp/wgaudB.txt" --expect-up all
expect handshake-never 2 "$tmp/wgaudA.conf" --dump "$tmp/wgaudA.txt" --expect-up laptop
expect handshake-stale 2 "$tmp/wgaudB.conf" --dump "$tmp/wgaudB.txt" --expect-up all --now $(($(date +%s) + 3600))

# The same prefix on two peers: the kernel moves it, as the file check says.
sed 's|10.99.0.3/32|10.99.0.2/32|' "$tmp/wgaudA.conf" >"$tmp/dup.conf"
expect allowedips-duplicate 2 "$tmp/dup.conf"
ip netns exec wgaA wg setconf wgaudA <(strip "$tmp/dup.conf")
[ "$(ip netns exec wgaA wg show wgaudA allowed-ips | grep -F "$(cat "$tmp/B.pub")" | cut -f2)" = "(none)" ] ||
  fail "the kernel kept the prefix on the first peer"
dump wgaA wgaudA
expect config-drift 1 "$tmp/wgaudA.conf" --dump "$tmp/wgaudA.txt"
mkdir "$tmp/d"
cp "$tmp/dup.conf" "$tmp/d/wgaudA.conf"
audit --json "$tmp/d/wgaudA.conf" --dump "$tmp/wgaudA.txt" | grep -q config-drift && fail "drift on the effective state"

# A repeated [Peer] replaces the previous one; the own key is ignored.
{ cat "$tmp/wgaudA.conf"; printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.98.0.0/24\n' "$(cat "$tmp/B.pub")"
  printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.97.0.0/24\n' "$(cat "$tmp/A.pub")"; } >"$tmp/d/wgaudA.conf"
expect peer-duplicate 2 "$tmp/d/wgaudA.conf"
expect peer-is-self 2 "$tmp/d/wgaudA.conf"
ip netns exec wgaA wg setconf wgaudA <(strip "$tmp/d/wgaudA.conf")
dump wgaA wgaudA
out=$(audit --json "$tmp/d/wgaudA.conf" --dump "$tmp/wgaudA.txt" || true)
if grep -q '"config-drift"' <<<"$out"; then fail "model of the kernel: $out"; fi
echo "ok: effective AllowedIPs match the kernel"

# Firewall verdicts on a real ruleset.
ip netns exec wgaA nft -f - <<'EOF'
table inet f {
  chain in { type filter hook input priority 0; policy drop; ct state established,related accept; tcp dport 22 accept; }
}
EOF
ip netns exec wgaA nft -j list ruleset >"$tmp/closed.json"
expect listen-port-filtered 2 "$tmp/wgaudA.conf" --firewall "$tmp/closed.json"
ip netns exec wgaA nft add rule inet f in udp dport 51820 accept
ip netns exec wgaA nft -j list ruleset >"$tmp/open.json"
expect none 0 "$tmp/wgaudA.conf" --firewall "$tmp/open.json"
audit "$tmp/wgaudA.conf" --dump "$tmp/wgaudA.txt" --firewall "$tmp/open.json" -v || true
echo "all lab checks passed"
