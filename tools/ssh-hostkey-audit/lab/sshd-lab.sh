#!/usr/bin/env bash
# Interoperability lab: runs ssh-hostkey-audit against real OpenSSH sshd
# instances on 127.0.0.1 and cross-checks the results with ssh-keygen and
# ssh-keyscan.
#
# Requirements: sshd, ssh-keygen, ssh-keyscan (OpenSSH 8.x/9.x), Go.
# Run as root or as a normal user (sshd runs unprivileged, pre-auth only).
#
#   lab/sshd-lab.sh            build the tool and run every scenario
#   KEEP=1 lab/sshd-lab.sh     keep the lab directory for inspection
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
lab="$(mktemp -d)"
port_base=$((20000 + RANDOM % 20000))
pids=()
pass=0
fail=0

cleanup() {
	for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
	if [ "${KEEP:-0}" = 1 ]; then echo "lab kept in $lab"; else rm -rf "$lab"; fi
}
trap cleanup EXIT

sshd_bin="$(command -v sshd || echo /usr/sbin/sshd)"
for b in "$sshd_bin" ssh-keygen ssh-keyscan go; do
	command -v "$b" >/dev/null || { echo "missing $b" >&2; exit 77; }
done
[ "$(id -u)" = 0 ] && mkdir -p /run/sshd

bin="$lab/ssh-hostkey-audit"
(cd "$here" && go build -o "$bin" .)

ok() { pass=$((pass + 1)); echo "PASS  $*"; }
ko() { fail=$((fail + 1)); echo "FAIL  $*"; }

# start_sshd NAME PORT [extra config lines...]
start_sshd() {
	local name="$1" port="$2"
	shift 2
	local dir="$lab/$name"
	mkdir -p "$dir"
	{
		echo "Port $port"
		echo "ListenAddress 127.0.0.1"
		echo "PidFile $dir/sshd.pid"
		echo "UsePAM no"
		echo "StrictModes no"
		for l in "$@"; do echo "$l"; done
	} >"$dir/sshd_config"
	"$sshd_bin" -D -f "$dir/sshd_config" -E "$dir/sshd.log" &
	pids+=($!)
	for _ in $(seq 50); do
		# Readiness: the identification string is readable (ssh-keyscan
		# would fail on servers restricted to legacy algorithms).
		if timeout 1 bash -c "exec 3<>/dev/tcp/127.0.0.1/$port && head -c 4 <&3" 2>/dev/null | grep -q SSH-; then return 0; fi
		sleep 0.1
	done
	echo "sshd $name did not start:" >&2
	cat "$dir/sshd.log" >&2
	return 1
}

keys="$lab/keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N '' -C lab -f "$keys/ed25519"
ssh-keygen -q -t rsa -b 3072 -N '' -C lab -f "$keys/rsa"
ssh-keygen -q -t ecdsa -b 256 -N '' -C lab -f "$keys/ecdsa256"
ssh-keygen -q -t ecdsa -b 521 -N '' -C lab -f "$keys/ecdsa521"
ssh-keygen -q -t ed25519 -N '' -C lab -f "$keys/ed25519-new"
ssh-keygen -q -t ed25519 -N '' -C ca -f "$keys/ca"

fp() { ssh-keygen -lf "$1" | awk '{print $2}'; }

# 1. Every key exchange method the scanner implements, against a server
#    restricted to that method: keys collected, signatures verified and
#    fingerprints identical to ssh-keygen.
p=$port_base
for kex in curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 \
	ecdh-sha2-nistp521 diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 \
	diffie-hellman-group18-sha512 diffie-hellman-group14-sha1 diffie-hellman-group1-sha1; do
	p=$((p + 1))
	if ! start_sshd "kex-$kex" "$p" "KexAlgorithms $kex" "HostKey $keys/ed25519" "HostKey $keys/rsa" \
		"HostKey $keys/ecdsa256" "HostKey $keys/ecdsa521" "HostKeyAlgorithms +ssh-rsa"; then
		ko "kex $kex: sshd refused the configuration"
		continue
	fi
	out="$("$bin" --json "127.0.0.1:$p" || true)"
	got="$(printf '%s' "$out" | python3 -c '
import json,sys
r=json.load(sys.stdin)[0]
ks=[k for k in r["host_keys"] if k.get("signature_verified")]
print(" ".join(sorted({k["fingerprint"] for k in ks})), "|", " ".join(sorted({k["kex"] for k in ks})))')"
	want="$(printf '%s\n' "$(fp "$keys/ecdsa256.pub")" "$(fp "$keys/ecdsa521.pub")" "$(fp "$keys/ed25519.pub")" "$(fp "$keys/rsa.pub")" | sort | tr '\n' ' ' | sed 's/ $//')"
	if [ "$got" = "$want | $kex" ]; then ok "kex $kex: 4 keys verified, fingerprints match ssh-keygen"; else ko "kex $kex: got '$got' want '$want | $kex'"; fi
done

# 2. DSA host key (only where sshd still supports it).
p=$((p + 1))
if ssh-keygen -q -t dsa -N '' -f "$keys/dsa" 2>/dev/null &&
	start_sshd dsa "$p" "HostKey $keys/dsa" "HostKey $keys/ed25519" "HostKeyAlgorithms +ssh-dss" 2>/dev/null; then
	out="$("$bin" --json "127.0.0.1:$p" || true)"
	if printf '%s' "$out" | grep -q '"DSA host key' &&
		printf '%s' "$out" | grep -q "$(fp "$keys/dsa.pub")"; then
		ok "DSA host key collected, verified and reported critical"
	else ko "DSA host key not reported"; fi
else
	echo "SKIP  DSA (not supported by this OpenSSH build)"
fi

# 3. Reference server for the known_hosts, baseline and certificate tests.
ssh-keygen -q -s "$keys/ca" -I web01 -h -n web01.lab,127.0.0.1 -V -1d:+60d "$keys/ed25519.pub"
ref=$((p + 1))
start_sshd ref "$ref" "HostKey $keys/ed25519" "HostKey $keys/rsa" "HostCertificate $keys/ed25519-cert.pub"
target="127.0.0.1:$ref"

ssh-keyscan -p "$ref" 127.0.0.1 2>/dev/null >"$lab/kh_good"
code=0
"$bin" --known-hosts "$lab/kh_good" --ignore protocol,mac,post-quantum "$target" >"$lab/out" || code=$?
if [ "$code" = 0 ]; then ok "known_hosts from ssh-keyscan: OK"; else ko "known_hosts from ssh-keyscan: exit $code"; cat "$lab/out"; fi

cp "$lab/kh_good" "$lab/kh_hashed"
ssh-keygen -q -H -f "$lab/kh_hashed" >/dev/null 2>&1
code=0
"$bin" --known-hosts "$lab/kh_hashed" --ignore protocol,mac,post-quantum "$target" >"$lab/out" || code=$?
if [ "$code" = 0 ]; then ok "hashed known_hosts (ssh-keygen -H) matched"; else ko "hashed known_hosts: exit $code"; cat "$lab/out"; fi

# Same host, different ed25519 key recorded: HOST KEY CHANGED.
grep -v ed25519 "$lab/kh_good" >"$lab/kh_changed"
echo "[127.0.0.1]:$ref $(cut -d' ' -f1,2 "$keys/ed25519-new.pub")" >>"$lab/kh_changed"
code=0
"$bin" --known-hosts "$lab/kh_changed" "$target" >"$lab/out" || code=$?
if [ "$code" = 2 ] && grep -q "HOST KEY CHANGED" "$lab/out"; then ok "changed key in known_hosts: CRITICAL"; else ko "changed key: exit $code"; cat "$lab/out"; fi

# @revoked
{ cat "$lab/kh_good"; echo "@revoked * $(cut -d' ' -f1,2 "$keys/rsa.pub")"; } >"$lab/kh_revoked"
code=0
"$bin" --known-hosts "$lab/kh_revoked" "$target" >"$lab/out" || code=$?
if [ "$code" = 2 ] && grep -q "@revoked" "$lab/out"; then ok "@revoked key: CRITICAL"; else ko "@revoked: exit $code"; cat "$lab/out"; fi

# @cert-authority only: the certificate is trusted, the plain keys are
# reported as not recorded but the host counts as known.
echo "@cert-authority * $(cut -d' ' -f1,2 "$keys/ca.pub")" >"$lab/kh_ca"
"$bin" --known-hosts "$lab/kh_ca" "$target" >"$lab/out" || true
if ! grep -q "not in known_hosts" "$lab/out"; then ok "@cert-authority recognised for the host certificate"; else ko "@cert-authority"; cat "$lab/out"; fi

# --write-known-hosts output is usable by OpenSSH and equals ssh-keyscan.
"$bin" --write-known-hosts "$lab/kh_written" "$target" >/dev/null || true
a="$(ssh-keygen -lf "$lab/kh_written" | awk '{print $2}' | sort -u)"
b="$(ssh-keygen -lf "$lab/kh_good" | awk '{print $2}' | sort -u)"
if [ -n "$a" ] && [ "$a" = "$b" ] && ssh-keygen -F "[127.0.0.1]:$ref" -f "$lab/kh_written" >/dev/null; then
	ok "--write-known-hosts readable by ssh-keygen, same keys as ssh-keyscan"
else ko "--write-known-hosts: '$a' vs '$b'"; fi
"$bin" --write-known-hosts "$lab/kh_written_h" --hash "$target" >/dev/null || true
if ssh-keygen -F "[127.0.0.1]:$ref" -f "$lab/kh_written_h" >/dev/null; then ok "--hash output found by ssh-keygen -F"; else ko "--hash output"; fi

# 4. Baseline: record, then rotate the ed25519 key.
"$bin" --baseline "$lab/base.json" --update-baseline "$target" >/dev/null || true
code=0
"$bin" --baseline "$lab/base.json" --ignore mac,post-quantum,protocol "$target" >"$lab/out" || code=$?
if [ "$code" = 0 ]; then ok "baseline recorded and matched"; else ko "baseline match: exit $code"; cat "$lab/out"; fi
rot=$((ref + 1))
start_sshd rotated "$rot" "HostKey $keys/ed25519-new" "HostKey $keys/rsa"
python3 - "$lab/base.json" "127.0.0.1:$ref" "127.0.0.1:$rot" <<'EOF'
import json, sys
b = json.load(open(sys.argv[1]))
b["hosts"][sys.argv[3]] = b["hosts"].pop(sys.argv[2])
json.dump(b, open(sys.argv[1], "w"))
EOF
code=0
"$bin" --baseline "$lab/base.json" "127.0.0.1:$rot" >"$lab/out" || code=$?
if [ "$code" = 2 ] && grep -q "HOST KEY CHANGED since the baseline" "$lab/out"; then ok "rotated key against baseline: CRITICAL"; else ko "baseline rotation: exit $code"; cat "$lab/out"; fi
"$bin" --baseline "$lab/base.json" --update-baseline "127.0.0.1:$rot" >/dev/null 2>"$lab/err" || true
if grep -q "kept its previous keys" "$lab/err"; then ok "--update-baseline refuses a changed key without --accept-changed"; else ko "update-baseline safety"; fi

# 5. Certificates: expired, and principal mismatch.
cp "$keys/ed25519.pub" "$keys/exp.pub"
cp "$keys/ed25519" "$keys/exp"
ssh-keygen -q -s "$keys/ca" -I old -h -n 127.0.0.1 -V 20200101:20200201 "$keys/exp.pub"
ce=$((rot + 1))
start_sshd expired "$ce" "HostKey $keys/exp" "HostCertificate $keys/exp-cert.pub"
code=0
"$bin" "127.0.0.1:$ce" >"$lab/out" || code=$?
if [ "$code" = 2 ] && grep -q "certificate expired on 2020-0[12]" "$lab/out"; then ok "expired host certificate: CRITICAL"; else ko "expired cert: exit $code"; cat "$lab/out"; fi
if grep -q '"localhost" is not among' <("$bin" "localhost:$ref" || true); then ok "principal mismatch reported"; else ko "principal mismatch"; fi

# 6. Hardened configuration: nothing above INFO.
hard=$((ce + 1))
start_sshd hardened "$hard" "HostKey $keys/ed25519" "HostKey $keys/rsa" \
	"KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org" \
	"Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr" \
	"MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com" \
	"HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256"
code=0
"$bin" --known-hosts <(ssh-keyscan -p "$hard" 127.0.0.1 2>/dev/null) "127.0.0.1:$hard" >"$lab/out" || code=$?
if [ "$code" = 0 ]; then ok "hardened sshd: OK"; else ko "hardened sshd: exit $code"; cat "$lab/out"; fi

# 7. Terrapin: chacha20 without strict KEX cannot be produced with OpenSSH
#    >= 9.6 (always strict); covered by unit tests. Unreachable port:
code=0
"$bin" --timeout 2s "127.0.0.1:$((hard + 50))" >"$lab/out" 2>&1 || code=$?
if [ "$code" = 3 ]; then ok "closed port: UNKNOWN"; else ko "closed port: exit $code"; fi

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
