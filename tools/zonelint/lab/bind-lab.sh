#!/usr/bin/env bash
# Zone file snippets are single-quoted on purpose ($TTL, $ORIGIN).
# shellcheck disable=SC2016
# Cross-check zonelint against BIND 9 tools (named-checkzone,
# dnssec-keygen, dnssec-signzone, dnssec-dsfromkey).
#
#   lab/bind-lab.sh [path/to/zonelint]
#
# Needs bind9-utils (Debian/Ubuntu) or bind-utils (RHEL). No root, no
# network: everything happens in a temporary directory.
set -euo pipefail

ZL=${1:-}
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [[ -z "$ZL" ]]; then
	(cd "$here" && go build -o "$work/zonelint" .)
	ZL=$work/zonelint
fi
for t in named-checkzone dnssec-keygen dnssec-signzone dnssec-dsfromkey; do
	command -v "$t" >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS  $*"; }
ko() { fail=$((fail + 1)); echo "FAIL  $*"; }

zl() { # zonelint exit code, never aborts the script
	local rc=0
	"$ZL" "$@" >"$work/out" 2>&1 || rc=$?
	echo "$rc"
}

head='$TTL 1h
$ORIGIN lab.test.
@ SOA ns1 hostmaster 2026122301 3h 15m 2w 1h
  NS ns1
  NS ns2
ns1 A 192.0.2.1
ns2 A 192.0.2.2'

# 1. Load/refuse agreement: whenever named-checkzone refuses a zone,
#    zonelint must exit CRITICAL; clean zones must be OK for both.
declare -A corpus=(
	[clean]="$head
www A 192.0.2.10
@ MX 10 mail
mail A 192.0.2.25
\$GENERATE 1-20 h\$ A 192.0.2.\${100}"
	[syntax-address]="$head
bad A 192.0.2.300"
	[syntax-paren]="$head
x TXT ( \"unbalanced\""
	[cname-and-other]="$head
www CNAME ns1
www TXT \"x\""
	[ns-no-address]="$head
  NS ns3"
	[no-ns]='$TTL 1h
@ SOA ns1.example.net. hm 1 3h 15m 2w 1h
www A 192.0.2.1'
	[bad-ttl]="$head
x 2147483648 A 192.0.2.3"
	[unknown-type]="$head
x BOGUS 1"
	[glue-missing]="$head
sub NS ns.sub"
)
for name in "${!corpus[@]}"; do
	f="$work/$name.zone"
	printf '%s\n' "${corpus[$name]}" >"$f"
	bind_rc=0
	named-checkzone -q -i full lab.test "$f" >/dev/null 2>&1 || bind_rc=$?
	rc=$(zl "$f=lab.test")
	if [[ $bind_rc -ne 0 && $rc -eq 2 ]] || [[ $bind_rc -eq 0 && $rc -eq 0 ]]; then
		ok "corpus $name (named-checkzone rc=$bind_rc, zonelint rc=$rc)"
	elif [[ $bind_rc -eq 0 && $rc -ne 0 ]]; then
		# zonelint may be stricter than BIND, never more lenient.
		ok "corpus $name stricter than BIND (zonelint rc=$rc): $(grep -v '^ *$' "$work/out" | sed -n 2p)"
	else
		ko "corpus $name: named-checkzone rc=$bind_rc but zonelint rc=$rc"; cat "$work/out"
	fi
done

# named-compilezone canonicalises the clean zone: same record count.
named-compilezone -q -o "$work/canon" lab.test "$work/clean.zone" >/dev/null
want=$(grep -c . "$work/canon")
got=$("$ZL" --json "$work/clean.zone=lab.test" | sed -n 's/.*"records": \([0-9]*\).*/\1/p')
if [[ "$got" == "$want" ]]; then ok "record count equals named-compilezone ($want)"; else ko "records $got != $want"; fi

# 2. DNSSEC: zones signed by dnssec-signzone, NSEC and NSEC3.
cd "$work"
child='$TTL 1h
@ SOA ns1 hostmaster 2026122301 3h 15m 2w 1h
  NS ns1
  NS ns2
ns1 A 192.0.2.53
ns2 A 192.0.2.54
www A 192.0.2.80
mail A 192.0.2.25
@ MX 10 mail
* TXT "wildcard"'
printf '%s\n' "$child" >child.zone
ksk=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK child.lab.test)
zsk=$(dnssec-keygen -q -a ECDSAP256SHA256 child.lab.test)
other=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK child.lab.test)
cat "$ksk.key" "$zsk.key" >>child.zone
dnssec-signzone -q -o child.lab.test -e +30d -f child.signed child.zone "$zsk" "$ksk" >/dev/null 2>&1 || dnssec-signzone -o child.lab.test -k "$ksk" -e +30d -f child.signed child.zone "$zsk.key" >/dev/null
dnssec-signzone -q -o child.lab.test -3 - -e +30d -f child.nsec3 child.zone "$zsk" "$ksk" >/dev/null 2>&1

for v in signed nsec3; do
	rc=$(zl --sig-warn 7d "child.$v=child.lab.test")
	if [[ $rc -eq 0 ]] && grep -q 'signed' "$work/out"; then ok "dnssec-signzone ($v) output is clean"; else ko "child.$v rc=$rc"; cat "$work/out"; fi
done
# dnssec-signzone refuses to produce expired signatures: use ldns-signzone.
if command -v ldns-signzone >/dev/null && command -v ldns-keygen >/dev/null; then
	{ echo '$ORIGIN child.lab.test.'; printf '%s\n' "$child"; } >ldns.zone
	lk=$(ldns-keygen -a ECDSAP256SHA256 -k child.lab.test)
	ldns-signzone -i 20200101000000 -e 20200201000000 -f child.expired ldns.zone "$lk"
	rc=$(zl "child.expired=child.lab.test")
	if [[ $rc -eq 2 ]] && grep -q 'rrsig-time.*expired' "$work/out"; then ok "expired signatures (ldns-signzone) are critical"; else ko "expired rc=$rc"; cat "$work/out"; fi
	ldns-signzone -i "$(date -u +%Y%m%d%H%M%S)" -e "$(date -u -d '+2 days' +%Y%m%d%H%M%S)" -f child.soon ldns.zone "$lk"
	rc=$(zl --sig-warn 7d "child.soon=child.lab.test")
	if [[ $rc -eq 1 ]] && grep -q 'expire within 1w' "$work/out"; then ok "signatures expiring in 2 days warn"; else ko "expiring rc=$rc"; cat "$work/out"; fi
else
	echo "SKIP  ldns-signzone not installed (expired signature cases)"
fi

parent_head='$TTL 1h
$ORIGIN lab.test.
@ SOA ns1 hostmaster 2026122301 3h 15m 2w 1h
  NS ns1
  NS ns2
ns1 A 192.0.2.1
ns2 A 192.0.2.2
child NS ns1.child
child NS ns2.child
ns1.child A 192.0.2.53
ns2.child A 192.0.2.54'
{ printf '%s\n' "$parent_head"; dnssec-dsfromkey -1 "$ksk" 2>/dev/null; dnssec-dsfromkey -2 "$ksk"; dnssec-dsfromkey -a SHA-384 "$ksk"; } >parent.zone
rc=$(zl parent.zone=lab.test child.signed=child.lab.test)
if [[ $rc -eq 0 ]]; then ok "DS (SHA-1, SHA-256, SHA-384) from dnssec-dsfromkey match the child DNSKEY"; else ko "ds match rc=$rc"; cat "$work/out"; fi
{ printf '%s\n' "$parent_head"; dnssec-dsfromkey -2 "$other"; } >parent-bad.zone
rc=$(zl parent-bad.zone=lab.test child.signed=child.lab.test)
if [[ $rc -eq 2 ]] && grep -q 'ds-mismatch' "$work/out"; then ok "DS of a key not in the child is critical"; else ko "ds mismatch rc=$rc"; cat "$work/out"; fi
{ printf '%s\n' "$parent_head"; dnssec-dsfromkey -2 "$ksk"; dnssec-dsfromkey -2 "$other"; } >parent-stale.zone
rc=$(zl parent-stale.zone=lab.test child.signed=child.lab.test)
if [[ $rc -eq 1 ]] && grep -q 'stale DS' "$work/out"; then ok "extra DS next to a valid one is a warning"; else ko "stale ds rc=$rc"; cat "$work/out"; fi
if named-checkzone -q -i full lab.test parent.zone; then ok "named-checkzone accepts the parent zone"; else ko "named-checkzone refuses parent.zone"; fi

echo "--- $pass passed, $fail failed"
[[ $fail -eq 0 ]]
