#!/usr/bin/env bash
# Interoperability lab for mail-dns-audit: real NSD authoritative zones
# (signed with ldns-signzone) behind a real validating Unbound resolver, all
# on loopback. Checks that AD-bit handling, DNSSEC failures, multi-string
# TXT records and the SPF/DMARC/DKIM/DANE/TLS-RPT logic behave as expected
# against real servers.
#
# Requirements: nsd, unbound, ldns-keygen/ldns-signzone (ldnsutils),
# openssl, jq, go. Run as a user allowed to bind 127.0.0.1:5300-5301.
# Usage: lab/dns-lab.sh   (from tools/mail-dns-audit)
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
nsd_pid="" unbound_pid=""
cleanup() {
	local p
	for p in $nsd_pid $unbound_pid; do
		kill "$p" 2>/dev/null || true
	done
	rm -rf "$work"
}
trap cleanup EXIT

for bin in nsd unbound ldns-keygen ldns-signzone openssl jq go; do
	command -v "$bin" >/dev/null || { echo "missing: $bin" >&2; exit 2; }
done

cd "$work"
(cd "$here" && go build -o "$work/mail-dns-audit" .)

# A 2048-bit DKIM key: its TXT record needs several character-strings.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out dkim.pem 2>/dev/null
dkim_p="$(openssl pkey -in dkim.pem -pubout -outform DER | base64 -w0)"
dkim_txt="\"v=DKIM1; k=rsa; p=${dkim_p:0:200}\" \"${dkim_p:200:250}\" \"${dkim_p:450}\""
# DANE-EE(3) SPKI(1) SHA-256(1) of a throw-away key.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out mx.pem 2>/dev/null
tlsa="$(openssl pkey -in mx.pem -pubout -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"

zone() { # name body
	cat >"$1.zone" <<EOF
\$ORIGIN $1.
\$TTL 300
@ SOA ns.$1. hostmaster.$1. 1 3600 600 86400 300
@ NS ns.$1.
ns A 127.0.0.1
$2
EOF
}

common_mail() { # name
	cat <<EOF
@ MX 10 mx1.$1.
@ MX 20 mx2.$1.
mx1 A 192.0.2.10
mx1 AAAA 2001:db8::10
mx2 A 192.0.2.20
_dmarc TXT "v=DMARC1; p=reject; rua=mailto:dmarc@$1"
_smtp._tls TXT "v=TLSRPTv1; rua=mailto:tls@$1"
mail._domainkey TXT $dkim_txt
_25._tcp.mx1 TLSA 3 1 1 $tlsa
_25._tcp.mx2 TLSA 3 1 1 $tlsa
EOF
}

zone secure.test "$(common_mail secure.test)
@ TXT \"v=spf1 mx include:_spf.provider.test -all\""
zone plain.test "$(common_mail plain.test)
@ TXT \"v=spf1 mx include:_spf.provider.test -all\""
zone bogus.test "$(common_mail bogus.test)
@ TXT \"v=spf1 -all\""
includes=""
for i in 1 2 3 4 5 6; do includes="$includes include:i$i.provider.test"; done
zone provider.test "_spf TXT \"v=spf1 ip4:198.51.100.0/24 ip6:2001:db8:100::/48 ~all\"
$(for i in 1 2 3 4 5 6; do echo "i$i TXT \"v=spf1 a:host.provider.test ~all\""; done)
host A 198.51.100.1"
zone permerror.test "@ MX 10 mx.permerror.test.
mx A 192.0.2.30
@ TXT \"v=spf1$includes -all\"
_dmarc TXT \"v=DMARC1; p=none\""

sign() { # zone [expiration]
	local zsk ksk
	zsk="$(ldns-keygen -a ECDSAP256SHA256 "$1")"
	ksk="$(ldns-keygen -k -a ECDSAP256SHA256 "$1")"
	ldns-signzone ${2:+-e "$2"} -f "$1.zone" "$1.zone" "$zsk" "$ksk"
	cat "$ksk.ds" >>anchors.ds
}
: >anchors.ds
sign secure.test
# Signatures that expired in 2020: a validating resolver answers SERVFAIL.
sign bogus.test 20200101000000

cat >nsd.conf <<EOF
server:
	ip-address: 127.0.0.1@5300
	username: ""
	zonesdir: "$work"
	database: ""
	pidfile: "$work/nsd.pid"
	xfrdfile: "$work/xfrd.state"
	zonelistfile: "$work/zone.list"
	logfile: "$work/nsd.log"
	verbosity: 1
remote-control:
	control-enable: no
EOF
for z in secure.test plain.test bogus.test provider.test permerror.test; do
	printf 'zone:\n\tname: %s\n\tzonefile: %s.zone\n' "$z" "$z" >>nsd.conf
done

cat >unbound.conf <<EOF
server:
	interface: 127.0.0.1@5301
	username: ""
	chroot: ""
	directory: "$work"
	pidfile: "$work/unbound.pid"
	use-syslog: no
	logfile: "$work/unbound.log"
	do-not-query-localhost: no
	local-zone: "test." nodefault
	trust-anchor-file: "$work/anchors.ds"
	domain-insecure: "plain.test"
	domain-insecure: "provider.test"
	domain-insecure: "permerror.test"
	val-log-level: 2
	module-config: "validator iterator"
remote-control:
	control-enable: no
EOF
for z in secure.test plain.test bogus.test provider.test permerror.test; do
	printf 'stub-zone:\n\tname: "%s"\n\tstub-addr: 127.0.0.1@5300\n' "$z" >>unbound.conf
done

nsd -d -c nsd.conf & nsd_pid=$!
unbound -d -c unbound.conf & unbound_pid=$!
sleep 1.5

audit() { "$work/mail-dns-audit" --resolver 127.0.0.1:5301 --dkim-selector mail --no-dkim-probe --skip mta-sts --json "$@" || true; }

pass=0 fail=0
expect() { # description jq-filter json
	if jq -e "$2" >/dev/null <<<"$3"; then
		pass=$((pass + 1)); echo "ok   - $1"
	else
		fail=$((fail + 1)); echo "FAIL - $1"; jq -c '.[0] | {status, dnssec, findings}' <<<"$3"
	fi
}

out="$(audit secure.test)"
expect "secure.test: DNSSEC validated (AD bit)" '.[0].dnssec == true' "$out"
expect "secure.test: TLSA DNSSEC-validated, DANE active" '[.[0].mx[].dane] == ["active","active"]' "$out"
expect "secure.test: 2048-bit DKIM key from 3 character-strings" '.[0].dkim.keys[0].bits == 2048' "$out"
expect "secure.test: SPF include walked, 2 lookups" '.[0].spf.lookups == 2 and .[0].spf.all == "-all"' "$out"
expect "secure.test: status OK" '.[0].status == "ok"' "$out"

out="$(audit plain.test)"
expect "plain.test: not validated" '.[0].dnssec == false' "$out"
expect "plain.test: TLSA ignored (insecure)" '[.[0].mx[].dane] == ["insecure","insecure"] and .[0].status == "warning"' "$out"

out="$(audit bogus.test)"
expect "bogus.test: expired signatures -> SERVFAIL -> UNKNOWN" '.[0].status == "unknown" and (.[0].findings[0].message | test("SERVFAIL"))' "$out"

out="$(audit permerror.test)"
expect "permerror.test: 12 lookups -> SPF permerror" '.[0].status == "critical" and .[0].spf.lookups == 12' "$out"
expect "permerror.test: DMARC p=none and no rua" '[.[0].findings[] | select(.check=="dmarc") | .severity] == ["warning","warning"]' "$out"

out="$(audit missing.secure.test)"
expect "missing.secure.test: NXDOMAIN (validated denial)" '.[0].status == "critical" and .[0].findings[0].check == "mx"' "$out"

text="$("$work/mail-dns-audit" --resolver 127.0.0.1:5301 --dkim-selector mail --no-dkim-probe --skip mta-sts secure.test || true)"
echo "$text"
echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
