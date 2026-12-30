# dns-cutover-check

Pre-flight check before moving a DNS zone to new authoritative servers — a
new DNS provider, a new hidden primary and secondaries, a migration from
BIND to a managed service. It asks **every name and type of the zone** to
every current (old) and every future (new) server, compares the answers the
way a resolver will see them once the delegation is switched, and tells you
what would break *before* you change the NS records at the registrar.

Typical surprises it catches: records lost by the provider's import tool
(SRV, CAA, TXT longer than 255 bytes, wildcards), CNAMEs silently turned
into flattened A records, empty non-terminals answered with NXDOMAIN (which
hides a whole subtree from RFC 8020 resolvers), sub-delegations forgotten,
a new SOA with a 1-hour negative TTL, the new zone still listing the old
provider's NS, a new server that has not loaded the zone yet — and the
classic outage: **DS records at the parent that match no key of the new
provider**, which makes the zone bogus for every validating resolver the
moment the delegation moves.

It complements [`dnsdoctor`](../dnsdoctor/) (the live delegation after the
switch), [`zonelint`](../zonelint/) (the zone file itself) and
`zone-diff` (planned, see the roadmap). One static binary, Go standard
library only; wire format, transport and DNSSEC code are shared copies of
`dnsdoctor`'s, the zone-file parser is `zonelint`'s.

## What it checks

| Check ID | What is detected | Severity |
|----------|------------------|----------|
| `new-unusable` | a new server times out, refuses the zone, answers SERVFAIL or without the AA bit | critical |
| `old-unusable` | an old server does not answer for the zone (its answers are not used as reference) | warning |
| `missing` | an RRset served by the old servers is absent (NXDOMAIN/NODATA) on a new server | critical |
| `rrset-differs` | the new server serves different records for a name and type | critical |
| `cname-flattened` | the old servers answer with a CNAME, the new server with flattened addresses (ALIAS/ANAME) | warning |
| `cname-introduced` | the new server answers with a CNAME where the old servers serve records | warning |
| `txt-split-differs` | TXT character-strings are split differently (same joined text: fine for SPF/DKIM, not for every consumer) | warning |
| `nxdomain-cut` | the new server answers NXDOMAIN for a name that exists (empty non-terminal) on the old servers: RFC 8020 resolvers then deny every name below it | critical |
| `negative-differs` | NODATA on the new server where the old servers answer NXDOMAIN | warning |
| `extra` | the new server serves records that the old servers do not | warning |
| `referral-differs` | a delegation to a child zone has different name servers on the new side | critical |
| `ttl-differs` | the same records are served with a different TTL | warning |
| `old-inconsistent` | the old servers disagree with each other for a name and type (the first usable answer is the reference) | warning |
| `wildcard-differs` | a name that does not exist in the zone (random probe) gets a different answer, so wildcard or NXDOMAIN behaviour changes | critical |
| `soa` | SOA serial, primary name server and negative-caching TTL on each side | info |
| `soa-negative-ttl` | the SOA MINIMUM (negative-caching TTL, RFC 2308) differs between old and new | warning |
| `new-serial-drift` | the new servers serve different SOA serials (zone not fully replicated) | warning |
| `new-apex-ns` | the apex NS RRset served by the new servers does not match the new servers, or still names old servers | warning |
| `delegation` | the delegation currently published by the parent zone, with its TTL | info |
| `delegation-not-old` | the parent does not delegate to the old servers given: the reference may not be what clients see today | warning |
| `parent-unavailable` | the parent zone could not be queried: DS and delegation checks skipped | info |
| `dnssec-new-unsigned` | the parent publishes DS records but the new servers serve no DNSKEY: the zone turns bogus for validating resolvers | critical |
| `dnssec-ds-mismatch` | no DS at the parent matches a DNSKEY served by the new servers: the zone turns bogus | critical |
| `dnssec-new-bogus` | the new servers' DNSKEY or SOA signatures do not validate (missing, expired, wrong key) | critical |
| `dnssec-not-cross-signed` | multi-signer transition (RFC 8901): a provider's zone signing key is missing from the other provider's DNSKEY RRset | warning |
| `dnssec-ds-to-publish` | the new servers sign the zone but the parent has no DS: DS records to publish after the switch | info |
| `dnssec-going-unsigned` | the old servers sign the zone, the new ones do not (no DS at the parent) | info |
| `family-skipped` | a server address was not compared because this host has no route to its address family | info |
| `coverage` | how many names and types were compared, and where they came from | info |

Records are compared as RRsets: order, letter case and name compression do
not matter, RDATA with embedded names (NS, CNAME, MX, PTR, SRV, DNAME) is
decoded, unknown types are compared byte for byte. When several new
servers give the same answer the finding lists them together.

How each name is queried:

- every (name, type) of the source, except DNSSEC records (`RRSIG`, `NSEC*`,
  `DNSKEY`, `CDS`, `CDNSKEY`), `ZONEMD`, the apex `SOA` and `NS` (dedicated
  checks), glue and data occluded below a delegation;
- an `A` query for each CNAME owner (detects flattening/ALIAS);
- an `A` query for every **empty non-terminal** (`_tcp.example.com` when only
  `_sip._tcp.example.com` exists) — it must be NODATA, not NXDOMAIN;
- **random-name probes** (`dns-cutover-probe-<random>`) below the apex and
  below each wildcard parent, so wildcard and NXDOMAIN behaviour is compared
  even for names nobody listed;
- delegations to child zones as referrals (the NS set in the authority
  section), and the DS at each delegation from the parent side.

DNSSEC transition, from the DS published by the parent zone (found through
the recursive resolver, or `--parent-server`):

- DS at the parent and no DNSKEY on the new side → `dnssec-new-unsigned`
  (remove the DS and wait for its TTL, or sign at the new provider first);
- DS at the parent matching no key that signs the new DNSKEY RRset →
  `dnssec-ds-mismatch`;
- DNSKEY RRset or SOA signature on the new side that does not validate
  (expired, not yet valid, unknown key) → `dnssec-new-bogus`
  (RSA/SHA-1/SHA-256/SHA-512, ECDSA P-256/P-384, Ed25519);
- both providers sign with different keys (RFC 8901 multi-signer): each
  provider's ZSK must be published in the other's DNSKEY RRset, otherwise
  resolvers holding one side's DNSKEY in cache fail on the other side's
  signatures → `dnssec-not-cross-signed`;
- no DS yet and the new provider signs → the DS records to publish after the
  switch (`dnssec-ds-to-publish`, SHA-256 of the KSKs).

## Installation

```sh
cd tools/dns-cutover-check
go build -trimpath -ldflags "-s -w" -o dns-cutover-check .
# or: go install github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check@latest
```

Go 1.22 or later, no dependencies outside the standard library.

## Usage

```text
dns-cutover-check --old SERVERS --new SERVERS [--zone-file F | --axfr | --names F] [flags] <zone>
```

`SERVERS` is a comma-separated list (the flag can be repeated) of host names
or addresses with an optional port: `ns1.example.net`, `192.0.2.53`,
`[2001:db8::53]:5353`. Host names are resolved with the system resolver and
**every address** is compared; an address family the host has no route to
is reported as `family-skipped` (use `-4`/`-6` to choose).

The names come from one source:

| Source | Use when |
|--------|----------|
| `--zone-file FILE` | You have the zone file you imported (or exported) — the most complete. `$INCLUDE`, `$GENERATE` and RFC 3597 syntax are supported; a syntax error stops the run (a partly read zone would silently shrink the comparison). |
| `--axfr` | The old servers allow zone transfers to this host (`--axfr-from` picks another server, e.g. the hidden primary). |
| `--names FILE` | Neither is possible (managed providers without export): one `name [TYPE...]` per line, relative to the zone, `@` for the apex, `#`/`;` comments; no type means `A AAAA MX TXT`. |
| *(none)* | Quick check of the apex (`A AAAA MX TXT CAA`), `www` and `_dmarc` only. |

| Flag | Default | Meaning |
|------|---------|---------|
| `--old`, `--new` | — | Current and future authoritative servers (required). |
| `--resolver ADDR` | first `nameserver` of `/etc/resolv.conf` | Recursive resolver used only to locate the parent zone's servers. |
| `--parent-server ADDR` | — | Query these parent-zone servers directly (repeatable). |
| `--no-parent` | off | Skip the current delegation and DS checks. |
| `-4` / `-6` | both | Use only one address family. |
| `--timeout` / `--retries` | `3s` / `1` | Per attempt; UDP with TCP fallback on truncation. |
| `--rate` | `100` | Maximum queries per second over all servers (be polite to providers; `0` = unlimited). |
| `--concurrency` | `8` | Names compared in parallel. |
| `--deadline` | `15m` | Overall limit; exit 3 when exceeded. |
| `--json` | off | Full report as JSON (every finding, nothing truncated). |
| `--min-severity` | `info` | Hide lower severities in text output (exit code unchanged). |
| `--max-per-check` | `20` | Findings shown per check in text output (`0` = all). |
| `--list-checks`, `--version` | | |

Exit codes: `0` ready, `1` warnings only (behaviour changes, nothing breaks),
`2` critical (switching now breaks something), `3` unknown (usage error,
unreadable source, AXFR refused, no old server answering, deadline).

### Examples

Before moving `example.com` from in-house BIND to a managed provider, with
the zone file that was imported:

```sh
dns-cutover-check --old ns1.example.com,ns2.example.com \
  --new ns-12.provider.net,ns-34.provider.net \
  --zone-file /etc/bind/zones/db.example.com example.com
```

```text
dns-cutover-check example.com.  CRITICAL
  old: ns1.example.com (192.0.2.1), ns2.example.com (192.0.2.2)
  new: ns-12.provider.net (198.51.100.12), ns-34.provider.net (198.51.100.34)
  delegation (com. via 192.5.6.30:53): ns1.example.com. ns2.example.com., TTL 172800, 1 DS (TTL 86400)
  compared: 412 queries from zone file /etc/bind/zones/db.example.com

CRITICAL [dnssec-ds-mismatch] example.com. DNSKEY @ ns-12.provider.net (198.51.100.12)
         no DS at the parent matches a DNSKEY of this server that signs the DNSKEY RRset: the chain of trust breaks after the switch. Add the new provider's KSK as DS (and wait for the DS TTL, 24h (1d)) before switching, or import the current KSK at the new provider
         old: 31589 13 2 3b7f...
         new: KSK 40211/ECDSAP256SHA256 | ZSK 1187/ECDSAP256SHA256

CRITICAL [missing] _sip._tcp.example.com. SRV @ ns-12.provider.net (198.51.100.12),ns-34.provider.net (198.51.100.34)
         1 record(s) on the old servers, NXDOMAIN on the new server
         old: 10 5 5060 sip.example.com.

CRITICAL [nxdomain-cut] _tcp.example.com. A @ ns-12.provider.net (198.51.100.12),ns-34.provider.net (198.51.100.34)
         the name exists (NODATA) on the old servers but the new server answers NXDOMAIN: resolvers applying RFC 8020 will deny every name below it

WARNING  [cname-flattened] shop.example.com. A @ ns-12.provider.net (198.51.100.12),ns-34.provider.net (198.51.100.34)
         the old servers answer with a CNAME, the new server with A records (CNAME flattening/ALIAS): ...
         old: CNAME shops.myshopify.com.
         new: 23.227.38.65

WARNING  [soa-negative-ttl] example.com. SOA
         negative-caching TTL (SOA MINIMUM) changes from 300 to 3600: NXDOMAIN answers are cached longer

INFO     [delegation] example.com. NS @ 192.5.6.30:53
         the parent delegates to ns1.example.com., ns2.example.com. with TTL 172800 (resolvers may keep using the old servers for up to 48h (2d) after the switch: keep the old provider serving at least that long); 1 DS record(s), TTL 86400

Verdict: NOT READY - switching the delegation now breaks 3 thing(s) listed as CRITICAL.
```

Nightly in CI while the migration is prepared (zone transfer from the hidden
primary, JSON for the pipeline):

```sh
dns-cutover-check --old ns1.example.com --new ns-12.provider.net \
  --axfr --axfr-from 10.0.0.53 --json example.com > cutover.json
```

Provider without zone export, names listed by hand:

```sh
cat > names.txt <<'TXT'
@        A AAAA MX TXT CAA
www      A AAAA
_dmarc   TXT
selector1._domainkey TXT
_sip._tcp SRV
TXT
dns-cutover-check --old ns1.old.net --new ns1.new.net --names names.txt example.com
```

## Recommended cut-over sequence

1. Lower the TTLs that matter (and note the parent NS TTL shown by the
   `delegation` finding — often 48 h for `.com`, you cannot lower it).
2. Load the zone at the new provider and run this tool until it reports no
   critical finding; resolve warnings consciously.
3. Signed zone: either move to a multi-signer setup (RFC 8901: both
   providers' ZSKs in both DNSKEY RRsets, both KSKs as DS) or go insecure
   first (remove the DS, wait for the DS TTL), switch, then re-sign.
4. Switch the NS at the registrar; keep the old provider serving the same
   data for at least the parent NS TTL; then run `dnsdoctor`.

## Limits

- The old servers are the reference. If they are already gone, compare a
  zone file against the new servers (`--reference` mode, on the roadmap) — this release
  needs both sides answering.
- Only names from the source and the probes are compared: names that exist
  only at one provider and are not in the source are invisible (except
  through wildcard probes). Use `--axfr` on both sides in turn to compare
  both ways.
- Provider-specific behaviour that depends on the client (GeoDNS, latency
  routing, EDNS Client Subnet) shows as `rrset-differs`; run from the
  relevant location or treat those names separately.
- DNSSEC: NSEC/NSEC3 denial proofs and signatures on every RRset are not
  validated (only the DNSKEY RRset and the SOA); `dnsdoctor` validates the
  full chain after the switch. Algorithms without a Go standard-library
  implementation (GOST, Ed448) are reported as not supported.
- IPv6 servers are compared only from a host with IPv6 connectivity.

## Security

- Sends only DNS queries (UDP, TCP for truncated answers and AXFR) to the
  servers given, the parent zone's servers and one recursive resolver.
  Nothing is written anywhere, no privileges are needed.
- Queries are non-recursive (RD=0) to the authoritative servers and
  rate-limited (`--rate`); point it only at servers of zones you operate.
- AXFR is a normal client request: it succeeds only where transfers are
  allowed to this host, and is bounded (5 million records, `--deadline`).
- Data from the network is escaped before it is printed (no terminal
  control sequences).

## Development

```sh
gofmt -l . && go vet ./... && go test -race ./...
```

The tests run against an in-memory authoritative network (`internal/fakedns`,
with signed zones and RFC 4592 wildcards) — no network access is needed.
