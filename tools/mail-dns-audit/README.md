# mail-dns-audit

Audit everything a domain publishes in DNS for mail — MX, SPF, DMARC, DKIM,
MTA-STS, TLS-RPT and DANE — in one pass, with the limits and corner cases
that break real deliveries: the SPF 10-lookup limit across nested includes,
external DMARC report destinations that never authorised you, an MTA-STS
policy that does not cover a backup MX, TLSA records left behind after a
certificate rollover.

One static binary, Go standard library only, read-only.

## What it checks

| Check | What is detected |
|-------|------------------|
| `mx` | NXDOMAIN; no MX (implicit MX on the domain's address); null MX (RFC 7505), null MX mixed with other MX; MX target that is an IP literal or a CNAME (RFC 2181 10.3); MX hosts without A/AAAA, non-routable addresses; no IPv6 on any MX (info). |
| `spf` | No record, several records, syntax (mechanisms, CIDR lengths, macros, domain-spec) — every permerror of RFC 7208; walks `include`/`redirect` recursively and counts DNS-querying terms against the **10-lookup** and **2 void-lookup** limits (RFC 7208 4.6.4), `mx` with more than 10 MX names, include/redirect loops, includes without SPF; `+all`, `?all`, no `all` (following redirects), terms after `all`, `redirect` ignored because of `all`, deprecated `ptr`, `ip4:0.0.0.0/0`, very broad or private networks. Warns when 9–10 lookups are used. |
| `dmarc` | Policy discovery with the DMARCbis DNS tree walk (no Public Suffix List needed; `--org-domain` to force one); several records, invalid tags/values, missing `p`, `p=none`, `pct` < 100, `t=y`, `sp` weaker than `p`, no `rua`; effective policy for a subdomain (`sp`); **external `rua`/`ruf` destinations** checked for the `<domain>._report._dmarc.<receiver>` authorisation record (RFC 7489 7.1) — without it, receivers silently send nothing. |
| `dkim` | Key records of the selectors you name (`--dkim-selector`), plus a probe of ~30 common selector names (Microsoft 365, Google Workspace, common ESPs/MTAs) unless `--no-dkim-probe`; CNAME delegation to an ESP; syntax, `v` not first, empty `p=` (revoked), RSA < 1024 bits (critical, RFC 8301) and < 2048 bits (warning), Ed25519 (RFC 8463), `h=sha1` only, `t=y` testing flag, several key records for one selector. |
| `mta-sts` | `_mta-sts` TXT (single record, `id` syntax); policy fetched from `https://mta-sts.<domain>/.well-known/mta-sts.txt` with certificate verification and **no redirects** (RFC 8461 3.3); HTTP status, `Content-Type: text/plain`, policy syntax, `mode`, `max_age` (< 1 day, > 1 year); every MX host matched against the `mx:` patterns (critical in `enforce`, warning in `testing`); a policy published without its TXT record. |
| `tls-rpt` | `_smtp._tls` record syntax (`rua` with `mailto:`/`https:`), several records; missing record is a warning when MTA-STS or DANE is in use, info otherwise. |
| `dane` | TLSA at `_25._tcp.<mx>`; whether the MX RRset and the TLSA RRset are DNSSEC-validated (AD bit); usability for SMTP (RFC 7672: PKIX-TA/PKIX-EE usages are unusable, unknown selectors/matching types, wrong digest length); partial DANE coverage; signed zone without TLSA (info). |
| `smtp` (`--smtp`) | EHLO/STARTTLS to every MX host (concurrently): STARTTLS missing (critical when DANE or MTA-STS enforce applies), STARTTLS injection (data before the handshake), TLS < 1.2, **TLSA match against the live chain** (DANE-EE on the leaf, DANE-TA on an issuer that actually signed the chain), PKIX validity for the MX name when MTA-STS applies, certificate expiry (`--cert-warn`, default 14 days). |

## Installation

Requires Go 1.22+ to build. No cgo, no external modules.

```sh
go install github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit@latest

# or from a checkout
cd tools/mail-dns-audit
go build -trimpath -ldflags "-s -w -X github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/cli.Version=0.1.0" -o mail-dns-audit .
```

## Usage

```
mail-dns-audit [flags] <domain> [<domain>...]
mail-dns-audit [flags] --file domains.txt

  -json                 JSON array of reports on stdout
  -file FILE            domains, one per line (# comments; - for stdin)
  -resolver ADDR        recursive resolver ip[:port], repeatable (default: /etc/resolv.conf)
  -resolv-conf FILE     resolv.conf used when -resolver is not given
  -timeout 3s           per-query and HTTPS timeout
  -max-time 60s         overall time budget per domain
  -dkim-selector SEL    DKIM selector to check, repeatable or comma-separated
  -no-dkim-probe        do not try common selector names
  -org-domain DOMAIN    organisational domain for DMARC (replaces the tree walk)
  -skip LIST            checks to skip: mx,spf,dmarc,dkim,mta-sts,tls-rpt,dane
  -smtp                 probe every MX host with EHLO/STARTTLS
  -smtp-port 25         SMTP port for -smtp
  -smtp-timeout 10s     timeout per SMTP probe
  -helo NAME            EHLO name (default: this host's FQDN)
  -cert-warn 14d        certificate expiry warning threshold
  -v                    log every DNS query to stderr
  -version              print version
```

Flags may appear before or after the domains; `--flag` and `-flag` are
equivalent.

### Exit codes (Nagios/Icinga compatible)

| Code | Meaning |
|------|---------|
| 0 | OK (informational notes only) |
| 1 | WARNING: at least one warning |
| 2 | CRITICAL: at least one critical finding |
| 3 | UNKNOWN: usage error, or a check could not complete (resolver failure, time budget, unreachable port 25) and nothing is critical |

A critical finding always wins over an unknown one: a broken SPF record is
not hidden behind a DKIM lookup that timed out.

### Examples

```sh
# Everything, including the live certificates of the MX hosts
mail-dns-audit --smtp example.com

# Your real DKIM selectors, through a local validating resolver
mail-dns-audit --resolver 127.0.0.1 --dkim-selector s2024,s2025 example.com

# Nightly check of all mail domains, JSON for the monitoring pipeline
mail-dns-audit --file /etc/mail/domains.txt --json > /var/lib/mail-audit/$(date +%F).json

# SPF lookups per domain
mail-dns-audit --json --skip dkim,mta-sts,tls-rpt,dane example.com | jq '.[] | {domain, lookups: .spf.lookups}'

# Nagios / Icinga service
command_line  /usr/local/bin/mail-dns-audit --no-dkim-probe --dkim-selector $ARG1$ $HOSTADDRESS$
```

### Sample output

```
example.net  CRITICAL  (0.4s, 57 DNS queries, DNSSEC: unsigned or not validated)
  MX       10 mx1.example.net (192.0.2.10, 2001:db8::10)
  MX       20 mx.backup-provider.example (198.51.100.7)
  SPF      v=spf1 mx include:a.esp.example include:b.esp.example include:c.esp.example include:d.esp.example ptr ~all  (lookups 14/10, void 0/2)
  DMARC    v=DMARC1; p=none; rua=mailto:reports@dmarc-vendor.example
  DKIM     selector1 (rsa 1024)
  MTA-STS  enforce, max_age 604800, mx: mx1.example.net (id 20261101)
  TLS-RPT  -
  findings:
    CRIT  spf      permerror: 14 DNS-querying terms (include, a, mx, ptr, exists, redirect) exceed the limit of 10 (RFC 7208 4.6.4); flatten or remove includes
    CRIT  mta-sts  mx.backup-provider.example: MX host is not covered by any mx pattern of the policy (mx1.example.net): MTA-STS senders will not deliver to it
    WARN  spf      "ptr" mechanism is deprecated (RFC 7208 5.5): slow, unreliable and ignored by some receivers
    WARN  dmarc    policy is p=none: spoofed mail is only reported, never quarantined or rejected
    WARN  dmarc    rua destination mailto:reports@dmarc-vendor.example is in another domain and example.net._report._dmarc.dmarc-vendor.example has no "v=DMARC1" TXT record: receivers will not send these reports (RFC 7489 7.1)
    WARN  dkim     selector1._domainkey.example.net: RSA key of 1024 bits: rotate to 2048 bits (RFC 8301 recommends at least 2048)
    WARN  tls-rpt  no TLS-RPT record (_smtp._tls.example.net): MTA-STS/DANE delivery failures will go unnoticed
```

A DNSSEC-signed domain with DANE, as seen through a validating Unbound
(from the lab below):

```
secure.test  OK  (0.0s, 12 DNS queries, DNSSEC: validated)
  MX       10 mx1.secure.test (192.0.2.10, 2001:db8::10) [DANE active]
  MX       20 mx2.secure.test (192.0.2.20) [DANE active]
  SPF      v=spf1 mx include:_spf.provider.test -all  (lookups 2/10, void 0/2)
  DMARC    v=DMARC1; p=reject; rua=mailto:dmarc@secure.test
  DKIM     mail (rsa 2048)
  MTA-STS  -
  TLS-RPT  v=TLSRPTv1; rua=mailto:tls@secure.test
```

With `--smtp`, `[DANE active]` becomes `[DANE valid]` or `[DANE mismatch]`
and the negotiated TLS version is shown.

The JSON output contains, per domain: `status`, `dnssec`, `mx` (addresses,
TLSA records, DANE state, SMTP probe result), `spf` (record, lookup counts,
effective `all`, include tree), `dmarc` (record, where it was found, parsed
tags, effective policy), `dkim` (keys), `mta_sts` (TXT, policy, TLS-RPT) and
`findings` sorted by severity.

## How it works

- **DNS**: a small caching stub resolver sends recursive queries (RD=1,
  EDNS0, DO=1) to the configured resolvers, retries on timeout, falls back
  to TCP on truncation and to the next resolver on SERVFAIL/REFUSED, and
  follows CNAME chains in the answer. Concurrent identical lookups share one
  query. The DNS wire code is a copy of `dnsdoctor`'s, extended with MX,
  TXT and TLSA.
- **DNSSEC** is taken from the **AD bit** of the recursive resolver, exactly
  like an MTA doing DANE (Postfix, Exim). The tool does not validate
  signatures itself: point `--resolver` at a validating resolver you trust,
  over a trusted path (ideally on the same host). A non-validating resolver
  makes every zone look unsigned (DANE then shows as `insecure`); a zone
  with broken signatures gets SERVFAIL from a validating resolver and the
  audit reports UNKNOWN. Use `dnsdoctor` to diagnose the chain of trust
  itself.
- **SPF counting** is structural: it is the worst case, an evaluation that
  reaches the end of every record (a sender matching nothing). This is what
  breaks first in production, when a new provider include is added. Macros
  cannot be expanded without an SMTP transaction: `exists:%{i}...` counts as
  one lookup and is not resolved.
- **DMARC discovery** follows the DMARCbis tree walk (query the domain, then
  its parents from at most 7 labels down to 2), which needs no Public Suffix
  List. RFC 7489 receivers use the PSL instead; both give the same answer
  for ordinary domains. `--org-domain` forces the organisational domain.
- **MTA-STS** policy fetch: `GET` with the system TLS roots, certificate
  verification on, redirects reported instead of followed, 64 KiB limit.
  The policy is fetched even without the TXT record, to catch a forgotten
  TXT record. The HTTPS request resolves `mta-sts.<domain>` through the
  system resolver, not `--resolver`.
- **SMTP probe** (`--smtp` only): banner, `EHLO`, `STARTTLS`, TLS handshake,
  `QUIT`. It never sends `MAIL FROM`/`RCPT TO`. The handshake accepts any
  chain so that it can be inspected; DANE matching and PKIX validation are
  then done explicitly. Each MX host is probed once (first address that
  answers).

## Limitations

- Outbound TCP/25 is filtered on many networks (cloud providers, ISPs,
  corporate LANs): run `--smtp` from a host that is allowed to send mail.
  An unreachable port 25 is reported as UNKNOWN, not as a server problem.
- DKIM selectors cannot be listed through DNS. The common-name probe finds
  the usual suspects only; pass your selectors explicitly for a real check.
  The probe is skipped when `_domainkey.<domain>` is NXDOMAIN (RFC 8020).
- The DANE check queries `_25._tcp.<mx-host>` as written in the MX record;
  the RFC 7672 rules for TLSA lookups at a CNAME-expanded MX name are not
  implemented (MX targets must not be aliases anyway).
- DANE matching uses the chain the server sends; a DANE-TA record for a
  trust anchor that the server does not include in its chain does not
  match (RFC 7671 requires servers to send it).
- External DMARC destinations are those not at, above or below the policy
  domain; without the Public Suffix List a sibling (`a.example.com`
  reporting to `b.example.com`) is treated as external, which can produce an
  unnecessary warning if the authorisation record is absent.
- BIMI, ARC and per-mail evaluation (`check_host()` for a given IP) are out
  of scope.

## Security

- Read-only: DNS queries, one HTTPS `GET` per domain, and with `--smtp` an
  SMTP dialog that stops after the TLS handshake. Nothing is sent to the
  audited domain's users or mailboxes.
- No credentials are needed or accepted.
- Output contains only public DNS data and certificate subjects/issuers.
- No privileges required.

## Testing

```sh
go vet ./... && go test -race ./...
```

Unit tests cover the DNS wire format, the stub resolver (fallback, CNAME
chains, referrals, NXDOMAIN caching, single-flight), every SPF permerror and
warning, DMARC parsing and discovery, DKIM key parsing (RSA PKIX/PKCS#1,
Ed25519), MTA-STS policy parsing and fetching against an `httptest` TLS
server (redirects, size limit, certificate verification), DANE matching
(including a forged chain against a DANE-TA record) and SMTP probes against
an in-process STARTTLS server with a throw-away PKI, and the CLI end to end
over an in-memory resolver serialised through the wire format.

`lab/dns-lab.sh` runs the tool against real servers on loopback: NSD serving
zones signed with `ldns-signzone` (one with expired signatures) behind a
validating Unbound, and checks the AD-bit handling, validated NXDOMAIN, a
DNSSEC failure, a 2048-bit DKIM key split over three TXT strings, DANE
states and an SPF permerror (requires `nsd`, `unbound`, `ldnsutils`, `jq`).
