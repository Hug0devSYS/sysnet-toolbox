# ct-watch

Watch **Certificate Transparency** for the certificates issued for your own
domains, and report the ones that deserve a human look:

- certificates from an **issuer you did not expect** (allow-list by name or
  by CAA identity) — the first sign of a mis-issuance, a forgotten
  provider or a team going around the PKI process;
- certificates from a CA **not authorised by your current CAA records**
  (RFC 8659 tree climbing, `issuewild` for wildcard names, unknown
  critical properties), and domains **without any CAA record** — with the
  CAA records to publish, derived from the CAs you actually use;
- **names outside your inventory** (`dev.internal.example.com` leaking
  into public CT logs, an unknown subdomain someone put on a certificate)
  and certificates shared with **foreign names**;
- certificates **longer than the CA/Browser Forum maximum** at their
  issuance date (398 days, 200 days since 2026-03-15, 100 days since
  2027-03-15, 47 days since 2029-03-15 — ballots SC-31 and SC-081);
- with a [`tlsaudit`](../tlsaudit/) report: valid certificates for audited
  names that **no audited endpoint serves** — a shadow deployment, a
  certificate obtained by someone else, or a renewal that never went
  live. Renewed (superseded) certificates and those younger than
  `--deploy-grace` are not flagged;
- with `--state`: **new issuances since the last run**, so a cron job
  tells you about each certificate exactly once.

Sources: the [crt.sh](https://crt.sh/) JSON interface (default) and the
[SSLMate Cert Spotter API](https://sslmate.com/help/reference/ct_search_api_v1)
v1 (optional API key), alone or together; or offline files. One static
binary, Go standard library only.

## How it works

1. **Collect.** For each watched domain, crt.sh is queried for the domain
   and for `%.domain` (`exclude=expired`, `deduplicate=Y`); Cert Spotter is
   paged with `after=<id>` until an empty page, with `cert_der` expanded so
   that serial numbers are known. Precertificates and certificates, and
   the same issuance seen by both sources, are merged on the serial number.
   Requests have a timeout, bounded retries with exponential backoff on
   network errors, 429 and 5xx (honouring `Retry-After`, capped at 2
   minutes) and a 256 MiB response cap.
2. **Scope.** Only unexpired certificates with at least one name at or
   below a watched domain are audited; `ignore_names` removes names you do
   not own operationally (delegated subdomains, SaaS-hosted names).
3. **Identify the CA.** Cert Spotter gives the CAA identifiers of the
   issuer; otherwise a built-in table maps issuer organisations and CNs
   (Let's Encrypt, Google Trust Services, Amazon, DigiCert and its brands,
   Sectigo/ZeroSSL, GlobalSign, GoDaddy/Starfield, Entrust, Buypass, Certum,
   SSL.com, HARICA, Actalis, SwissSign, IdenTrust, Microsoft, ...) to their
   CAA identifiers; `caa_identities` adds your own (an internal CA, a
   regional CA).
4. **Check** each certificate (see the table below), resolve CAA through
   your recursive resolver (cached, CNAMEs followed), and compare with the
   tlsaudit inventory and the state file.

## What it checks

| Check | Severity | Condition |
|-------|----------|-----------|
| `unexpected-issuer` | CRITICAL | issuer not in `allowed_issuers` / `--issuer` |
| `caa` | WARNING | the CA's identifiers are not allowed by the relevant CAA RRset of a name (CAA is evaluated today: either CAA changed since issuance, or the issuance did not honour it) |
| `caa` | UNKNOWN | CAA lookup failed (SERVFAIL, timeout) |
| `unexpected-name` | WARNING | a watched name matches none of `expected_names` |
| `validity` | WARNING | validity above the CA/B Forum maximum for its issuance date |
| `not-deployed` | WARNING / INFO | with `--tlsaudit`: not served anywhere although its names were audited successfully (INFO while younger than `--deploy-grace`) |
| `new-certificate` | `--new-severity` (INFO) | with `--state`: not seen by previous runs |
| `foreign-names` | INFO | the certificate also covers names outside the watched domains |
| `revoked` | INFO | reported revoked by Cert Spotter |
| `no-caa` | INFO | no CAA record for a watched domain, with suggested records |
| `caa-unknown-ca` | INFO | the issuer's CAA identity is unknown (add it to `caa_identities`) |
| `source` | UNKNOWN / INFO | no source answered for a domain / one of several sources failed |

## Installation

```sh
go install github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch@latest
# or from a checkout
cd tools/ct-watch && go build -trimpath -ldflags "-s -w" -o ct-watch .
```

No privileges needed. Outbound HTTPS to `crt.sh` and/or
`api.certspotter.com`, and DNS to a recursive resolver for CAA checks.

## Usage

```
ct-watch [flags] <domain> [<domain>...]
ct-watch [flags] --policy policy.json
ct-watch [flags] --source none --input saved.json <domain>...
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--policy FILE` | | JSON policy (see below); flags and arguments add to it |
| `--issuer X` | | allowed issuer: substring of the issuer O/CN/DN, or `caa:<domain>` (repeatable) |
| `--name P` / `--ignore P` | | expected / ignored name patterns (repeatable) |
| `--no-subdomains` | | watch the given names only |
| `--source` | `crtsh` | `crtsh`, `certspotter`, `both` or `none` |
| `--input FILE` | | crt.sh or Cert Spotter JSON, PEM certificates, or a `--save` file (repeatable) |
| `--certspotter-token-file` | `$CERTSPOTTER_API_TOKEN` | Cert Spotter API key (never on the command line) |
| `--no-caa` | | skip CAA checks |
| `--resolver ADDR` | resolv.conf | recursive resolver for CAA (repeatable) |
| `--tlsaudit FILE` | | `tlsaudit --json` output of your production endpoints (repeatable) |
| `--deploy-grace` | `72h` | undeployed certificates younger than this are INFO |
| `--state FILE` | | remember seen certificates (mode 0600); the first run is a silent baseline |
| `--only-new` | | with `--state`: report only new certificates |
| `--new-severity` | `info` | `info`, `warning` or `critical` |
| `--since` | | only audit certificates issued within this period (`7d`, `36h`) |
| `--save FILE` | | save the collected certificates for offline reuse |
| `--timeout` / `--retries` / `--max-time` | `60s` / `2` / `10m` | per request, retries, whole run |
| `--json` / `--verbose` | | JSON output / log requests and queries, list every certificate |

Name patterns: `www.example.com` (exact), `*.example.com` (exactly one
label, including the wildcard name itself), `**.example.com` (any depth
below `example.com`).

### Policy file

```json
{
  "domains": ["example.com", "example.org"],
  "include_subdomains": true,
  "allowed_issuers": ["Let's Encrypt", "caa:pki.goog", "Corp Issuing CA"],
  "expected_names": ["example.com", "www.example.com", "*.example.com", "**.svc.example.com"],
  "ignore_names": ["**.partner-hosted.example.com"],
  "caa_identities": [{"match": "Corp Issuing CA", "domains": ["pki.corp.example"]}],
  "check_caa": true
}
```

Unknown keys are rejected, so a typo never silently disables a check.

### Exit codes (Nagios/Icinga compatible)

| Code | Status | Meaning |
|------|--------|---------|
| 0 | OK | nothing above INFO |
| 1 | WARNING | at least one warning |
| 2 | CRITICAL | an unexpected issuer (or `--new-severity critical`) |
| 3 | UNKNOWN | usage error, no CT source answered, CAA lookups failed — and nothing critical |

### Examples

```sh
# One-off review of everything currently valid for two domains
ct-watch --issuer "Let's Encrypt" --issuer caa:pki.goog example.com example.org

# Nightly job: alert once per new certificate, CRITICAL for foreign issuers
ct-watch --policy /etc/ct-watch/policy.json --state /var/lib/ct-watch/state.json \
         --only-new --new-severity warning --source both

# Which logged certificates are not what production serves?
tlsaudit --json -f endpoints.txt > /var/lib/tlsaudit/prod.json
ct-watch --policy policy.json --tlsaudit /var/lib/tlsaudit/prod.json

# Fetch once, analyse offline (or on an air-gapped host)
ct-watch --save ct.json --no-caa example.com
ct-watch --source none --input ct.json --policy policy.json
```

### Example output

```
ct-watch 0.1.0: example.com (+subdomains), 4 certificate(s) - CRITICAL
  source file:demo.json                   4 certificate(s)

CRITICAL serial:7E11
         issuer Totally Legit CA / TL Issuing
         valid  2026-12-06 -> 2027-03-06
         names  login.example.com
         deploy not-deployed
         - [critical] unexpected-issuer: issuer "Totally Legit CA / TL Issuing" is not in the allowed issuers (Let's Encrypt, Sectigo)
         - [warning] not-deployed: valid certificate for audited name(s) login.example.com is not served by any endpoint audited by tlsaudit (issued 2026-12-06): an unknown deployment, a forgotten renewal, or a certificate obtained by someone else
WARNING  serial:888
         issuer Let's Encrypt / R11
         valid  2026-12-09 -> 2027-03-09
         names  dev.internal.example.com
         deploy out-of-scope
         - [warning] unexpected-name: names not in the expected inventory: dev.internal.example.com

2 certificate(s) without findings (--verbose lists them).

Summary: 1 critical, 2 warning, 0 unknown, 0 info
```

A domain without CAA adds, for example:

```
General:
  - [info] no-caa example.com: no CAA records: every publicly trusted CA may issue for example.com; observed issuers suggest: example.com. CAA 0 issue "letsencrypt.org"; example.com. CAA 0 issue "sectigo.com"
```

## Limitations

- **CT is not instantaneous.** Sources index logs with a delay (minutes
  to hours), and crt.sh is often slow or overloaded on large domains:
  use `--source both`, a generous `--timeout`, and schedule the job hourly
  or daily rather than every few minutes. Cert Spotter without an API key
  is rate-limited per hour.
- **CAA is checked against today's records**, while CAs check it at
  issuance. A `caa` warning on an old certificate may only mean that CAA
  changed since. The table of CA identities is best effort; when the
  issuer is unknown the check reports `caa-unknown-ca` instead of
  guessing.
- **crt.sh answers do not carry the CA's CAA identifiers**; Cert Spotter's
  do. Certificate details beyond names, issuer, serial and dates (key
  type, extensions) are only available from Cert Spotter (`cert_der`) and
  PEM input.
- `not-deployed` is only asserted for names tlsaudit actually reached; an
  unreachable endpoint proves nothing and its names are out of scope.
- Internal / private CAs do not log to CT: ct-watch only sees publicly
  trusted certificates.
- Very large domains (CDNs, hosting providers) can return hundreds of
  thousands of entries; the response cap (256 MiB) and `--max-time` bound
  the run.

## Security

- Read-only towards everything it observes: HTTPS GETs to the CT search
  services, DNS CAA queries to your resolver. It writes only the files
  named by `--state` (mode 0600, atomic rename) and `--save`.
- The Cert Spotter API key is read from the environment or a file, never
  from the command line, and is not logged (`--verbose` prints URLs only).
- CT content is untrusted: names and issuer DNs are sanitised before being
  printed (no terminal escape injection), inputs and responses are size-
  limited, and DNS names that are not valid host names are discarded.
- The state file is not updated when no source answered for a domain, an
  input file could not be read or the run was interrupted, so a transient
  outage cannot hide new certificates. When one of several sources fails
  (`--source both`), the run goes on with partial coverage (INFO finding)
  and certificates only the failed source knows are reported as new when
  it comes back.

## Tests

```sh
cd tools/ct-watch && go vet ./... && go test -race ./...
```

Unit tests cover the crt.sh and Cert Spotter clients against local HTTP
servers (pagination, bearer token, `Retry-After`, 4xx/5xx, size and time
limits), precertificate/certificate merging across sources with real
generated (pre)certificates, RFC 8659 CAA evaluation (tree climbing,
`issuewild`, critical unknown tags, `;`, CNAME), the policy patterns, the
tlsaudit deployment matching, the state file life cycle, and end-to-end
CLI runs, including CAA resolution through the real stub resolver against
a loopback DNS server.
