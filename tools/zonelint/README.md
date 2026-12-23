# zonelint

Offline lint of DNS zone files (RFC 1035 master files) **before** they are
deployed: in a pre-commit hook, in CI, or before `rndc reload`. It finds the
mistakes that a server either refuses (the zone does not load) or silently
accepts and serves wrong: a CNAME next to an MX, a name server below a
delegation without glue, `MX 10 192.0.2.25`, `www.example.net` written
without its trailing dot, a DS that matches no key of the child, a serial
that was not incremented, signatures that expire on Sunday.

It complements [`dnsdoctor`](../dnsdoctor/), which checks what the live
servers answer: zonelint sees the file, so it can point to the exact line
and catch problems before anyone resolves them.

One static binary, Go standard library only, no network access.

## What it checks

| Check ID | What is detected | Severity |
|----------|------------------|----------|
| `syntax` | Everything that stops a zone from loading, with file:line: invalid names (empty labels, > 63/255 octets, bad escapes), addresses, TTLs above 2^31-1, unknown types, wrong field counts, character-strings > 255 octets, unbalanced parentheses and quotes, `$INCLUDE` loops and missing files, `$GENERATE` errors. Parsing resumes on the next entry, so every error is reported in one run. Cannot be suppressed. | critical |
| `out-of-zone` | Records whose owner is outside the origin (servers drop them). | warning |
| `soa` | No SOA, several SOA, SOA below the apex. | critical |
| `soa-timers` | Refresh < 20 min, retry ≥ refresh, expire < 1 week or < refresh+retry, negative-caching TTL > 1 day (RFC 1912 2.2, RFC 2308, RIPE-203). | warning |
| `soa-rname` | RNAME written as `hostmaster@example.com`. | warning |
| `soa-serial` | Date-based serial (`YYYYMMDDnn`) that is not a valid date or lies in the future. | info |
| `ns` | No apex NS (critical); a single name server (warning, RFC 1034 / BCP 16). | critical / warning |
| `cname` | CNAME at the apex, CNAME next to other data (RRSIG/NSEC excepted), several CNAMEs at one name, CNAME loops inside the zone. | critical |
| `occluded` | Data at or below a delegation point (other than NS, DS and glue) or below a DNAME: never served. | warning |
| `glue-missing` | Name server below a delegation of this zone (in-bailiwick) without A/AAAA glue — for delegations and for the apex NS set. | critical |
| `glue-unused` | Address records below a delegation that no NS record uses (stale glue). | warning |
| `ns-target` | In-zone name server that does not exist or has no A/AAAA. | critical |
| `target-missing` | CNAME, MX, SRV, SVCB/HTTPS or PTR target inside the zone that does not exist (wildcards, empty non-terminals and RFC 4592 closest-encloser rules applied). | warning |
| `target-no-address` | MX/SRV/SVCB/HTTPS target inside the zone without A/AAAA. | warning |
| `target-cname` | MX, NS or SRV target that is a CNAME (RFC 2181 10.3, RFC 2782). | warning |
| `target-ip` | Target that is an IP address written as a name (`MX 10 192.0.2.25`, `NS 2001:db8::53`). | critical for MX/NS |
| `missing-dot` | Names that contain the origin twice (`mail.example.com.example.com.`) or relative names ending in a common TLD (`www.example.net` in zone `example.com`). | warning |
| `null-mx` | Null MX (RFC 7505) with a preference other than 0 or next to other MX records. | warning |
| `hostname` | A/AAAA owners, MX/NS targets and SOA MNAME that break the LDH rule (RFC 952/1123). | warning |
| `ttl-mismatch` | Records of one RRset with different TTLs (RFC 2181 5.2); RRSIGs per covered type. | warning |
| `ttl-range` | TTL above `--ttl-max` (default 7 days, the RFC 8767 cap) — usually a typo; TTL 0 (info). | warning / info |
| `no-default-ttl` | No `$TTL`: records inherit the previous TTL or the SOA minimum (BIND semantics). | info |
| `duplicate` | Identical records (servers keep only one). | info |
| `class` | Several classes in one zone (critical); non-IN zone (info). | critical / info |
| `txt-policy` | Several SPF (`v=spf1`) policies at one name (permerror, RFC 7208 4.5) or several DMARC records; deprecated SPF RR type 99. | critical / info |
| `caa` | Invalid CAA tags; unknown tag with the critical flag (no CA may issue). | warning |
| `srv-name` | SRV owner not of the form `_service._proto.name`. | info |
| `rrsig-time` | Signed zones: RRSIG expired or not yet valid (critical), expiring within `--sig-warn` (warning, default 7 days). Aggregated per zone. | critical / warning |
| `rrsig-missing` | Signed zone with authoritative RRsets that have no RRSIG. | warning |
| `dnssec-placement` | DS at the apex or at a name that is not a delegation (critical); DNSKEY outside the apex (warning). | critical / warning |
| `insecure-delegation` | Delegation without DS in a signed zone; signed child without DS in the parent. | info |
| `delegation-mismatch` | Parent and child loaded together: NS set of the delegation differs from the child apex NS. | warning |
| `glue-mismatch` | Glue addresses differ from the child's authoritative A/AAAA. | warning |
| `ds-mismatch` | No DS of the parent matches a DNSKEY of the child (critical, SERVFAIL for validating resolvers), DS for an unsigned child (critical), stale DS next to a valid one (warning). SHA-1, SHA-256 and SHA-384 digests computed. | critical / warning |
| `ptr-missing` | Forward and reverse zones loaded together: A/AAAA whose address lies in a loaded reverse zone without PTR (RFC 2317 classless CNAMEs followed). | warning |
| `ptr-mismatch` | PTR pointing to a name of a loaded forward zone that does not exist or does not have that address (forward-confirmed reverse DNS fails). | warning |
| `serial` | With `--git-rev` or `--previous`: content changed (including `$INCLUDE`d files and SOA timers) but serial unchanged, serial decreased or moved by exactly 2^31 (RFC 1982 arithmetic; wrap-around is accepted as an increment). | critical |

Supported syntax: `$ORIGIN`, `$TTL`, `$INCLUDE file [origin]` (relative to
the including file, nesting limit 10, loops detected), BIND `$GENERATE`
(`$`, `${offset,width,base}` with bases d/o/x/X/n/N, `\$`), parentheses,
comments, quoted strings, `\X`/`\DDD` escapes, TTL units (`1h30m`, `2w`),
TTL and class in either order, `TYPEnnn` and RFC 3597 `\# len hex` RDATA.
Types whose RDATA is interpreted: A, AAAA, NS, CNAME, DNAME, PTR, MX, SRV,
SOA, TXT, SPF, CAA, SVCB, HTTPS, DS, CDS, DNSKEY, CDNSKEY, RRSIG; every
other type is accepted and kept as raw fields.

## Installation

Requires Go 1.22+ to build. No cgo, no external modules.

```sh
go install github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint@latest

# or from a checkout
cd tools/zonelint
go build -trimpath -ldflags "-s -w -X github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/cli.Version=0.1.0" -o zonelint .
```

`git` is only needed for `--git-rev`.

## Usage

```
zonelint [flags] <zonefile>[=<origin>] [<zonefile>[=<origin>]...]

  -format text|json|github  output format (github = workflow annotations)
  -json                     same as -format json
  -origin NAME              zone origin (single file)
  -git-rev REV              compare each file with this git revision for the serial check
  -previous FILE            previous version of the zone file (single file)
  -sig-warn 7d              warn when an RRSIG expires within this duration (0 disables)
  -ttl-max 7d               warn about TTLs above this value
  -now RFC3339              reference time for RRSIG checks (default: now)
  -disable LIST             check IDs to disable (repeatable, comma-separated)
  -list-checks              list check IDs and exit
  -min-severity info        lowest severity shown (exit code unchanged); -q = warning
  -no-include               refuse $INCLUDE
  -max-records 5000000      stop parsing a zone after this many records
  -version
```

The origin of each file comes from `file=origin`, `--origin`, a `$ORIGIN`
directive before the first record, or the file name (`db.example.com`,
`example.com.zone`, `example.com.db`, `.signed` suffixes); the text output
says when it was derived from the file name. Flags may appear before or
after the files.

**Load the zones that belong together in one run** to enable the
cross-zone checks: forward and reverse zones (PTR consistency), parent and
child zones (NS set, glue, DS against the child's DNSKEY).

### Exit codes (Nagios/Icinga compatible)

| Code | Meaning |
|------|---------|
| 0 | OK (informational notes only) |
| 1 | WARNING: at least one warning |
| 2 | CRITICAL: at least one critical finding (the zone would not load, or would break resolution/transfers) |
| 3 | UNKNOWN: usage error, unreadable file, git failure — and nothing critical |

### Suppressing findings

```zone
legacy  IN CNAME lb.example.net    ; zonelint:ignore=missing-dot
; zonelint:disable=ttl-range,glue-unused     (anywhere: whole file)
```

`--disable` does the same for every file. `syntax` findings cannot be
suppressed.

### Examples

```sh
# Pre-deployment check of a whole directory, forward and reverse together
zonelint zones/*.zone

# CI: annotations on the pull request, serial checked against the target branch
zonelint --format github --git-rev origin/main zones/*.zone

# Signed zone from dnssec-signzone / ldns-signzone, warn 10 days before expiry
zonelint --sig-warn 10d example.com.signed=example.com

# Parent and child: does the DS in the parent match the child's KSK?
zonelint example.com.zone sub.example.com.signed=sub.example.com
```

GitHub Actions step:

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }          # --git-rev needs the history
- run: go install github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint@latest
- run: ~/go/bin/zonelint --format github --git-rev "origin/${{ github.base_ref || 'main' }}" zones/*.zone
```

### Example output

```
example.com.zone  example.com. (serial 2026122301, 24 records): CRITICAL
  CRITICAL example.com.zone:11 [target-ip] MX target 192.0.2.25.example.com. is an IP address written as a name: MX records need a host name with A/AAAA records
  CRITICAL example.com.zone:13 [txt-policy] 2 SPF policies (v=spf1) at example.com.: receivers return permerror (RFC 7208 4.5)
  CRITICAL example.com.zone:16 [cname] CNAME next to other data at www.example.com. (TXT): a CNAME owner can have no other records (RFC 1034 3.6.2, RFC 2181 10.1)
  CRITICAL example.com.zone:26 [glue-missing] name server ns2.sub.example.com. (delegation of sub.example.com.) is below a delegation but has no glue A/AAAA: resolvers cannot reach it
  WARNING  example.com.zone:3 [soa-timers] SOA timers: refresh 10m is below 20m (RFC 1912 2.2); retry 15m is not shorter than refresh 10m; expire 1d is below 1w: ...
  WARNING  example.com.zone:20 [missing-dot] CNAME target shop.example.com.example.com. contains the origin twice: the trailing dot is probably missing
  WARNING  example.com.zone:21 [missing-dot] CNAME target api-backend.example.net.example.com. was written relative but ends in .net: did you mean api-backend.example.net.?
  WARNING  example.com.zone:28 [glue-unused] A record below the delegation sub.example.com. is not used by any NS record (stale glue, never served authoritatively)
  WARNING  example.com.zone:19 [ptr-missing] no PTR for 192.0.2.21 in 2.0.192.in-addr.arpa.zone (21.2.0.192.in-addr.arpa.)
2.0.192.in-addr.arpa.zone  2.0.192.in-addr.arpa. (serial 2026122301, 8 records, origin from file name): WARNING
  WARNING  2.0.192.in-addr.arpa.zone:9 [ptr-mismatch] PTR for 192.0.2.53 points to web.example.com., which has no A/AAAA record with that address (forward-confirmed reverse DNS fails)
2 zones: 1 critical, 1 warning
```

(`testdata/` holds these two files.) `--json` prints an array of reports:
`file`, `origin`, `origin_from`, `serial`, `records`, `signed`, `status`
and `findings` (`check`, `severity`, `file`, `line`, `name`, `message`).

## Testing

```sh
go vet ./... && go test -race ./...
go test ./internal/lint -run XXX -fuzz FuzzLint -fuzztime 60s   # parser + checks, no panic
lab/bind-lab.sh                                                 # needs bind9-utils (+ ldnsutils)
```

The unit tests check the key tag and DS digests against the RFC 4034 5.4 and
RFC 4509 2.3 test vectors and run the git integration in a temporary
repository. `lab/bind-lab.sh` cross-checks zonelint against BIND 9:
every zone refused by `named-checkzone -i full` must be CRITICAL for
zonelint (zonelint may be stricter, never more lenient), the record count
of a zone with `$GENERATE` equals `named-compilezone`'s, zones signed by
`dnssec-signzone` (NSEC and NSEC3) are clean, signatures produced expired
or about to expire by `ldns-signzone` are reported, and DS records from
`dnssec-dsfromkey` (SHA-1, SHA-256, SHA-384) match while the DS of
another key is critical.

Scale: a 1,000,000-record zone is checked in about 9 s and 50,000 records in
0.3 s on one core.

## Limits

- zonelint does not validate RRSIG signatures cryptographically: it checks
  their validity periods, coverage and the DS ↔ DNSKEY link. Use
  `dnssec-verify` or `ldns-verify-zone` for the signatures themselves, and
  `dnsdoctor` for the live chain of trust.
- Targets outside the loaded zones are not resolved (no network): a CNAME
  to another domain is never reported as dangling. Load the related zones
  together to extend the checks.
- `$INCLUDE` paths are resolved relative to the including file (BIND
  resolves them relative to its working directory; use absolute paths or
  the same layout).
- The `missing-dot` TLD heuristic only knows common TLDs and can flag a
  deliberately odd relative name: suppress it on that line.
- RDATA of rarely used types (NAPTR, LOC, TLSA, SSHFP, ...) is not
  interpreted; such records are only checked for owner, TTL and class.
- The `$GENERATE` width of the `n`/`N` nibble formats counts nibbles.

## Security

- Read-only: zonelint never writes files and never contacts a DNS server.
- With `--git-rev`, it runs `git rev-parse` and `git show REV:path` in the
  repository of each file (no shell, revision names starting with `-` are
  refused, `GIT_TERMINAL_PROMPT=0`, 10-second timeout per call).
- Untrusted zone files are safe to lint: input size is bounded by
  `--max-records`, `$GENERATE` ranges by 65,536 records per directive,
  `$INCLUDE` nesting by 10 levels; `--no-include` keeps the check inside
  one file. The parser and every check are fuzzed.
- Zone files may contain sensitive internal names: JSON output and CI logs
  contain the names the findings refer to.
