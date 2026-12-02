# bgp-sanity

Checks that the prefixes **you** announce are healthy in the global routing
table, the way the rest of the Internet sees them: RPKI route origin
validation, visibility, unexpected origins and more-specifics, IRR route
objects. It answers the questions asked after every ROA change, every new
upstream, every renumbering — and the ones nobody asks until traffic is gone:

- Will networks that enforce ROV drop my announcement (RPKI invalid)?
- Is my prefix seen by most of the Internet, or only by part of it?
- Is someone else originating my prefix, or a more-specific of it?
- Does my ROA allow a forged-origin sub-prefix hijack (maxLength too loose)?
- Will IRR-filtering upstreams and IXP route servers accept my announcement?
- Is there a stale route object that lets another AS pass IRR filters?

Data comes from the public [RIPEstat Data API](https://stat.ripe.net/docs/data-api/)
(RIS route collectors for visibility and origins, RIPE NCC's RPKI validator,
the IRR databases RIPEstat mirrors). RPKI can also be validated against your
**own relying-party validator** (rpki-client, Routinator, FORT...) with
`--vrps`. Every request is a read-only HTTPS GET; nothing is ever changed.

Pure Python (3.9+), **standard library only**, any OS.

## Findings

| Code | Severity | What it means |
|------|----------|---------------|
| `rpki-invalid` | critical | The prefix is RPKI invalid for an intended origin: no ROA authorises the origin AS (`invalid_asn`, including an AS0 ROA, RFC 7607), or the prefix is longer than the ROA maxLength (`invalid_length`). Every network enforcing ROV drops it. |
| `rpki-not-found` | warning | No ROA covers the prefix (RPKI NotFound): no protection against origin hijacks. |
| `roa-loose-max-length` | warning | The ROA that makes the prefix valid has a maxLength above the prefix length, and not every more-specific it allows is announced: a forged-origin sub-prefix hijack (attacker prepends your AS) would be RPKI valid. RFC 9319 recommends minimal ROAs. |
| `not-announced` | critical / info | No RIS peer sees the prefix (info for `optional` prefixes, such as DDoS-diversion or backup prefixes). With `--asn` alone: the AS originates nothing. |
| `low-visibility` | warning / critical | Seen by fewer than `--warn-visibility` (80 %) / `--crit-visibility` (50 %) of the RIS full-table peers: partial filtering (RPKI, IRR, max-prefix, a missing upstream session). |
| `unexpected-origin` | critical | An AS that is neither intended nor `--allow-origin` originates the prefix: hijack, route leak with origin rewrite, or a forgotten announcement (old provider still announcing). The RPKI state of that origin tells whether ROV networks are protected. |
| `foreign-more-specific` | critical | A more-specific of your prefix is originated by another AS: sub-prefix hijack — or a customer/PI assignment, to declare with `--allow-origin`. |
| `more-specific-rpki-invalid` | critical | One of your own more-specifics (traffic engineering, deaggregation) is RPKI invalid: typically longer than the ROA maxLength. |
| `unplanned-more-specific` | info | An own more-specific that is not in the intent (`more-specifics=` in the intent file declares the expected ones). |
| `unexpected-announcement` | warning | With `--discover`: the AS announces a prefix that is not in the intent at all. |
| `irr-missing` | warning | No `route`/`route6` object for (prefix, intended origin) in any IRR database RIPEstat mirrors — also checked for announced own more-specifics. IRR-based filters (bgpq4, IXP route servers, most transit providers) will drop it. |
| `irr-non-authoritative` | info | The route object exists only in non-authoritative databases (RADB, ALTDB, NTTCOM...), not in the RIR's own IRR. |
| `irr-stale-origin` | warning | A route object registers your prefix for another AS that does not announce it: anyone controlling that AS passes IRR-based filters. Delete it. |
| `special-prefix` | critical | The prefix is in special-purpose (bogon) space: RFC 1918, CGNAT, documentation, multicast, ULA, outside 2000::/3... No query is made for it. |
| `special-origin` | critical | The intended origin is AS0, AS_TRANS, a private or a documentation AS number. |
| `too-specific` | warning | Longer than /24 (IPv4) or /48 (IPv6): filtered by most networks. |
| `query-failed` | unknown | A RIPEstat query failed after retries; that check is incomplete. |

`bgp-sanity --list-codes` prints the codes; `--ignore CODE` drops a finding
type (for example `roa-loose-max-length` while a ROA migration is planned).

Exit status: **0** OK, **1** warning, **2** critical, **3** unknown (usage
error, RIPEstat unreachable, `--max-prefixes` reached). A critical finding
wins over an unknown one: a confirmed problem is more useful than a gap.

## Installation

```sh
pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/bgp-sanity"
# or, from a checkout
python3 -m pip install ./tools/bgp-sanity
# or without installing
PYTHONPATH=tools/bgp-sanity/src python3 -m bgp_sanity --help
```

Outbound HTTPS to `stat.ripe.net` is needed (the standard `HTTPS_PROXY`
environment variable is honoured). No privileges, no API key.

## Usage

```sh
# Everything an AS currently originates (discovered from RIS)
bgp-sanity --asn AS199999

# Explicit prefixes and their intended origins
bgp-sanity 185.40.0.0/21=AS199999 2a0e:9c0::/48=AS199999,AS199998

# Intent file, plus anything the AS announces that is not in it
bgp-sanity --intent prefixes.txt --asn AS199999 --discover

# RPKI against your own validator instead of RIPEstat's
rpki-client -j -d /var/db/rpki-client
bgp-sanity --intent prefixes.txt --vrps /var/db/rpki-client/json
routinator vrps --format json -o vrps.json && bgp-sanity --intent prefixes.txt --vrps vrps.json

# Monitoring: Nagios/Icinga plugin, JSON for dashboards
bgp-sanity --intent /etc/bgp-sanity/prefixes.txt --nagios
bgp-sanity --asn AS199999 --json > bgp-sanity.json
```

### Intent file

One prefix per line, `#` starts a comment. The origin defaults to the
`--asn` values.

```
# prefix              origin(s)          options
185.40.0.0/21         AS199999
185.40.8.0/23         AS199999           optional       # announced only during DDoS diversion
2a0e:9c0::/32         AS199999           more-specifics=2a0e:9c0::/48,2a0e:9c0:1::/48
198.18.200.0/24       AS199999,AS199998                 # multi-origin (MOAS) on purpose
```

`--allow-origin ASN` declares ASes that may originate your prefixes or
more-specifics without being an error (DDoS scrubbing provider, customers
with PA assignments announced from their own AS).

### Main options

| Option | Default | Meaning |
|--------|---------|---------|
| `-a`, `--asn ASN` | – | Your origin AS (repeatable). Alone: check every prefix it announces. |
| `-f`, `--intent FILE` | – | Intent file (`-` for stdin). |
| `--discover` | off | With `--asn` and an intent: report announced prefixes missing from the intent. |
| `--vrps FILE` | – | VRP export: rpki-client `-j` / Routinator `json`/`jsonext` (`{"roas": [...]}`), or CSV (`ASN,IP Prefix,Max Length[,Trust Anchor]`, header optional). |
| `--allow-origin ASN` | – | Additional legitimate origin (repeatable). |
| `--warn-visibility` / `--crit-visibility` | 80 / 50 | Thresholds in percent of RIS peers. |
| `--no-irr`, `--no-more-specifics` | – | Skip those checks (fewer queries). |
| `--max-prefixes N` | 200 | Safety cap: large ASes would otherwise mean thousands of queries. |
| `--workers N` | 4 | Prefixes checked in parallel (1–16). Be gentle with a free public service. |
| `--timeout SEC` / `--retries N` | 30 / 2 | Per request; retries with exponential backoff on timeouts, 5xx, 408 and 429 only. |
| `--record DIR` / `--replay DIR` | – | Save every raw RIPEstat answer, or answer every query from such a directory (offline re-analysis, bug reports, reproducible audits). |
| `--json`, `--nagios` | text | Output format. |
| `-v`, `--min-severity` | – | Text output: show info findings, origins and more-specifics / hide below a severity. |

## Sample output

Synthetic data (AS199999 and these prefixes are placeholders):

```
$ bgp-sanity 185.40.0.0/21=AS199999 2a0e:9c0::/48=AS199999 185.30.0.0/22=AS199999 -v
bgp-sanity 0.1.0: CRITICAL - 3 prefixes, 1 critical, 4 warnings
RPKI source: RIPEstat rpki-validation (RIPE NCC validator)

185.30.0.0/22  AS199999  [visibility 98.5% (330/335); RPKI valid; IRR -]
  WARN roa-loose-max-length: ROA 185.30.0.0/22 maxLength 24 AS199999 also validates 6 more-specific(s) of 185.30.0.0/22 that are not announced: a forged-origin sub-prefix hijack would be RPKI valid (RFC 9319: use maxLength = prefix length)
  WARN irr-missing: no route object for 185.30.0.0/22 origin AS199999 in any IRR: IRR-filtering upstreams and IXP route servers will drop it
       origins seen: AS199999
185.40.0.0/21  AS199999  [visibility 98.5% (330/335); RPKI valid; IRR RIPE]
  CRIT foreign-more-specific: 185.40.4.0/24: more-specific 185.40.4.0/24 originated by AS164496 (RPKI invalid asn): sub-prefix hijack, or a customer assignment to add with --allow-origin
       origins seen: AS199999
       more-specifics: 185.40.4.0/24 AS164496
2a0e:9c0::/48  AS199999  [visibility 62.7% (210/335); RPKI valid; IRR RADB]
  WARN low-visibility: seen by 210/335 RIS peers (62.7%), below 80%
  WARN irr-stale-origin: stale route object for origin AS74000 in ALTDB: it lets that AS pass IRR-based filters for your prefix; delete it
  info irr-non-authoritative: route object for AS199999 only in RADB: not validated by the address holder's RIR; create it in the RIR's IRR
       origins seen: AS199999
```

Nagios (`--nagios`):

```
BGP-SANITY CRITICAL - 3 prefixes, 1 critical, 4 warnings: 185.40.4.0/24 foreign-more-specific; 185.30.0.0/22 roa-loose-max-length; 185.30.0.0/22 irr-missing | prefixes=3 critical=1 warning=4 unknown=0
CRITICAL foreign-more-specific 185.40.4.0/24: more-specific 185.40.4.0/24 originated by AS164496 (RPKI invalid asn): ...
```

The JSON report (`--json`) contains, per prefix, the intended origins,
visibility (`ris_peers_seeing`, `total_ris_peers`, `percent`), observed
origins with their RPKI state when unexpected, the RPKI state and covering
VRPs per intended origin, the exact-match IRR routes (`in_bgp`, `in_whois`,
`irr_sources`), more-specifics, and the findings; plus a summary with the
number of RIPEstat requests made.

## How it works

| Check | RIPEstat data call |
|-------|--------------------|
| Visibility, origins, more-specifics | `routing-status` (RIS, all full-table peers) |
| RPKI state and covering ROAs | `rpki-validation` (or local VRPs with `--vrps`) |
| IRR route objects, BGP vs IRR | `prefix-routing-consistency` |
| Discovery (`--asn`) | `announced-prefixes` (prefixes not seen in the last 12 h are treated as withdrawn) |

- RPKI validation follows RFC 6811 exactly (covering VRPs, origin and
  maxLength match, AS0 never matches) and is implemented locally for
  `--vrps`, so RIPEstat's validator and yours can be compared. The test
  suite checks it against an independent naive implementation.
- Each distinct query is made once per run (memoised, also across worker
  threads); failures are retried with exponential backoff, and only
  timeouts, 5xx, 408 and 429 are retried. Requests carry
  `sourceapp=sysnet-toolbox-bgp-sanity` as RIPEstat asks of API clients.
- One prefix failing never aborts the run: its checks report
  `query-failed` and the others proceed.

## Limitations

- **RIS is a sample of the Internet** (a few hundred full-table peers,
  biased towards Europe). 100 % visibility in RIS does not prove global
  reachability, and a hijack visible only in one region may be missed.
- RIS data is refreshed every 8 hours in `routing-status`; an event in the
  last hours may not show yet. For real-time hijack alerting use a BGP
  stream monitor (BGPalerter, ARTEMIS); bgp-sanity is the periodic audit
  and the post-change check.
- `routing-status` lists at most 50 more-specifics and, by default, only
  origins seen by at least 10 RIS peers: a very localised hijack is below
  that threshold.
- `irr-missing` relies on the IRR databases RIPEstat mirrors (RIPE and the
  common public IRRs). Some providers filter against their own IRR or
  require objects in a specific database.
- ROV enforcement by any particular network is not measured; `rpki-invalid`
  means *networks that enforce ROV* drop the route.
- The live RIPEstat API could not be reached from the development sandbox:
  the tool was tested against a simulated RIPEstat (`tests/conftest.py`)
  built from the API documentation. Parsing is tolerant (origins as
  integers or `AS` strings), and `--record` captures real answers for a bug
  report if a field differs.

## Security

- Read-only: HTTPS GET requests to `stat.ripe.net` only (or the files given
  with `--vrps` / `--replay`). No credentials, no API key, nothing stored
  except with `--record`.
- The prefixes and AS numbers you check are sent to RIPEstat; use
  `--vrps` and `--no-irr` to limit what leaves your network, or run it
  only on public information (which announced prefixes are anyway).
- No shell commands, no deserialisation beyond JSON and CSV.

## Development

```sh
cd tools/bgp-sanity
python3 -m pip install -e ".[test]" ruff
ruff check . && ruff format --check . && pytest -q
```
