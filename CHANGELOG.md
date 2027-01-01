# Changelog

All notable changes to this repository are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and each tool is versioned independently following
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## 2027-01-01

### Added

- **flowtrace 0.1.0** (Go, standard library only): ECMP-aware path tracing
  and per-path PMTUD black-hole location, without privileges.
  - Many fixed flows (Paris traceroute): one long-lived socket per flow,
    UDP with a fixed source port (`--sport-base` to pin them) or ICMP ping
    sockets with a fixed identifier and a compensation word that keeps the
    ICMP checksum constant across sequence numbers and sizes (ICMPv6
    pseudo-header length included); TTL per probe, `IP_RECVERR` error
    queue, nonce matching, stale answers drained before each probe.
  - Flows grouped into paths with silent hops as wildcards (ICMP rate
    limiting does not split paths; a target seen one hop later because its
    answer was rate limited stays on the same path); fan-outs per router
    with the MDA stopping rule (6, 11, 16, 21... flows for 1, 2, 3, 4 next
    hops at 95%).
  - Findings: paths that never reach the target while others do (flows
    ending in silence get `--verify` full-TTL probes first), rejections on
    some members only (with "refuses to forward" when a router filters what
    it routes), per-packet load balancing, routing loops, load-balancing
    summary, ICMP rate limiting, target answer rate, RTT imbalance.
  - `--mtu`: path MTU bisection on one flow per path (jumping to advertised
    MTUs), silent drops confirmed before they count, then the failing size
    walked hop by hop with small-probe cross-checks to name the last router
    that received it and the first that never did; PMTU mismatch between
    paths.
  - Text and JSON output, Nagios exit codes 0/1/2/3, IPv4/IPv6, targets from
    a file, global probe pacing (`--rate`), time budget.
  - 23 engine tests on a simulated ECMP network, probe tests on loopback
    sockets, CLI tests, and a 9-scenario netns lab with Linux multipath
    routing (dead member, filtering member, silent black hole on one member,
    working PMTUD, default ICMP rate limiting, routing loop).

### Changed

- **sysnet-presence 0.1.15**: description for `flowtrace`.

### Fixed

- **pmtud-probe 0.1.2**: every probe used a fresh socket, so a new source
  port / echo identifier and a new random kernel flow hash (which Linux
  reuses for ECMP and as the IPv6 flow label). With per-flow load balancing
  the probes of one search were spread over several members: a black hole on
  one member was hidden by retries that happened to take another, or the
  bisection mixed members and reported a wrong path MTU (1476 or 1487 bytes
  instead of 1400 in the netns ECMP lab). One connected socket now serves
  the whole search (stale answers are drained before each probe; the socket
  is reopened after a local error and closed after the target), so a run
  measures one member consistently; the README points to `flowtrace --mtu`
  for the other members.

## 2026-12-30

### Added

- **dns-cutover-check 0.1.0** (Go, standard library only): pre-flight check
  before moving a DNS zone to new authoritative servers.
  - Names from a zone file (zonelint's parser: `$INCLUDE`, `$GENERATE`,
    RFC 3597), an AXFR (RFC 5936, bounded) or a `name [TYPE...]` list;
    every (name, type) asked non-recursively to every address of every old
    and new server, rate-limited and in parallel.
  - RRset comparison independent of order, case and name compression (NS,
    CNAME, MX, PTR, SRV, DNAME decoded); findings for missing, different
    and extra records, TTL changes, TXT re-splitting, NXDOMAIN on empty
    non-terminals (RFC 8020), NXDOMAIN/NODATA changes, CNAME flattening
    (extra `A` query per CNAME owner), sub-delegations (referrals), and
    random-name probes below the apex and each wildcard parent.
  - Apex checks: servers that do not serve the zone (timeout, REFUSED,
    SERVFAIL, lame), SOA serials and negative TTL, serial drift between new
    servers, new apex NS still naming the old provider or not matching
    `--new`.
  - Parent zone found through the resolver (or `--parent-server`): current
    delegation and its TTL (how long the old provider must keep serving),
    old servers not delegated to, DS records.
  - DNSSEC transition: DS without DNSKEY on the new side, DS matching no
    key that signs the new DNSKEY RRset, DNSKEY/SOA signatures that do not
    validate, RFC 8901 multi-signer ZSK cross-publication in both
    directions, DS records to publish when the new provider signs an
    unsigned delegation.
  - Text report with a verdict (bounded per check), full JSON, Nagios exit
    codes 0/1/2/3; servers unreachable for lack of IPv6 reported as
    skipped, `-4`/`-6`.
- **sysnet-presence 0.1.14**: description for `dns-cutover-check`.

### Fixed

- **rogue-dhcp 0.1.1**: a live capture stopped with a traceback when the
  link went down (`ENETDOWN` from the packet socket after a cable pull,
  switch reboot or VM migration); `--follow` now keeps listening, resumes
  when the link is back and notes how often it happened. Other receive
  errors exit with code 3 and a message instead of a traceback.
- **rogue-dhcp 0.1.1**: memory grew without limit in long `--follow` runs
  (every server message and every `--write` frame was kept); per-server
  history is now capped at 50 messages, the `--verbose` list at 10,000 and
  `--write` at 100,000 frames, with a note when a cap is reached. The
  `messages` count in the report stays exact.

## 2026-12-25

### Added

- **netcfg-audit 0.1.0** (Python, PyYAML + netcfg-diff): policy-as-code
  compliance audit of saved network configurations.
  - Rules in YAML evaluated on the configuration tree built by netcfg-diff's
    parsers (Cisco IOS/IOS-XE/NX-OS/IOS-XR, Arista EOS, Junos brace and set
    format, FortiOS): paths of per-level regular expressions, `**` for any
    depth, Junos paths written like `set` commands (whole-token matching),
    alternatives with `select: {any: [...]}`.
  - Filters `where` (`has`, `lacks`, `text`, `not_text`) and `skip_if`;
    assertions `expect: present|absent`, `count`, `require`, `forbid`,
    `values` (`equal`, `include`, `only`, `exclude` against literal lists or
    variables, IP addresses and prefixes compared canonically) and `last`
    (final Junos filter term, last ACL entry).
  - Variables for golden lists (policy files or `--var`); rules whose
    variable is not set are skipped, not failed.
  - Waivers matched on rule id, device name and finding location, with a
    mandatory reason and an optional expiry date; expired and unused waivers
    are reported.
  - Built-in packs `cisco-ios` (21 rules), `junos` (9) and `fortios` (8),
    each tested against a compliant and a non-compliant fixture.
  - Text (bounded findings per rule, control characters escaped), summary,
    JSON and JUnit output (findings below `--fail-on` kept out of
    `<failure>`); exit codes 0/1/2/3, a device that could not be parsed is
    never reported as passing.
  - Secrets masked in `presence` mode before evaluation; inactive Junos
    statements ignored unless `--include-inactive`.
- **ntp-skew 0.1.1**: OpenNTPD `servers` directive (every address, like a
  pool); ntpd `server -4 name` / `pool -6 name` qualifiers restrict the
  resolution of that name.
- **sysnet-presence 0.1.13**: description for `netcfg-audit`.

### Fixed

- **ntp-skew 0.1.1**: `--system` and `--config` found no server in the
  default OpenNTPD configuration (`servers pool.ntp.org`), and `server -4
  name` was read as a server named `-4`.
- **ntp-skew 0.1.1**: host names with empty labels (`a..example`), labels
  longer than 63 characters or starting/ending with a hyphen were accepted
  and only failed at resolution time.
- **ntp-skew 0.1.1**: a chrony or ntpd file that loads its servers from
  elsewhere (`include`, `confdir`, `sourcedir`, Debian's
  `/etc/chrony/sources.d`) failed with a bare "no NTP server found"; the
  error now names those directives.

## 2026-12-23

### Added

- **zonelint 0.1.0** (Go, standard library only): offline lint of DNS zone
  files before they are deployed.
  - Parser for RFC 1035 master files with file:line for every record and
    error recovery (all errors in one run): `$ORIGIN`, `$TTL`, `$INCLUDE`
    (loops and depth bounded), BIND `$GENERATE` with modifiers, TTL units,
    RFC 3597 generic RDATA, BIND TTL inheritance rules.
  - 37 checks: SOA/NS sanity, CNAME conflicts and loops, occluded data,
    missing/stale glue, in-zone targets that do not exist, have no address
    or are CNAMEs, IP literals as targets, missing trailing dots, null MX,
    host name syntax, TTL mismatches and outliers, duplicates, classes,
    several SPF/DMARC records, CAA tags, RRSIG validity periods and
    coverage, DS/DNSKEY placement.
  - Cross-zone checks when related zones are linted together: delegation
    NS set and glue against the child, DS digests (SHA-1/256/384) against
    the child's DNSKEY, PTR consistency in both directions (RFC 2317
    classless delegations followed).
  - Serial check against `--git-rev REV` (included files too) or
    `--previous FILE`, with RFC 1982 serial arithmetic.
  - Text, JSON and GitHub Actions annotation output; per-record
    `zonelint:ignore=` and per-file `zonelint:disable=` comments; Nagios
    exit codes.
  - Unit tests with the RFC 4034/4509 key tag and DS vectors, a fuzz
    target over parser and checks, and `lab/bind-lab.sh` (18 checks against
    BIND 9 named-checkzone, dnssec-signzone, dnssec-dsfromkey and
    ldns-signzone).
- **tlsaudit 0.1.3**: `--fetch-aia` now reads certs-only PKCS#7 bundles
  (`.p7c`/`.p7b`, DER or PEM), which many CAs and ADCS publish at their
  caIssuers URLs; before, such chains stayed "incomplete" with a download
  error.
- **sysnet-presence 0.1.12**: description for `zonelint`.

### Fixed

- **tlsaudit 0.1.3**: a target file saved with a UTF-8 BOM (Windows
  editors) failed on its first line with "invalid host name".
- **tlsaudit 0.1.3**: wildcard targets (`*.example.com`) were accepted and
  failed later with a DNS error; they are now refused with an explanation.
- **tlsaudit 0.1.3**: `connect=` accepted any string (e.g. `bad!host`),
  which only failed at dial time; it is now validated as an address or host
  name when the targets are parsed.

## 2026-12-18

### Added

- **wg-audit 0.1.0** (Python, standard library only; nftlint optional for the
  firewall check): audit of WireGuard configurations and live state.
  - Inputs: wg-quick and `wg showconf` files, systemd-networkd `.netdev`
    units with drop-ins and key files, `wg show all dump`, or `--system`.
  - AllowedIPs: duplicates (the kernel keeps the last peer only), overlaps,
    host bits, default routes; endpoints routed into their own tunnel; IPv4
    full tunnels that leave IPv6 outside.
  - Keys: malformed, reused, self-peering, shared pre-shared keys,
    world-readable files, keys left in comments. No key is ever printed.
  - Live state: dead tunnels told apart from idle peers, `--expect-up` for
    monitoring, drift between file and kernel.
  - Listen port reachability through nftables/iptables rulesets.
  - 61 tests, and `lab/wg-lab.sh` running against a real tunnel.
- **sysnet-presence 0.1.11**: description for `wg-audit`.

### Fixed

- **dnsdoctor 0.1.3**: a signed zone below a suffix that shares its parent's
  name servers (`example.co.uk`: the `uk` servers also serve `co.uk`) was
  reported as DNSSEC `bogus`, because its DS was checked with the keys of
  `uk`. The intermediate zone is now detected and validated. Critical
  DNSSEC findings of earlier versions on such names should be checked again.
- **dnsdoctor 0.1.3**: when DS or DNSKEY queries failed, the chain was
  `indeterminate` but no finding was raised and the exit status could be 0.
  It is now a warning.
- **dnsdoctor 0.1.3**: a DS with an unsupported digest type was reported as
  a stale DS.

## 2026-12-16

### Added

- **cfg-vault 0.1.0** (Python, no dependency on Python >= 3.11, Netmiko
  optional): backup of network device configurations into a git repository,
  without their secrets.
  - Transports: OpenSSH exec channel (keys, agent, `ssh_config`), Netmiko
    (passwords, enable, ASA) and files delivered by other tools. Host keys
    are always verified. Netmiko on FortiOS is refused unless
    `allow_console_change` is set, because it writes `config system console`.
  - Platforms: Cisco IOS, IOS-XE, NX-OS, IOS-XR and ASA, Arista EOS, Junos,
    FortiOS, RouterOS, VyOS, and `generic` with custom commands.
  - Redaction before anything is written, per platform syntax, plus hashes,
    PEM private keys, URL credentials and the login secrets of the run;
    `remove`, `fingerprint` (HMAC-SHA256 with an external key, FortiOS `ENC`
    values excluded) or `none`; custom patterns; `cfg-vault redact FILE`.
  - Incomplete captures (CLI error, missing end marker, unbalanced Junos
    braces, too few lines) and configurations that lost most of their lines
    never replace a good version. Volatile lines are dropped.
  - A credential refused by several devices before it ever worked is not
    tried on the others, whatever the number of workers.
  - One commit per run, limited to the paths written; `--dry-run`, `--diff`,
    `--prune`, `--push`, `--json`; run lock; `status` reports the age of the
    last successful backup as a Nagios plugin with perfdata.
  - 219 tests, and `lab/sshd-lab.sh` running both transports against a real
    OpenSSH server with an imitated IOS CLI.

### Security

- **netcfg-diff 0.1.3**: some secrets were printed in clear although they
  are documented as masked: `enable password level N ...`, `password
  encrypted|clear ...` (IOS-XR), the community of `snmp-server host` with
  `vrf` or `udp-port` (and of ASA hosts), the privacy key of `priv aes-128`,
  RADIUS `server-key`, MACsec `key-octet-string`, HSRP/VRRP/GLBP plain-text
  authentication and EIGRP `hmac-sha-256` passwords. Review diffs shared
  outside your team with earlier versions.

### Fixed

- **cert-inventory 0.1.1**: a self-signed certificate bound from `My` and
  also present, without its key, in `Root` was reported as
  `BINDING_NO_PRIVATE_KEY` (critical) and its other findings twice. Bindings
  are now matched with the copy of the store they name.
- **cert-inventory 0.1.1**: collections made on each host with
  `-CollectOnly` were all named `localhost` in the `-InputPath` report, and
  keys shared between them were not detected. They now carry the FQDN, also
  when read from existing files.
- **cert-inventory 0.1.1**: several collections of one host in `-InputPath`
  counted every certificate several times, including expired ones that had
  been replaced; only the newest is used (`COLLECTION_SUPERSEDED`, info).
- **cert-inventory 0.1.1**: an unreadable date in one collection aborted the
  whole report; that host is now reported as `HOST_FAILED`.
- **cert-inventory 0.1.1**: a relative `-OutFile` was written to the process
  directory instead of the current PowerShell location, and unattributed
  WinRM errors were printed in the middle of `-Json` output.

### Changed

- **sysnet-presence 0.1.10**: describes cfg-vault.

## 2026-12-11

### Added

- **ct-watch 0.1.0** (Go, standard library only): Certificate Transparency
  watch for your own domains.
  - Sources: crt.sh JSON interface (domain and `%.domain` queries,
    `exclude=expired`, `deduplicate=Y`) and the SSLMate Cert Spotter API v1
    (paged with `after=`, `cert_der` and issuer CAA identities expanded,
    optional API key from `CERTSPOTTER_API_TOKEN` or a file), alone or
    together; offline input from crt.sh/Cert Spotter JSON, PEM
    (pre)certificates or a `--save` file. Precertificates, certificates and
    the same issuance seen by both sources are merged on the serial number.
    Per-request timeout, bounded retries with backoff on network errors,
    429 and 5xx (`Retry-After` honoured), response size cap.
  - Checks: issuer allow-list by name or `caa:<domain>` (CRITICAL); CAA
    authorisation under the current records (RFC 8659 tree climbing,
    `issuewild`, unknown critical tags, `;`, CNAMEs followed) with a
    built-in issuer -> CAA identity table extensible from the policy;
    domains without CAA, with records suggested from the CAs in use; names
    outside `expected_names` (`*.` one label, `**.` any depth) and foreign
    names; validity above the CA/B Forum maximum for the issuance date
    (398/200/100/47 days, SC-31 and SC-081); certificates for names audited
    by tlsaudit that no endpoint serves (renewed and recent ones excepted,
    unreachable endpoints out of scope); revocations reported by Cert
    Spotter.
  - `--state` remembers seen certificates (mode 0600, atomic, pruned 30
    days after expiry); first run and newly added domains are baselines;
    `--only-new` and `--new-severity` for cron alerting; the state is not
    updated when a source failed.
  - JSON policy file with unknown keys rejected, `--since`, `--ignore`,
    text and JSON output with sanitised CT content, exit codes 0/1/2/3.
  - Unit tests against local HTTP servers and generated (pre)certificates,
    RFC 8659 evaluation tables, end-to-end CLI runs including CAA through
    the real stub resolver against a loopback DNS server. DNS wire code
    copied from mail-dns-audit with a new CAA record type.

### Fixed

- **syslog-triage 0.1.1**: `--update-model` on logs older than
  `--model-max-age` (90 days by default) saved an empty model, because the
  pattern age was measured from the wall clock: building a model from an
  archive reported every pattern as new on the next run. The age is now
  measured from the newest message known to the model (capped at the
  current time).
- **syslog-triage 0.1.1**: the same file given twice (or through a link)
  was read twice, doubling every count and faking spikes; it is now read
  once with a note on stderr.
- **syslog-triage 0.1.1**: model files with out-of-range parameters
  (`max_children` < 2, `depth` > 32) or trailing data (truncated or
  concatenated files) were accepted; they are now rejected as invalid.
- **syslog-triage 0.1.1**: day durations accepted `NaN`, infinities and
  values that overflow; they are now rejected explicitly (at most 36,500
  days).

### Changed

- **sysnet-presence 0.1.9**: describes ct-watch.

## 2026-12-09

### Added

- **ssh-hostkey-audit 0.1.0** (Go, standard library only): SSH host key
  and algorithm audit of a fleet from the pre-authentication handshake.
  - One connection reads the identification and the server's `KEXINIT`;
    one key exchange per host key family (Ed25519, ECDSA P-256/384/521,
    RSA via `rsa-sha2-512`, DSA, each certificate type) collects every
    host key. The exchange hash is recomputed and the server's signature
    verified with the received key; the connection is closed with
    `DISCONNECT` before `NEWKEYS` (no session keys, no authentication).
  - Key exchange implemented for `curve25519-sha256`, `ecdh-sha2-nistp*`
    and the MODP groups 1, 14, 16 and 18 (primes generated from the RFC
    2409/3526 formula and cross-checked against OpenSSL).
  - Findings: weak KEX (RFC 9142), `ssh-dss`/`ssh-rsa` host key
    algorithms, Sweet32/RC4/CBC ciphers, MD5/SHA-1/96-bit/64-bit MACs,
    pre-auth `zlib`, Terrapin (CVE-2023-48795) without strict KEX, no
    post-quantum hybrid KEX (`--require-pq`), RSA < 2048 / < 3072 bits, DSA
    keys, invalid exchange-hash signatures, keys that do not match the
    negotiated algorithm, SSH-1.99.
  - OpenSSH host certificates: type, CA signature, validity window and
    expiry (`--cert-warn`), principals vs the target name (wildcards),
    `ssh-rsa` CA signatures, weak CA keys.
  - Drift: `--known-hosts` (hashed names, `[host]:port`, wildcards and
    negation, `@cert-authority`, `@revoked`, stale entries) and a JSON
    `--baseline`; `--update-baseline` never overwrites a changed key
    without `--accept-changed` and keeps key types not collected.
  - Fleet checks: the same key on several hosts (cloned images), different
    keys or algorithm lists behind one name (`--all-addresses`).
  - `--write-known-hosts` (optionally `--hash`) from verified keys,
    `--quick`, `--delay`, `--family`, `--allow`, `--ignore`; text and JSON
    output, exit codes 0/1/2/3 (critical wins over unknown), partial
    results on SIGINT/SIGTERM or `--max-time`.
  - Unit tests against an in-process SSH server (every KEX method, real
    signatures and certificates, fault injection) and a 20 000-iteration
    mutation test of the parsers; `lab/sshd-lab.sh` checks 25 scenarios
    against real OpenSSH 9.6 `sshd`, `ssh-keygen` and `ssh-keyscan`.

### Fixed

- **subnet-planner 0.1.1**: `free --split N --limit 0` (or a negative
  limit) enumerated every block — an IPv6 `/32` split into `/128`s never
  finished and exhausted memory. Listings are now capped at 2^20 blocks
  (JSON `truncated` set) and a negative `--limit` is a usage error.
- **subnet-planner 0.1.1**: an explicit negative `--split` was silently
  ignored by `info` and `free`; it is now a usage error.
- **subnet-planner 0.1.1**: control characters in IPAM descriptions, names,
  VLAN, site, VRF and plan request names reached the terminal (escape
  sequence injection from an export); they are replaced when files are
  read, and long labels are shortened in text output.

### Changed

- **sysnet-presence 0.1.8**: describes ssh-hostkey-audit.

## 2026-12-04

### Added

- **mail-dns-audit 0.1.0** (Go, standard library only): audit of a domain's
  mail-related DNS in one pass.
  - MX: NXDOMAIN, implicit MX, null MX (RFC 7505) and null MX mixed with
    other records, IP-literal and CNAME targets, unresolvable or
    non-routable MX hosts.
  - SPF: every RFC 7208 permerror (several records, syntax, unknown
    mechanisms, CIDR and macro syntax, include without record, loops), the
    10 DNS-lookup and 2 void-lookup limits counted across nested
    includes/redirects, `mx` with more than 10 names, `+all`/`?all`/no
    `all` (through redirects), `ptr`, terms after `all`, broad and private
    networks; include tree in the JSON output.
  - DMARC: DMARCbis tree walk (no Public Suffix List) or `--org-domain`,
    syntax including DMARCbis `np`/`t`/`psd`, `p=none`, `pct`, weak `sp`,
    missing `rua`, effective policy for subdomains, authorisation records of
    external `rua`/`ruf` destinations (RFC 7489 7.1).
  - DKIM: named selectors plus a probe of common selector names (skipped
    when `_domainkey` is NXDOMAIN), CNAME delegation, revoked keys, RSA key
    size (RFC 8301), Ed25519, `h=sha1`, testing flag.
  - MTA-STS: TXT record and `id`, policy fetched over verified HTTPS
    without following redirects, Content-Type, `mode`, `max_age`, MX
    coverage by the `mx:` patterns; policy published without TXT record.
  - TLS-RPT: record syntax; required when MTA-STS or DANE is in use.
  - DANE: TLSA at `_25._tcp.<mx>`, DNSSEC status of the MX and TLSA RRsets
    from the resolver's AD bit, usability for SMTP (RFC 7672).
  - `--smtp`: EHLO/STARTTLS/QUIT probe of every MX host (never `MAIL FROM`):
    STARTTLS missing or injected, TLS version, TLSA match against the live
    chain (DANE-EE, DANE-TA with signature check), PKIX validity when
    MTA-STS applies, certificate expiry.
  - Caching single-flight stub resolver (UDP with TCP fallback, resolver
    failover, CNAME chains); text and JSON output; exit codes 0/1/2/3
    (critical wins over unknown); per-domain time budget; Ctrl-C prints the
    partial reports.
  - Unit tests with mocked DNS, HTTPS and SMTP; `lab/dns-lab.sh` checks the
    tool against real NSD (ldns-signed zones) and a validating Unbound.

### Fixed

- **netcfg-diff 0.1.2**: input nested thousands of levels deep (a
  mis-detected or garbage file) raised `RecursionError`, which escaped as a
  traceback with exit status 1 — "differences found" for `diff(1)`-style
  callers. Nesting beyond 64 levels is now a parse error (exit 2) and the
  tree walk is iterative.
- **netcfg-diff 0.1.2**: any unexpected internal error now exits 2 with a
  one-line message instead of a traceback and status 1.
- **netcfg-diff 0.1.2**: directory mode: an internal error on one pair no
  longer aborts the whole tree (reported in `errors`, exit 2), and
  subdirectories that cannot be read are reported as errors instead of
  making their files look "only in" the other tree.

### Changed

- **sysnet-presence 0.1.7**: describes `mail-dns-audit`.
- Roadmap: `mail-dns-audit` done; new ideas `mail-blocklist-check`,
  `dnssec-rollover-watch` and `smart-health`.

## 2026-12-02

### Added

- **bgp-sanity 0.1.0** (Python, standard library only): health of the BGP
  prefixes an operator announces, from the RIPEstat Data API.
  - RPKI route origin validation per intended origin (RFC 6811:
    `invalid_asn`, including AS0 ROAs, `invalid_length`, not found) from
    RIPEstat's validator or a local VRP export (`--vrps`: rpki-client /
    Routinator JSON, CSV); ROA maxLength that would make a forged-origin
    sub-prefix hijack valid (RFC 9319).
  - Visibility among RIS peers with warning/critical thresholds, prefixes not
    announced (`optional` prefixes reported as info), unexpected origins and
    more-specifics from foreign origins with their RPKI state, RPKI-invalid
    own more-specifics, unplanned more-specifics.
  - IRR `route`/`route6` objects: missing (also for announced
    more-specifics), only in non-authoritative databases, stale objects for
    other origins.
  - Bogon prefixes, private/reserved origin ASNs, prefixes longer than /24 or
    /48.
  - Intent file or command-line `PREFIX=ASN` specs; `--asn` alone checks
    every prefix the AS announces, `--discover` reports announcements
    missing from the intent; `--allow-origin` for scrubbing providers and
    customers.
  - Memoised, thread-safe client with timeouts and exponential-backoff
    retries (timeouts, 5xx, 408, 429 only); `--record`/`--replay` of raw
    answers for offline re-analysis.
  - Text, JSON and Nagios output; exit codes 0/1/2/3 (critical wins over
    unknown).
  - 110 pytest tests against a simulated RIPEstat whose RPKI answers come
    from an independent naive RFC 6811 implementation.

### Fixed

- **nftlint 0.1.2**: usage errors (unknown option, invalid value) exited with
  argparse's status 2, which nftlint documents as "high findings" and
  Nagios reads as CRITICAL; they now exit 3 (UNKNOWN).
- **nftlint 0.1.2**: malformed objects in an `nft -j` document (hand-edited
  or truncated files: `expr` not a list, a statement that is not an object,
  a set whose family/table is not a string) crashed with a traceback and
  exit status 1; they are now reported as parse errors (exit 3). A
  30,000-iteration mutation fuzz of the nft JSON, iptables-save and `ss`
  parsers and of the analysis found no further crash.
- **nftlint 0.1.2**: any unexpected internal error or Ctrl-C now gives exit 3
  with a one-line message instead of a traceback.
- **nftlint 0.1.2**: stdin (`-`) given for two inputs (two rulesets, `-6 -`
  with `--ss -`...) was read once and the second input silently empty; this
  is now a usage error.

### Changed

- **nftlint 0.1.2**: `--timeout` must be in (0, 3600] seconds (negative,
  zero, NaN and infinite values were accepted); `--ignore` rejects unknown
  finding codes so that a typo cannot silently suppress nothing.
- **sysnet-presence 0.1.6**: description for `bgp-sanity`.

## 2026-11-27

### Added

- **disk-forecast 0.1.0** (Bash + POSIX awk, no dependency): filesystem
  saturation forecast.
  - `collect` appends one `df` sample per filesystem to a tab-separated
    history (GNU `df --output` with types and inodes, POSIX `df -Pk`
    fallback); pseudo filesystems skipped, `df` run under a timeout,
    `--local` for hung network mounts, `flock`-serialised writers, retention
    with `--keep`; refuses to write to a file that is not a history.
  - `check` fits used space and used inodes by least squares over
    `--window` and reports days until `--target-pct`; the regression
    restarts after a cleanup (`--reset-drop`) or a resize, fits below
    `--min-r2` and short histories do not alert, unmounted filesystems are
    forgotten, a stale history is UNKNOWN (`--max-age`).
  - Thresholds on time to full (`--warn`/`--crit`) and usage percentage
    (space and inodes); text, JSON, Nagios output with perfdata, atomic
    Prometheus textfile; `run` collects and checks in one call.
  - 37 bats tests on synthetic histories and saved `df` outputs, passing
    with mawk, gawk and busybox awk.

### Fixed

- **lldp-mapper 0.1.1**: an unexpected error while polling or decoding one
  device (for example a launcher or parser failure) aborted the whole run
  with a traceback; the device is now reported as `poll-failed` with
  `internal error: ...` and the other devices are still polled.
- **lldp-mapper 0.1.1**: a targets file that is not UTF-8 text produced a
  traceback instead of a usage error.
- **lldp-mapper 0.1.1**: `--save-walks` silently overwrote a walk when two
  targets sanitised to the same file name (`fe80::1%eth0` and
  `fe80::1_eth0`); later files now get a `-2`, `-3`... suffix.

### Changed

- **lldp-mapper 0.1.1**: negative `--device-timeout` values are rejected.
- **sysnet-presence 0.1.5**: description for `disk-forecast`; shells
  (`bash`, `sh`, `dash`, `zsh`) are treated like interpreters, so
  `bash disk-forecast.sh run` shows `disk-forecast` and other script names
  stay private.

## 2026-11-25

### Added

- **rogue-dhcp 0.1.0** (Python, standard library only): rogue DHCPv4 and
  DHCPv6 server detection.
  - Live capture on an `AF_PACKET` socket with a classic BPF filter (only
    DHCP server traffic leaves the kernel), 802.1Q/QinQ frames decoded;
    offline analysis of pcap/pcapng files (gzip, Ethernet, SLL, SLL2)
    without privileges; `--write` saves the server frames seen.
  - Optional probe: one DHCPDISCOVER with the broadcast flag and a vendor
    class identifying the probe, one DHCPv6 SOLICIT without Rapid Commit;
    never a REQUEST, so no lease is bound.
  - Allow-list of IPv4 server identifiers, IPv6 source addresses, DHCPv6
    DUIDs and source MACs (`--allow`, `--allow-file`), strict for both
    families once given.
  - Findings: `rogue-server`, `spoofed-server`, `multiple-servers`,
    `server-id-multiple-macs` (direct replies only; relayed replies from a
    router pair are normal), `inconsistent-options` between servers of the
    same subnet, `router-outside-subnet`, `wide-static-routes` (option 121
    prefixes of /1 to /8, TunnelVision / CVE-2024-3661), `wpad-offered`,
    `authorized-silent`, `no-answer`, `no-server-identifier`,
    `decode-errors`.
  - Text (network strings escaped), JSON, `--follow` event lines and JSON
    lines, syslog; Nagios exit codes.
  - `lab/dhcp-lab.sh`: legitimate and rogue dnsmasq servers in network
    namespaces, checked end to end.

### Fixed

- **pmtud-probe 0.1.1**: an exhausted `--max-time` was reported as
  "probing interrupted: context deadline exceeded"; it is now
  `time-budget`, and both early stops keep the largest size already
  confirmed (`confirmed_size`) instead of discarding it.
- **pmtud-probe 0.1.1**: after SIGINT/SIGTERM every target not yet started
  reported a misleading resolution error; such targets are now skipped and
  listed, and the exit code is UNKNOWN.

### Changed

- **pmtud-probe 0.1.1**: duplicate targets are probed once; `--expect-mtu`
  above `--max` is rejected.
- **sysnet-presence 0.1.4**: description for `rogue-dhcp`.

## 2026-11-20

### Added

- **ntp-skew 0.1.0** (Go, standard library only): NTP source comparison and
  falseticker detection.
  - NTPv4 client-mode requests carrying only a random 64-bit transmit
    cookie (RFC 9109 data minimisation) on a connected socket; answers must
    echo it, spoofed/replayed/late datagrams are ignored and counted; round
    trip measured on the monotonic clock; NTP era handling (2036 rollover).
  - Several exchanges per server, lowest-delay sample kept (clock filter),
    jitter, dispersion and root distance as in RFC 5905.
  - Intersection algorithm as implemented by ntpd 4.2.8 (the RFC 5905
    pseudo-code's midpoint test wrongly rejects correct servers with narrow
    intervals), weighted consensus, local clock offset with `--warn` /
    `--crit`, optional `--max-skew` per truechimer.
  - Kiss-o'-death handling (stop at the first one; RATE vs DENY/RSTR),
    stratum 0 without kiss code / INIT / STEP and leap indicator 3 reported
    as unsynchronised, root distance above 1.5 s, stale reference
    timestamps, undisciplined local clocks (refid 127.127.1.1), processing
    time longer than the round trip, servers synchronised to each other or
    to this host (IPv4 and MD5-based IPv6 refids), every source behind one
    upstream, leap indicator disagreement, partial answers (rate limiting
    or loss).
  - Servers from arguments, lists, `--config` (chrony, ntpd, ntpsec,
    systemd-timesyncd, `w32tm /query /peers`, `NtpServer` registry value)
    or `--system`; pools expand to every address, other names to one.
  - Text (escaped server strings), JSON, Prometheus textfile (atomic, left
    untouched on interruption); Nagios exit codes.
  - `lab/chrony-lab.sh`: interoperability run against real chronyd
    instances (one shifted with libfaketime, one rate-limiting, one
    unsynchronised), never touching the system clock.

### Fixed

- **tlsaudit 0.1.2**: the lifetime check for publicly trusted certificates
  used a fixed 398-day limit; it now applies the CA/Browser Forum ballot
  SC-081 schedule by issuance date (200 days from 2026-03-15, 100 from
  2027-03-15, 47 from 2029-03-15).
- **tlsaudit 0.1.2**: certificates expiring or expired within a day were
  reported as "0 day(s)"; the remaining hours and the UTC time are shown.
- **tlsaudit 0.1.2**: an unwritable `--prom-file` directory was only
  detected after the whole audit; it is checked before any connection.

### Changed

- **tlsaudit 0.1.2**: `sni=` rejects wildcard names.
- **sysnet-presence 0.1.3**: description for `ntp-skew`.

## 2026-11-18

### Added

- **cert-inventory 0.1.0** (PowerShell, no module dependencies): inventory
  and audit of Windows machine certificate stores.
  - Collector sent with `Invoke-Command -FilePath` (Windows PowerShell 5.1
    compatible, read-only): LocalMachine stores opened `ReadOnly |
    OpenExistingOnly`, built-in DER parser for SubjectAltName (DNS, IP, UPN),
    ADCS v1/v2 template extensions, ECC curves and DSA sizes; private key
    export policy read from CNG `ExportPolicy` or CAPI `CspKeyContainerInfo`
    with TPM, smart card and third-party KSP storage recognised;
    `-SkipKeyInspection` to never open keys.
  - Bindings from HTTP.sys IP and SNI registry keys, the RDP listener (CIM)
    and WinRM HTTPS listeners, so expiry is judged on use: renewed but not
    rebound, expired but still bound, superseded, missing or keyless bound
    certificates.
  - Weak keys (RSA, DSA, small curves), MD5/SHA-1 signatures, server
    certificates without SAN, exportable keys (`-AllowExportable` patterns),
    self-signed certificates on HTTP.sys/WinRM, expired trust anchors
    summarised per store, the same certificate and key on several hosts,
    per-template counts.
  - WinRM fan-out with throttling, timeouts, HTTPS, explicit credentials and
    per-host error attribution; host lists as text or AD CSV exports;
    `-CollectOnly` / `-InputPath` for offline analysis on any OS with
    PowerShell 7, with stale-collection detection.
  - Text (control characters escaped), JSON (ISO 8601 dates on 5.1 and 7)
    and CSV (formula-injection safe) output; Nagios exit codes.

### Fixed

- **dnsdoctor 0.1.2**: SIGINT/SIGTERM killed the process without output; the
  current zone is now reported as incomplete, remaining zones are listed on
  stderr, `--json` still emits a valid document and the exit code is 3.
- **dnsdoctor 0.1.2**: `--sig-warn` accepted `NaNd`, `Infd` and values that
  overflowed the duration type.
- **dnsdoctor 0.1.2**: an invalid `--color` value was silently treated as
  `never`; it is now a usage error.
- **dnsdoctor 0.1.2**: `--json` printed `null` instead of `[]` when no zone
  was checked.

### Changed

- **dnsdoctor 0.1.2**: a zone given several times (any case, with or without
  the trailing dot) is checked once.
- **sysnet-presence 0.1.2**: description for `cert-inventory`, and the tool
  name is recognised through `pwsh`/`powershell` (`pwsh -File
  ./cert-inventory.ps1`) without revealing other script names.

## 2026-11-13

### Added

- **syslog-triage 0.1.0** (Go, standard library only): syslog/journald
  pattern mining and spike detection.
  - Per-line format detection: RFC 3164 with or without `<PRI>` (year
    inferred from the file time with New Year roll-over, `--year`, `--tz`),
    RFC 3339 high-precision lines (rsyslog, syslog-ng, `journalctl -o
    short-iso`), RFC 5424 with structured data, Cisco IOS/NX-OS/ASA
    `%FAC-SEV-MNEMONIC` messages with or without a relay header, and
    `journalctl -o json` (binary `MESSAGE` arrays included); gzip detected by
    magic bytes; `--journal` runs `journalctl` with a timeout; `--raw` for
    application logs.
  - Drain template mining (fixed-depth prefix tree, similarity threshold,
    bounded fan-out, one partition per program) after typed masking of IPv4/
    IPv6 addresses and ports, prefixes, MAC addresses (three notations),
    UUIDs, hex identifiers and numbers with units; interface names and paths
    kept intact.
  - Spike detection per pattern and on the overall volume: robust trailing
    baseline (median + K x scaled MAD with a Poisson floor), minimum count
    and ratio, burst buckets excluded from the baseline, bursts lasting a
    whole window reported as sustained level shifts.
  - New patterns against a persistent model (`--model`, written only with
    `--update-model`, atomic, mode 0600, `--model-max-age`), or first seen
    within `--recent` of a longer input.
  - Filters (`--since`/`--until` absolute or relative, `--min-severity`,
    program and host regular expressions); text output with control
    characters neutralised, `--json`; Nagios exit codes with
    `--alert-severity` and `--crit-severity`.

### Fixed

- **sysnet-presence 0.1.1**: `--hold --duration` could crash with
  `ValueError` when the deadline passed between the loop test and the sleep
  (negative sleep).
- **sysnet-presence 0.1.1**: `--duration` and `--timeout` accepted `inf` and
  `nan` (hold forever, or exit immediately).
- **sysnet-presence 0.1.1**: SIGTERM/SIGHUP/SIGQUIT sent to the wrapper left
  the wrapped command running; they are now forwarded to it and the wrapper
  waits for it. Ctrl-C during the Discord handshake no longer abandons the
  child.

### Changed

- **sysnet-presence 0.1.1**: descriptions for every toolbox tool
  (`pmtud-probe`, `lldp-mapper`, `subnet-planner`, `syslog-triage` were
  shown without one), checked by a test against the `tools/` directory.
- **sysnet-presence 0.1.1**: the tool name is found through launchers
  (`sudo`, `doas`, `env`, `nice`, `ionice`, `timeout`, `time`, `nohup`,
  `stdbuf`) and, for interpreters (`python3 -m`, `uv run`, `pipx run`,
  `go run`), only a known toolbox tool is named, so script names and `-c`
  code stay private; unusual executable names are shown as "command".

## 2026-10-30

### Added

- **subnet-planner 0.1.0** (Go, standard library only): IPv4/IPv6 address
  planning, IPAM conflict checks and route aggregation.
  - `plan`: VLSM allocation inside a parent prefix from host counts or
    prefix lengths, largest first and best fit, avoiding prefixes and
    addresses already in use (`--used` inventories, `--exclude`); rows equal
    to or containing the parent are recognised as its own record; growth
    percentage, per-subnet reserve, `/31` (RFC 3021), `/64` minimum for
    IPv6 host counts with a warning on non-/64 LANs; exact minimum parent
    size when requests do not fit; text, JSON, CSV and NetBox import CSV.
  - `check`: per-VRF duplicate prefixes, nesting under non-container
    prefixes (or any nesting for lists without status), host bits set,
    duplicate addresses (shared roles such as anycast/VRRP exempted),
    orphan addresses, address/subnet mask mismatches, network/broadcast and
    IPv6 subnet-router anycast addresses assigned to hosts, optional
    cross-VRF overlaps; file:line references; Nagios exit codes.
  - `aggregate`: exact minimal prefix list, or at most N prefixes per
    family with the fewest extra addresses (`--max`, extra space reported);
    plain, Cisco and Junos prefix-list or JSON output.
  - `free` (unallocated space, optional split into fixed-size subnets) and
    `info` (subnet calculator with IANA special-purpose registry
    classification and reverse DNS zones, RFC 2317 and nibble notes).
  - Inputs auto-detected: NetBox CSV exports (`,` `;` tab, BOM), NetBox
    API JSON, plan JSON, plain lists; exact 128-bit arithmetic for IPv6.
  - Tests include property checks against a bitmap model (aggregation),
    exhaustive-packing checks (allocation) and lossy-aggregation invariants.

### Fixed

- **netcfg-diff 0.1.1**: a corrupt `.gz` input crashed with a `zlib.error`
  traceback instead of a clean error (exit code 2).
- **netcfg-diff 0.1.1**: files that are not valid UTF-8 (legacy
  Windows-1252/Latin-1 backups with accented descriptions or banners) were
  decoded with replacement characters, so they never compared equal to a
  UTF-8 export of the same configuration; they are now decoded as
  Windows-1252 (Latin-1 for undefined bytes), and a UTF-8 BOM is skipped.

### Changed

- **netcfg-diff 0.1.1**: `netcfg-diff FILE DIR` (or `DIR FILE`) compares
  FILE with `DIR/basename(FILE)`, like diff(1), instead of failing.

## 2026-10-28

### Added

- **lldp-mapper 0.1.0** (Python, standard library only): layer-2 topology
  discovery over SNMP with link consistency checks.
  - Built-in read-only SNMPv1/v2c client (BER codec, GetBulk/GetNext walks,
    retries, automatic `tooBig` back-off, per-device time budget,
    non-increasing OID detection), cross-validated against net-snmp;
    SNMPv3 (USM auth/priv) through `snmpbulkwalk`, credentials passed in a
    private temporary `snmp.conf`, never on the command line.
  - Reads LLDP-MIB (local, remote, management addresses), LLDP-EXT-DOT1
    (PVID), LLDP-EXT-DOT3 (auto-negotiation, MAU type), CISCO-CDP-MIB,
    IF-MIB, EtherLike-MIB duplex, Q-BRIDGE `dot1qPvid`, CISCO-VTP-MIB trunk
    native VLAN and CISCO-VLAN-MEMBERSHIP-MIB access VLAN.
  - LLDP local port numbers mapped to ifIndex (port ID, description, Junos
    convention, then assumed equality); neighbours matched by chassis ID,
    name (NX-OS serial suffix, domain) or management address, never merging
    different chassis IDs; LLDP and CDP sightings of one cable merged.
  - Findings: `duplex-mismatch` (critical), `speed-mismatch`,
    `autoneg-mismatch`, `native-vlan-mismatch`, `one-way-adjacency`,
    `neighbor-mismatch`, `shared-port`, `poll-failed`, `partial-data`,
    `no-discovery-data`, `duplicate-device`; every link fact carries its
    source (own MIB vs neighbour advertisement).
  - Scoped crawl through advertised management addresses (`--crawl` requires
    `--scope`, depth/device/capability limits), parallel polls.
  - Text, JSON, Mermaid and Graphviz DOT output (`--graph` files), Nagios
    exit codes, `--save-walks` / `--from-walks` offline mode accepting
    `snmpbulkwalk -On` output.
  - 108 tests: fake UDP agent, typed net-snmp walk fixture, reference lab.

### Fixed

- **nftlint 0.1.1**: sockets printed by `ss` as `[fe80::1]%eth0:546`
  (DHCPv6 clients and other scoped IPv6 sockets) were silently dropped from
  the exposure analysis.
- **nftlint 0.1.1**: `ss` output produced without `-n` (service or host
  names) was silently skipped, so the exposure table looked clean; it is now
  rejected with a hint.
- **nftlint 0.1.1**: NFT007/NFT008 reported TCP-only services (mssql,
  oracle, mysql, ...) for accepted UDP ports; the built-in sensitive port
  list is now protocol-aware (custom `--sensitive-ports` lists still apply
  to every protocol).

## 2026-10-23

### Added

- **pmtud-probe 0.1.0** (Go, standard library only): path MTU discovery and
  PMTUD black-hole detection for IPv4 and IPv6, no privileges required.
  - Probes on fresh connected sockets with `IP_PMTUDISC_PROBE` (DF set,
    cached PMTU ignored) / `IPV6_DONTFRAG`; ICMP errors and the offending
    router read from the `IP_RECVERR` / `IPV6_RECVERR` error queue. UDP
    probes to a closed port or unprivileged ICMP ping sockets, `auto`
    choosing ICMP when allowed and answered and falling back to UDP.
  - Bisection between a control probe and the interface MTU that jumps to
    an advertised MTU and confirms it (4 probes when PMTUD works); silent
    drops only accepted after retries, a successful control probe and a
    final attempt, so loss and ICMP rate limiting do not fake a black hole.
  - Verdicts: `not-needed`, `working`, `black-hole`, `filtered`, `local`;
    findings for ICMP without next-hop MTU, inconsistent or bogus MTU
    values, IPv6 path MTU below 1280, cached/route PMTU, `--expect-mtu`.
  - `--tcp PORT` MSS check run before the probes: the target's MSS as
    received here (after any clamping), exact or lower bound, against the
    discovered path; CRITICAL when unclamped on a black-holed path.
  - Text and `--json` output, one report per target and family (dual-stack
    by default), `-f` target lists, Nagios exit codes.
  - Unit tests (error-queue and `tcp_info` decoding, loopback sockets,
    simulated paths with loss/rate limiting/400 random topologies, CLI) and
    `lab/netns-lab.sh`, a 14-scenario end-to-end lab on three network
    namespaces with nftables (black hole, MSS clamping, rejections).

### Fixed

- **tlsaudit 0.1.1**: targets audited with `connect=` (several nodes behind
  one name) produced duplicate Prometheus series, which makes
  node_exporter's textfile collector reject the whole file; a `connect`
  label is now added for those targets (other series are unchanged).
- **tlsaudit 0.1.1**: an interrupted run (SIGINT/SIGTERM) reported every
  unreached target as a CRITICAL connection error and overwrote the
  `--prom-file`; it now exits UNKNOWN and leaves the metrics file untouched.
- **tlsaudit 0.1.1**: repeated targets are audited once (note on stderr).
- **tlsaudit 0.1.1**: the text report highlighted certificate expiry with a
  hard-coded 30-day threshold; it now follows `--warn-days`/`--crit-days`
  (new `expiry_status` field on the leaf certificate in JSON).

## 2026-10-21

### Added

- **netcfg-diff 0.1.0** (Python, standard library only): semantic diff of
  network device configurations.
  - Parsers for indentation-based configurations (Cisco IOS / IOS-XE,
    NX-OS, IOS-XR, Arista EOS; banners, `exit-*`/`end-*` terminators,
    duplicate contexts merged), Junos (curly-brace and `display set`
    formats parsed to the same token tree, `inactive:`/`deactivate`,
    `[ ]` lists, comments) and FortiOS (`config`/`edit`/`set`/`unset`/
    `append`/`unselect`, VDOMs, multi-line quoted values); vendor
    auto-detection.
  - Order-aware comparison: order ignored where the device ignores it;
    checked for ACL entries (named, numbered, ASA-style), prefix/as-path/
    community lists, policy-maps, route-policies, banners, Junos filter and
    policy-statement terms, security policies, NAT rules, import/export
    chains, `apply-groups`, `name-server`, FortiOS policy tables and router
    list rules. Minimal moves computed with a longest increasing
    subsequence; ACL/prefix-list sequence numbers are not significant.
  - Single-valued commands, `no X` vs `X`, FortiOS attributes and Junos
    leaves reported as modifications; `switchport trunk allowed vlan`
    (`add`/`remove`/`except`/`all`/`none`) and FortiOS list attributes
    compared as sets with added/removed members.
  - Secrets (hashes, type-7, SNMP communities and v3 keys, TACACS/RADIUS,
    IKE PSK, routing-protocol keys, Junos `$9$`, FortiOS `ENC`, private
    keys) masked at parse time with per-run HMAC fingerprints;
    `--secrets presence|show`.
  - Text (annotated, coloured), `--json`, per-section `summary` and Junos
    `set` (set/delete/insert/activate/deactivate commands) output;
    `--section`, `--ignore`, `--ignore-file`, `--ignore-order`, `--brief`,
    built-in volatile-line filter; directory mode for backup trees; stdin
    and `.gz` inputs; `diff(1)` exit codes.
- **sysnet-presence 0.1.0** (Python, standard library only, requested by the
  owner): Discord Rich Presence wrapper. `sysnet-presence -- <command>`
  shows "Running <tool>" with the toolbox logo, elapsed time and a GitHub
  button while the command runs, through the local Discord IPC socket
  (Linux/macOS incl. Flatpak/Snap, Windows named pipes); `--hold`,
  `--check`; arguments are never published; the command's exit code is
  preserved and a missing Discord client never affects the command.
- Repository logo (`assets/logo.svg`, 512 and 1024 px PNG), shown in the
  README and used as the Discord art asset.
- Roadmap: new ideas `netcfg-audit`, `dns-cutover-check` and `pki-health`.

### Fixed

- **dnsdoctor 0.1.1**: a lame server answering NOERROR without authority
  and without a usable referral (e.g. an upward referral) no longer aborts
  the iterative walk; the zone's other servers are tried. The DNSSEC walk
  rejects such empty non-authoritative replies instead of reporting a false
  insecure (no DS) or bogus (no DNSKEY) chain. A failed TCP fallback after a
  truncated UDP response is now reported explicitly.

## 2026-10-16

### Added

- **nftlint 0.1.0** (Python, standard library only): static analysis of
  nftables (`nft -j list ruleset`) and `iptables-save` / `ip6tables-save`
  rulesets.
  - Common rule model with exact interval sets for nfproto, L4 protocol,
    ports, IPv4/IPv6 addresses and conntrack state (negations, ranges,
    prefixes, anonymous and named sets), interface patterns, verdict maps,
    jump/goto/return; unmodelled expressions kept as opaque conditions so the
    analysis stays conservative.
  - Checks: shadowed rules with conflicting verdicts, redundant rules,
    rules after catch-all rules, unreachable and undefined chains, any-any
    accepts, permissive default policies (evaluated across every base chain
    of the hook, including catch-all rules reached via jumps), sensitive
    management/database ports open to any source, IPv4-only filtering.
  - Socket exposure: `ss -tulnp` parsing (dual-stack, scoped and IPv4-mapped
    addresses) and symbolic evaluation of a first packet through all input
    base chains in priority order with a symbolic source address, reporting
    open / restricted (exact allowed prefixes) / conditional / filtered /
    unfiltered sockets, services exposed only by a default-accept policy,
    stale openings and families without an analysed ruleset.
  - Text and `--json` output, Nagios-compatible exit codes, `--min-severity`,
    `--ignore`, `--sensitive-ports`, read-only `--live` mode (`nft`, with
    `iptables-save`/`ip6tables-save` fallback, and `ss`, with timeouts).
- Roadmap: new ideas `wg-audit`, `zonelint` and `bond-check`.

## 2026-10-14

### Added

- **tlsaudit 0.1.0** (Go): TLS endpoint fleet audit, zero third-party
  dependencies.
  - Certificate checks: expiry thresholds (`--warn-days`, `--crit-days`) for
    leaf and chain, key size, SHA-1/MD5 signatures, missing SAN, lifetime
    above 398 days, SAN/hostname match (SNI, wildcards, IP SANs).
  - Independent chain validation (system roots or `--ca-file`/`--ca-only`):
    trusted / incomplete / untrusted / expired / invalid, optional AIA
    download (`--fetch-aia`) to confirm missing intermediates, out-of-order,
    superfluous and root certificates in the served chain.
  - Raw ClientHello engine: SSLv3, TLS 1.0, 1.1 and 1.2 detection and full
    cipher suite enumeration over ~140 IANA suites (including export, NULL,
    anonymous, RC4, DES, 3DES and DHE), graded insecure/weak/legacy/good;
    DHE group size (Logjam); ECDHE curve; RFC 5746 secure renegotiation;
    RFC 7507 TLS_FALLBACK_SCSV; RFC 7685 padding. TLS 1.3 via crypto/tls.
  - Stapled OCSP parsing and signature verification (issuer or delegated
    responder): Must-Staple, revoked, unknown, stale staples.
  - STARTTLS for SMTP, IMAP, POP3, FTP, LDAP and PostgreSQL; URL-style
    targets (`smtp://`, `ldaps://`, ...) and per-target `sni=`, `connect=`,
    `starttls=` options; target files (`-f`, stdin).
  - Text, `--json` and `--summary` output, Nagios-compatible exit codes,
    Prometheus textfile metrics written atomically (`--prom-file`), parallel
    audits (`--concurrency`), per-connection and per-target time budgets.
- Roadmap: new ideas `ct-watch`, `cfg-vault` and `l2-guard`.

## 2026-10-09

### Added

- Repository scaffolding: README with tool index, MIT license, contributing
  guide, roadmap with the initial backlog, maintenance state file and a
  language-aware CI workflow (Go, Python, Bash, PowerShell).
- **dnsdoctor 0.1.0** (Go): end-to-end DNS zone diagnostics.
  - Iterative delegation walk from the root servers (RD=0), with glueless
    name server resolution and out-of-bailiwick glue filtering.
  - Parent vs child NS RRset comparison and per-server NS consistency.
  - Missing/stale glue detection for in-bailiwick name servers.
  - Lame delegation detection (timeouts, REFUSED/SERVFAIL, missing AA bit,
    missing SOA) on every IPv4/IPv6 address of every name server.
  - SOA serial drift between all server addresses (RFC 1982 arithmetic).
  - Network diversity check (single /24 or /48).
  - DNSSEC chain-of-trust validation from the IANA root anchors (KSK-2017
    and KSK-2024): DS/DNSKEY matching, RRSIG verification (RSA/SHA-1/256/512,
    ECDSA P-256/P-384, Ed25519), signature expiry warnings, island-of-security
    and stale-DS detection, deprecated algorithm/digest warnings.
  - Text and JSON output, Nagios-compatible exit codes, zero third-party
    dependencies.
