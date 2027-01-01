<p align="center"><img src="assets/logo-512.png" alt="sysnet-toolbox logo" width="128"></p>

# sysnet-toolbox

A collection of focused, production-grade command-line tools for systems and
network engineers: DNS/TLS/MTU diagnostics, firewall and network-config
auditing, topology discovery, log triage, inventory and lightweight
monitoring.

Every tool in this repository follows the same rules:

- **Defensive scope only** — diagnostics, auditing, administration and
  automation. No offensive tooling.
- **Read-only by default.** Anything that could change a system requires an
  explicit flag (`--apply` or equivalent).
- **Scriptable.** `--help`, a `--json` output mode and meaningful exit codes
  (Nagios/Icinga-compatible `0/1/2/3` where it makes sense).
- **Robust networking.** Timeouts and retries on every network call, no
  hard-coded secrets, unprivileged operation whenever possible.
- **Tested.** Unit tests mock the network and the system; CI runs lint and
  tests for every language present.

## Tools

| Tool | Language | Description | Status |
|------|----------|-------------|--------|
| [dnsdoctor](tools/dnsdoctor/) | Go | End-to-end DNS zone diagnostics: iterative walk from the root, parent/child NS consistency, glue, lame delegations, SOA serial drift, DNSSEC chain of trust. | Beta (v0.1.3) |
| [tlsaudit](tools/tlsaudit/) | Go | TLS fleet audit: expiry, incomplete/untrusted chains, SAN mismatch, SSLv3–TLS 1.3, full cipher suite enumeration, DHE strength, OCSP stapling, STARTTLS; text/JSON/summary output and Prometheus textfile metrics. | Beta (v0.1.3) |
| [nftlint](tools/nftlint/) | Python | nftables / iptables-save static analysis: shadowed, redundant and unreachable rules, any-any accepts, permissive policies, missing IPv6 filtering; correlates `ss` listening sockets with the input path to show what is really reachable and from which sources. | Beta (v0.1.2) |
| [netcfg-diff](tools/netcfg-diff/) | Python | Semantic diff of Cisco IOS/IOS-XE/NX-OS/IOS-XR/EOS, Junos (brace or set) and FortiOS configurations: hierarchical, order-aware (ACLs, firewall policies, policy chains), modifications instead of remove+add, secrets masked; text/JSON/summary and Junos set/delete/insert output, directory mode for backup trees. | Beta (v0.1.3) |
| [pmtud-probe](tools/pmtud-probe/) | Go | Path MTU discovery for IPv4/IPv6 without privileges: PMTUD black-hole detection (silent drops vs ICMP fragmentation-needed / packet-too-big), broken ICMP, TCP MSS clamping check; text/JSON output, Nagios exit codes. | Beta (v0.1.2) |
| [lldp-mapper](tools/lldp-mapper/) | Python | Layer-2 topology discovery over SNMP (LLDP-MIB, CISCO-CDP-MIB) into text, JSON, Mermaid or Graphviz; flags duplex, speed, auto-negotiation and native VLAN mismatches, one-way adjacencies and miscabled ports; scoped crawling, SNMPv1/v2c built in, SNMPv3 via net-snmp. | Beta (v0.1.1) |
| [subnet-planner](tools/subnet-planner/) | Go | IPv4/IPv6 VLSM planning around the space already used in a NetBox/CSV export (NetBox-importable output), IPAM conflict checks (duplicate/nested prefixes, duplicate/orphan addresses, mask mismatches per VRF), exact or bounded route aggregation with Cisco/Junos prefix-lists, free space, subnet calculator. | Beta (v0.1.1) |
| [syslog-triage](tools/syslog-triage/) | Go | Syslog/journald triage: clusters messages into templates (Drain) with address/number masking, detects per-pattern and overall volume spikes on a robust baseline, reports never-seen patterns against a persistent model; RFC 3164/3339/5424, Cisco %FAC-SEV-MNEMONIC, `journalctl -o json`, gzip; Nagios exit codes, JSON. | Beta (v0.1.1) |
| [cert-inventory](tools/cert-inventory/) | PowerShell | Windows certificate store inventory over WinRM: expiry with renewal awareness (renewed but not rebound, expired but still bound), broken HTTP.sys/RDP/WinRM bindings, exportable private keys (TPM/smart card aware), weak keys/signatures, missing SAN, ADCS templates, keys shared across hosts; text/JSON/CSV, offline analysis on any OS. | Beta (v0.1.1) |
| [ntp-skew](tools/ntp-skew/) | Go | NTP source comparison: offset, delay, jitter and root distance per server, falseticker detection with the NTP intersection algorithm, local clock offset against the consensus, unsynchronised/rate-limiting servers, stale references, sync loops, no upstream diversity, leap disagreement; reads chrony/ntpd/OpenNTPD/timesyncd/w32time configs; text/JSON/Prometheus, Nagios exit codes. | Beta (v0.1.1) |
| [rogue-dhcp](tools/rogue-dhcp/) | Python | Rogue DHCPv4/DHCPv6 server detection: passive capture (kernel BPF filter), optional lease-free DISCOVER/SOLICIT probe or offline pcap/pcapng; allow-list of server IDs, DUIDs and MACs; spoofed server identifiers, inconsistent failover options, TunnelVision-style classless routes, WPAD; `--follow` events, syslog, JSON, Nagios exit codes. | Beta (v0.1.1) |
| [disk-forecast](tools/disk-forecast/) | Bash | Filesystem saturation forecast: `df` history from cron, least-squares growth per filesystem and days until full (space and inodes), restarts after cleanups and resizes, ignores irregular fits; Nagios plugin output with perfdata, text, JSON and Prometheus textfile; pure Bash + awk. | Beta (v0.1.0) |
| [bgp-sanity](tools/bgp-sanity/) | Python | Health of the BGP prefixes you announce, via RIPEstat: RPKI route origin validation (RIPEstat or your own rpki-client/Routinator VRPs), loose ROA maxLength, RIS visibility, unexpected origins and foreign more-specifics (hijacks/leaks), IRR route objects (missing, non-authoritative, stale); intent file or AS discovery; text/JSON/Nagios. | Beta (v0.1.0) |
| [mail-dns-audit](tools/mail-dns-audit/) | Go | Mail DNS audit in one pass: MX and null MX, SPF (syntax, 10-lookup and void-lookup limits across nested includes, loops, `+all`), DMARC (DMARCbis tree walk, external report authorisation), DKIM keys (size, revoked, testing), MTA-STS policy fetch and MX coverage, TLS-RPT, DANE TLSA with DNSSEC status; optional STARTTLS probe matching TLSA records and MTA-STS certificates; text/JSON, Nagios exit codes. | Beta (v0.1.0) |
| [ssh-hostkey-audit](tools/ssh-hostkey-audit/) | Go | SSH fleet audit from the pre-authentication handshake only: every host key collected and proved by its signature over the key exchange, weak KEX/host key/cipher/MAC algorithms, Terrapin exposure, no post-quantum KEX, RSA/DSA key strength, OpenSSH host certificates (expiry, principals, CA), drift against known_hosts or a baseline, keys shared between hosts or different behind one name; known_hosts writer; text/JSON, Nagios exit codes. | Beta (v0.1.0) |
| [ct-watch](tools/ct-watch/) | Go | Certificate Transparency watch for your domains (crt.sh / Cert Spotter or offline files): unexpected issuers (allow-list, CAA identity), issuers not authorised by current CAA records and domains without CAA, names outside your inventory, validity above the CA/B Forum maximum, certificates no production endpoint serves (from tlsaudit JSON), new issuances once via a state file; text/JSON, Nagios exit codes. | Beta (v0.1.0) |
| [cfg-vault](tools/cfg-vault/) | Python | Network configuration backup into git without the secrets: OpenSSH, Netmiko or files as source (Cisco IOS/XE/NX-OS/XR/ASA, EOS, Junos, FortiOS, RouterOS, VyOS), platform-aware redaction with optional keyed fingerprints, truncated and shrunken captures refused, volatile lines removed, strict host keys, AAA lockout protection, backup freshness as a Nagios plugin. | Beta (v0.1.0) |
| [wg-audit](tools/wg-audit/) | Python | WireGuard audit of wg-quick files, systemd-networkd units and `wg show all dump`: AllowedIPs silently taken over by another peer, over-broad or overlapping prefixes, reused/readable keys, endpoints routed into the tunnel, dead tunnels vs idle peers, drift between file and kernel, listen port reachability through the firewall (nftlint engine); never prints a key; text/JSON, Nagios exit codes. | Beta (v0.1.0) |
| [zonelint](tools/zonelint/) | Go | Offline lint of DNS zone files before deployment: syntax with file:line (`$INCLUDE`, `$GENERATE`), SOA/NS sanity, CNAME conflicts, occluded data, missing glue, dangling in-zone targets, missing trailing dots, TTL consistency, RRSIG validity, DS vs child DNSKEY, PTR consistency, serial not incremented vs git; GitHub annotations, JSON, Nagios exit codes. | Beta (v0.1.0) |
| [netcfg-audit](tools/netcfg-audit/) | Python | Policy-as-code compliance of saved network configurations (Cisco IOS/NX-OS/IOS-XR/EOS, Junos, FortiOS) on netcfg-diff's parsers: YAML rules over the configuration tree (require/forbid/expect/count, golden lists of NTP/syslog/AAA servers, last filter term or ACL entry), justified and expiring waivers, built-in IOS, Junos and FortiOS baselines; text/summary/JSON/JUnit output, secrets masked. | Beta (v0.1.0) |
| [dns-cutover-check](tools/dns-cutover-check/) | Go | Pre-flight check before moving a DNS zone to a new provider or new primary: every name and type (zone file, AXFR or name list) asked to every old and new authoritative server and compared as a resolver will see it after the switch — missing/different RRsets, NXDOMAIN on empty non-terminals, CNAME flattening, TTLs, wildcard probes, sub-delegations, SOA/apex NS — plus the DNSSEC transition (DS at the parent vs the new DNSKEYs, signatures, RFC 8901 multi-signer key cross-publication); exit codes 0/1/2/3, JSON. | Beta (v0.1.0) |
| [flowtrace](tools/flowtrace/) | Go | ECMP-aware path tracing without privileges (Paris traceroute, `IP_RECVERR`): many fixed flows grouped into the distinct load-balanced paths, where they split and merge, paths that never reach the target (dead or filtering member), per-packet balancing, routing loops, MDA confidence; with `--mtu`, the path MTU of every path and the hop that silently drops oversized packets; text/JSON, Nagios exit codes. | Beta (v0.1.0) |
| [sysnet-presence](tools/discord-presence/) | Python | Optional Discord Rich Presence for the toolbox: `sysnet-presence -- <tool> ...` shows the running tool with the toolbox logo on your Discord profile (local IPC only, arguments never shown). | Beta (v0.1.14) |

Planned tools and their priority are tracked in [ROADMAP.md](ROADMAP.md).

## Layout

```
tools/<tool-name>/   code, tests, README and dependency file for one tool
.github/workflows/   CI (only runs jobs for languages that are present)
.toolbox/state.json  maintenance metadata (versions, run history)
assets/              logo (SVG source, 512 and 1024 px PNG)
```

Each tool is self-contained: it has its own dependency manifest (`go.mod`,
`pyproject.toml`, ...) and can be built or installed independently.

## Quick start

```sh
# Go tools
go install github.com/Hug0devSYS/sysnet-toolbox/tools/dnsdoctor@latest
dnsdoctor example.com

go install github.com/Hug0devSYS/sysnet-toolbox/tools/tlsaudit@latest
tlsaudit --summary www.example.com smtp://mx.example.com

go install github.com/Hug0devSYS/sysnet-toolbox/tools/pmtud-probe@latest
pmtud-probe --tcp 443 vpn-peer.example.net

go install github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace@latest
flowtrace --flows 32 --mtu app.example.net

go install github.com/Hug0devSYS/sysnet-toolbox/tools/subnet-planner@latest
subnet-planner plan --parent 10.20.0.0/16 --used netbox-prefixes.csv users=500 voice=120 transit=/31
subnet-planner check netbox-prefixes.csv netbox-ip-addresses.csv

go install github.com/Hug0devSYS/sysnet-toolbox/tools/syslog-triage@latest
syslog-triage --journal --since -6h --recent 15m --min-severity warning

go install github.com/Hug0devSYS/sysnet-toolbox/tools/ntp-skew@latest
ntp-skew --system --min-sources 3

go install github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit@latest
mail-dns-audit --resolver 127.0.0.1 --dkim-selector s2025 --smtp example.com

go install github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit@latest
ssh-hostkey-audit --known-hosts /etc/ssh/ssh_known_hosts --file servers.txt

# Python tools
pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/nftlint"
sudo nft -j list ruleset > rules.json && ss -tulnp > ss.txt
nftlint rules.json --ss ss.txt

pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/netcfg-diff"
netcfg-diff edge-r1.2026-10-20.cfg edge-r1.2026-10-21.cfg

pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/netcfg-audit"
netcfg-audit -p cisco-ios -p junos -r site-policy.yaml --junit audit.xml backups/

pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/lldp-mapper"
SNMP_COMMUNITY=... lldp-mapper --crawl --scope 10.10.0.0/16 core1 --graph topology.mmd

pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/rogue-dhcp"
sudo rogue-dhcp -i eth0 --probe --allow 10.0.0.10 --allow 10.0.0.11

pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/bgp-sanity"
bgp-sanity --intent prefixes.txt --asn AS64500 --discover --nagios

pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/cfg-vault"
cfg-vault init -c cfg-vault.toml && cfg-vault backup -c cfg-vault.toml --diff
cfg-vault status -c cfg-vault.toml --warn 26h --crit 7d

pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/wg-audit"
sudo wg-audit --system --expect-up site-lyon

# Bash tools (single file)
install -m 0755 tools/disk-forecast/disk-forecast.sh /usr/local/bin/disk-forecast
echo '*/15 * * * * /usr/local/bin/disk-forecast collect --local --quiet' | crontab -
disk-forecast check --nagios --warn 30d --crit 7d

# PowerShell tools (run from a checkout)
./tools/cert-inventory/cert-inventory.ps1 -ComputerListPath servers.txt -CsvPath certs.csv

# Optional: show the running tool on your Discord profile (see tools/discord-presence)
sysnet-presence -- netcfg-diff old.cfg new.cfg
```

See each tool's README for installation, usage, sample output, limitations
and security notes.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Changes are tracked in
[CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE) © Hug0devSYS
