# Roadmap

Ideas are built in priority order. The initial backlog (items 1–13) was
validated by the repository owner and is worked through in order before newer
ideas, unless a new idea is clearly more valuable.

Effort scale: **S** (< 1 day), **M** (1–3 days), **L** (> 3 days).

## Backlog

### P1

All P1 items of the initial backlog are done.

### P2

All P2 items of the initial backlog are done.

### P3

All P3 items of the initial backlog are done: the initial backlog is complete.
New ideas below are now built in priority order (P1, then P2, then P3; ties
in table order).

### New ideas (after the initial backlog)

| Tool | Language | Priority | Problem solved | Effort |
|------|----------|----------|----------------|--------|
| `conntrack-watch` | Bash | P3 | Watch Linux conntrack table usage (`nf_conntrack_count` vs `_max`), forecast exhaustion, report top source/destination tuples and per-state counts; Nagios/Prometheus textfile output. | S |
| `l2-guard` | Python | P3 | Passive ARP/NDP monitoring on a segment: duplicate IP addresses, default-gateway MAC changes, unexpected IPv6 router advertisements (rogue RA), flip-flopping hosts; syslog/JSON alerts. Complements `rogue-dhcp`. | S |
| `pki-health` | Go | P3 | Health of an internal PKI's revocation infrastructure: fetch every CRL Distribution Point and AIA URL (HTTP and LDAP) found in a CA chain or a set of certificates, check reachability, CRL signature, `nextUpdate` margin, delta CRLs, OCSP responder signature and freshness; Nagios/Prometheus output. Complements `tlsaudit` (endpoints) and `cert-inventory` (stores). | M |
| `bond-check` | Bash | P3 | Health check for Linux bonding/LACP and teaming without dependencies: parses `/proc/net/bonding/*` and `ip -d link` to detect inactive or flapping slaves, LACP partner MAC/key/aggregator mismatches (one switch port in a different LAG), speed/duplex mismatches between members, `miimon` disabled; Nagios output and exit codes. | S |
| `ipam-drift` | Python | P2 | Reconcile IPAM with reality: NetBox (API or CSV export) against live ARP/ND tables (SNMP `ipNetToPhysicalTable` or `ip neigh` dumps) and DNS PTR records; reports undocumented addresses in use, stale reservations never seen, MAC changes on documented hosts, PTR records that disagree with NetBox `dns_name`, and duplicate addresses across VRFs. Read-only towards NetBox and the network. | M |
| `fhrp-watch` | Python | P3 | Passive VRRP v2/v3, HSRP v1/v2 and CARP advertisement monitoring on a segment: several masters for one group (split brain), unexpected master changes, priority/preempt/timer mismatches between peers, VRID/group collisions, plaintext or missing authentication; JSON/syslog alerts and Nagios exit codes. Needs CAP_NET_RAW (documented), listens only. | S |
| `stp-audit` | Python | P2 | Spanning-tree health over SNMP (BRIDGE-MIB, RSTP-MIB, IEEE8021-MSTP-MIB, Cisco PVST via `community@vlan` contexts): every switch agrees on the same root bridge and it is the intended one (priority plan), unexpected root or secondary root, topology-change counters and recent TCs (flapping edge ports), blocked/alternate ports drawn on the `lldp-mapper` graph, edge ports without BPDU guard where the MIB exposes it, mismatched STP modes between neighbours. Reuses lldp-mapper's SNMP client and topology. | M |
| `ipsec-audit` | Python | P2 | Audit strongSwan / libreswan site-to-site VPNs from `swanctl --list-sas --list-conns` (or `ipsec status` / `ipsec trafficstatus`) and their config files: configured tunnels that are not up, CHILD_SAs missing for configured traffic selectors, weak proposals (3DES, SHA-1, MD5, MODP-1024/1536, IKEv1 aggressive mode), PFS disabled, lifetime/rekey mismatches, PSKs shorter than 20 characters or shared between peers, certificates close to expiry; read-only, JSON and Nagios output. Complements `wg-audit` for IPsec. | M |
| `dhcp-pool-watch` | Python | P3 | DHCP pool utilisation and exhaustion forecast for ISC Kea (control-agent `stat-lease4-get`/`statistic-get-all`), ISC dhcpd `dhcpd.leases` and dnsmasq lease files: per-subnet usage, regression-based days-to-exhaustion, static reservations inside dynamic ranges, duplicate MAC/hostname reservations, abandoned/declined leases (address conflicts); Prometheus textfile and Nagios output. | S |
| `route-diff` | Python | P2 | Before/after comparison of routing tables around a change window: parses `show ip route` / `show ipv6 route` (IOS/IOS-XE/NX-OS/EOS), `show route` (Junos, text or `display json`), `ip -j route`/`ip -6 route` and `vtysh show ip route json`; reports lost and new prefixes per VRF, next-hop and outgoing-interface changes, ECMP width changes, protocol/AD/metric changes and default-route moves, with a summary per protocol. Offline, read-only; Nagios and JSON output for automated post-change checks. | M |
| `ad-dns-audit` | PowerShell | P2 | Health of Active Directory-integrated DNS through the DnsServer module (read-only): aging/scavenging settings per zone and server (scavenging enabled nowhere, or on several servers), stale dynamic records past the refresh window, A records without matching PTR and PTRs pointing to missing names, duplicate addresses held by several hostnames, missing `_msdcs`/SRV records per domain controller, forwarders and conditional forwarders that do not answer, zone replication scope consistency; CSV/JSON report. | M |
| `resolv-audit` | Bash | P3 | Linux client resolver sanity check without dependencies: `/etc/resolv.conf` provenance (systemd-resolved stub, NetworkManager, static, broken symlink), effective per-link DNS servers and routing domains (`resolvectl`), search list and `ndots` pitfalls (container/Kubernetes `ndots:5`), unreachable or non-recursive nameservers, `nsswitch.conf` order, DNSSEC/DoT settings and stale `/etc/hosts` overrides of names that also exist in DNS; Nagios output. | S |
| `syslog-canary` | Go | P2 | End-to-end check of the log pipeline, the failure nobody notices until an incident: emits a uniquely tagged canary message through the local syslog socket / journald or directly over UDP, TCP or TLS (RFC 5425) to the collector, then proves it arrived by querying the destination (file on the collector over SSH, Loki, Elasticsearch/OpenSearch, Graylog APIs); reports delivery latency, loss and which hop drops it (relay vs collector); Nagios and Prometheus output. Complements `syslog-triage`, which can only analyse what was received. | S |
| `acl-whatif` | Python | P2 | Offline "would this flow pass?" for change reviews and incident triage: evaluates a 5-tuple (or a CSV of flows) against nftables/iptables rulesets (reusing nftlint's interval engine), Cisco IOS/NX-OS/ASA ACLs, Junos filters and FortiOS policies (reusing netcfg-diff's parsers), and along a path of several devices; reports the first matching rule per device with file:line, the final verdict, and flows whose verdict differs between two config revisions. Read-only, CI-friendly JSON output. | M |
| `vlan-audit` | Python | P3 | VLAN consistency across a switched network over SNMP (Q-BRIDGE-MIB, Cisco VTP/VLAN MIBs): VLANs allowed on one end of a trunk but not the other (using lldp-mapper's links), native VLAN and VLAN name mismatches between switches, VLANs defined but carried by no access port, access ports in VLANs missing from the uplink trunks (silent isolation), VTP domain/mode/revision hazards; text/JSON report and Nagios exit codes. Reuses lldp-mapper's SNMP client and topology. | M |
| `link-health` | Python | P2 | Physical link triage over SNMP for every cable found by `lldp-mapper`: IF-MIB/EtherLike-MIB counter deltas between two polls (CRC/FCS and alignment errors, input errors, discards, late collisions), links that flapped since the last run (`ifLastChange`), MTU and speed mismatches between both ends of a link, half-duplex ports and error rates normalised per packet so a busy uplink and an idle access port compare fairly; persistent state file for deltas, text/JSON, Nagios and Prometheus textfile output. Read-only (SNMP GET/GETBULK). | M |
| `dualstack-check` | Go | P2 | IPv6 parity of published services: for each name (or a zone/list), compare the IPv4 and IPv6 paths end to end — A vs AAAA present, both addresses reachable on the service port, same TLS certificate and HTTP status/redirect target on both families, PTR and forward-confirmed reverse DNS for each address, path MTU sanity (reuses `pmtud-probe`), RTT difference; reports services that are silently broken or degraded over IPv6 (the failure Happy Eyeballs hides from most users). | M |
| `trust-diff` | Go | P3 | Compare trust stores across Linux hosts and images: system bundles (`/etc/ssl/certs`, `/etc/pki/ca-trust`), Java `cacerts`, Python `certifi`, Node and Go embedded bundles found in a filesystem or container image tree; reports which private/enterprise roots are missing where (the cause of "works on one server, fails in the container"), roots present in one bundle but distrusted upstream, expired roots and duplicate subjects with different keys; offline, JSON output. | M |
| `ad-time-audit` | PowerShell | P2 | Audit the Active Directory time hierarchy (read-only, w32tm and registry over WinRM): the PDC emulator of the forest root syncs from reliable external sources (`NtpServer` flags, `Type=NTP`) while every other DC and member uses `NT5DS`, virtualised DCs with the Hyper-V/VMware time provider still enabled (the classic DC clock jump), `AnnounceFlags`/`ReliableTimeSource` misplaced, `MaxPos/NegPhaseCorrection` left at "unlimited", hosts drifting towards the 5-minute Kerberos skew limit; measures each DC with `ntp-skew`'s logic. | M |
| `ptp-watch` | Go | P3 | IEEE 1588 PTP health for linuxptp hosts without privileges beyond the `pmc` UDS socket: grandmaster identity and changes, clock class/accuracy, offset from master and mean path delay against thresholds, port states (FAULTY, LISTENING too long), `phc2sys` lag between the PHC and the system clock, BMCA flapping between grandmasters; Nagios and Prometheus textfile output. Complements `ntp-skew` for sub-microsecond time. | M |
| `nic-audit` | Bash | P3 | Server NIC sanity across Linux hosts without dependencies (`ethtool`, `/sys/class/net`): negotiated speed below capability, half duplex, rx/tx ring buffers far below their maximum, rising `rx_missed`/`rx_no_buffer`/`fifo` errors and drops, offloads (GRO/TSO/LRO) inconsistent between bond members, outdated driver/firmware versions compared with a fleet baseline, IRQ affinity all on one CPU; Nagios output and JSON for fleet comparison. Complements `bond-check` and `link-health`. | S |
| `igp-audit` | Python | P2 | OSPF and IS-IS consistency across a network from saved configurations (reusing `netcfg-diff`'s parsers) and `lldp-mapper`'s links: hello/dead and LSP timers, network type, interface MTU (the OSPF ExStart/Exchange stall), area/level and area type mismatches between the two ends of each link, authentication missing or different, `passive-interface` missing on user/access VLAN interfaces, duplicate router IDs, reference bandwidth not uniform; per-link report, JSON and Nagios output. Offline, read-only. | M |
| `ha-pair-diff` | Python | P2 | Configuration drift between members of a high-availability pair (FortiGate/ASA/Junos SRX clusters exported per node, VRRP/HSRP router pairs, keepalived, Kea HA peers): built on `netcfg-diff`, with a per-platform model of what must be identical (ACLs, NAT, routes, objects, DHCP options) and what must differ (priority, router ID, management address, HA role), so only meaningful drift is reported; text/JSON and Nagios exit codes for nightly checks. | M |
| `radius-check` | Go | P3 | Health check of RADIUS servers (FreeRADIUS, NPS, ISE, ClearPass) without a test account: RFC 5997 Status-Server with Message-Authenticator against each server of a list, response time, servers that ignore Status-Server, shared secret read from a file or environment (never on the command line), failover order sanity; optional Access-Request with a dedicated monitoring account; Nagios and Prometheus textfile output. | S |
| `growth-finder` | Bash | P2 | The follow-up question to a `disk-forecast` alert: *which directory is growing?* Takes periodic, size-bounded `du` snapshots of a filesystem (one filesystem only, `-x`, depth-limited, `ionice`/`nice`, time budget) and reports the directories and file patterns with the largest growth between snapshots or over a window, deleted-but-open files still holding space (`/proc/*/fd`), and the top growers per owner; text/JSON, can be triggered by `disk-forecast` thresholds. | S |
| `logrotate-audit` | Python | P3 | Audit log rotation on Linux hosts: parses `/etc/logrotate.conf` and `logrotate.d` (includes, globs, `su`, `create` modes) and journald limits, then lists log files under `/var/log` and application paths that no rule covers, rules whose glob matches nothing, files larger than their `size`/`maxsize`, rotations that failed or never ran (state file vs schedule), `copytruncate` on files written by daemons that reopen, and world-readable rotated logs; read-only, Nagios and JSON output. | S |
| `netos-advisories` | Python | P2 | Match the OS versions of network devices against vendor security advisories: versions from `lldp-mapper` walks (sysDescr), `netcfg-diff` backups or a CSV inventory; advisories from the Cisco PSIRT openVuln API, Juniper and Fortinet PSIRT feeds and the CISA KEV catalogue (cached, API keys from the environment); reports affected devices per advisory with CVSS, KEV status and the first fixed release, plus end-of-support versions; JSON/CSV for the vulnerability-management backlog. | M |
| `bgp-policy-audit` | Python | P2 | Offline audit of eBGP session policy against MANRS / BCP 194 from saved router configurations (FRR, BIRD 2, IOS/IOS-XR, Junos, EOS; reusing `netcfg-diff`'s parsers): sessions without max-prefix limits or inbound prefix filters, ROV not enforced (RPKI-invalid not rejected), bogon/too-specific/default-route acceptance, no GTSM/TTL security or TCP-MD5/TCP-AO, customer sessions without as-path filters, transit-to-peer leaks (RFC 9234 roles / OTC missing), communities not scrubbed at the edge; per-session report, JSON and Nagios. Complements `bgp-sanity`, which sees the outcome on the Internet, with the configuration that causes it. | M |
| `peeringdb-check` | Python | P3 | Consistency between an AS's PeeringDB record and reality: IX LAN addresses and facilities listed vs configured BGP neighbours and interfaces (from saved configs), advertised max-prefix values vs the number of prefixes actually announced (RIPEstat, reusing `bgp-sanity`'s client) so peers do not tear sessions down, IRR as-set present and resolvable (no loop, not empty, not expanding to thousands of ASes), stale contacts and NOC role missing; read-only PeeringDB API (API key from the environment, optional). | S |
| `timer-audit` | Bash | P3 | Scheduled-job health on Linux hosts without dependencies: systemd timers whose last run failed or never ran (`systemctl list-timers`, `ExecMainStatus`), missed persistent runs, cron entries in `/etc/cron*` and user crontabs with invalid syntax, non-existent or non-executable commands, jobs running as root from world-writable paths, overlapping runs without `flock`, cron output sent to a local mailbox nobody reads; Nagios and JSON output. | S |
| `mail-blocklist-check` | Go | P2 | Reputation check of a domain's outbound mail infrastructure, the follow-up to `mail-dns-audit`: expands the SPF `ip4`/`ip6`/`a`/`mx` terms (and `--ip` lists) into the actual sending addresses, queries IP DNSBLs (Spamhaus ZEN via DQS key, Barracuda, SpamCop, ...) and domain lists (Spamhaus DBL, SURBL) for them and for the domain, and checks forward-confirmed reverse DNS and HELO naming of each sender; per-list return-code decoding, listing reasons, Nagios/JSON output. Read-only DNS queries; refuses public resolvers for lists that block them. | S |
| `dnssec-rollover-watch` | Go | P2 | Follows DNSSEC key rollovers over time from a state file (complements `dnsdoctor`'s point-in-time chain check): KSK/ZSK sets per run, new keys published long enough before use (TTL of the DNSKEY RRset), old keys removed too early or never, DS at the parent vs CDS/CDNSKEY published by the child (RFC 7344/8078: mismatch, deletion request `0 3 0 AA==`), algorithm rollovers that sign with one algorithm only, RRSIG validity windows shrinking below the re-signing interval; alerts before a rollover breaks validation. | M |
| `smart-health` | Bash | P3 | Disk health from `smartctl -j` (smartmontools 7+) and `nvme smart-log` without other dependencies: failing SMART self-assessment, reallocated/pending/uncorrectable sectors growing between runs (state file), NVMe percentage used, available spare and media errors, temperature against thresholds, self-tests never run or failed, drives behind a RAID controller (`-d megaraid,N`); Nagios with perfdata and Prometheus textfile output; needs root or the `disk` group (documented). | S |
| `dns-exposure-check` | Go | P2 | Self-audit of your own authoritative DNS servers from the outside (complements `dnsdoctor`'s consistency checks): zone transfers (AXFR/IXFR) allowed to arbitrary clients, open recursion on authoritative servers (amplification), large `ANY`/DNSSEC answers without minimal responses or rate limiting hints, `version.bind`/`hostname.bind` disclosure, EDNS and TCP compliance (DNS Flag Day 2020: EDNS buffer > 1232, truncation and TCP fallback), cookies (RFC 7873) support; per-server report and Nagios exit codes. Queries only the servers listed in your own NS records. | M |
| `haproxy-audit` | Python | P2 | Audit HAProxy load balancers from `haproxy.cfg` (includes, defaults inheritance) and the runtime API (`show stat`, `show servers state` over the stats socket, read-only): backends with every server down or in maintenance, servers without health checks, missing `timeout client/server/connect` (slowloris and stuck connections), `maxconn` sums above the global limit, weak `ssl-default-bind-ciphers`/`ssl-min-ver`, certificates in `crt` directories close to expiry, ACLs referencing undefined backends, `option forwardfor` missing in HTTP mode; JSON and Nagios output. | M |
| `authkeys-audit` | Bash | P2 | Inventory of SSH user keys on Linux hosts without dependencies (the user-side counterpart of `ssh-hostkey-audit`): every `authorized_keys` reachable through `AuthorizedKeysFile` (from `sshd -T`), weak key types (DSA, RSA < 3072), keys without `from=`/`command=`/`restrict` on service accounts, the same key authorised for many accounts or hosts (fleet JSON merge), keys not in an allow-list of known owners (departed users), group/world-writable files and parent directories (`StrictModes`), `AuthorizedKeysCommand` in use; text/JSON, Nagios exit codes, read-only. | M |
| `acme-renew-audit` | Python | P2 | Health of ACME certificate automation on Linux hosts before validity drops to 47 days (CA/B Forum SC-081): inventories certbot, acme.sh, lego and Caddy/Traefik stores, checks that a renewal timer or cron job exists and last succeeded, renewal configs whose authenticator or hook is broken (deploy hook missing, service not reloaded so the old certificate is still served — compared with a local TLS probe), ARI (RFC 9773) support and renewal windows, certificates on disk expiring before the next scheduled run, account keys readable by others; text/JSON, Nagios exit codes, read-only. | M |
| `dangling-dns` | Go | P2 | Self-audit of your own zones for dangling records (subdomain takeover prevention, complements `zonelint` which only sees targets inside the zone): CNAMEs to cloud endpoints that no longer exist (NXDOMAIN target, provider "no such bucket/app/site" signatures for S3, Azure, GitHub Pages, Heroku, Fastly, ...), A/AAAA records pointing to cloud address space no longer allocated to you (cloud prefix lists vs an inventory of your elastic IPs), NS delegations to providers where the zone is no longer hosted (lame / REFUSED), MX to vanished hosts; names from a zone file, AXFR or `ct-watch --save`; read-only DNS and HTTPS HEAD probes. | M |
| `schannel-audit` | PowerShell | P2 | TLS configuration of Windows servers over WinRM (read-only): SCHANNEL protocol and cipher registry keys (SSL 3.0, TLS 1.0/1.1 still enabled, RC4, 3DES, NULL), cipher suite order (GPO vs local `Get-TlsCipherSuite`), TLS 1.3 status on Server 2022+, .NET `SchUseStrongCrypto`/`SystemDefaultTlsVersions` for 2.0/4.x (applications silently stuck on TLS 1.0), WinHTTP default secure protocols, RDP security layer and NLA, differences between members of a farm; text/JSON/CSV and Nagios exit codes, offline analysis of exported registry data. Complements `tlsaudit` (what clients see) and `cert-inventory` (the certificates). | M |
| `cfg-secrets-audit` | Python | P2 | How secrets are *stored* in network configurations, offline (saved configs, before `cfg-vault` redacts them): plaintext and reversible encodings (Cisco type 0/7, Junos `$9$`), weak hashes (type 4/5) where type 8/9 is available, type 6 without a master key, `service password-encryption` mistaken for protection, default or short SNMP communities, SNMPv3 users without privacy, the same secret shared by several devices or purposes (one PSK for every tunnel, one RADIUS key for the fleet) shown as keyed fingerprints, never in clear; migration commands suggested per platform, JSON and Nagios output. | M |
| `backup-drill` | Python | P2 | Proves that server backups are restorable, not only present: for restic, BorgBackup and Proxmox Backup Server repositories, checks the age of the newest snapshot per host and path, size anomalies between snapshots (an empty or suddenly tiny backup), retention actually applied, last integrity check, then restores a random sample of files into a temporary directory and compares hashes and sizes with the snapshot metadata; read-only towards the repository, secrets from files or the environment; Nagios and Prometheus textfile output. | M |
| `stale-procs` | Bash | P3 | What a patched Linux host is still running: processes mapping deleted libraries or executables (`/proc/*/maps`) grouped by systemd unit, running kernel older than the installed one (Debian, RHEL and SUSE families), microcode pending, containers started from an image older than the local tag, and whether each unit can be restarted alone or needs a reboot (dbus, systemd, glibc users); complements package-manager compliance, which only sees what is on disk; text/JSON, Nagios exit codes, never restarts anything. | S |
| `fw-unused-rules` | Python | P2 | Find firewall rules that no longer match anything, from evidence instead of memory: periodic snapshots of nftables/iptables counters in a small state file, robust to ruleset reloads and counter resets (rules identified by content, not handle), report of rules without a hit for N days, rarely hit rules with their last match, rules that only ever see one source (candidates for tightening), and rules without a counter that cannot be judged. Reuses nftlint's parsers; never edits the ruleset. | M |
| `mount-audit` | Bash | P3 | Compare `fstab`, systemd mount units and `/proc/self/mountinfo`: mounts missing after a reboot, options that differ (`nosuid`, `noexec`, NFS `soft`/`hard`, `vers`), data written under an unmounted mount point, network mounts without `_netdev`/`nofail` that block the boot, and hung NFS/CIFS mounts detected with a bounded probe that never blocks the check itself; Nagios output. | S |
| `wg-mesh-check` | Python | P3 | Check a set of WireGuard configurations as one network, offline (complements the per-host view of `wg-audit`): peers declared on one side only, pre-shared keys or endpoints that do not match the other side, AllowedIPs that do not cover the peer's real addresses, tunnel addresses used twice, pairs where neither side can start, rotated keys not yet deployed everywhere; Mermaid/Graphviz graph of the mesh. | M |
| `zone-diff` | Go | P2 | Change review for DNS zones (the companion of `zonelint`'s serial check): semantic diff of two zone revisions or of a zone file against a live AXFR — added/removed/changed RRsets instead of text lines, TTL-only changes, `$GENERATE`/`$INCLUDE` expanded, record order and case ignored; impact summary (apex NS/MX/SOA changes, delegations added or removed, DS/DNSKEY changes that start or break a rollover, names that become NXDOMAIN); text, JSON and Markdown for pull-request comments. Reuses zonelint's parser. | S |
| `tls-config-lint` | Python | P2 | Offline lint of server TLS configuration before it is deployed (the counterpart of `tlsaudit`, which only sees the result): nginx, Apache httpd, HAProxy, Postfix and Dovecot files (includes resolved); protocols and cipher strings evaluated with a built-in OpenSSL cipher-string model (`HIGH:!aNULL`, `@SECLEVEL`), certificate/key pairs that do not match, chain files in the wrong order or missing the intermediate, certificates expiring before the next renewal, DH parameters < 2048 bits, OCSP stapling without a resolver, HSTS missing on HTTPS vhosts, vhosts sharing a certificate that does not cover them; JSON and Nagios output. | M |
| `dhcp-config-lint` | Python | P3 | Offline lint of DHCP server configuration (ISC Kea JSON, ISC dhcpd, dnsmasq) before a reload: pools overlapping each other or outside their subnet, reservations inside dynamic pools or outside the subnet, duplicate MAC/client-id/hostname reservations, routers and DNS options pointing outside the subnet or to unreachable addresses, lease times shorter than the renewal of failover/HA peers, inconsistent options between HA peers, unused shared networks; complements `dhcp-pool-watch` (usage) and `rogue-dhcp` (the wire). | M |
| `resolver-audit` | Go | P2 | Health and hardening of your own recursive resolvers (Unbound, BIND, Knot Resolver, Windows DNS, dnsmasq forwarders), the piece between `resolv-audit` (clients) and `dnsdoctor` (authoritative side): DNSSEC validation really enforced (a deliberately broken test zone must give SERVFAIL, a valid one the AD bit), source port and query ID randomisation measured over a burst of queries, QNAME minimisation and 0x20 behaviour, EDNS buffer ≤ 1232 and TCP fallback, recursion offered to unexpected source networks (tested from the run host only), negative trust anchors and forward zones that override public answers, answer consistency and latency between the resolvers of one site; text/JSON, Nagios exit codes. | M |
| `fw-object-hygiene` | Python | P3 | Clean-up report for firewall object databases in saved configurations (FortiOS, Junos SRX, Cisco ASA object/object-group, Palo Alto set format), reusing `netcfg-diff`'s parsers: address and service objects or groups referenced by no policy, NAT rule or other group, duplicates (same address or port range under different names), empty and deeply nested groups, objects whose name contradicts their value (`srv-web-10.1.1.5` → 10.1.1.6), FQDN objects that no longer resolve; read-only, JSON output and per-platform delete commands printed for review, never applied. | S |
| `netcfg-audit` packs | Python | P2 | Extend `netcfg-audit` with built-in packs for NX-OS, IOS-XR and Arista EOS (management plane, CoPP present, AAA, SSH/NTP/syslog golden lists, BFD/BGP session hardening such as `password` or TCP-AO and `maximum-prefix` on every eBGP neighbour), and CIS benchmark references on the existing IOS rules, each pack tested with good/bad fixtures like the current ones. | S |
| `kernel-net-triage` | Bash | P2 | Linux network stack counters that explain "the app is slow / drops connections" without a packet capture, dependency-free (`nstat -az`/`/proc/net/{snmp,netstat}`, `ss -tim`, `/proc/net/softnet_stat`): deltas over an interval for listen-queue overflows and SYN drops (somaxconn/backlog too small), SYN cookies sent, TCP retransmits/timeouts and RTO per peer, UDP receive-buffer errors (`RcvbufErrors`), TCP memory pressure and orphans, softirq backlog drops (`netdev_max_backlog`), `rp_filter` drops on asymmetric paths; each counter mapped to the sysctl or application setting to look at, with the current value; text/JSON and Nagios exit codes, read-only. | S |
| `kerberos-audit` | PowerShell | P2 | Kerberos health of an Active Directory domain through the ActiveDirectory module (read-only): duplicate SPNs (the classic `KRB_AP_ERR_MODIFIED`, like `setspn -X`), SPNs on user accounts and their encryption types (RC4-only service accounts, which break as Microsoft phases RC4 out of the Kerberos defaults; accounts without AES keys because the password predates the 2008 functional level), `msDS-SupportedEncryptionTypes` inconsistent between DCs and services, accounts with DES or "do not require pre-authentication", unconstrained delegation outside DCs, `krbtgt` password age; CSV/JSON report and remediation hints, never changes an account. | M |
| `dns-cutover-check` reference mode | Go | P3 | Extend `dns-cutover-check` with `--reference zone-file` (compare the new servers against the zone file when the old provider is already gone or cannot be trusted) and `--both-ways` (AXFR or names from both sides, so records that exist only at the new provider are found too), plus a Markdown report for change tickets. | S |
| `vxlan-evpn-audit` | Python | P2 | Consistency of a VXLAN/EVPN data-centre fabric from saved leaf/spine configurations (NX-OS, EOS, Junos, Cumulus/FRR; reusing `netcfg-diff`'s parsers) and optional `show bgp l2vpn evpn` / `show nve` JSON: VLAN↔L2VNI and VRF↔L3VNI mappings that differ between leaves, route-target import/export mismatches (auto vs manual RTs, ESI/EVI), anycast gateway MAC and SVI addresses not identical everywhere, NVE source loopbacks not advertised in the underlay, underlay MTU below overlay MTU + 50 bytes (the silent large-packet loss `flowtrace --mtu` then locates), ARP suppression and BUM replication mode inconsistent; per-VNI report, JSON and Nagios exit codes. Offline, read-only. | M |
| `laps-audit` | PowerShell | P2 | Audit of local administrator password management in Active Directory (read-only, ActiveDirectory module): computers without a Windows LAPS or legacy LAPS password, passwords past their expiration (the client stopped rotating: GPO not applied, machine offline), legacy and Windows LAPS mixed on the same OUs, password encryption disabled, the principals that can read `msLAPS-Password` / `ms-Mcs-AdmPwd` per OU (extended rights and inherited ACEs, too-wide groups), DSRM password backup on domain controllers; CSV/JSON report and remediation hints, never reads a password value. | M |
| `dns64-check` | Go | P3 | IPv6-only and NAT64 health from a client network: NAT64 prefix discovery (RFC 7050 `ipv4only.arpa`, PREF64 RA option RFC 8781 from `rdisc`-style listening where permitted) and agreement between the two, DNS64 synthesis correctness (synthesised AAAA for IPv4-only names, no synthesis when real AAAA exist, DNSSEC-validating clients and `DO` bit behaviour), excluded ranges (RFC 6147 section 5.1.4), reachability and MTU through the NAT64 to IPv4 literals and reference hosts (reusing `pmtud-probe`), 464XLAT/CLAT presence on the host; text/JSON, Nagios exit codes. | M |

## Done

| # | Tool | Language | Version | Date |
|---|------|----------|---------|------|
| 1 | [`dnsdoctor`](tools/dnsdoctor/) | Go | 0.1.0 | 2026-10-09 |
| 2 | [`tlsaudit`](tools/tlsaudit/) | Go | 0.1.0 | 2026-10-14 |
| 3 | [`nftlint`](tools/nftlint/) | Python | 0.1.0 | 2026-10-16 |
| 4 | [`netcfg-diff`](tools/netcfg-diff/) | Python | 0.1.0 | 2026-10-21 |
| – | [`sysnet-presence`](tools/discord-presence/) | Python | 0.1.0 | 2026-10-21 |
| 5 | [`pmtud-probe`](tools/pmtud-probe/) | Go | 0.1.0 | 2026-10-23 |
| 6 | [`lldp-mapper`](tools/lldp-mapper/) | Python | 0.1.0 | 2026-10-28 |
| 7 | [`subnet-planner`](tools/subnet-planner/) | Go | 0.1.0 | 2026-10-30 |
| 8 | [`syslog-triage`](tools/syslog-triage/) | Go | 0.1.0 | 2026-11-13 |
| 9 | [`cert-inventory`](tools/cert-inventory/) | PowerShell | 0.1.0 | 2026-11-18 |
| 10 | [`ntp-skew`](tools/ntp-skew/) | Go | 0.1.0 | 2026-11-20 |
| 11 | [`rogue-dhcp`](tools/rogue-dhcp/) | Python | 0.1.0 | 2026-11-25 |
| 12 | [`disk-forecast`](tools/disk-forecast/) | Bash | 0.1.0 | 2026-11-27 |
| 13 | [`bgp-sanity`](tools/bgp-sanity/) | Python | 0.1.0 | 2026-12-02 |
| 14 | [`mail-dns-audit`](tools/mail-dns-audit/) | Go | 0.1.0 | 2026-12-04 |
| 15 | [`ssh-hostkey-audit`](tools/ssh-hostkey-audit/) | Go | 0.1.0 | 2026-12-09 |
| 16 | [`ct-watch`](tools/ct-watch/) | Go | 0.1.0 | 2026-12-11 |
| 17 | [`cfg-vault`](tools/cfg-vault/) | Python | 0.1.0 | 2026-12-16 |
| 18 | [`wg-audit`](tools/wg-audit/) | Python | 0.1.0 | 2026-12-18 |
| 19 | [`zonelint`](tools/zonelint/) | Go | 0.1.0 | 2026-12-23 |
| 20 | [`netcfg-audit`](tools/netcfg-audit/) | Python | 0.1.0 | 2026-12-25 |
| 21 | [`dns-cutover-check`](tools/dns-cutover-check/) | Go | 0.1.0 | 2026-12-30 |
| 22 | [`flowtrace`](tools/flowtrace/) | Go | 0.1.0 | 2027-01-01 |

`dnsdoctor` — end-to-end DNS diagnostics: iterative resolution from the root,
lame delegations, parent/child NS consistency, SOA serial drift between
secondaries, DNSSEC chain validation.

`tlsaudit` — TLS fleet audit: expiry, incomplete/untrusted chains, SAN
mismatch, protocol versions (SSLv3–TLS 1.3), raw-ClientHello cipher suite
enumeration, DHE group size, secure renegotiation, TLS_FALLBACK_SCSV, OCSP
stapling with signature verification, STARTTLS; JSON and Prometheus output.

`nftlint` — nftables (`nft -j`) and iptables-save static analysis with an
exact interval-set model: shadowed/redundant/unreachable rules, unreachable
and undefined chains, any-any accepts, permissive policies across all base
chains of a hook, sensitive ports open to the world, missing IPv6 filtering;
symbolic evaluation of the input path against `ss -tulnp` to report which
sockets are open, restricted (exact source prefixes) or conditional.

`netcfg-diff` — semantic diff of network configurations (IOS/IOS-XE, NX-OS,
IOS-XR, EOS, Junos brace and set formats, FortiOS): hierarchical comparison,
order ignored where the device ignores it and moves reported where it
matters (ACLs, Junos terms and policy chains, FortiOS policy tables),
single-valued commands as modifications, VLAN and list attributes as sets,
secrets masked at parse time; text, JSON, summary and Junos
set/delete/insert output; directory mode for backup trees.

`pmtud-probe` — path MTU discovery for IPv4/IPv6 without privileges
(UDP or ICMP ping sockets, `IP_PMTUDISC_PROBE` + `IP_RECVERR`): working
PMTUD vs black hole vs rejected oversize packets, broken ICMP contents,
IPv6 below 1280, TCP MSS clamping check from the target's SYN-ACK.

`lldp-mapper` — layer-2 topology discovery over SNMP (LLDP-MIB with the
802.1/802.3 extensions, CISCO-CDP-MIB, IF-MIB, EtherLike-MIB, Q-BRIDGE and
Cisco VLAN MIBs): neighbour identity by chassis ID, LLDP and CDP sightings
merged per cable, duplex/speed/auto-negotiation/native VLAN mismatches with
the source of every fact, one-way adjacencies, miscabling; scoped crawl;
text, JSON, Mermaid and DOT output; built-in SNMPv1/v2c client, SNMPv3 via
net-snmp; offline mode on saved walks.

`subnet-planner` — IPv4/IPv6 address planning and IPAM hygiene: VLSM
allocation (largest first, best fit) around the space already used in a
NetBox/CSV/JSON export, NetBox-importable output; duplicate and nested
prefixes, duplicate/orphan addresses, mask mismatches and reserved
addresses per VRF; exact and bounded-lossy route aggregation with Cisco and
Junos prefix-list output; free-space listing; subnet calculator with
special-purpose registry and reverse DNS zones.

`syslog-triage` — log pattern triage: Drain template mining over syslog
(RFC 3164/3339/5424, Cisco %FAC-SEV-MNEMONIC) and journald JSON with typed
masking of addresses and numbers, per-pattern and overall spike detection
on a robust median/MAD baseline (sustained bursts reported as level
shifts), new patterns against a persistent model or within a recent
window; Nagios exit codes, text and JSON.

`cert-inventory` — Windows machine certificate stores over WinRM (or offline
collections): expiry with renewal awareness (renewed but not rebound,
expired but still bound, superseded), HTTP.sys/RDP/WinRM bindings to missing
certificates or certificates without a private key, exportable private keys
(CNG/CAPI, TPM and smart card recognised), weak keys and signatures, missing
SAN, ADCS template inventory, the same key on several hosts; text, JSON and
CSV output, Nagios exit codes.

`ntp-skew` — NTP source comparison: NTPv4 client exchanges with a random
transmit cookie and a monotonic round trip, RFC 5905 clock filter and root
distance, truechimers and falsetickers with the intersection algorithm
(ntpd 4.2.8 variant), local clock offset against the weighted consensus;
unreachable, rate-limiting (kiss-o'-death) and unsynchronised servers,
stale or undisciplined references, inconsistent timestamps, sync loops,
no upstream diversity, leap disagreement; servers from chrony/ntpd/
timesyncd configurations and w32time peer lists; text, JSON, Prometheus.

`rogue-dhcp` — rogue DHCP server detection: passive AF_PACKET capture
with a kernel BPF filter, optional lease-free DHCPDISCOVER (broadcast flag)
and DHCPv6 SOLICIT probe, offline pcap/pcapng; allow-list of server
identifiers, DUIDs, addresses and MACs (strict for both families); rogue and
spoofed servers, several servers without allow-list, inconsistent settings
between failover peers, router outside the offered subnet, wide classless
static routes (TunnelVision), WPAD, silent authorised peers; `--follow`
events, syslog, JSON, Nagios exit codes.

`disk-forecast` — filesystem saturation forecast from a `df` history kept by
cron or a systemd timer: least-squares growth over a window, days until full
for space and inodes, regression restarted after cleanups and resizes, fits
with a low R² ignored, unmounted filesystems forgotten, stale collector
reported; Nagios output with perfdata, text, JSON, Prometheus textfile; pure
Bash + any POSIX awk.

`bgp-sanity` — health of announced prefixes in the global routing table
(RIPEstat): RFC 6811 route origin validation against RIPEstat's validator or
a local rpki-client/Routinator VRP export, loose ROA maxLength (RFC 9319),
visibility among RIS peers, unexpected origins and foreign more-specifics
(hijack/leak), RPKI-invalid own more-specifics, IRR route objects (missing,
non-authoritative only, stale origins), bogon space and private ASNs;
intent file or discovery of everything an AS announces; record/replay of
raw answers; text, JSON, Nagios.

`mail-dns-audit` — first tool from the new ideas: MX/null MX, SPF with the
10-lookup and void-lookup limits across nested includes, DMARC discovery
(DMARCbis tree walk) and external report authorisation, DKIM keys, MTA-STS
policy fetch and MX coverage, TLS-RPT, DANE TLSA with DNSSEC status from the
resolver's AD bit; optional STARTTLS probe matching TLSA records and MTA-STS
certificates. Reuses dnsdoctor's DNS wire code (copied, each tool is a
standalone module); DNSSEC validation is delegated to the configured
validating resolver, like an MTA doing DANE.

`ssh-hostkey-audit` — SSH fleet audit from the pre-authentication
handshake: every host key collected (one key exchange per key family) and
proved by verifying the server's signature over the exchange hash, weak
KEX/host key/cipher/MAC/compression algorithms, Terrapin exposure, missing
post-quantum KEX, RSA/DSA key strength, OpenSSH host certificates, drift
against known_hosts (hashed, `@cert-authority`, `@revoked`) or a JSON
baseline, keys shared between hosts and different keys behind one name;
known_hosts writer. Implements curve25519, NIST ECDH and MODP groups
1/14/16/18 on the Go standard library.

`ct-watch` — Certificate Transparency watch for your own domains (crt.sh
and/or Cert Spotter, or offline files): unexpected issuers against an
allow-list or CAA identities, issuers not authorised by current CAA
records (RFC 8659), domains without CAA with suggested records, names
outside the inventory, validity above the CA/B Forum maximum (SC-081
schedule), certificates not served by any endpoint of a tlsaudit report
(renewals and recent issuances excepted), new issuances since the last
run via a state file. Reuses mail-dns-audit's DNS code (copied) with a
CAA record type.

`cfg-vault` — network configuration backup into git without the secrets:
OpenSSH exec channel, Netmiko or files as source; completeness checks (CLI
errors, end markers, Junos braces, shrink guard); per-platform volatile lines
and secret redaction (removed, or keyed HMAC fingerprints); strict host keys,
credential circuit breaker against AAA lockouts; commits limited to its own
paths; `status` as a Nagios plugin on the age of the last success. NETCONF was
left out: the `file` transport covers configurations exported by other tools.

`wg-audit` — WireGuard audit of wg-quick files, systemd-networkd units and
`wg show all dump`: AllowedIPs conflicts with the kernel's semantics, key
hygiene (public keys derived with a pure Python X25519, secrets never
printed), routing loops, NAT keepalive, dead tunnels told apart from idle
peers, drift between file and kernel, and listen port reachability with
nftlint's exposure engine (optional dependency). Checked against a real
tunnel by `lab/wg-lab.sh`.

`zonelint` — offline lint of RFC 1035 zone files before deployment: syntax
with file:line (`$INCLUDE`, `$GENERATE`, RFC 3597), SOA/NS sanity, CNAME
conflicts and loops, occluded data, missing and stale glue, dangling or
aliased in-zone targets, IP literals and missing trailing dots, TTL
consistency, DNSSEC signature validity periods and DS ↔ DNSKEY digests
between loaded parent and child zones, forward/reverse (PTR, RFC 2317)
consistency, and serial increments against the previous git revision;
GitHub annotations output. Cross-checked against BIND's named-checkzone,
dnssec-signzone and dnssec-dsfromkey by `lab/bind-lab.sh`.

`netcfg-audit` — policy-as-code compliance of saved network configurations,
built on netcfg-diff's parsers (Cisco IOS/NX-OS/IOS-XR/EOS, Junos, FortiOS):
YAML rules with tree paths (`**` wildcard, Junos paths written like `set`
commands), `where`/`skip_if` filters, `expect`/`count`/`require`/`forbid`
assertions, golden-list comparison of values (IP-aware), last-entry checks
(final filter term, last ACL entry), variables, justified and expiring
waivers; built-in `cisco-ios`, `junos` and `fortios` packs; text, summary,
JSON and JUnit output; secrets masked before evaluation.

`dns-cutover-check` — pre-flight check before moving a zone to new
authoritative servers: every name and type from a zone file, AXFR or name
list asked to every old and new server (plus alias, empty non-terminal and
random wildcard probes) and compared as resolvers will see it after the
switch — missing/different RRsets, NXDOMAIN cuts, CNAME flattening, TTLs,
referrals, SOA/apex NS — and the DNSSEC transition: DS at the parent against
the new DNSKEYs, DNSKEY/SOA signatures, RFC 8901 multi-signer ZSK
cross-publication, DS to publish when going signed.

`flowtrace` — ECMP-aware path tracing without privileges: many fixed
flows (Paris traceroute; UDP with a fixed source port, or ICMP with a fixed
identifier and constant checksum), grouped into the distinct load-balanced
paths with silent hops as wildcards; paths that never reach the target
(verified with full-TTL probes), filtering that differs between members,
per-packet balancing, routing loops, MDA confidence per fan-out; `--mtu`
measures every path's MTU and walks the failing size hop by hop to locate a
PMTUD black hole between two routers.

`sysnet-presence` — out-of-backlog addition requested by the owner: Discord
Rich Presence wrapper showing the running toolbox tool with the logo.
