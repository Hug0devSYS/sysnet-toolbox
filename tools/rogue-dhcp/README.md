# rogue-dhcp

Detects **unauthorised DHCPv4 and DHCPv6 servers** on a LAN segment: the home
router someone plugged into a meeting-room socket, a hypervisor bridge leaking
its NAT DHCP onto the production VLAN, a misconfigured lab box — or an
attacker answering DHCP to become the default gateway, the DNS server, the
WPAD proxy or (DHCPv6) the IPv6 DNS server of every client.

It listens for DHCP **server** messages, optionally provokes them with a
single lease-free probe, and compares every server it hears against an
allow-list:

| Code | Severity | What it means |
|------|----------|---------------|
| `rogue-server` | critical | A server not in the allow-list sent an OFFER/ACK/NAK/FORCERENEW, a BOOTP reply, or a DHCPv6 ADVERTISE/REPLY/RECONFIGURE. A rogue NAK is as harmful as a rogue OFFER: it kicks clients off their lease. |
| `spoofed-server` | critical | The server identifier is authorised, but the reply came from a MAC address that is not (requires `mac:` entries): someone impersonates the real server. |
| `multiple-servers` | warning | No allow-list given and more than one server answers for a family. |
| `server-id-multiple-macs` | warning | The same server identifier answered *directly* (not through a relay) from several MAC addresses. Relayed replies from two routers (VRRP/HSRP pair) are normal and not reported. |
| `inconsistent-options` | warning | Servers offering addresses in the same subnet (a failover pair, or split scopes) hand out different router, mask, DNS, domain, search list or NTP servers; DHCPv6 servers on the link hand out different DNS servers or search lists. |
| `router-outside-subnet` | warning | The router option is not inside the offered subnet. |
| `wide-static-routes` | warning | Option 121 (classless static routes) pushes prefixes of /1 to /8: they override the default route, which is how the TunnelVision technique (CVE-2024-3661) moves traffic out of a VPN tunnel. A plain `0.0.0.0/0` route or specific routes are not reported. |
| `wpad-offered` | info / warning | Option 252 hands out a proxy auto-configuration URL (warning when the server is not authorised). |
| `authorized-silent` | warning | With `--probe`: an allow-listed DHCPv4 server address did not answer although another server did (failover peer down, missing `ip helper-address`, exhausted pool). |
| `no-answer` | warning / info | With `--probe`: no DHCPv4 (warning) or DHCPv6 (info — normal on SLAAC-only networks) server answered. |
| `no-server-identifier` | info | Replies without option 54 (BOOTP servers, broken implementations); the source address is used as identity. |
| `decode-errors` | info | DHCP packets that could not be decoded (truncated, malformed options). |

Pure Python (3.9+), **standard library only**, Linux for live capture; any
OS for offline analysis of a capture file.

## How it works

- **Live capture** uses an `AF_PACKET` socket with a classic BPF filter
  attached, so the kernel only hands over DHCPv4 server traffic (UDP source
  port 67, non-fragmented) and DHCPv6 server traffic (UDP source port 547);
  the rest of the interface's traffic never reaches user space. Frames with
  in-band 802.1Q/802.1ad tags are decoded too (the innermost VLAN is
  reported).
- **Probe** (`--probe`, opt-in): one DHCPDISCOVER with the broadcast flag
  set, so that every server's OFFER is broadcast and visible, from the
  interface's own MAC (switches with DHCP snooping `verify mac-address`
  accept it), with vendor class `sysnet-toolbox rogue-dhcp probe` so the
  probe is easy to recognise in server logs; and one DHCPv6 SOLICIT
  (DUID-LL from the interface MAC, IA_NA, **no Rapid Commit**) from the
  interface's link-local address to `ff02::1:2`. The tool **never sends a
  REQUEST**, so no lease is ever bound. `--probe-count` retransmits with the
  same transaction ID, like a real client.
- **Identity**: a DHCPv4 server is identified by its server identifier
  (option 54) — which survives relaying — or its source address when the
  option is missing; a DHCPv6 server by its DUID. Source MACs, source
  addresses, relay agents (`giaddr`) and VLANs are recorded per server.
- **Offline**: `--pcap` reads pcap (micro/nanosecond, both byte orders) and
  pcapng files (several interfaces, `if_tsresol`), plain or gzip-compressed,
  with Ethernet, Linux cooked (SLL) and SLL2 link types. No privileges.
- Every string received from the network (domain names, WPAD URL, boot file,
  server name, messages) is printed with control characters escaped: a rogue
  server cannot inject terminal escape sequences into your report.

## Installation

```sh
pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/rogue-dhcp"
# or, from a checkout:
cd tools/rogue-dhcp && pip install .
# or without installing:
PYTHONPATH=tools/rogue-dhcp/src python3 -m rogue_dhcp --help
```

## Privileges

Live capture and the probe need **CAP_NET_RAW** (an `AF_PACKET` socket);
`--pcap` needs nothing. Options, from the simplest:

```sh
sudo rogue-dhcp -i eth0 --probe ...

# Unprivileged service user with only that capability (systemd):
#   [Service]
#   User=rogue-dhcp
#   AmbientCapabilities=CAP_NET_RAW
#   CapabilityBoundingSet=CAP_NET_RAW
#   ExecStart=/usr/local/bin/rogue-dhcp -i eth0 --follow --syslog --allow-file /etc/rogue-dhcp.allow

# Or capture with tcpdump (already privileged on many systems) and analyse
# the file as any user:
sudo tcpdump -i eth0 -w dhcp.pcap 'udp src port 67 or udp src port 547'
rogue-dhcp --pcap dhcp.pcap --allow-file rogue-dhcp.allow
```

Do not `setcap` the Python interpreter: that would give the capability to
every Python script on the host.

## Usage

```
rogue-dhcp (-i IFACE | --pcap FILE) [-4 | -6] [--probe] [--probe-count N] [--probe-interval SEC]
           [-d SEC | --follow] [--promisc] [-a ENTRY ...] [--allow-file FILE ...]
           [--write PCAP] [--syslog] [--json] [-v] [--color auto|always|never]
```

| Option | Meaning |
|--------|---------|
| `-i IFACE` | Capture on this interface. Use a VLAN sub-interface (`eth0.20`) to watch one VLAN of a trunk. |
| `--pcap FILE` | Analyse a capture instead (pcap/pcapng, `.gz` accepted). |
| `-4`, `-6` | One address family only (default: both). |
| `--probe` | Send a DHCPDISCOVER and/or a DHCPv6 SOLICIT at start. |
| `--probe-count N`, `--probe-interval SEC` | Retransmissions (1–10, default 1) and spacing (default 2 s). |
| `-d SEC` | Listening time: default **10 s with `--probe`**, 60 s without. Keep at least 5 s: dnsmasq, ISC dhcpd (`ping-check`) and Windows (conflict detection) ping the address before offering it, which delays the OFFER by 1–3 s. |
| `--follow` | Listen until SIGINT/SIGTERM; print one line (JSON line with `--json`) the first time each server is heard, then the full report. |
| `--promisc` | Promiscuous mode, for a SPAN/mirror port. |
| `-a ENTRY`, `--allow-file FILE` | Allow-list (see below). Repeatable. |
| `--write PCAP` | Save the DHCP server frames that were seen (evidence, or later `--pcap` analysis; tcpdump/Wireshark read it). |
| `--syslog` | Send new-server events (`--follow`) and warning/critical findings to the local syslog (facility daemon). |
| `--json` | JSON report: metadata, servers (identity, MACs, IPs, relays, VLANs, message counts, last offered configuration), findings; `-v` adds every message. |
| `-v` | List every server message (time, type, addresses, xid, client, offered address). |

### Allow-list

Entries are given with `--allow` or one or more per line in `--allow-file`
(`#` starts a comment):

```
# /etc/rogue-dhcp.allow
10.0.0.10            # DHCPv4 server identifier (option 54) ...
10.0.0.11            # ... failover peer
10.0.1.0/29          # or a network of server identifiers
fe80::20c:29ff:fe12:3456    # IPv6 source address of ADVERTISE/REPLY
duid:00:01:00:01:2c:3b:4a:5b:00:0c:29:12:34:56   # DHCPv6 server DUID
mac:00:00:5e:00:01:01       # MAC replies may come from: the server, or the routers relaying for it
```

Prefixes `ip:`/`net:`, `mac:` and `duid:` are optional when the value is
unambiguous (an address or network, a 6-byte MAC, a longer hex string).

Rules:

- **Without an allow-list** the tool runs in inventory mode: it lists the
  servers and warns when a family has more than one.
- **With an allow-list the policy is strict for both families**: a network
  that has no DHCPv6 server at all only lists DHCPv4 entries, and any DHCPv6
  server that appears is reported as rogue (rogue DHCPv6 on IPv4-only
  networks is a classic way to hijack DNS through IPv6).
- A server is authorised when its identity matches an identity entry of its
  family (or when there are only `mac:` entries), **and**, if `mac:` entries
  exist, every MAC it answered from is listed. When relays are involved, list
  the routers' MACs (both members of a VRRP/HSRP pair).

### Examples

```sh
# Quick check of a segment, Nagios/Icinga style:
sudo rogue-dhcp -i eth0 --probe --allow 10.0.0.10 --allow 10.0.0.11

# Continuous watch as a service, events to syslog:
sudo rogue-dhcp -i eth0 --follow --syslog --allow-file /etc/rogue-dhcp.allow

# Several VLANs from one host with VLAN sub-interfaces (no address needed):
for v in 10 20 30; do sudo rogue-dhcp -i "eth0.$v" --probe -4 --json > "dhcp-vlan$v.json"; done

# Offline analysis of a capture taken on a switch mirror port:
rogue-dhcp --pcap mirror.pcapng.gz --allow-file rogue-dhcp.allow -v
```

### Sample output

From the lab (`lab/dhcp-lab.sh`: two legitimate dnsmasq servers and a rogue
one pushing TunnelVision-style routes and a WPAD URL):

```
$ sudo rogue-dhcp -i eth0 --probe -4 --allow 10.20.0.1 --allow 10.20.0.2
rogue-dhcp 0.1.0: interface eth0, listen 10s, probe x1, 4 server message(s), 3 server(s)
probes sent: DHCPDISCOVER x1

CRITICAL rogue-server: unauthorised DHCPv4 server 10.20.0.66 (MAC 02:00:00:00:00:66) sent 1 OFFER: offering 10.20.0.214/24, router 10.20.0.66, DNS 10.20.0.66
WARNING inconsistent-options: DHCPv4 servers 10.20.0.2, 10.20.0.1 hand out different router for 10.20.0.0/24
WARNING wide-static-routes: DHCPv4 server 10.20.0.66 pushes classless static routes covering large ranges (0.0.0.0/1, 128.0.0.0/1): they override the default route and can steer traffic around a VPN tunnel (TunnelVision, CVE-2024-3661)
WARNING wpad-offered: DHCPv4 server 10.20.0.66 hands out a proxy auto-configuration URL (option 252): http://10.20.0.66/wpad.dat

Servers:
  DHCPv4 10.20.0.66  [rogue]
      mac 02:00:00:00:00:66  ip 10.20.0.66
      OFFER x1; answered probe; seen 2026-11-25T17:08:09Z .. 2026-11-25T17:08:09Z
      offers 10.20.0.214/24; router 10.20.0.66; dns 10.20.0.66; lease 120s; routes 0.0.0.0/1 via 10.20.0.66, 128.0.0.0/1 via 10.20.0.66; wpad http://10.20.0.66/wpad.dat
      ! server identifier not in the allow-list
  DHCPv4 10.20.0.2  [authorized]
      mac 52:54:00:00:00:02  ip 10.20.0.2
      OFFER x1; answered probe; seen 2026-11-25T17:08:09Z .. 2026-11-25T17:08:09Z
      offers 10.20.0.165/24; router 10.20.0.253; dns 10.20.0.53; domain corp.example; lease 600s
  DHCPv4 10.20.0.1  [authorized]
      mac 52:54:00:00:00:01  ip 10.20.0.1
      OFFER x2; answered probe; seen 2026-11-25T17:08:10Z .. 2026-11-25T17:08:10Z
      offers 10.20.0.150/24; router 10.20.0.254; dns 10.20.0.53; domain corp.example; lease 600s
$ echo $?
2
```

`--follow` event lines:

```
2026-11-25T17:08:20Z new DHCPv4 server 10.20.0.1 [authorized] mac 52:54:00:00:00:01 ip 10.20.0.1: OFFER; offers 10.20.0.150/24; router 10.20.0.254; dns 10.20.0.53; domain corp.example; lease 600s
2026-11-25T17:08:20Z new DHCPv4 server 10.20.0.66 [rogue] mac 02:00:00:00:00:66 ip 10.20.0.66: OFFER; offers 10.20.0.214/24; router 10.20.0.66; dns 10.20.0.66; lease 120s; routes 0.0.0.0/1 via 10.20.0.66, 128.0.0.0/1 via 10.20.0.66; wpad http://10.20.0.66/wpad.dat
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | OK |
| 1 | Warning (several servers without allow-list, inconsistent options, silent authorised server, no DHCPv4 answer to the probe, ...) |
| 2 | Critical: rogue or spoofed server |
| 3 | Unknown: usage error, missing privileges, unknown interface, unreadable capture, or a timed run interrupted before any finding |

`--follow` ends normally on SIGINT/SIGTERM and exits with the code of the
findings.

### Long-running watches

`--follow` is meant to run as a service for months, so its memory is
bounded: the per-server state keeps the last 50 messages of each server
(enough for the configuration it hands out and for `--verbose`), the
`--verbose` listing keeps the last 10,000 messages (message counters are
always complete), and `--write` saves at most the first 100,000 frames — a
note says when a limit was reached. A link that goes down (cable pulled,
switch reboot, VM migration) no longer stops the capture: `ENETDOWN` is
counted, listening resumes when the link comes back, and the report notes
how many times it happened.

## Testing

```sh
cd tools/rogue-dhcp
pip install -e ".[test]" ruff
ruff check . && ruff format --check . && pytest -q
sudo lab/dhcp-lab.sh     # real dnsmasq servers in network namespaces
```

The unit tests build every frame byte by byte (checksums verified
independently), run the kernel BPF filter through a small classic-BPF
interpreter, and drive the CLI with a fake capture socket and a fake clock.
The lab starts two legitimate and one rogue dnsmasq in network namespaces
joined by a bridge and checks every scenario end to end against the real
kernel (`AF_PACKET`, BPF), including passive capture, `--write` and reading
the file back with tcpdump. DHCPv6 scenarios run only when the kernel has
IPv6.

## Limitations

- **Switched networks**: in passive mode you only see what reaches the port:
  broadcast replies (clients that set the broadcast flag, all relayed
  replies to such clients) and replies to this host. Unicast OFFERs to other
  clients and DHCPv6 replies to other clients are invisible unless the port
  is a SPAN/mirror port (`--promisc`). Use `--probe` for a deterministic
  check: every server must answer the probe, and with the broadcast flag set.
- **DHCP snooping** on the access switch drops server messages arriving on
  untrusted ports — which is exactly the protection you want; a rogue that
  rogue-dhcp cannot see from a client port is also unable to reach clients
  on that switch. Run it on several access switches/VLANs to verify the
  snooping configuration itself.
- Each probe makes servers *offer* an address. Most servers hold an offered
  address only briefly (ISC dhcpd until the client moves on, Kea by default
  not at all), but on a nearly exhausted pool, keep `--probe-count` at 1 and
  do not run the probe in a tight loop.
- DHCPv6 relaying cannot be detected from the link (relays forward replies
  from their own link-local address); allow DHCPv6 servers by DUID, or list
  the relays' link-local addresses.
- Fragmented DHCP packets (no reassembly) and IPv6 extension headers are not
  decoded; neither occurs in normal DHCP traffic.
- Only Ethernet interfaces are supported for live capture.

## Security

- Read-only by default: passive listening transmits nothing. `--probe` is
  opt-in, sends at most 10 DISCOVER/SOLICIT messages per family that
  identify themselves, never requests or releases a lease, and does not
  forge any address other than the unspecified source `0.0.0.0` every DHCP
  client uses.
- Needs CAP_NET_RAW only for live capture; analyse captures without any
  privilege.
- No secret is used or stored. `--write` captures contain only DHCP server
  messages (which include client MAC addresses and offered addresses):
  protect them like any capture file.
