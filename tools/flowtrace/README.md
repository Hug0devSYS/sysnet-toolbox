# flowtrace

ECMP-aware path tracing for IPv4 and IPv6, without privileges: **every
load-balanced path** to a target, the routers where paths split and
merge, paths that **never reach the target**, filtering that differs
between members, per-packet load balancing, routing loops — and with
`--mtu`, the path MTU of every path and the **hop that silently drops
oversized packets**. One static binary, Go standard library only.

Classic `traceroute` changes the destination port on every probe, so on a
load-balanced network each TTL may be answered by a different member and
the printed "path" never existed. `tracepath` and single-flow PMTUD checks
see one member only: when one link of a LAG or one ECMP next hop is broken
(dead, filtering, smaller MTU behind a firewall that eats ICMP), some
connections fail and others work, and the problem comes and goes with the
source port. `flowtrace` is built for exactly that case:

- **Fixed flows** (Paris traceroute): each flow keeps one 5-tuple for all
  its probes, whatever the TTL or size, so per-flow hashing keeps it on one
  member; N flows with different source ports explore the members.
- **Paths**: flows that crossed the same routers are grouped; silent hops
  (ICMP rate limiting) are wildcards, so they do not split paths.
- **Partial reachability**: a path that stops while others reach the
  target is CRITICAL, with the last hop that answered and the flows (source
  ports) that hash onto it — enough to reproduce with `nc -u -p PORT`.
- **Per-path MTU** (`--mtu`): the path MTU is measured on one flow of each
  path, and for a black hole the oversized probe is walked hop by hop to
  name the last router that still received it and the first that never did.
- **MDA confidence**: every router where flows fan out is checked against
  the Multipath Detection Algorithm stopping rule, so you know when more
  flows are needed to be sure no member was missed.

## Installation

```sh
go install github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace@latest
# or, from a checkout
cd tools/flowtrace && go build -trimpath -ldflags "-s -w" -o flowtrace .
```

Linux only (it relies on `IP_RECVERR` socket error queues, like
`tracepath`). It builds elsewhere but exits with UNKNOWN.

## Usage

```
flowtrace [flags] <host|address> [<host|address>...]
flowtrace [flags] -f targets.txt
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-4`, `-6` | both | Address family. Without them, one IPv4 and one IPv6 address of each name are traced; a family without a local route is skipped (noted on stderr). |
| `--method` | `udp` | `udp`: datagrams to a closed port, fixed source port per flow. `icmp`: echo requests through unprivileged ping sockets, fixed identifier and constant checksum per flow. |
| `--port` | `33434` | Destination port of UDP probes (must be closed on the target; an open port that answers also works). |
| `--flows` | `16` | Number of flows. 16 flows rule out a 4th next hop after 3 were seen at 95% (MDA); use 32+ for wide ECMP fabrics. |
| `--sport-base N` | kernel | Pin flow *i* to source port (or echo id) `N+i`, to reproduce a run or match firewall logs. |
| `--queries` | `2` | Probes per hop and flow. |
| `--first-ttl`, `--max-ttl` | `1`, `30` | TTL / hop-limit range. |
| `--max-gaps` | `5` | Consecutive silent hops before a flow gives up. |
| `--verify` | `3` | Full-TTL probes sent to a flow that ended in silence before it counts as not reaching the target (a target behind silent routers is still found). |
| `--timeout` | `1s` | Wait time per probe. |
| `--rate` | `50` | Probes per second over all flows (`0` = unpaced). Lower it (e.g. `5`) towards routers that rate-limit ICMP hard. |
| `--parallel` | `8` | Flows walked concurrently. |
| `--size` | 60 / 80 | Probe size in bytes, IP header included (IPv4 / IPv6). |
| `--mtu` | off | Measure the path MTU of every path and locate PMTUD black holes. |
| `--max` | interface MTU | Largest size for `--mtu` (e.g. `9000` for jumbo frames). |
| `--max-time` | `5m` | Time budget per target and family. |
| `--json` | | JSON array of reports on stdout. |
| `-v` | | Log every probe to stderr. |
| `-f FILE` | | Targets from a file (`-` = stdin, `#` comments). |
| `--color` | `auto` | `auto`, `always`, `never` (`NO_COLOR` is honoured). |

### Exit codes (Nagios/Icinga compatible)

| Code | Status | Typical causes |
|------|--------|----------------|
| 0 | OK | Every path reaches the target (and no black hole with `--mtu`). |
| 1 | WARNING | Target not reached on any path, per-packet load balancing, every flow rejected by a filter, path MTU differs between paths. |
| 2 | CRITICAL | Some paths reach the target and others do not; a filter rejects only some members; routing loop; PMTUD black hole on a path. |
| 3 | UNKNOWN | Usage error, resolution failure, local socket error, interrupted run or exhausted `--max-time`. |

INFO findings (load-balancing summary, MDA confidence, ICMP rate limiting,
target answer rate, RTT imbalance between paths, working PMTUD) never
change the exit code.

## Examples

All outputs below come from the repository's netns lab (see Testing):
a Linux router `10.98.0.1` load-balances over two members `10.98.1.2` and
`10.98.2.2` towards `10.98.5.2`.

One member drops traffic silently (a dead LAG member, a blackholing
line card, a missing route on one ECMP next hop):

```
$ flowtrace 10.98.5.2
10.98.5.2 (IPv4, udp/33434, 60 bytes)  CRITICAL  2 paths over 16 flows, target reached on 1 of 2
  from 10.98.0.2 via c0, interface MTU 1500

  path 1, 13 flow(s) [sport 45409, sport 34162, sport 56144, sport 47243, +9]: target reached in 4 hops
      1  10.98.0.1                                0.10 ms (0.05-0.21)
      2  10.98.1.2                                0.10 ms (0.05-0.24)
      3  10.98.3.2                                0.11 ms (0.06-0.28)
      4  10.98.5.2                                0.15 ms (0.08-0.58)  target

  path 2, 3 flow(s) [sport 49312, sport 37443, sport 50933]: NOT REACHED, last answer hop 2 (10.98.2.2)
      1  10.98.0.1                                0.07 ms (0.05-0.11)
      2  10.98.2.2                                0.10 ms (0.05-0.19)

  load balancing
    hop 1 10.98.0.1 -> 10.98.1.2 | 10.98.2.2  (16 flows)

  CRIT partial-reach   path 2 (3 flows) never reaches the target, last answer from hop 2 (10.98.2.2); path 1 and the other reaching paths reach it in 4 hops: a dead, filtering or misrouting load-balanced member (flows: sport 49312, sport 37443, sport 50933)
  INFO ecmp            2 distinct paths over 16 flows: hop 1 (10.98.0.1) splits 2-way to 10.98.1.2 | 10.98.2.2
  140 probes in 5.6 s
```

One member has a smaller MTU and does not send "fragmentation needed"
(`--mtu`); connections hashed onto it stall after the TCP handshake:

```
$ flowtrace --mtu 10.98.5.2
10.98.5.2 (IPv4, udp/33434, 60 bytes)  CRITICAL  2 paths over 16 flows, target reached on 2 of 2, PMTUD black hole
  from 10.98.0.2 via c0, interface MTU 1500

  path 1, 13 flow(s) [sport 53390, sport 47199, sport 38643, sport 51243, +9]: target reached in 4 hops
      1  10.98.0.1                                0.11 ms (0.06-0.18)
      2  10.98.2.2                                0.13 ms (0.09-0.22)
      3  10.98.3.2                                0.14 ms (0.09-0.45)
      4  10.98.5.2                                0.14 ms (0.10-0.25)  target
    path MTU 1400 (black-hole): 1401-byte packets lost between hop 2 and hop 3

  path 2, 3 flow(s) [sport 60016, sport 54663, sport 45147]: target reached in 4 hops
      1  10.98.0.1                                0.11 ms
      2  10.98.1.2                                0.13 ms (0.09-0.15)
      3  10.98.3.2                                0.14 ms (0.09-0.18)
      4  10.98.5.2                                0.15 ms (0.10-0.23)  target
    path MTU 1500 (not-needed)

  load balancing
    hop 1 10.98.0.1 -> 10.98.1.2 | 10.98.2.2  (16 flows)

  CRIT black-hole      path 1: PMTUD black hole: packets of 1401 bytes vanish without ICMP fragmentation needed / packet too big (path MTU 1400); they reach hop 2 (10.98.2.2) but never hop 3 (10.98.3.2): that device, or a layer-2 segment or tunnel between the two, drops them silently
  WARN mtu-mismatch    path MTU differs between load-balanced paths (1400 bytes on path 1, 1500 bytes on path 2): the same service works or stalls depending on which member a connection is hashed to
  INFO ecmp            2 distinct paths over 16 flows: hop 1 (10.98.0.1) splits 2-way to 10.98.1.2 | 10.98.2.2
  INFO mda-confidence  too few flows to be 95% sure every next hop was found at hop 2 (10.98.1.2): 3 of 6 flows, 1 next hop(s) seen; raise --flows
  152 probes in 6.4 s
```

Other findings: `rejected` (an ICMP unreachable from a filter; CRITICAL
when only some members filter, with "hop N (addr), which refuses to
forward probes" when a router rejects what it should route), `loop`
(an address reappearing with other routers in between), `per-packet-lb`
(one flow answered by several routers at the same TTL), `mda-confidence`,
`icmp-rate-limit`, `target-loss`, `rtt-imbalance`, `pmtud`,
`mtu-filtered` (oversized packets rejected with another ICMP error).

### JSON

`--json` prints an array with one report per target and family: `status`,
`summary`, `paths` (id, member flows and their source ports, hops with
address, other addresses, sent/answered, RTT min/avg/max, `reached`,
`target_ttl`, `last_address`, `mtu` with `state`, `pmtu`,
`signalled_by`, `black_hole.{size,after_ttl,after_address,before_ttl,before_address}`),
`fanouts` (router, successors, flows, MDA `flows_needed`), `findings`
(`code`, `severity`, `message`) and the raw per-flow walks (`flows`).

```sh
# Nightly check of a service VIP through the WAN fabric
flowtrace --json --flows 32 --mtu vip.example.net > /var/lib/flowtrace/vip.json
jq -r '.[] | .status + " " + .summary' /var/lib/flowtrace/vip.json
```

## How it works

- A flow is one socket kept open for the whole run: UDP connected to
  `target:--port` from a fixed source port, or an ICMP ping socket with a
  fixed identifier. Its TTL (`IP_TTL` / `IPV6_UNICAST_HOPS`) is changed per
  probe; `IP_MTU_DISCOVER=IP_PMTUDISC_PROBE` sets DF and ignores the
  kernel's cached path MTU, so sizes are exact.
- ICMP time exceeded, unreachable and packet-too-big messages arrive on the
  socket error queue (`IP_RECVERR`) with the sending router's address.
  Answers are matched with a random nonce in the payload; one probe is in
  flight per flow and stale answers are drained before each probe, so
  routers that quote only 8 bytes (RFC 792) are still attributed correctly.
- ICMP probes carry a compensation word that keeps the ICMP checksum
  identical for every probe of a flow (including the ICMPv6 pseudo-header
  length), so balancers that hash on the first bytes of the ICMP header do
  not move the flow between members when the sequence number or size
  changes.
- Flows are grouped greedily, most complete walks first. Two flows belong
  to one path when every TTL both answered agrees; a flow that saw the
  target one hop "later" only because the target's answer at that TTL was
  rate limited is still the same path.
- A flow that ends in silence gets `--verify` probes with the maximum TTL
  before it counts as not reaching the target: routers that never send
  time exceeded cannot fake an unreachable path.
- MDA: a router crossed by *n* flows with *k* distinct next hops is
  reported when *n* is below the smallest value with
  (k+1)·(k/(k+1))ⁿ ≤ 5% (6, 11, 16, 21, 27... for k = 1..5).
- `--mtu` bisects between the probe size and the interface MTU on the
  first flow of each path (jumping to any MTU a router advertises). A size
  only counts as silently dropped after `--queries` attempts and `--verify`
  confirmations; the black hole is then located by sending the failing size
  with increasing TTLs and checking every hop that stays silent against a
  small probe.

## Testing

```sh
go vet ./... && go test -race ./...
sudo lab/netns-lab.sh        # 9 end-to-end scenarios, FTLAB_SHOW=1 prints the reports
```

Unit tests cover error-queue decoding, the constant ICMP checksum, quote
matching, the Linux sockets against loopback (UDP to closed and open ports,
ICMP, pinned source ports, timeouts and cancellation) and the engine
against a simulated network (`internal/simnet`): diamonds, dead and
filtering members, per-packet balancing, silent and rate-limited routers
and targets (Linux 6-burst / 1 per second), loops, black holes on one
member or before the target, working PMTUD, local MTU, IPv6, interruption
and the CLI. `lab/netns-lab.sh` builds a real six-namespace diamond with
Linux multipath routing (`fib_multipath_hash_policy=1`) and checks healthy
ECMP with both methods, pinned ports, a member dropping with nftables, a
member rejecting with admin-prohibited, a silent PMTUD black hole
(`mtu 1400` plus a rule dropping its frag-needed), working PMTUD, the
default ICMP rate limit on every router and a routing loop.

## Limitations

- Linux only; outbound direction only (the return path of the ICMP
  answers is whatever the routers choose and can differ per member).
- Load balancers that hash only on addresses show a single path: that is
  reported as such. Per-flow hashing on fields other than the ports (IPv6
  flow label, DSCP) is not varied; Linux sets a per-socket flow label, so
  flows usually differ there too.
- Routers identify themselves with the address they source ICMP from:
  Linux uses the interface of its route back to the sender unless
  `net.ipv4.icmp_errors_use_inbound_ifaddr=1`, so two members can appear
  to merge on the same address although they enter different interfaces
  (visible in the lab: `10.98.3.2` on both paths). MPLS label stacks
  (RFC 4950 extensions) are not decoded because the error queue does not
  expose them.
- ICMP rate limiting (Linux: 6 errors, then 1 per second per source) makes
  intermediate hops partly silent. This is reported as INFO and does not
  split paths or fake unreachability, but it slows the run; use `--rate`
  and `--timeout` to adapt. A path through a member that both drops traffic
  *and* never answers time exceeded looks like a silent path; it is
  reported as not reaching the target, which is correct.
- `--mtu` needs the target to answer on the chosen method; probes larger
  than the local interface MTU are refused by the kernel, so the upper
  bound is the interface MTU unless `--max` is lower.
- Complements `pmtud-probe` (fast single-path MTU and MSS clamping check)
  and `nftlint` (which rule would drop the flow, offline).

## Security

- Read-only: it only sends probe datagrams, never application data, and
  never changes the system. No privileges, no secrets.
- Traffic is bounded: `flows × hops × queries` small probes (typically
  100–600), paced at `--rate`, every call with a timeout and the whole run
  bounded by `--max-time`. Only trace networks you operate or are allowed
  to test; a wide `--flows` against third-party networks can look like a
  scan.
