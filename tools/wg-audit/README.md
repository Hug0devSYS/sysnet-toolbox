# wg-audit

Audits WireGuard configurations and the live state of a host. WireGuard
reports almost nothing by design: a wrong `AllowedIPs`, a reused key or a
filtered port gives no error, only packets that disappear. wg-audit answers
the questions that follow:

- Did one peer silently take another peer's addresses?
- Is this tunnel down, or just idle?
- Is the running interface still what the file says?
- Does the firewall really let peers reach the listen port?

It reads wg-quick files, `wg showconf` output, systemd-networkd `.netdev`
units (with drop-ins and key files) and `wg show all dump`. It is read-only
and **never prints a private or pre-shared key**.

Python ≥ 3.9, standard library only. The firewall check uses
[`nftlint`](../nftlint/) from this repository.

## Installation

```sh
pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/wg-audit"
# for the firewall check
pipx inject wg-audit "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/nftlint"
# or, from a checkout, without installing
PYTHONPATH=tools/wg-audit/src:tools/nftlint/src python3 -m wg_audit --help
```

## Usage

```sh
# This host: /etc/wireguard, systemd-networkd units, live state, firewall
sudo wg-audit --system

# Files only, for example in CI before a deployment
wg-audit wg0.conf
wg-audit --no-permissions hosts/gw1/ hosts/gw2/

# File against kernel, from a dump taken elsewhere
wg-audit wg0.conf --dump wg0-dump.txt

# Firewall: nft JSON, iptables-save, ip6tables-save
wg-audit wg0.conf --firewall rules.v4 --firewall rules.v6

# Monitoring: these tunnels must be up
sudo wg-audit --system --expect-up site-lyon --expect-up site-nantes --nagios
```

`wg show all dump` contains the private keys: use `umask 077`, or pipe it
with `--dump -`. A dump whose private key was replaced by any other text is
accepted.

### Is the tunnel down or idle?

A WireGuard peer without traffic stops renewing its session, so an old
handshake proves nothing by itself. wg-audit reports a tunnel as down when:

- this side sends `PersistentKeepalive` to a known endpoint, so the session
  should be renewed every 2–3 minutes (**warning**); or
- you declared the peer with `--expect-up` (**critical**).

The limit is `--max-handshake-age`, 300 s by default. Use `--expect-up` only
for peers where one side sends keepalives or constant traffic. The age is
measured from the date of the dump file; pass `--now` if it was copied.

### Peer names

Names come from a comment above or inside `[Peer]` (`# site-lyon`,
`# friendly_name = site-lyon`) and can be used with `--expect-up`. Comments
that look like a setting or a key are never shown.

### Main options

| Option | Default | Meaning |
|--------|---------|---------|
| `FILE...` | – | Files or directories (`*.conf`, `*.netdev`), `-` for stdin. Files in one directory are taken as one host. |
| `--system` | off | Audit this host. Anything that cannot be read is `unknown`, never OK. |
| `--dump FILE` | – | `wg show all dump` or `wg show IFACE dump` (repeatable). |
| `--firewall FILE` | – | Ruleset (repeatable). |
| `--expect-up PEER` | – | Public key, name or `all` (repeatable). |
| `--max-handshake-age SEC` | 300 | Tunnel down above this. |
| `--now EPOCH` | file date | Reference time of the dump. |
| `--behind-nat` | off | Require `PersistentKeepalive` on every peer with an endpoint. |
| `--no-permissions` | off | Do not check file modes (copies, git checkouts). |
| `--ignore CODE[,CODE]` | – | Drop finding types. |
| `--json`, `--nagios` | text | Output format. |
| `-v`, `--min-severity` | – | Text output: show info findings and peers / hide below a severity. |

Exit status: **0** OK, **1** warning, **2** critical, **3** unknown (usage
error, unreadable input, nothing to audit). Critical wins over unknown, and
unknown over warning.

## Sample output

```
$ wg-audit wg0.conf --dump dump.txt
wg-audit 0.1.0: CRITICAL - 2 interfaces, 6 peers, 1 critical, 3 warning

wg0  wg0.conf  [wg-quick; port 51820; 3 peers; key +yE6IrgoHw5F76FHyIJG8iQDrHUuGVqxolJWMjbJOWQ=]
  CRIT allowedips-duplicate: site-nantes (4UGCzrk9...): 192.168.10.0/24 is also listed on site-lyon (sd/8pIGC...): the kernel gives it to the last peer only, site-lyon (sd/8pIGC...) silently loses it
  WARN allowedips-host-bits: laptop-hugo (tT37IWVN...): 10.20.0.4/24 means the whole of 10.20.0.0/24; for this host alone write 10.20.0.4/32
  WARN allowedips-overlap: laptop-hugo (tT37IWVN...): 10.20.0.0/24 contains 10.20.0.2/32 of site-lyon (sd/8pIGC...), 10.20.0.3/32 of site-nantes (4UGCzrk9...): the longest prefix wins, so this peer gets no traffic for these addresses and its packets from them are dropped

wg0  dump.txt  [live; port 51820; 3 peers; key +yE6IrgoHw5F76FHyIJG8iQDrHUuGVqxolJWMjbJOWQ=]
  WARN handshake-stale: site-lyon (sd/8pIGC...): last handshake 2 h ago (keepalives are sent, so it should be renewed every 2-3 min): tunnel down

2 finding(s) not shown (-v shows info findings and peers)
```

## Findings

`wg-audit --list-codes` prints the complete list.

| Code | Severity | Meaning |
|------|----------|---------|
| `allowedips-duplicate` | critical | The same prefix on two peers. The kernel keeps it on the last one only. |
| `allowedips-overlap` | warning | A peer's prefix contains prefixes of other peers, which take precedence. Can be intended (a site and a host inside it). |
| `allowedips-host-bits` | warning | `10.0.0.2/24` on a peer claims the whole /24, not one address. |
| `allowedips-broad` | warning | A default route on one of several peers. Right only for an exit node. |
| `allowedips-empty` | warning | The peer can neither send nor receive. |
| `key-invalid`, `config-syntax` | critical | Values `wg` refuses, or a peer without a usable key. |
| `peer-duplicate`, `peer-is-self` | critical | A peer listed twice; a peer with the interface's own key, which the kernel ignores. |
| `private-key-reused` | critical | One private key on several interfaces. |
| `preshared-key-reused` | warning | One pre-shared key for several pairs. Both ends of one tunnel are recognised. |
| `preshared-key-missing` | info | No protection against later decryption by a quantum computer. |
| `private-key-readable` | critical / warning / info | A secret that is world-readable / world-readable inside a closed directory / group-readable (not reported for networkd, which needs it). |
| `secret-in-comment` | warning | A private or pre-shared key kept in a comment. |
| `endpoint-routed-into-tunnel` | critical | The route to the endpoint goes through the tunnel: `0.0.0.0/1` + `128.0.0.0/1`, or a LAN that contains the endpoint. The `/0` that wg-quick handles is recognised; interfaces with an explicit firewall mark are skipped. |
| `ipv6-not-tunnelled` | warning | Full tunnel for IPv4 only. |
| `peer-claims-own-address` | warning | A peer is given the interface's own address. |
| `mtu` | critical / warning | Below 1280 with IPv6, or above 1440. |
| `no-initiator` | warning | Neither `ListenPort` nor `Endpoint`: nobody can start. |
| `keepalive-missing` | warning | A client (no `ListenPort`, or `--behind-nat`) without `PersistentKeepalive`. |
| `handshake-stale`, `handshake-never` | critical / warning / info | See above. Adds a hint when bytes are sent and none received. |
| `config-drift` | warning | Peers, AllowedIPs, port, keepalive or keys differ between file and kernel. |
| `listen-port-filtered` | critical / warning / info | New packets to the port are dropped. Critical when a peer has no `Endpoint`, so must call; warning when only the live state is known; info when this side always calls. |
| `listen-port-restricted` | warning / info | Accepted from some sources only, compared with the peers' endpoints. |
| `listen-port-conflict`, `route-conflict` | warning | Two interfaces of one host use the same port or prefix. |
| `firewall-unknown`, `not-audited`, `key-file-unreadable` | unknown | The answer could not be established. |

## How it works

- The public key of an interface is computed from its private key (X25519 in
  pure Python) to detect reuse, self-peering and drift without showing it.
- Drift is computed on the configuration *as the kernel applies it*: a
  duplicate prefix belongs to the last peer, and a repeated `[Peer]` replaces
  the AllowedIPs but keeps the other settings. A duplicate is therefore
  reported once, as a duplicate, not as drift.
- For the firewall, nftlint follows a new UDP packet for the listen port
  through every `input` chain, for every source address.

## Limitations

- Endpoints given as host names are not resolved.
- `PostUp`/`PostDown` commands are not analysed: routes, rules and keys set
  there are not seen.
- A route to the endpoint added by other means is not seen either; ignore
  `endpoint-routed-into-tunnel` in that case.
- The firewall check covers the host's own `input` path, not `prerouting`
  or `raw` rules, NAT, an upstream firewall or a cloud security group.
- Custom routing tables are treated as "not routed" for the loop and conflict
  checks.
- AmneziaWG-specific settings are reported as `config-syntax`, since `wg`
  refuses them.
- Network namespaces: `--system` sees the current one only.

## Security

- Read-only. `--system` runs two listing commands, `wg show all dump` and
  `nft -j list ruleset`, with a timeout. No network access.
- `--system` needs root (or `CAP_NET_ADMIN` and access to the files). Files
  can be audited by any user who can read them.
- Secrets are excluded from messages, JSON and debug representations.
  Malformed lines are reported by number and name, never with their value.
- Text from files is stripped of control characters before display.
- X25519 in Python is not constant time: it runs locally, on keys the user
  can already read.

## Development

```sh
ruff check . && ruff format --check . && pytest
sudo lab/wg-lab.sh
```

The unit tests need neither WireGuard nor root. `lab/wg-lab.sh` builds a real
tunnel between two network namespaces (kernel module or `wireguard-go`) and
checks handshakes, drift, the kernel's handling of duplicates and firewall
verdicts on a real nftables ruleset.
