"""Checks on one interface, across interfaces, and between file and kernel."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import stat
from collections import defaultdict
from dataclasses import replace
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from .model import (
    CRITICAL,
    INFO,
    LIVE,
    NETWORKD,
    UNKNOWN,
    WARNING,
    WG_QUICK,
    Finding,
    Interface,
    Network,
    Peer,
    clean,
    endpoint_ip,
)

CODES: Dict[str, str] = {
    "allowedips-broad": "a default route on one of several peers",
    "allowedips-duplicate": "the same prefix on two peers: only the last one gets the traffic",
    "allowedips-empty": "a peer without AllowedIPs: it can neither send nor receive",
    "allowedips-host-bits": "an address with a shorter mask than intended claims a whole network",
    "allowedips-overlap": "a peer's prefix contains prefixes of other peers",
    "config-drift": "the running interface differs from its file",
    "config-syntax": "a line or value wg refuses",
    "endpoint-routed-into-tunnel": "the route to a peer's endpoint goes through the tunnel itself",
    "firewall-unknown": "the firewall verdict on the listen port cannot be established",
    "handshake-in-future": "handshake time later than the reference time",
    "handshake-never": "a peer that never completed a handshake",
    "handshake-stale": "a tunnel that should be up is down",
    "interface-name": "a file name wg-quick refuses",
    "interface-not-running": "a configured interface is not up",
    "interface-without-config": "a running interface has no configuration file",
    "ipv6-not-tunnelled": "full tunnel for IPv4 only",
    "keepalive-missing": "behind NAT without PersistentKeepalive",
    "keepalive-long": "PersistentKeepalive longer than usual NAT timeouts",
    "key-file-unreadable": "a key file cannot be read",
    "key-invalid": "missing or malformed key",
    "listen-port-conflict": "two interfaces of one host on the same port",
    "listen-port-filtered": "the firewall drops the listen port",
    "listen-port-restricted": "the firewall accepts the listen port from some sources only",
    "mtu": "an MTU that fragments or disables IPv6",
    "no-initiator": "neither a ListenPort nor an Endpoint",
    "not-audited": "an input of --system could not be read",
    "peer-duplicate": "the same peer listed twice",
    "peer-is-self": "a peer with the interface's own key",
    "peer-claims-own-address": "a peer is given the interface's own address",
    "preshared-key-missing": "no pre-shared key (post-quantum protection)",
    "preshared-key-reused": "one pre-shared key for several pairs of peers",
    "private-key-missing": "no private key in the file",
    "private-key-readable": "a secret readable by other users",
    "private-key-reused": "one private key on several interfaces",
    "route-conflict": "two interfaces of one host route the same prefix",
    "save-config": "SaveConfig overwrites the file",
    "secret-in-comment": "a key kept in a comment",
}

NAT_TIMEOUT = 120  # nf_conntrack_udp_timeout_stream; many NATs use 30-60 s


def _default(net: Network) -> bool:
    return net.prefixlen == 0


def _full_tunnel(nets: Iterable[Network], version: int) -> bool:
    """0.0.0.0/0, or any set of prefixes that adds up to it (0/1 + 128/1)."""
    merged = list(ipaddress.collapse_addresses([n for n in nets if n.version == version]))
    return len(merged) == 1 and _default(merged[0])


def effective_allowed(iface: Interface) -> Dict[str, Set[Network]]:
    """AllowedIPs as the kernel keeps them: a prefix belongs to the last peer
    that claims it, and a repeated [Peer] replaces the previous one."""
    out: Dict[str, Set[Network]] = {}
    for p in iface.peers:
        if not p.public:
            continue
        nets = set(p.nets())
        for other in out.values():
            other -= nets
        out[p.public] = nets
    return out


# -- one interface -----------------------------------------------------------


def check_allowed(iface: Interface) -> List[Finding]:
    out: List[Finding] = []
    owner: Dict[Network, Peer] = {}
    for p in iface.peers:
        if not p.allowed:
            # A peer whose only entries were malformed already has a finding.
            if not any(f.peer == p.label and f.code == "config-syntax" for f in iface.problems):
                out.append(
                    iface.finding(
                        "allowedips-empty", WARNING, "no AllowedIPs: every packet from and to this peer is dropped", p
                    )
                )
            continue
        for a in p.allowed:
            if a.host_bits:
                ip = a.text.partition("/")[0]
                out.append(
                    iface.finding(
                        "allowedips-host-bits",
                        WARNING,
                        f"{clean(a.text)} means the whole of {a.net}; for this host alone write "
                        f"{clean(ip)}/{a.net.max_prefixlen}",
                        p,
                    )
                )
            prev = owner.get(a.net)
            if prev is not None and prev is not p and (prev.public != p.public or p.public is None):
                out.append(
                    iface.finding(
                        "allowedips-duplicate",
                        CRITICAL,
                        f"{a.net} is also listed on {prev.label}: the kernel gives it to the last peer only, "
                        f"{prev.label} silently loses it",
                        p,
                    )
                )
            owner[a.net] = p
    out += _overlaps(iface, owner)
    if len(iface.peers) > 1:
        for p in iface.peers:
            wide = [f"IPv{v}" for v in (4, 6) if _full_tunnel(p.nets(), v)]
            if wide:
                out.append(
                    iface.finding(
                        "allowedips-broad",
                        WARNING,
                        f"accepts any {' and '.join(wide)} source address and receives everything no other peer "
                        "claims: intended only for an exit node",
                        p,
                    )
                )
    for p in iface.peers:
        v4, v6 = _full_tunnel(p.nets(), 4), _full_tunnel(p.nets(), 6)
        if v4 and not v6 and iface.kind == WG_QUICK and p.endpoint and iface.auto_routes:
            out.append(
                iface.finding(
                    "ipv6-not-tunnelled",
                    WARNING,
                    "all IPv4 traffic is tunnelled but not IPv6 (no ::/0): on a dual-stack network IPv6 "
                    "traffic bypasses the tunnel",
                    p,
                )
            )
    return out


def _overlaps(iface: Interface, owner: Dict[Network, Peer]) -> List[Finding]:
    """Each prefix against its closest enclosing prefix on another peer.

    Walking up the supernets keeps this linear in the number of prefixes.
    """
    inside: Dict[Network, List[Tuple[Network, Peer]]] = {}
    for net, p in owner.items():
        cur = net
        while cur.prefixlen > 0:
            cur = cur.supernet()
            q = owner.get(cur)
            if q is None:
                continue
            if q is not p and not _default(cur):
                inside.setdefault(cur, []).append((net, p))
            break
    out: List[Finding] = []
    for outer, inner in inside.items():
        shown = ", ".join(f"{net} of {p.label}" for net, p in inner[:3])
        more = f" and {len(inner) - 3} more" if len(inner) > 3 else ""
        out.append(
            iface.finding(
                "allowedips-overlap",
                WARNING,
                f"{outer} contains {shown}{more}: the longest prefix wins, so this peer gets no traffic for "
                "these addresses and its packets from them are dropped",
                owner[outer],
            )
        )
    return out


def check_addresses(iface: Interface) -> List[Finding]:
    out: List[Finding] = []
    own = {a.ip for a in iface.addresses}
    for p in iface.peers:
        for net in p.nets():
            if net.prefixlen == net.max_prefixlen and net.network_address in own:
                out.append(
                    iface.finding(
                        "peer-claims-own-address",
                        WARNING,
                        f"AllowedIPs {net} is this interface's own address: expected the peer's address",
                        p,
                    )
                )
        out += _routing_loop(iface, p)
    v6 = any(a.version == 6 for a in iface.addresses)
    if iface.mtu is not None and iface.mtu < 1280 and v6:
        out.append(
            iface.finding(
                "mtu", CRITICAL, f"MTU {iface.mtu} is below 1280: Linux disables IPv6 on the interface (RFC 8200)"
            )
        )
    elif iface.mtu is not None and iface.mtu > 1440:
        out.append(
            iface.finding(
                "mtu",
                WARNING,
                f"MTU {iface.mtu}: on a 1500-byte path WireGuard leaves at most 1440 over IPv4 and 1420 over IPv6; "
                "right only if the whole underlay carries jumbo frames",
            )
        )
    return out


def _routing_loop(iface: Interface, p: Peer) -> List[Finding]:
    ip = endpoint_ip(p)
    if ip is None or not p.routed or iface.fwmark or iface.kind == LIVE:
        return []  # with a firewall mark, policy routing is up to the administrator
    for q in iface.peers:
        for net in q.nets():
            if ip.version != net.version or ip not in net or not q.routed:
                continue
            if _default(net) and iface.kind == WG_QUICK:
                continue  # wg-quick sets its own mark and rules for /0
            if net.prefixlen == net.max_prefixlen and any(ip == a.ip for a in iface.addresses):
                continue
            return [
                iface.finding(
                    "endpoint-routed-into-tunnel",
                    CRITICAL,
                    f"endpoint {clean(p.endpoint_text)} is inside AllowedIPs {net}"
                    f"{'' if q is p else ' of ' + q.label}, which is routed through the tunnel: the encrypted "
                    "packets loop unless a more specific route to the endpoint exists",
                    p,
                )
            ]
    return []


def check_roles(iface: Interface, behind_nat: bool) -> List[Finding]:
    """Who can start a handshake, and will the NAT binding survive."""
    out: List[Finding] = []
    for p in iface.peers:
        if iface.kind != LIVE and not iface.listen_port and not p.endpoint:
            out.append(
                iface.finding(
                    "no-initiator",
                    WARNING,
                    "no Endpoint, and no ListenPort on the interface: this side cannot call the peer, and the "
                    "peer cannot know the random port to call",
                    p,
                )
            )
        client = behind_nat or (iface.kind != LIVE and not iface.listen_port)
        if client and p.endpoint and not p.keepalive:
            why = "this host is behind NAT" if behind_nat else "no ListenPort, so this side is a client"
            out.append(
                iface.finding(
                    "keepalive-missing",
                    WARNING,
                    f"{why}: without PersistentKeepalive (25 is usual) the peer cannot reach this host once the "
                    "NAT or firewall state has expired",
                    p,
                )
            )
        if p.keepalive > NAT_TIMEOUT:
            out.append(
                iface.finding(
                    "keepalive-long",
                    INFO,
                    f"PersistentKeepalive {p.keepalive} s is longer than usual NAT timeouts (30-{NAT_TIMEOUT} s)",
                    p,
                )
            )
    return out


def check_peer_keys(iface: Interface) -> List[Finding]:
    out: List[Finding] = []
    seen: Dict[str, Peer] = {}
    no_psk: List[Peer] = []
    for p in iface.peers:
        if not p.public:
            continue
        if p.public == iface.public:
            out.append(
                iface.finding(
                    "peer-is-self",
                    CRITICAL,
                    "the public key of this peer is the interface's own: the kernel ignores the peer",
                    p,
                )
            )
        if p.public in seen:
            out.append(
                iface.finding(
                    "peer-duplicate",
                    CRITICAL,
                    f"listed twice (lines {seen[p.public].line} and {p.line}): the AllowedIPs of the last "
                    "section replace the others",
                    p,
                )
            )
        seen[p.public] = p
        if p.psk is None:
            no_psk.append(p)
    if no_psk:
        out.append(
            iface.finding(
                "preshared-key-missing",
                INFO,
                f"{len(no_psk)} of {len(iface.peers)} peers have no PresharedKey: recorded traffic is not protected "
                "against a future quantum computer",
            )
        )
    if iface.save_config:
        out.append(
            iface.finding(
                "save-config",
                INFO,
                "SaveConfig = true: the file is rewritten when the interface goes down; edits made while it is up, "
                "and comments, are lost",
            )
        )
    return out


def check_permissions(iface: Interface) -> List[Finding]:
    """Secrets readable by others. Only paths this interface really uses."""
    out: List[Finding] = []
    if iface.kind == LIVE or os.name != "posix":
        return out
    inline = iface.private is not None or any(p.psk for p in iface.peers)
    for n, path in enumerate(iface.secret_files):
        if n == 0 and (not inline or (iface.kind == NETWORKD and not _has_inline_secret(path))):
            continue  # the unit itself holds no secret
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            continue
        if not mode & 0o044:
            continue
        if mode & 0o004:
            hidden = _blocked_by_directory(path)
            out.append(
                iface.finding(
                    "private-key-readable",
                    WARNING if hidden else CRITICAL,
                    f"{clean(path)} (mode {mode:04o}) holds a secret and is world-readable"
                    + (", although its directory keeps other users out" if hidden else ": any local user has the key"),
                )
            )
        elif iface.kind != NETWORKD:  # networkd needs group systemd-network
            out.append(
                iface.finding(
                    "private-key-readable",
                    INFO,
                    f"{clean(path)} (mode {mode:04o}) holds a secret and is readable by its group",
                )
            )
    return out


def _has_inline_secret(path: str) -> bool:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            keys = [line.partition("=")[0].strip() for line in fh]
    except OSError:
        return False
    return "PrivateKey" in keys or "PresharedKey" in keys


def _blocked_by_directory(path: str) -> bool:
    folder = os.path.dirname(os.path.realpath(path))
    while True:
        try:
            if not os.stat(folder).st_mode & 0o001:
                return True
        except OSError:
            return False
        parent = os.path.dirname(folder)
        if parent == folder:
            return False
        folder = parent


# -- live state --------------------------------------------------------------


def duration(seconds: int) -> str:
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= 2 * size:
            return f"{seconds // size} {unit}"
    return f"{seconds} s"


def check_live(iface: Interface, now: int, max_age: int, expected: Set[int]) -> List[Finding]:
    """Handshake age. A silent peer is normal for WireGuard, so a peer must be
    up only if it sends keepalives from here or the user says so."""
    out: List[Finding] = []
    for p in iface.peers:
        if p.handshake is None:
            continue
        must = id(p) in expected
        severity = CRITICAL if must else WARNING
        calling = bool(p.keepalive and p.endpoint)
        hint = ""
        if p.tx and not p.rx:
            hint = (
                f"; {p.tx} bytes sent, none received: wrong key, wrong endpoint, or UDP blocked"
                f"{' towards ' + clean(p.endpoint_text) if p.endpoint else ''}"
            )
        if p.handshake == 0:
            if must or calling:
                out.append(
                    iface.finding("handshake-never", severity, f"no handshake since the interface is up{hint}", p)
                )
            else:
                out.append(iface.finding("handshake-never", INFO, "never connected since the interface is up", p))
            continue
        age = now - p.handshake
        if age < -60:
            out.append(
                iface.finding(
                    "handshake-in-future",
                    UNKNOWN,
                    f"last handshake {duration(-age)} after the reference time: use --now with the time of the dump",
                    p,
                )
            )
        elif age > max_age and (must or calling):
            why = "expected up" if must else "keepalives are sent, so it should be renewed every 2-3 min"
            out.append(
                iface.finding(
                    "handshake-stale", severity, f"last handshake {duration(age)} ago ({why}): tunnel down", p
                )
            )
    return out


def resolve_expected(lives: Sequence[Interface], names: Sequence[str]) -> Tuple[Set[int], List[str]]:
    """Map --expect-up values (key, name, or 'all') to live peers."""
    found: Set[int] = set()
    missing: List[str] = []
    for n in names:
        hits = {id(p) for i in lives for p in i.peers if n == "all" or n == p.public or (p.name and n == p.name)}
        if not hits:
            missing.append(n)
        found |= hits
    return found, missing


# -- several interfaces ------------------------------------------------------


def _fingerprint(secret: bytes) -> bytes:
    return hashlib.sha256(secret).digest()


def check_across(interfaces: Sequence[Interface]) -> List[Finding]:
    configs = [i for i in interfaces if i.kind != LIVE]
    out: List[Finding] = []
    by_key: Dict[str, List[Interface]] = defaultdict(list)
    for i in configs or interfaces:
        if i.private is not None and i.public:
            by_key[i.public].append(i)
    for group in by_key.values():
        if len(group) > 1:
            first = group[0]
            for i in group[1:]:
                out.append(
                    i.finding(
                        "private-key-reused",
                        CRITICAL,
                        f"same private key as {first.name} ({clean(first.source)}): peers cannot tell them apart "
                        "and the session moves from one to the other",
                    )
                )
    pairs: Dict[bytes, Dict[FrozenSet[str], Tuple[Interface, Peer]]] = defaultdict(dict)
    for i in configs or interfaces:
        for p in i.peers:
            if p.psk is not None and len(p.psk) == 32 and p.public:
                # Both ends of one tunnel share the key on purpose.
                pair = frozenset((i.public or f"?{i.source}", p.public))
                pairs[_fingerprint(p.psk)].setdefault(pair, (i, p))
    for users in pairs.values():
        if len(users) > 1:
            items = list(users.values())
            out.append(
                items[0][0].finding(
                    "preshared-key-reused",
                    WARNING,
                    f"{len(items)} pairs of peers share one PresharedKey ({', '.join(p.label for _, p in items[:4])}"
                    f"{', ...' if len(items) > 4 else ''}): one compromised peer reveals it for all; "
                    "use one `wg genpsk` per pair",
                )
            )
    hosts: Dict[str, List[Interface]] = defaultdict(list)
    for i in configs:
        hosts[i.host].append(i)
    for group in hosts.values():
        out += _same_host(group)
    return out


def _same_host(group: Sequence[Interface]) -> List[Finding]:
    out: List[Finding] = []
    ports: Dict[int, Interface] = {}
    routes: Dict[Network, Interface] = {}
    for i in group:
        if i.listen_port:
            if i.listen_port in ports:
                out.append(
                    i.finding(
                        "listen-port-conflict",
                        WARNING,
                        f"ListenPort {i.listen_port} is also used by {ports[i.listen_port].name}: "
                        "the two interfaces cannot be up together",
                    )
                )
            ports.setdefault(i.listen_port, i)
        for net in sorted({n for p in i.peers if p.routed for n in p.nets()}, key=str):
            other = routes.setdefault(net, i)
            if other is not i:
                out.append(
                    i.finding(
                        "route-conflict",
                        WARNING,
                        f"{net} is also routed by {other.name}: with both interfaces up, only one gets the traffic",
                    )
                )
    return out


def check_drift(configs: Sequence[Interface], lives: Sequence[Interface]) -> List[Finding]:
    """Compare each running interface with the file of the same name."""
    out: List[Finding] = []
    by_name: Dict[str, List[Interface]] = defaultdict(list)
    for c in configs:
        by_name[c.name].append(c)
    running = {i.name for i in lives}
    for name, group in by_name.items():
        if name not in running:
            for c in group:
                out.append(c.finding("interface-not-running", INFO, "not in the live state: not compared"))
    for live in lives:
        group = by_name.get(live.name, [])
        if not group:
            out.append(
                live.finding(
                    "interface-without-config",
                    INFO,
                    "no file for this running interface among the inputs: not compared, and lost at reboot if "
                    "nothing else creates it",
                )
            )
        elif len(group) > 1:
            out.append(
                live.finding(
                    "config-drift",
                    UNKNOWN,
                    f"{len(group)} files are named {live.name}: pass only the one of this host to compare them",
                )
            )
        else:
            _name_peers(group[0], live)
            out += _drift(group[0], live)
    return out


def _name_peers(conf: Interface, live: Interface) -> None:
    names = {p.public: p.name for p in conf.peers if p.public and p.name}
    for p in live.peers:
        p.name = p.name or names.get(p.public, "")


def _drift(conf: Interface, live: Interface) -> List[Finding]:
    out: List[Finding] = []

    def add(message: str, peer: Optional[Peer] = None) -> None:
        out.append(live.finding("config-drift", WARNING, message, peer))

    if conf.public and live.public and conf.public != live.public:
        add(f"the running private key is not the one of {clean(conf.source)}")
    if conf.listen_port and conf.listen_port != live.listen_port:
        add(f"listens on port {live.listen_port}, the file says {conf.listen_port}")
    want = effective_allowed(conf)
    have = effective_allowed(live)
    cpeers: Dict[str, Peer] = {}
    for p in conf.peers:
        if p.public:
            prev = cpeers.get(p.public)
            # A repeated section replaces the AllowedIPs but only overrides
            # the other settings it contains (checked in lab/wg-lab.sh).
            cpeers[p.public] = (
                replace(p, psk=p.psk or prev.psk, keepalive=p.keepalive or prev.keepalive, name=p.name or prev.name)
                if prev
                else p
            )
    lpeers = {p.public: p for p in live.peers if p.public}
    for key, p in cpeers.items():
        if key not in lpeers:
            if key != conf.public:  # ignored by the kernel, reported as peer-is-self
                add("in the file but not running", p)
            continue
        q = lpeers[key]
        missing, extra = want[key] - have[key], have[key] - want[key]
        if missing:
            add(f"AllowedIPs not active: {_nets(missing)}", q)
        if extra:
            add(f"AllowedIPs active but not in the file: {_nets(extra)}", q)
        if p.keepalive != q.keepalive:
            add(f"PersistentKeepalive is {q.keepalive or 'off'}, the file says {p.keepalive or 'off'}", q)
        if (p.psk is None) != (q.psk is None):
            add(f"PresharedKey {'missing from' if q.psk is None else 'present in'} the running interface only", q)
        elif p.psk and q.psk and len(q.psk) == 32 and p.psk != q.psk:
            add("the running PresharedKey is not the one in the file", q)
    for key, q in lpeers.items():
        if key not in cpeers:
            add("running but not in the file: lost at the next restart, or added by someone", q)
    return out


def _nets(nets: Iterable[Network]) -> str:
    items = [str(n) for n in sorted(nets, key=lambda n: (n.version, int(n.network_address), n.prefixlen))]
    return ", ".join(items[:6]) + (f" and {len(items) - 6} more" if len(items) > 6 else "")


def run_all(
    interfaces: Sequence[Interface],
    now: int,
    max_age: int = 300,
    expect_up: Sequence[str] = (),
    behind_nat: bool = False,
    permissions: bool = True,
) -> List[Finding]:
    configs = [i for i in interfaces if i.kind != LIVE]
    lives = [i for i in interfaces if i.kind == LIVE]
    # First: it also gives the live peers the names used in the files.
    out: List[Finding] = check_drift(configs, lives) if configs and lives else []
    expected, missing = resolve_expected(lives, expect_up)
    for n in missing:
        out.append(Finding("handshake-never", CRITICAL, f"expected peer {clean(n)} is not running", "--expect-up"))
    compared = {i.name for i in configs} & {i.name for i in lives}
    for i in interfaces:
        out += i.problems
        # What the file already says is not repeated for the running copy.
        if i.kind != LIVE or i.name not in compared:
            out += check_allowed(i) + check_addresses(i) + check_roles(i, behind_nat) + check_peer_keys(i)
        if i.kind == LIVE:
            out += check_live(i, now, max_age, expected)
        elif permissions:
            out += check_permissions(i)
    return out + check_across(interfaces)
