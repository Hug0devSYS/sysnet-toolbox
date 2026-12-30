"""Turn captured DHCP server messages into servers and findings."""

from __future__ import annotations

import ipaddress
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, Iterable, List, Optional, Set, Tuple, Union

from . import dhcp4, dhcp6
from .packet import DecodeError, UdpDatagram, decode_frame, parse_mac

SEVERITIES = ("info", "warning", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Memory bounds for long --follow runs.
MAX_OBSERVATIONS = 10_000
MAX_OFFERS_PER_SERVER = 50

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class AllowListError(ValueError):
    pass


@dataclass
class AllowList:
    """Authorised DHCP servers.

    Entries: IPv4 server identifiers (address or network), IPv6 server
    source addresses (address or network), DHCPv6 server DUIDs, and the MAC
    addresses replies may come from (the server itself, or the routers that
    relay for it).
    """

    networks: List[IPNet] = field(default_factory=list)
    duids: Set[str] = field(default_factory=set)
    macs: Set[str] = field(default_factory=set)
    sources: List[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.networks or self.duids or self.macs)

    def has_identity(self, family: int) -> bool:
        if family == 6 and self.duids:
            return True
        return any(n.version == family for n in self.networks)

    def add(self, entry: str, source: str = "--allow") -> None:
        text = entry.split("#", 1)[0].strip()
        if not text:
            return
        kind, _, value = text.partition(":")
        kind = kind.lower()
        try:
            if kind == "mac" and value:
                self.macs.add(_mac(value))
            elif kind == "duid" and value:
                self.duids.add(_duid(value))
            elif kind in ("ip", "net") and value:
                self.networks.append(ipaddress.ip_network(value.strip(), strict=False))
            else:
                self._add_bare(text)
        except ValueError as exc:
            raise AllowListError(f"{source}: invalid allow-list entry {entry.strip()!r}: {exc}") from None
        self.sources.append(text)

    def _add_bare(self, text: str) -> None:
        try:
            self.networks.append(ipaddress.ip_network(text, strict=False))
            return
        except ValueError:
            pass
        hexchars = text.lower().replace(":", "").replace("-", "").replace(".", "")
        if len(hexchars) == 12:
            self.macs.add(_mac(text))
        elif len(hexchars) >= 8:
            self.duids.add(_duid(text))
        else:
            raise ValueError("not an address, network, MAC address or DUID")

    def load_file(self, path: str) -> None:
        try:
            with open(path, encoding="utf-8") as fh:
                for lineno, line in enumerate(fh, 1):
                    for token in line.split("#", 1)[0].split():
                        self.add(token, f"{path}:{lineno}")
        except OSError as exc:
            raise AllowListError(f"{path}: {exc.strerror or exc}") from None

    def identity_allowed(self, server: Server) -> bool:
        if server.family == 4:
            ident = server.server_id or server.first_source_ip
            if ident is None:
                return False
            addr = ipaddress.ip_address(ident)
            return any(addr in n for n in self.networks if n.version == 4)
        if server.identity in self.duids:
            return True
        for ip in server.source_ips:
            addr = ipaddress.ip_address(ip.split("%", 1)[0])
            if any(addr in n for n in self.networks if n.version == 6):
                return True
        return False

    def unexpected_macs(self, server: Server) -> List[str]:
        if not self.macs:
            return []
        return sorted(m for m in server.source_macs if m not in self.macs)


def _mac(value: str) -> str:
    return ":".join(f"{b:02x}" for b in parse_mac(value))


def _duid(value: str) -> str:
    cleaned = value.strip().lower().replace(":", "").replace("-", "")
    raw = bytes.fromhex(cleaned)
    if len(raw) < 3 or len(raw) > 130:
        raise ValueError("a DUID is 3 to 130 bytes")
    return raw.hex()


@dataclass
class Observation:
    """One server message seen on the wire."""

    ts: float
    family: int
    msg_type: str
    identity: str  # IPv4 server identifier (or source address), DHCPv6 DUID
    server_id: Optional[str]
    src_mac: str
    src_ip: str
    dst_ip: str
    vlan: Optional[int]
    relayed: bool
    relay: Optional[str]
    xid: int
    client: str
    offered: Optional[str]
    options: Dict[str, object]
    probe_reply: bool = False


@dataclass
class Server:
    family: int
    identity: str
    server_id: Optional[str] = None
    source_macs: Set[str] = field(default_factory=set)
    direct_macs: Set[str] = field(default_factory=set)
    source_ips: Set[str] = field(default_factory=set)
    first_source_ip: Optional[str] = None
    relays: Set[str] = field(default_factory=set)
    vlans: Set[int] = field(default_factory=set)
    messages: Counter = field(default_factory=Counter)
    first_seen: float = 0.0
    last_seen: float = 0.0
    answered_probe: bool = False
    # Only the most recent messages are kept: --follow runs for months.
    offers: Deque[Observation] = field(default_factory=lambda: deque(maxlen=MAX_OFFERS_PER_SERVER))
    status: str = "unknown"  # authorized / rogue / unknown
    reasons: List[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        if self.family == 4:
            return self.identity
        return f"{self.identity} ({dhcp6.describe_duid(self.identity)})"

    @property
    def family_name(self) -> str:
        return "DHCPv4" if self.family == 4 else "DHCPv6"

    def last_config(self) -> Dict[str, object]:
        for obs in reversed(self.offers):
            if obs.msg_type in ("OFFER", "ACK", "ADVERTISE", "REPLY", "BOOTREPLY"):
                return _config_of(obs)
        return {}

    def to_dict(self) -> Dict[str, object]:
        return {
            "family": self.family_name,
            "identity": self.identity,
            "duid": dhcp6.describe_duid(self.identity) if self.family == 6 else None,
            "server_id": self.server_id,
            "status": self.status,
            "reasons": self.reasons,
            "source_macs": sorted(self.source_macs),
            "source_ips": sorted(self.source_ips),
            "relays": sorted(self.relays),
            "vlans": sorted(self.vlans),
            "messages": dict(sorted(self.messages.items())),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "answered_probe": self.answered_probe,
            "config": self.last_config(),
        }


def _config_of(obs: Observation) -> Dict[str, object]:
    cfg: Dict[str, object] = {}
    if obs.offered:
        cfg["offered"] = obs.offered
    for key in (
        "subnet-mask",
        "router",
        "dns-servers",
        "domain-name",
        "domain-search",
        "lease-time",
        "ntp-servers",
        "classless-static-routes",
        "wpad",
        "tftp-server",
        "bootfile",
        "captive-portal",
        "addresses",
        "delegated-prefixes",
        "sntp-servers",
        "preference",
        "status",
        "message",
    ):
        if key in obs.options:
            cfg[key] = obs.options[key]
    return cfg


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    server: Optional[str] = None
    details: Dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "server": self.server,
            "details": self.details,
        }


class Collector:
    """Accumulates decoded server messages."""

    def __init__(self, families: Iterable[int] = (4, 6), max_observations: int = MAX_OBSERVATIONS) -> None:
        self.families = set(families)
        self.servers: Dict[Tuple[int, str], Server] = {}
        # The most recent server messages (for --verbose); total_messages
        # counts all of them.
        self.observations: Deque[Observation] = deque(maxlen=max_observations)
        self.total_messages = 0
        self.decode_errors: Counter = Counter()
        self.client_messages = 0
        self.probe_xids: Dict[int, Set[int]] = {4: set(), 6: set()}

    def add_probe(self, family: int, xid: int) -> None:
        self.probe_xids[family].add(xid)

    def feed_frame(self, ts: float, frame: bytes, linktype: int = 1) -> Optional[Tuple[Observation, bool]]:
        """Decode a frame; returns (observation, new_server) for server messages."""
        try:
            dgram = decode_frame(frame, linktype)
        except DecodeError as exc:
            self.decode_errors[str(exc)] += 1
            return None
        if dgram is None:
            return None
        return self.feed_datagram(ts, dgram)

    def feed_datagram(self, ts: float, d: UdpDatagram) -> Optional[Tuple[Observation, bool]]:
        if d.family == 4 and 4 in self.families and d.sport == 67 and d.dport in (67, 68):
            return self._feed4(ts, d)
        if (
            d.family == 6
            and 6 in self.families
            and d.sport == dhcp6.SERVER_PORT
            and d.dport == dhcp6.CLIENT_PORT
        ):
            return self._feed6(ts, d)
        return None

    def _feed4(self, ts: float, d: UdpDatagram) -> Optional[Tuple[Observation, bool]]:
        try:
            msg = dhcp4.parse(d.payload)
        except dhcp4.Dhcp4Error as exc:
            self.decode_errors[f"DHCPv4: {exc}"] += 1
            return None
        if not msg.is_server_message:
            # Relay agents forward client requests from port 67 to port 67.
            self.client_messages += 1
            return None
        relayed = msg.giaddr != "0.0.0.0"
        sid = msg.server_id
        identity = sid or d.src_ip
        mask = msg.options.get(dhcp4.OPT_SUBNET_MASK)
        offered = None
        if msg.yiaddr != "0.0.0.0":
            offered = msg.yiaddr
            if mask is not None and len(mask) == 4:
                try:
                    plen = ipaddress.IPv4Network(f"0.0.0.0/{ipaddress.IPv4Address(mask)}").prefixlen
                    offered = f"{msg.yiaddr}/{plen}"
                except ValueError:
                    pass
        obs = Observation(
            ts=ts,
            family=4,
            msg_type=msg.type_name,
            identity=identity,
            server_id=sid,
            src_mac=d.src_mac,
            src_ip=d.src_ip,
            dst_ip=d.dst_ip,
            vlan=d.vlan,
            relayed=relayed,
            relay=msg.giaddr if relayed else None,
            xid=msg.xid,
            client=msg.chaddr,
            offered=offered,
            options=msg.decoded_options(),
            probe_reply=msg.xid in self.probe_xids[4],
        )
        if msg.sname:
            obs.options.setdefault("sname", msg.sname)
        if msg.file:
            obs.options.setdefault("bootfile", msg.file)
        return obs, self._record(obs)

    def _feed6(self, ts: float, d: UdpDatagram) -> Optional[Tuple[Observation, bool]]:
        try:
            msg = dhcp6.parse(d.payload)
        except dhcp6.Dhcp6Error as exc:
            self.decode_errors[f"DHCPv6: {exc}"] += 1
            return None
        if not msg.is_server_message:
            self.client_messages += 1
            return None
        duid = msg.server_duid
        if duid is None:
            self.decode_errors["DHCPv6: server message without Server Identifier"] += 1
            return None
        options = msg.decoded_options()
        offered = None
        for a in options.get("addresses", []) or []:
            if isinstance(a, dict) and "address" in a:
                offered = str(a["address"])
                break
        # A relay agent forwards ADVERTISE/REPLY to the client from its own
        # link-local address, so relaying cannot be told apart on the link.
        relayed = False
        obs = Observation(
            ts=ts,
            family=6,
            msg_type=msg.type_name,
            identity=duid,
            server_id=None,
            src_mac=d.src_mac,
            src_ip=d.src_ip,
            dst_ip=d.dst_ip,
            vlan=d.vlan,
            relayed=relayed,
            relay=None,
            xid=msg.xid,
            client=dhcp6.describe_duid(msg.client_duid) if msg.client_duid else "",
            offered=offered,
            options=options,
            probe_reply=msg.xid in self.probe_xids[6],
        )
        return obs, self._record(obs)

    @property
    def dropped_observations(self) -> int:
        return self.total_messages - len(self.observations)

    def _record(self, obs: Observation) -> bool:
        self.observations.append(obs)
        self.total_messages += 1
        key = (obs.family, obs.identity)
        new = key not in self.servers
        srv = self.servers.get(key)
        if srv is None:
            srv = Server(family=obs.family, identity=obs.identity, server_id=obs.server_id, first_seen=obs.ts)
            srv.first_source_ip = obs.src_ip
            self.servers[key] = srv
        if obs.src_mac:
            srv.source_macs.add(obs.src_mac)
            if obs.family == 4 and not obs.relayed:
                srv.direct_macs.add(obs.src_mac)
        srv.source_ips.add(obs.src_ip)
        if obs.relay:
            srv.relays.add(obs.relay)
        if obs.vlan is not None:
            srv.vlans.add(obs.vlan)
        srv.messages[obs.msg_type] += 1
        srv.last_seen = max(srv.last_seen, obs.ts)
        srv.first_seen = min(srv.first_seen, obs.ts)
        srv.answered_probe = srv.answered_probe or obs.probe_reply
        srv.offers.append(obs)
        return new


def classify(collector: Collector, allow: AllowList) -> None:
    """Set the status of every server against the allow-list."""
    for srv in collector.servers.values():
        srv.reasons = []
        if allow.empty:
            srv.status = "unknown"
            continue
        ok = True
        if (allow.has_identity(srv.family) or not allow.macs) and not allow.identity_allowed(srv):
            ok = False
            srv.reasons.append(
                "server identifier not in the allow-list"
                if srv.family == 4
                else "DUID and source address not in the allow-list"
            )
        bad_macs = allow.unexpected_macs(srv)
        if bad_macs:
            ok = False
            srv.reasons.append("reply from unexpected MAC " + ", ".join(bad_macs))
        srv.status = "authorized" if ok else "rogue"


def analyse(
    collector: Collector,
    allow: AllowList,
    probed: Iterable[int] = (),
) -> List[Finding]:
    classify(collector, allow)
    findings: List[Finding] = []
    servers = sorted(collector.servers.values(), key=lambda s: (s.family, s.first_seen))

    for srv in servers:
        cfg = srv.last_config()
        detail = {"source_macs": sorted(srv.source_macs), "source_ips": sorted(srv.source_ips), "config": cfg}
        if srv.relays:
            detail["relays"] = sorted(srv.relays)
        if srv.status == "rogue":
            # Spoofing: the identity is explicitly authorised, only the MAC is wrong.
            if allow.has_identity(srv.family) and allow.identity_allowed(srv):
                findings.append(
                    Finding(
                        "critical",
                        "spoofed-server",
                        f"{srv.family_name} server {srv.label} matches the allow-list, but replies came from "
                        f"unexpected MAC {', '.join(allow.unexpected_macs(srv))} (impersonation?)",
                        srv.identity,
                        detail,
                    )
                )
            else:
                findings.append(
                    Finding(
                        "critical",
                        "rogue-server",
                        f"unauthorised {srv.family_name} server {srv.label} "
                        f"(MAC {', '.join(sorted(srv.source_macs)) or '?'}) sent "
                        f"{_counts(srv.messages)}{_summary(cfg)}",
                        srv.identity,
                        detail,
                    )
                )
        elif srv.status == "authorized" and len(srv.direct_macs) > 1 and not allow.macs:
            findings.append(
                Finding(
                    "warning",
                    "server-id-multiple-macs",
                    f"{srv.family_name} server {srv.label} answered directly from several MAC addresses "
                    f"({', '.join(sorted(srv.direct_macs))}); one of them may impersonate it "
                    "(pin the expected MACs with --allow mac:...)",
                    srv.identity,
                    detail,
                )
            )
        elif srv.status == "unknown" and len(srv.direct_macs) > 1:
            findings.append(
                Finding(
                    "warning",
                    "server-id-multiple-macs",
                    f"{srv.family_name} server {srv.label} answered directly from several MAC addresses "
                    f"({', '.join(sorted(srv.direct_macs))})",
                    srv.identity,
                    detail,
                )
            )
        findings.extend(_option_checks(srv, cfg))
        if srv.family == 4 and srv.server_id is None:
            findings.append(
                Finding(
                    "info",
                    "no-server-identifier",
                    f"{srv.family_name} server at {srv.identity} sent replies without a server identifier "
                    f"(option 54){' (BOOTP)' if 'BOOTREPLY' in srv.messages else ''}",
                    srv.identity,
                )
            )

    if allow.empty:
        for family in (4, 6):
            fam = [s for s in servers if s.family == family]
            if len(fam) > 1:
                findings.append(
                    Finding(
                        "warning",
                        "multiple-servers",
                        f"{len(fam)} {fam[0].family_name} servers answer on this segment: "
                        + ", ".join(s.label for s in fam)
                        + " (declare the authorised ones with --allow)",
                        None,
                        {"servers": [s.identity for s in fam]},
                    )
                )

    findings.extend(_consistency(servers))

    for family in sorted(set(probed)):
        fam = [s for s in servers if s.family == family and s.answered_probe]
        if not fam:
            name = "DHCPv4" if family == 4 else "DHCPv6"
            findings.append(
                Finding(
                    "warning" if family == 4 else "info",
                    "no-answer",
                    f"no {name} server answered the probe"
                    + ("" if family == 4 else " (normal on SLAAC-only networks)"),
                )
            )
        if family == 4:
            for net in allow.networks:
                if net.version != 4 or net.num_addresses != 1:
                    continue
                addr = str(net.network_address)
                answered = any(s.family == 4 and s.answered_probe and s.identity == addr for s in servers)
                # Only meaningful when the probe reached some server.
                if not answered and fam:
                    findings.append(
                        Finding(
                            "warning",
                            "authorized-silent",
                            f"authorised DHCPv4 server {addr} did not answer the probe "
                            "(failover peer down, relay helper missing, or pool exhausted?)",
                            addr,
                        )
                    )

    if collector.decode_errors:
        total = sum(collector.decode_errors.values())
        findings.append(
            Finding(
                "info",
                "decode-errors",
                f"{total} DHCP packet(s) could not be decoded",
                None,
                {"errors": dict(collector.decode_errors.most_common(10))},
            )
        )
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.code, f.server or ""))
    return findings


def _counts(c: Counter) -> str:
    return ", ".join(f"{n} {t}" for t, n in sorted(c.items()))


def _summary(cfg: Dict[str, object]) -> str:
    parts = []
    if "offered" in cfg:
        parts.append(f"offering {cfg['offered']}")
    for key, label in (("router", "router"), ("dns-servers", "DNS")):
        if key in cfg and isinstance(cfg[key], list):
            parts.append(f"{label} {', '.join(map(str, cfg[key]))}")
    return (": " + ", ".join(parts)) if parts else ""


def _option_checks(srv: Server, cfg: Dict[str, object]) -> List[Finding]:
    out: List[Finding] = []
    if srv.family != 4:
        return out
    offered = cfg.get("offered")
    routers = cfg.get("router")
    if isinstance(offered, str) and "/" in offered and isinstance(routers, list):
        net = ipaddress.ip_interface(offered).network
        outside = [r for r in routers if ipaddress.ip_address(r) not in net]
        if outside:
            out.append(
                Finding(
                    "warning",
                    "router-outside-subnet",
                    f"DHCPv4 server {srv.label} offers {offered} with router {', '.join(outside)} "
                    "outside that subnet",
                    srv.identity,
                )
            )
    routes = cfg.get("classless-static-routes")
    if isinstance(routes, list):
        wide = [
            r["prefix"]
            for r in routes
            if isinstance(r, dict) and 0 < ipaddress.ip_network(str(r["prefix"])).prefixlen <= 8
        ]
        if wide:
            out.append(
                Finding(
                    "warning",
                    "wide-static-routes",
                    f"DHCPv4 server {srv.label} pushes classless static routes covering large ranges "
                    f"({', '.join(wide)}): they override the default route and can steer traffic "
                    "around a VPN tunnel (TunnelVision, CVE-2024-3661)",
                    srv.identity,
                    {"routes": routes},
                )
            )
    if "wpad" in cfg:
        out.append(
            Finding(
                "info" if srv.status == "authorized" else "warning",
                "wpad-offered",
                f"DHCPv4 server {srv.label} hands out a proxy auto-configuration URL (option 252): "
                f"{cfg['wpad']}",
                srv.identity,
            )
        )
    return out


def _consistency(servers: List[Server]) -> List[Finding]:
    """Servers that should be interchangeable but hand out different settings."""
    out: List[Finding] = []
    candidates = [s for s in servers if s.status in ("authorized", "unknown")]
    groups: Dict[Tuple[int, str], List[Tuple[Server, Dict[str, object]]]] = {}
    for srv in candidates:
        cfg = srv.last_config()
        if srv.family == 4:
            offered = cfg.get("offered")
            if not isinstance(offered, str) or "/" not in offered:
                continue
            scope = str(ipaddress.ip_interface(offered).network)
        else:
            if "dns-servers" not in cfg and "domain-search" not in cfg:
                continue
            scope = "link"
        groups.setdefault((srv.family, scope), []).append((srv, cfg))
    keys4 = ("subnet-mask", "router", "dns-servers", "domain-name", "domain-search", "ntp-servers")
    keys6 = ("dns-servers", "domain-search")
    for (family, scope), members in sorted(groups.items()):
        if len(members) < 2:
            continue
        diffs: Dict[str, Dict[str, object]] = {}
        for key in keys4 if family == 4 else keys6:
            values = {s.identity: cfg.get(key) for s, cfg in members}
            if len({repr(v) for v in values.values()}) > 1:
                diffs[key] = values
        if diffs:
            name = "DHCPv4" if family == 4 else "DHCPv6"
            out.append(
                Finding(
                    "warning",
                    "inconsistent-options",
                    f"{name} servers {', '.join(s.label for s, _ in members)} hand out different "
                    f"{', '.join(diffs)} for {scope}",
                    None,
                    {"scope": scope, "differences": diffs},
                )
            )
    return out


def exit_code(findings: List[Finding]) -> int:
    worst = max((SEVERITY_RANK[f.severity] for f in findings), default=0)
    return {0: 0, 1: 1, 2: 2}[worst]
