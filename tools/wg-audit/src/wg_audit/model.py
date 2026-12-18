"""Data model shared by the parsers and the checks.

Secrets are kept out of every ``repr`` so that neither a traceback nor a
debug print can leak them.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
Address = Union[ipaddress.IPv4Interface, ipaddress.IPv6Interface]

CRITICAL, WARNING, UNKNOWN, INFO = "critical", "warning", "unknown", "info"
SEVERITIES = [INFO, WARNING, UNKNOWN, CRITICAL]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

WG_QUICK, NETWORKD, LIVE = "wg-quick", "networkd", "live"
ZERO_KEY = bytes(32)


class InputError(Exception):
    """An input cannot be read at all."""


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    source: str
    interface: str = ""
    peer: str = ""  # display label
    peer_key: str = ""  # full public key

    def to_dict(self) -> Dict[str, str]:
        d = {"code": self.code, "severity": self.severity, "message": self.message, "source": self.source}
        if self.interface:
            d["interface"] = self.interface
        if self.peer:
            d["peer"] = self.peer
        if self.peer_key:
            d["peer_public_key"] = self.peer_key
        return d


@dataclass
class Allowed:
    net: Network
    text: str  # as written
    host_bits: bool = False


@dataclass
class Peer:
    public: Optional[str] = None  # canonical base64, None when missing or invalid
    name: str = ""
    line: int = 0
    psk: Optional[bytes] = field(default=None, repr=False)
    endpoint: Optional[Tuple[str, int]] = None
    allowed: List[Allowed] = field(default_factory=list)
    keepalive: int = 0
    routed: bool = True  # AllowedIPs become kernel routes
    handshake: Optional[int] = None  # live only: epoch, 0 = never
    rx: int = 0
    tx: int = 0

    @property
    def label(self) -> str:
        key = f"{self.public[:8]}..." if self.public else f"peer at line {self.line}"
        return f"{self.name} ({key})" if self.name else key

    @property
    def endpoint_text(self) -> str:
        if not self.endpoint:
            return ""
        host, port = self.endpoint
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    def nets(self) -> List[Network]:
        return [a.net for a in self.allowed]


@dataclass
class Interface:
    name: str
    source: str
    kind: str
    host: str  # interfaces with the same value run on the same machine
    private: Optional[bytes] = field(default=None, repr=False)
    has_private: bool = False
    public: Optional[str] = None
    listen_port: int = 0
    fwmark: int = 0
    addresses: List[Address] = field(default_factory=list)
    mtu: Optional[int] = None
    auto_routes: bool = True
    save_config: bool = False
    peers: List[Peer] = field(default_factory=list)
    secret_files: List[str] = field(default_factory=list)
    problems: List[Finding] = field(default_factory=list)

    def problem(self, code: str, severity: str, message: str, peer: Optional[Peer] = None) -> None:
        self.problems.append(self.finding(code, severity, message, peer))

    def finding(self, code: str, severity: str, message: str, peer: Optional[Peer] = None) -> Finding:
        return Finding(
            code,
            severity,
            message,
            self.source,
            self.name,
            peer.label if peer else "",
            (peer.public or "") if peer else "",
        )


def clean(text: str, limit: int = 80) -> str:
    """Make untrusted text safe to print on a terminal."""
    out = "".join(c if c.isprintable() else "?" for c in text)
    return out if len(out) <= limit else out[: limit - 3] + "..."


def decode_key(text: str) -> Optional[bytes]:
    """Decode a key the way wg does: exactly 44 base64 characters, 32 bytes."""
    if len(text) != 44 or not text.endswith("="):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    # A non-canonical last character decodes too, but wg refuses it.
    if len(raw) != 32 or base64.b64encode(raw).decode() != text:
        return None
    return raw


def encode_key(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def parse_allowed(item: str) -> Allowed:
    """Parse one AllowedIPs element; ValueError when wg would refuse it."""
    addr, slash, bits = item.partition("/")
    if "%" in addr:
        raise ValueError("zone identifiers are not allowed")
    ip = ipaddress.ip_address(addr)
    if slash:
        if not (bits.isascii() and bits.isdigit()) or int(bits) > ip.max_prefixlen:
            raise ValueError(f"invalid prefix length {bits!r}")
        plen = int(bits)
    else:
        plen = ip.max_prefixlen
    net = ipaddress.ip_network((str(ip), plen), strict=False)
    return Allowed(net, item, net.network_address != ip)


def parse_endpoint(text: str) -> Tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if text.startswith("["):
        if not host.endswith("]"):
            raise ValueError("missing port")
        host = host[1:-1]
        ipaddress.IPv6Address(host.partition("%")[0])
    elif ":" in host:
        raise ValueError("an IPv6 endpoint needs brackets: [address]:port")
    if not sep or not host:
        raise ValueError("expected host:port")
    if not (port.isascii() and port.isdigit()) or not 0 < int(port) < 65536:
        raise ValueError(f"invalid port {port!r}")
    return host, int(port)


def endpoint_ip(peer: Peer):
    """The endpoint as an IP address, or None for a host name."""
    if not peer.endpoint:
        return None
    try:
        return ipaddress.ip_address(peer.endpoint[0].partition("%")[0])
    except ValueError:
        return None
