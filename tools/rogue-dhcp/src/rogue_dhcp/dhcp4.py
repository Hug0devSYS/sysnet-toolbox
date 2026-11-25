"""DHCPv4 (RFC 2131/2132) message parsing and DISCOVER construction."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MAGIC_COOKIE = b"\x63\x82\x53\x63"

BOOTREQUEST, BOOTREPLY = 1, 2

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = 1, 2, 3, 4, 5, 6, 7, 8
FORCERENEW = 9

MESSAGE_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
    9: "FORCERENEW",
    10: "LEASEQUERY",
    11: "LEASEUNASSIGNED",
    12: "LEASEUNKNOWN",
    13: "LEASEACTIVE",
}

# Messages a server sends to clients. Seeing any of them from an unknown
# source means that source acts as a DHCP server on the segment.
SERVER_MESSAGES = {OFFER, ACK, NAK, FORCERENEW}

OPT_PAD, OPT_END = 0, 255
OPT_SUBNET_MASK = 1
OPT_ROUTER = 3
OPT_DNS = 6
OPT_HOSTNAME = 12
OPT_DOMAIN = 15
OPT_NTP = 42
OPT_LEASE_TIME = 51
OPT_OVERLOAD = 52
OPT_MESSAGE_TYPE = 53
OPT_SERVER_ID = 54
OPT_PARAM_REQUEST = 55
OPT_MESSAGE = 56
OPT_RENEWAL = 58
OPT_REBINDING = 59
OPT_VENDOR_CLASS = 60
OPT_TFTP_SERVER = 66
OPT_BOOTFILE = 67
OPT_RELAY_AGENT = 82
OPT_CAPTIVE_PORTAL = 114
OPT_DOMAIN_SEARCH = 119
OPT_CLASSLESS_ROUTES = 121
OPT_WPAD = 252

OPTION_NAMES = {
    1: "subnet-mask",
    3: "router",
    6: "dns-servers",
    12: "hostname",
    15: "domain-name",
    42: "ntp-servers",
    51: "lease-time",
    54: "server-id",
    56: "message",
    58: "renewal-time",
    59: "rebinding-time",
    66: "tftp-server",
    67: "bootfile",
    114: "captive-portal",
    119: "domain-search",
    121: "classless-static-routes",
    252: "wpad",
}

# Options requested by the probe (what a typical client asks for, plus the
# ones that matter for security: classless routes and WPAD).
PROBE_PARAMS = bytes(
    [
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_DNS,
        OPT_DOMAIN,
        OPT_NTP,
        OPT_LEASE_TIME,
        OPT_SERVER_ID,
        OPT_RENEWAL,
        OPT_REBINDING,
        OPT_DOMAIN_SEARCH,
        OPT_CLASSLESS_ROUTES,
        OPT_CAPTIVE_PORTAL,
        OPT_WPAD,
    ]
)

PROBE_VENDOR_CLASS = b"sysnet-toolbox rogue-dhcp probe"


class Dhcp4Error(ValueError):
    pass


@dataclass
class Dhcp4Message:
    op: int
    xid: int
    flags: int
    ciaddr: str
    yiaddr: str
    siaddr: str
    giaddr: str
    chaddr: str
    sname: str
    file: str
    options: Dict[int, bytes] = field(default_factory=dict)

    @property
    def msg_type(self) -> Optional[int]:
        raw = self.options.get(OPT_MESSAGE_TYPE)
        return raw[0] if raw else None

    @property
    def type_name(self) -> str:
        mt = self.msg_type
        if mt is None:
            return "BOOTREPLY" if self.op == BOOTREPLY else "BOOTREQUEST"
        return MESSAGE_TYPES.get(mt, f"TYPE{mt}")

    @property
    def is_server_message(self) -> bool:
        if self.op != BOOTREPLY:
            return False
        mt = self.msg_type
        # Plain BOOTP replies (no message type) come from a BOOTP server.
        return mt is None or mt in SERVER_MESSAGES

    @property
    def server_id(self) -> Optional[str]:
        raw = self.options.get(OPT_SERVER_ID)
        if raw is None or len(raw) != 4:
            return None
        return str(ipaddress.IPv4Address(raw))

    def decoded_options(self) -> Dict[str, object]:
        """Human-readable values of the options that matter for an audit."""
        out: Dict[str, object] = {}
        for code, raw in sorted(self.options.items()):
            if code in (OPT_MESSAGE_TYPE, OPT_SERVER_ID, OPT_OVERLOAD, OPT_PARAM_REQUEST):
                continue
            name = OPTION_NAMES.get(code, f"option-{code}")
            try:
                out[name] = decode_option(code, raw)
            except Dhcp4Error:
                out[name] = {"malformed": raw.hex()}
        return out


def _ip_list(raw: bytes) -> List[str]:
    if len(raw) % 4 or not raw:
        raise Dhcp4Error("address list length is not a multiple of 4")
    return [str(ipaddress.IPv4Address(raw[i : i + 4])) for i in range(0, len(raw), 4)]


def _text(raw: bytes) -> str:
    text = raw.rstrip(b"\x00").decode("utf-8", "backslashreplace")
    # Never print control characters received from the network verbatim.
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


def decode_dns_names(raw: bytes) -> List[str]:
    """Decode an RFC 1035 name list with compression (DHCP option 119)."""
    names: List[str] = []
    pos = 0
    while pos < len(raw):
        labels: List[str] = []
        p = pos
        jumped = False
        hops = 0
        while True:
            if p >= len(raw):
                raise Dhcp4Error("truncated domain name")
            length = raw[p]
            if length == 0:
                p += 1
                break
            if length & 0xC0 == 0xC0:
                if p + 1 >= len(raw):
                    raise Dhcp4Error("truncated compression pointer")
                target = ((length & 0x3F) << 8) | raw[p + 1]
                if not jumped:
                    pos = p + 2
                jumped = True
                hops += 1
                if hops > 64 or target >= len(raw):
                    raise Dhcp4Error("bad compression pointer")
                p = target
                continue
            if length & 0xC0:
                raise Dhcp4Error("bad label type")
            labels.append(_text(raw[p + 1 : p + 1 + length]))
            p += 1 + length
        if not jumped:
            pos = p
        names.append(".".join(labels) + "." if labels else ".")
    return names


def decode_classless_routes(raw: bytes) -> List[Tuple[str, str]]:
    """RFC 3442 option 121: list of (destination prefix, router)."""
    routes: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(raw):
        width = raw[pos]
        if width > 32:
            raise Dhcp4Error("bad prefix length in classless route")
        sig = (width + 7) // 8
        end = pos + 1 + sig + 4
        if end > len(raw):
            raise Dhcp4Error("truncated classless route")
        dest = raw[pos + 1 : pos + 1 + sig] + b"\x00" * (4 - sig)
        net = ipaddress.IPv4Network((dest, width), strict=False)
        router = str(ipaddress.IPv4Address(raw[pos + 1 + sig : end]))
        routes.append((str(net), router))
        pos = end
    return routes


def decode_option(code: int, raw: bytes) -> object:
    if code in (OPT_ROUTER, OPT_DNS, OPT_NTP):
        return _ip_list(raw)
    if code == OPT_SUBNET_MASK:
        if len(raw) != 4:
            raise Dhcp4Error("bad subnet mask length")
        return str(ipaddress.IPv4Address(raw))
    if code in (OPT_LEASE_TIME, OPT_RENEWAL, OPT_REBINDING):
        if len(raw) != 4:
            raise Dhcp4Error("bad timer length")
        return struct.unpack("!I", raw)[0]
    if code in (
        OPT_HOSTNAME,
        OPT_DOMAIN,
        OPT_MESSAGE,
        OPT_TFTP_SERVER,
        OPT_BOOTFILE,
        OPT_CAPTIVE_PORTAL,
        OPT_WPAD,
    ):
        return _text(raw)
    if code == OPT_DOMAIN_SEARCH:
        return decode_dns_names(raw)
    if code == OPT_CLASSLESS_ROUTES:
        return [{"prefix": p, "router": r} for p, r in decode_classless_routes(raw)]
    return raw.hex()


def _parse_options(data: bytes, into: Dict[int, bytes]) -> None:
    """Parse an option area; repeated options are concatenated (RFC 3396)."""
    pos = 0
    while pos < len(data):
        code = data[pos]
        if code == OPT_PAD:
            pos += 1
            continue
        if code == OPT_END:
            return
        if pos + 1 >= len(data):
            raise Dhcp4Error("truncated option header")
        length = data[pos + 1]
        if pos + 2 + length > len(data):
            raise Dhcp4Error(f"option {code} overruns the message")
        into[code] = into.get(code, b"") + data[pos + 2 : pos + 2 + length]
        pos += 2 + length


def parse(payload: bytes) -> Dhcp4Message:
    if len(payload) < 240:
        raise Dhcp4Error("message shorter than the fixed BOOTP header")
    op, htype, hlen, _hops, xid, _secs, flags = struct.unpack("!BBBBIHH", payload[0:12])
    if op not in (BOOTREQUEST, BOOTREPLY):
        raise Dhcp4Error(f"bad op {op}")
    ciaddr, yiaddr, siaddr, giaddr = (
        str(ipaddress.IPv4Address(payload[i : i + 4])) for i in (12, 16, 20, 24)
    )
    hlen = min(hlen, 16)
    chaddr = ":".join(f"{b:02x}" for b in payload[28 : 28 + hlen]) if htype == 1 else payload[28:44].hex()
    sname_raw, file_raw = payload[44:108], payload[108:236]
    options: Dict[int, bytes] = {}
    if payload[236:240] == MAGIC_COOKIE:
        _parse_options(payload[240:], options)
    overload = options.get(OPT_OVERLOAD, b"\x00")[0] if options.get(OPT_OVERLOAD) else 0
    sname = file = ""
    if overload & 1:
        _parse_options(file_raw, options)
    else:
        file = _text(file_raw.split(b"\x00", 1)[0])
    if overload & 2:
        _parse_options(sname_raw, options)
    else:
        sname = _text(sname_raw.split(b"\x00", 1)[0])
    return Dhcp4Message(op, xid, flags, ciaddr, yiaddr, siaddr, giaddr, chaddr, sname, file, options)


def build_discover(xid: int, mac: bytes) -> bytes:
    """A DHCPDISCOVER with the broadcast flag set (so that every server's
    OFFER is broadcast and visible even before the client has an address).

    The vendor class identifies the probe in server logs. No client
    identifier or hostname is sent, and the probe never sends a REQUEST, so
    no lease is ever bound.
    """
    if len(mac) != 6:
        raise ValueError("MAC address must be 6 bytes")
    header = struct.pack("!BBBBIHH", BOOTREQUEST, 1, 6, 0, xid, 0, 0x8000)
    header += b"\x00" * 16  # ciaddr yiaddr siaddr giaddr
    header += mac + b"\x00" * 10
    header += b"\x00" * 192  # sname + file
    opts = MAGIC_COOKIE
    opts += bytes([OPT_MESSAGE_TYPE, 1, DISCOVER])
    opts += bytes([OPT_PARAM_REQUEST, len(PROBE_PARAMS)]) + PROBE_PARAMS
    opts += bytes([OPT_VENDOR_CLASS, len(PROBE_VENDOR_CLASS)]) + PROBE_VENDOR_CLASS
    opts += bytes([OPT_END])
    msg = header + opts
    # Pad to the 300-byte BOOTP minimum some relays still insist on.
    return msg + b"\x00" * max(0, 300 - len(msg))


def build_reply(
    xid: int,
    chaddr: bytes,
    msg_type: Optional[int],
    yiaddr: str = "0.0.0.0",
    giaddr: str = "0.0.0.0",
    options: Optional[List[Tuple[int, bytes]]] = None,
    sname: bytes = b"",
    file: bytes = b"",
) -> bytes:
    """Build a server reply. Used by the tests and the lab, never on the wire."""
    header = struct.pack("!BBBBIHH", BOOTREPLY, 1, 6, 0, xid, 0, 0x8000)
    header += b"\x00" * 4 + ipaddress.IPv4Address(yiaddr).packed + b"\x00" * 4
    header += ipaddress.IPv4Address(giaddr).packed
    header += chaddr.ljust(16, b"\x00")
    header += sname.ljust(64, b"\x00") + file.ljust(128, b"\x00")
    opts = MAGIC_COOKIE
    if msg_type is not None:
        opts += bytes([OPT_MESSAGE_TYPE, 1, msg_type])
    for code, value in options or []:
        opts += bytes([code, len(value)]) + value
    return header + opts + bytes([OPT_END])
