"""DHCPv6 (RFC 8415) message parsing and SOLICIT construction."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

CLIENT_PORT, SERVER_PORT = 546, 547

SOLICIT, ADVERTISE, REQUEST, CONFIRM, RENEW, REBIND, REPLY = 1, 2, 3, 4, 5, 6, 7
RELEASE, DECLINE, RECONFIGURE, INFORMATION_REQUEST = 8, 9, 10, 11
RELAY_FORW, RELAY_REPL = 12, 13

MESSAGE_TYPES = {
    1: "SOLICIT",
    2: "ADVERTISE",
    3: "REQUEST",
    4: "CONFIRM",
    5: "RENEW",
    6: "REBIND",
    7: "REPLY",
    8: "RELEASE",
    9: "DECLINE",
    10: "RECONFIGURE",
    11: "INFORMATION-REQUEST",
    12: "RELAY-FORW",
    13: "RELAY-REPL",
}

SERVER_MESSAGES = {ADVERTISE, REPLY, RECONFIGURE}

OPT_CLIENTID = 1
OPT_SERVERID = 2
OPT_IA_NA = 3
OPT_IA_TA = 4
OPT_IAADDR = 5
OPT_ORO = 6
OPT_PREFERENCE = 7
OPT_ELAPSED_TIME = 8
OPT_STATUS_CODE = 13
OPT_RAPID_COMMIT = 14
OPT_DNS_SERVERS = 23
OPT_DOMAIN_LIST = 24
OPT_IA_PD = 25
OPT_IAPREFIX = 26
OPT_SNTP_SERVERS = 31
OPT_NTP_SERVER = 56
OPT_CAPTIVE_PORTAL = 103

STATUS_CODES = {
    0: "Success",
    1: "UnspecFail",
    2: "NoAddrsAvail",
    3: "NoBinding",
    4: "NotOnLink",
    5: "UseMulticast",
    6: "NoPrefixAvail",
}

DUID_TYPES = {1: "LLT", 2: "EN", 3: "LL", 4: "UUID"}


class Dhcp6Error(ValueError):
    pass


@dataclass
class Dhcp6Message:
    msg_type: int
    xid: int
    options: Dict[int, List[bytes]] = field(default_factory=dict)

    @property
    def type_name(self) -> str:
        return MESSAGE_TYPES.get(self.msg_type, f"TYPE{self.msg_type}")

    @property
    def is_server_message(self) -> bool:
        return self.msg_type in SERVER_MESSAGES

    def first(self, code: int) -> Optional[bytes]:
        values = self.options.get(code)
        return values[0] if values else None

    @property
    def server_duid(self) -> Optional[str]:
        raw = self.first(OPT_SERVERID)
        return raw.hex() if raw else None

    @property
    def client_duid(self) -> Optional[str]:
        raw = self.first(OPT_CLIENTID)
        return raw.hex() if raw else None

    def decoded_options(self) -> Dict[str, object]:
        out: Dict[str, object] = {}
        try:
            raw = self.first(OPT_PREFERENCE)
            if raw is not None and len(raw) == 1:
                out["preference"] = raw[0]
            for code, name in ((OPT_DNS_SERVERS, "dns-servers"), (OPT_SNTP_SERVERS, "sntp-servers")):
                raw = self.first(code)
                if raw is not None:
                    out[name] = _ip6_list(raw)
            raw = self.first(OPT_DOMAIN_LIST)
            if raw is not None:
                out["domain-search"] = decode_domain_list(raw)
            raw = self.first(OPT_STATUS_CODE)
            if raw is not None:
                out["status"] = decode_status(raw)
            addrs = self.addresses()
            if addrs:
                out["addresses"] = addrs
            prefixes = self.prefixes()
            if prefixes:
                out["delegated-prefixes"] = prefixes
        except Dhcp6Error as exc:
            out["malformed"] = str(exc)
        return out

    def addresses(self) -> List[Dict[str, object]]:
        result = []
        for ia in self.options.get(OPT_IA_NA, []):
            if len(ia) < 12:
                raise Dhcp6Error("truncated IA_NA")
            for code, value in _iter_options(ia[12:]):
                if code == OPT_IAADDR:
                    if len(value) < 24:
                        raise Dhcp6Error("truncated IAADDR")
                    pref, valid = struct.unpack("!II", value[16:24])
                    result.append(
                        {
                            "address": str(ipaddress.IPv6Address(value[:16])),
                            "preferred": pref,
                            "valid": valid,
                        }
                    )
                elif code == OPT_STATUS_CODE:
                    result.append({"status": decode_status(value)})
        return result

    def prefixes(self) -> List[Dict[str, object]]:
        result = []
        for ia in self.options.get(OPT_IA_PD, []):
            if len(ia) < 12:
                raise Dhcp6Error("truncated IA_PD")
            for code, value in _iter_options(ia[12:]):
                if code == OPT_IAPREFIX:
                    if len(value) < 25:
                        raise Dhcp6Error("truncated IAPREFIX")
                    pref, valid, plen = struct.unpack("!IIB", value[:9])
                    net = ipaddress.IPv6Network((value[9:25], min(plen, 128)), strict=False)
                    result.append({"prefix": str(net), "preferred": pref, "valid": valid})
        return result


def _ip6_list(raw: bytes) -> List[str]:
    if len(raw) % 16 or not raw:
        raise Dhcp6Error("address list length is not a multiple of 16")
    return [str(ipaddress.IPv6Address(raw[i : i + 16])) for i in range(0, len(raw), 16)]


def _text(raw: bytes) -> str:
    text = raw.decode("utf-8", "backslashreplace")
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


def decode_status(raw: bytes) -> str:
    if len(raw) < 2:
        raise Dhcp6Error("truncated status code")
    (code,) = struct.unpack("!H", raw[:2])
    name = STATUS_CODES.get(code, str(code))
    msg = _text(raw[2:])
    return f"{name}: {msg}" if msg else name


def decode_domain_list(raw: bytes) -> List[str]:
    """RFC 8415 domain list: uncompressed RFC 1035 names back to back."""
    names: List[str] = []
    pos = 0
    labels: List[str] = []
    while pos < len(raw):
        length = raw[pos]
        if length == 0:
            names.append(".".join(labels) + ".")
            labels = []
            pos += 1
            continue
        if length > 63 or pos + 1 + length > len(raw):
            raise Dhcp6Error("bad domain label")
        labels.append(_text(raw[pos + 1 : pos + 1 + length]))
        pos += 1 + length
    if labels:  # last name not terminated: accept it, as most clients do
        names.append(".".join(labels))
    return names


def describe_duid(hexstr: str) -> str:
    """Short description of a DUID: type and embedded link-layer address."""
    try:
        raw = bytes.fromhex(hexstr)
    except ValueError:
        return hexstr
    if len(raw) < 2:
        return hexstr
    (dtype,) = struct.unpack("!H", raw[:2])
    name = DUID_TYPES.get(dtype, f"type{dtype}")
    mac = None
    if dtype == 1 and len(raw) == 14:
        mac = raw[8:14]
    elif dtype == 3 and len(raw) == 10:
        mac = raw[4:10]
    if mac is not None:
        return f"DUID-{name} {':'.join(f'{b:02x}' for b in mac)}"
    if dtype == 2 and len(raw) >= 6:
        (enterprise,) = struct.unpack("!I", raw[2:6])
        return f"DUID-EN enterprise {enterprise}"
    return f"DUID-{name}"


def _iter_options(data: bytes) -> List[Tuple[int, bytes]]:
    out: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise Dhcp6Error("truncated option header")
        code, length = struct.unpack("!HH", data[pos : pos + 4])
        if pos + 4 + length > len(data):
            raise Dhcp6Error(f"option {code} overruns the message")
        out.append((code, data[pos + 4 : pos + 4 + length]))
        pos += 4 + length
    return out


def parse(payload: bytes) -> Dhcp6Message:
    if len(payload) < 4:
        raise Dhcp6Error("message shorter than 4 bytes")
    msg_type = payload[0]
    if msg_type in (RELAY_FORW, RELAY_REPL):
        # Relay messages only travel between relays and servers; they are
        # not what a client on the link receives. Report the type only.
        return Dhcp6Message(msg_type, 0, {})
    xid = int.from_bytes(payload[1:4], "big")
    options: Dict[int, List[bytes]] = {}
    for code, value in _iter_options(payload[4:]):
        options.setdefault(code, []).append(value)
    return Dhcp6Message(msg_type, xid, options)


def duid_ll(mac: bytes) -> bytes:
    """DUID-LL (type 3, hardware type 1 Ethernet)."""
    return struct.pack("!HH", 3, 1) + mac


def _opt(code: int, value: bytes) -> bytes:
    return struct.pack("!HH", code, len(value)) + value


def build_solicit(xid: int, mac: bytes, iaid: int) -> bytes:
    """A SOLICIT asking for one address (IA_NA), DNS and domain list.

    No Rapid Commit, so servers answer with ADVERTISE and never bind a
    lease; the probe never sends a REQUEST.
    """
    if len(mac) != 6:
        raise ValueError("MAC address must be 6 bytes")
    body = _opt(OPT_CLIENTID, duid_ll(mac))
    body += _opt(OPT_ELAPSED_TIME, b"\x00\x00")
    body += _opt(OPT_ORO, struct.pack("!HHH", OPT_DNS_SERVERS, OPT_DOMAIN_LIST, OPT_NTP_SERVER))
    body += _opt(OPT_IA_NA, struct.pack("!III", iaid, 0, 0))
    return bytes([SOLICIT]) + (xid & 0xFFFFFF).to_bytes(3, "big") + body


def build_reply(
    msg_type: int,
    xid: int,
    server_duid: bytes,
    client_duid: Optional[bytes] = None,
    extra: Optional[List[Tuple[int, bytes]]] = None,
) -> bytes:
    """Build a server message. Used by the tests and the lab."""
    body = b""
    if client_duid is not None:
        body += _opt(OPT_CLIENTID, client_duid)
    body += _opt(OPT_SERVERID, server_duid)
    for code, value in extra or []:
        body += _opt(code, value)
    return bytes([msg_type]) + (xid & 0xFFFFFF).to_bytes(3, "big") + body


def opt(code: int, value: bytes) -> Tuple[int, bytes]:
    return (code, value)


def ia_na(iaid: int, address: str, preferred: int = 3600, valid: int = 7200) -> bytes:
    inner = _opt(OPT_IAADDR, ipaddress.IPv6Address(address).packed + struct.pack("!II", preferred, valid))
    return struct.pack("!III", iaid, 0, 0) + inner


def encode_domain_list(names: List[str]) -> bytes:
    out = b""
    for name in names:
        for label in name.strip(".").split("."):
            if label:
                out += bytes([len(label)]) + label.encode()
        out += b"\x00"
    return out
