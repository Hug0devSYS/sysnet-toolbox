"""Parsers: wg-quick / `wg showconf` files, systemd-networkd units, `wg show dump`."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

from . import x25519
from .model import (
    CRITICAL,
    INFO,
    LIVE,
    NETWORKD,
    UNKNOWN,
    WARNING,
    WG_QUICK,
    ZERO_KEY,
    InputError,
    Interface,
    Peer,
    clean,
    decode_key,
    encode_key,
    parse_allowed,
    parse_endpoint,
)

MAX_FILE = 16 * 1024 * 1024
_KEYISH = re.compile(r"[A-Za-z0-9+/]{42,43}=?")
_COMMENTED_KEY = re.compile(r"(?i)^\s*[#;]+\s*(PrivateKey|PresharedKey)\s*=\s*(\S+)")
_NAME_COMMENT = re.compile(r"(?i)^(?:friendly[_ -]?name|name|peer|client|user)\s*[:=]\s*(.+)$")
_IFNAME = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")

_QUICK_IFACE = {"address", "dns", "mtu", "table", "preup", "postup", "predown", "postdown", "saveconfig"}
_WG_IFACE = {"privatekey", "listenport", "fwmark"}
_WG_PEER = {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}


def read_text(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE + 1)
    except OSError as exc:
        raise InputError(f"{clean(path)}: {exc.strerror or exc}") from exc
    if len(raw) > MAX_FILE:
        raise InputError(f"{clean(path)}: larger than {MAX_FILE >> 20} MiB, not a WireGuard file")
    return decode_text(raw, path)


def decode_text(raw: bytes, source: str) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError(f"{clean(source)}: not a UTF-8 text file") from None


@dataclass
class Entry:
    line: int
    section: str
    index: int  # occurrence number of the section in the file
    key: str
    value: str


# -- values ------------------------------------------------------------------


def _set_private(iface: Interface, text: str) -> None:
    iface.has_private = True
    raw = decode_key(text)
    if raw is None:
        iface.problem("key-invalid", CRITICAL, "PrivateKey is not a valid WireGuard key: the interface cannot come up")
        return
    if raw == ZERO_KEY:
        iface.problem("key-invalid", CRITICAL, "PrivateKey is all zeros, which means no private key")
        return
    iface.private = raw
    iface.public = encode_key(x25519.public_key(raw))


def _set_public(iface: Interface, peer: Peer, text: str) -> None:
    raw = decode_key(text)
    if raw is None:
        iface.problem("key-invalid", CRITICAL, f"PublicKey {clean(text, 48)!r} is not a valid WireGuard key", peer)
        return
    peer.public = encode_key(raw)
    if raw == ZERO_KEY:
        iface.problem("key-invalid", CRITICAL, "PublicKey is all zeros: no handshake can ever succeed", peer)


def _set_psk(iface: Interface, peer: Peer, text: str) -> None:
    raw = decode_key(text)
    if raw is None:
        iface.problem("key-invalid", CRITICAL, "PresharedKey is not a valid WireGuard key", peer)
    elif raw != ZERO_KEY:  # all zeros = no pre-shared key
        peer.psk = raw


def _add_allowed(iface: Interface, peer: Peer, text: str) -> None:
    for item in (x.strip() for x in text.split(",")):
        if not item:
            continue
        try:
            peer.allowed.append(parse_allowed(item))
        except ValueError as exc:
            iface.problem("config-syntax", CRITICAL, f"AllowedIPs {clean(item)!r}: {clean(str(exc))}", peer)


def _set_endpoint(iface: Interface, peer: Peer, text: str) -> None:
    try:
        peer.endpoint = parse_endpoint(text)
    except ValueError as exc:
        iface.problem("config-syntax", CRITICAL, f"Endpoint {clean(text)!r}: {clean(str(exc))}", peer)


def _number(iface: Interface, key: str, text: str, high: int, off: str = "off", peer: Optional[Peer] = None) -> int:
    if text.lower() == off:
        return 0
    try:
        value = int(text, 0)
        if 0 <= value <= high:
            return value
    except ValueError:
        pass
    iface.problem("config-syntax", CRITICAL, f"{key} {clean(text)!r}: expected {off!r} or 0-{high}", peer)
    return 0


def _add_addresses(iface: Interface, text: str) -> None:
    for item in (x.strip() for x in text.split(",")):
        if not item:
            continue
        try:
            iface.addresses.append(ipaddress.ip_interface(item))
        except ValueError:
            iface.problem("config-syntax", CRITICAL, f"Address {clean(item)!r} is not a valid address")


def _comment_name(text: str) -> str:
    """Friendly name carried by a comment, never anything that may be a secret."""
    text = text.lstrip("#; \t").strip()
    m = _NAME_COMMENT.match(text)
    if m:
        text = m.group(1).strip()
    elif "=" in text or len(text) > 48 or len(text.split()) > 5:
        return ""  # a commented setting or a sentence, not a name
    return "" if _KEYISH.search(text) else clean(text, 48)


def _commented_secrets(iface: Interface, text: str) -> None:
    lines = []
    for no, line in enumerate(text.splitlines(), 1):
        m = _COMMENTED_KEY.match(line)
        if m and decode_key(m.group(2)) not in (None, ZERO_KEY):
            lines.append(str(no))
    if lines:
        iface.problem(
            "secret-in-comment",
            WARNING,
            f"key kept in a comment (line {', '.join(lines[:5])}{'...' if len(lines) > 5 else ''}): "
            "a peer's private key belongs on that peer only, and a retired key should be deleted",
        )


# -- wg-quick / wg showconf --------------------------------------------------


def parse_wg_conf(text: str, source: str, name: str, host: str) -> Interface:
    iface = Interface(name, source, WG_QUICK, host)
    section, peer = "", None
    seen_interface = False
    above = ""  # comment directly above the next section
    for no, raw in enumerate(text.splitlines(), 1):
        body, hash_, comment = raw.partition("#")
        body = body.strip()
        if not body:
            if hash_:
                label = _comment_name(comment)
                # A comment at the top of a [Peer] section names it.
                if section == "peer" and peer and not peer.name and peer.line == no - 1 and label:
                    peer.name = label
                above = label
            else:
                above = ""
            continue
        if body.startswith("["):
            section = body.lower()
            if section == "[interface]":
                section, peer = "interface", None
                if seen_interface:
                    iface.problem("config-syntax", WARNING, f"line {no}: second [Interface] section, merged by wg")
                seen_interface = True
            elif section == "[peer]":
                section = "peer"
                peer = Peer(line=no, name=_comment_name(comment) or above)
                iface.peers.append(peer)
            else:
                iface.problem("config-syntax", CRITICAL, f"line {no}: unknown section {clean(body, 40)}")
                section = "?"
            above = ""
            continue
        above = ""
        if section == "?":
            continue
        key, eq, value = (x.strip() for x in body.partition("="))
        low = key.lower()
        known = (_WG_IFACE | _QUICK_IFACE) if section == "interface" else _WG_PEER if section == "peer" else set()
        if not eq or low not in known:
            # Never echo the value: it may be a key with a misspelt name.
            iface.problem(
                "config-syntax",
                CRITICAL,
                f"line {no}: {clean(key, 32) if eq else 'text'!s} is not recognised here: wg refuses the file",
                peer,
            )
            continue
        # Only whitespace inside wg's own values is insignificant.
        if low in _WG_IFACE or low in _WG_PEER:
            value = "".join(value.split())
        if section == "interface":
            _quick_interface(iface, low, value)
        elif peer is not None:
            _peer_value(iface, peer, low, value)
    if not seen_interface and not iface.peers:
        raise InputError(f"{clean(source)}: no [Interface] or [Peer] section: not a WireGuard configuration")
    for p in iface.peers:
        p.routed = iface.auto_routes
        if p.public is None and not any(f.code == "key-invalid" and f.peer == p.label for f in iface.problems):
            iface.problem("key-invalid", CRITICAL, "[Peer] without a PublicKey: wg refuses the file", p)
    if seen_interface and not iface.has_private:
        iface.problem(
            "private-key-missing",
            INFO,
            "no PrivateKey in the file (set by a PostUp command, or removed from this copy): "
            "the checks based on this interface's own key are skipped",
        )
    _commented_secrets(iface, text)
    return iface


def _quick_interface(iface: Interface, key: str, value: str) -> None:
    if key == "privatekey":
        _set_private(iface, value)
    elif key == "listenport":
        iface.listen_port = _number(iface, "ListenPort", value, 65535)
    elif key == "fwmark":
        iface.fwmark = _number(iface, "FwMark", value, 2**32 - 1)
    elif key == "address":
        _add_addresses(iface, value)
    elif key == "mtu":
        iface.mtu = _number(iface, "MTU", value, 65535) or None
    elif key == "table":
        iface.auto_routes = value.lower() in ("", "auto", "main", "254")
    elif key == "saveconfig":
        iface.save_config = value.lower() == "true"


def _peer_value(iface: Interface, peer: Peer, key: str, value: str) -> None:
    if key == "publickey":
        _set_public(iface, peer, value)
    elif key == "presharedkey":
        _set_psk(iface, peer, value)
    elif key == "allowedips":
        _add_allowed(iface, peer, value)
    elif key == "endpoint":
        _set_endpoint(iface, peer, value)
    elif key == "persistentkeepalive":
        peer.keepalive = _number(iface, "PersistentKeepalive", value, 65535, peer=peer)


# -- systemd-networkd --------------------------------------------------------


def _unit_entries(text: str) -> Iterator[Entry]:
    section, index = "", -1
    pending, start = "", 0
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith(("#", ";")):
            continue  # also allowed between continuation lines
        if pending:
            line, no = f"{pending} {line}", start
            pending = ""
        if line.endswith("\\"):
            pending, start = line[:-1].rstrip(), no
            continue
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section, index = line[1:-1], index + 1
            yield Entry(no, section, index, "", "")
            continue
        key, _, value = line.partition("=")
        yield Entry(no, section, index, key.strip(), value.strip())


def _with_dropins(path: str, text: str) -> List[Tuple[str, str]]:
    parts = [(path, text)]
    folder = path + ".d"
    if os.path.isdir(folder):
        for fn in sorted(os.listdir(folder)):
            if fn.endswith(".conf"):
                full = os.path.join(folder, fn)
                parts.append((full, read_text(full)))
    return parts


def _key_file(iface: Interface, path: str, what: str, peer: Optional[Peer] = None) -> Optional[str]:
    iface.secret_files.append(path)
    try:
        return read_text(path).strip()
    except InputError as exc:
        iface.problem("key-file-unreadable", UNKNOWN, f"{what}: {exc}: the checks on this key are skipped", peer)
        return None


def parse_netdev(text: str, source: str, host: str, follow_files: bool = True) -> Optional[Interface]:
    """Parse a .netdev unit; None when it does not describe a WireGuard device."""
    parts = _with_dropins(source, text) if follow_files else [(source, text)]
    entries = [(n, e) for n, (_, body) in enumerate(parts) for e in _unit_entries(body)]
    kind = name = ""
    for _, e in entries:
        if e.section == "NetDev" and e.key == "Kind":
            kind = e.value.lower()
        elif e.section == "NetDev" and e.key == "Name":
            name = e.value
    if kind != "wireguard":
        return None
    iface = Interface(clean(name) or "?", source, NETWORKD, host)
    iface.auto_routes = False  # RouteTable= defaults to false
    peers: Dict[Tuple[int, int], Peer] = {}
    own_table: Dict[int, bool] = {}
    for n, e in entries:
        if e.section == "WireGuard":
            _netdev_value(iface, e, follow_files)
        elif e.section == "WireGuardPeer":
            peer = peers.get((n, e.index))
            if peer is None:
                peer = peers[(n, e.index)] = Peer(line=e.line)
                iface.peers.append(peer)
            if e.key == "RouteTable":
                own_table[id(peer)] = _routes(e.value)
            elif e.key:
                _netdev_peer_value(iface, peer, e, follow_files)
    for p in iface.peers:
        p.routed = own_table.get(id(p), iface.auto_routes)
        if p.public is None and not any(f.code == "key-invalid" and f.peer == p.label for f in iface.problems):
            iface.problem("key-invalid", CRITICAL, "[WireGuardPeer] without a public key: networkd ignores it", p)
    for _, body in parts:
        _commented_secrets(iface, body)
    if follow_files:
        _network_addresses(iface, os.path.dirname(source) or ".")
    return iface


def _routes(value: str) -> bool:
    """Whether networkd installs the AllowedIPs in a table every lookup uses."""
    return value.lower() in ("main", "254", "default", "253")


def _netdev_value(iface: Interface, e: Entry, follow: bool) -> None:
    if e.key == "PrivateKey":
        if e.value.startswith("@"):
            iface.has_private = True  # systemd credential: not readable from here
        elif e.value:
            _set_private(iface, e.value)
    elif e.key == "PrivateKeyFile" and e.value:
        iface.has_private = True
        key = _key_file(iface, e.value, "PrivateKeyFile") if follow else None
        if key is not None:
            _set_private(iface, key)
    elif e.key == "ListenPort" and e.value:
        iface.listen_port = _number(iface, "ListenPort", e.value, 65535, "auto")
    elif e.key in ("FirewallMark", "FwMark") and e.value:
        iface.fwmark = _number(iface, "FirewallMark", e.value, 2**32 - 1)
    elif e.key == "RouteTable":
        iface.auto_routes = _routes(e.value)


def _netdev_peer_value(iface: Interface, peer: Peer, e: Entry, follow: bool) -> None:
    if e.key == "AllowedIPs" and not e.value:
        peer.allowed.clear()  # an empty assignment resets the list
    elif not e.value:
        return
    elif e.key == "PublicKeyFile":
        # Not a secret: read it, but do not check its permissions.
        if follow:
            try:
                _set_public(iface, peer, read_text(e.value).strip())
            except InputError as exc:
                iface.problem("key-file-unreadable", UNKNOWN, f"PublicKeyFile: {exc}", peer)
    elif e.key == "PresharedKeyFile":
        key = _key_file(iface, e.value, "PresharedKeyFile", peer) if follow else None
        if key is not None:
            _set_psk(iface, peer, key)
    elif not e.value.startswith("@"):
        _peer_value(iface, peer, e.key.lower(), e.value)


def _network_addresses(iface: Interface, folder: str) -> None:
    """Addresses and MTU come from the .network unit matching the device."""
    try:
        names = sorted(fn for fn in os.listdir(folder) if fn.endswith(".network"))
    except OSError:
        return
    for fn in names:
        path = os.path.join(folder, fn)
        try:
            entries = [e for _, body in _with_dropins(path, read_text(path)) for e in _unit_entries(body)]
        except InputError:
            continue
        if not any(e.section == "Match" and e.key == "Name" and iface.name in e.value.split() for e in entries):
            continue
        for e in entries:
            if e.section in ("Network", "Address") and e.key == "Address" and e.value:
                _add_addresses(iface, e.value)
            elif e.section == "Link" and e.key == "MTUBytes" and e.value.isdigit():
                iface.mtu = int(e.value)
        return


# -- wg show dump ------------------------------------------------------------


def parse_dump(text: str, source: str, default_name: str = "wg") -> List[Interface]:
    """Parse `wg show all dump` (or `wg show IFACE dump`)."""
    out: Dict[str, Interface] = {}
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        f = line.split("\t")
        if len(f) in (4, 8):
            f.insert(0, default_name)
        if len(f) not in (5, 9):
            raise InputError(
                f"{clean(source)}: line {no}: {len(f)} fields: not the tab-separated output of `wg show all dump`"
            )
        name = clean(f[0], 32)
        try:
            if len(f) == 5:
                iface = Interface(name, source, LIVE, "live", has_private=True)
                raw = decode_key(f[1])
                if raw not in (None, ZERO_KEY):
                    iface.private = raw
                pub = decode_key(f[2])
                if pub not in (None, ZERO_KEY):
                    iface.public = encode_key(pub)  # type: ignore[arg-type]
                else:
                    iface.problem("key-invalid", CRITICAL, "the interface has no private key: no handshake can succeed")
                iface.listen_port = int(f[3])
                iface.fwmark = 0 if f[4] == "off" else int(f[4], 0)
                out[name] = iface
                continue
            if name not in out:
                raise ValueError("peer before its interface")
            iface = out[name]
            peer = Peer(line=no)
            _set_public(iface, peer, f[1])
            psk = decode_key(f[2])
            if psk not in (None, ZERO_KEY):
                peer.psk = psk
            elif f[2] != "(none)" and psk is None:
                peer.psk = b"redacted"  # present, value removed from the dump
            if f[3] != "(none)":
                peer.endpoint = parse_endpoint(f[3])
            if f[4] != "(none)":
                peer.allowed = [parse_allowed(x) for x in f[4].split(",") if x]
            peer.handshake, peer.rx, peer.tx = int(f[5]), int(f[6]), int(f[7])
            peer.keepalive = 0 if f[8] == "off" else int(f[8])
            iface.peers.append(peer)
        except ValueError as exc:
            raise InputError(f"{clean(source)}: line {no}: {clean(str(exc))}") from None
    return list(out.values())


# -- files -------------------------------------------------------------------


def interface_name(path: str) -> str:
    base = os.path.basename(path)
    return clean(base[:-5] if base.endswith(".conf") else base, 64)


def load_config(path: str, text: Optional[str] = None) -> Optional[Interface]:
    """Load a wg-quick/wg file or a .netdev unit; None if it is another kind of netdev."""
    from_disk = text is None
    body = read_text(path) if text is None else text
    host = os.path.dirname(os.path.abspath(path)) if from_disk else "stdin"
    units = {"[netdev]", "[wireguard]", "[wireguardpeer]"}
    if path.endswith(".netdev") or any(ln.strip().lower() in units for ln in body.splitlines()):
        iface = parse_netdev(body, path, host, from_disk)
    else:
        name = interface_name(path) if from_disk else "stdin"
        iface = parse_wg_conf(body, path, name, host)
        if path.endswith(".conf") and not _IFNAME.match(name):
            iface.problem(
                "interface-name",
                WARNING,
                "wg-quick refuses this file name: an interface name has at most 15 characters among "
                "letters, digits and _=+.-",
            )
    if iface is not None and from_disk:
        iface.secret_files.insert(0, path)
    return iface


def expand(path: str) -> List[str]:
    """Files of a directory argument, or the path itself."""
    if not os.path.isdir(path):
        return [path]
    try:
        names = sorted(os.listdir(path))
    except OSError as exc:
        raise InputError(f"{clean(path)}: {exc.strerror or exc}") from exc
    return [os.path.join(path, n) for n in names if n.endswith((".conf", ".netdev"))]
