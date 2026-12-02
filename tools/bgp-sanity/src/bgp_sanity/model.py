"""Basic types: AS numbers, prefixes, intents and special-purpose registries."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple, Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

MAX_ASN = 4294967295

# IANA special-purpose AS numbers (RFC 7607, 6793, 5398, 6996, 7300, 4893).
_SPECIAL_ASN_RANGES: Tuple[Tuple[int, int, str], ...] = (
    (0, 0, "AS0 is reserved (RFC 7607)"),
    (23456, 23456, "AS_TRANS (RFC 6793)"),
    (64496, 64511, "documentation range (RFC 5398)"),
    (64512, 65534, "private use (RFC 6996)"),
    (65535, 65535, "reserved (RFC 7300)"),
    (65536, 65551, "documentation range (RFC 5398)"),
    (4200000000, 4294967294, "private use (RFC 6996)"),
    (4294967295, 4294967295, "reserved (RFC 7300)"),
)

# Prefixes that must never appear in the global routing table (IANA IPv4/IPv6
# special-purpose registries, plus space that is not allocated for unicast).
_SPECIAL_V4 = (
    ("0.0.0.0/8", "'this network' (RFC 791)"),
    ("10.0.0.0/8", "private use (RFC 1918)"),
    ("100.64.0.0/10", "shared address space / CGNAT (RFC 6598)"),
    ("127.0.0.0/8", "loopback (RFC 1122)"),
    ("169.254.0.0/16", "link local (RFC 3927)"),
    ("172.16.0.0/12", "private use (RFC 1918)"),
    ("192.0.0.0/24", "IETF protocol assignments (RFC 6890)"),
    ("192.0.2.0/24", "documentation TEST-NET-1 (RFC 5737)"),
    ("192.88.99.0/24", "deprecated 6to4 relay anycast (RFC 7526)"),
    ("192.168.0.0/16", "private use (RFC 1918)"),
    ("198.18.0.0/15", "benchmarking (RFC 2544)"),
    ("198.51.100.0/24", "documentation TEST-NET-2 (RFC 5737)"),
    ("203.0.113.0/24", "documentation TEST-NET-3 (RFC 5737)"),
    ("224.0.0.0/4", "multicast (RFC 5771)"),
    ("240.0.0.0/4", "reserved (RFC 1112)"),
)
_SPECIAL_V6 = (
    ("::/8", "reserved by IETF (loopback, unspecified, IPv4-mapped)"),
    ("64:ff9b::/96", "NAT64 well-known prefix (RFC 6052)"),
    ("64:ff9b:1::/48", "local-use NAT64 (RFC 8215)"),
    ("100::/64", "discard-only (RFC 6666)"),
    ("2001:2::/48", "benchmarking (RFC 5180)"),
    ("2001:db8::/32", "documentation (RFC 3849)"),
    ("2001:10::/28", "deprecated ORCHID (RFC 4843)"),
    ("2002::/16", "6to4 (RFC 3056), should not be announced as such"),
    ("3fff::/20", "documentation (RFC 9637)"),
    ("fc00::/7", "unique local (RFC 4193)"),
    ("fe80::/10", "link local (RFC 4291)"),
    ("fec0::/10", "deprecated site local (RFC 3879)"),
    ("ff00::/8", "multicast (RFC 4291)"),
)
_SPECIAL_NETS = tuple((ipaddress.ip_network(p), why) for p, why in _SPECIAL_V4 + _SPECIAL_V6)
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")

# Longest prefixes accepted by most networks on the Internet.
MAX_GLOBAL_LEN = {4: 24, 6: 48}

# Authoritative IRR databases operated by RIRs and NIRs. Route objects found
# only elsewhere (RADB, ALTDB, NTTCOM, LEVEL3...) are not validated against the
# address holder and are weaker evidence for IRR-based filters.
AUTHORITATIVE_IRR = frozenset(
    {"RIPE", "ARIN", "APNIC", "AFRINIC", "LACNIC", "JPIRR", "IDNIC", "TWNIC", "KRNIC", "BBOI"}
)

_ASN_RE = re.compile(r"^(?:AS)?(\d+)(?:\.(\d+))?$", re.IGNORECASE)


class InputError(ValueError):
    """Invalid user input (prefix, ASN, intent file)."""


def parse_asn(text: Union[str, int]) -> int:
    """Parse 'AS3333', '3333', 3333 or asdot '1.10' into an integer."""
    if isinstance(text, bool):
        raise InputError(f"invalid AS number: {text!r}")
    if isinstance(text, int):
        value = text
    else:
        m = _ASN_RE.match(str(text).strip())
        if not m:
            raise InputError(f"invalid AS number: {text!r}")
        if m.group(2) is not None:
            high, low = int(m.group(1)), int(m.group(2))
            if high > 65535 or low > 65535:
                raise InputError(f"invalid asdot AS number: {text!r}")
            value = high * 65536 + low
        else:
            value = int(m.group(1))
    if not 0 <= value <= MAX_ASN:
        raise InputError(f"AS number out of range: {text!r}")
    return value


def fmt_asn(asn: int) -> str:
    return f"AS{asn}"


def special_asn(asn: int) -> Optional[str]:
    """Return why an ASN must not originate routes on the Internet, or None."""
    for low, high, why in _SPECIAL_ASN_RANGES:
        if low <= asn <= high:
            return why
    return None


def parse_prefix(text: str) -> Network:
    """Parse a CIDR prefix strictly (host bits must be zero)."""
    raw = str(text).strip()
    if "/" not in raw:
        raise InputError(f"prefix without length: {raw!r}")
    try:
        return ipaddress.ip_network(raw, strict=True)
    except ValueError as exc:
        raise InputError(f"invalid prefix {raw!r}: {exc}") from None


def special_prefix(net: Network) -> Optional[str]:
    """Return why a prefix must not be announced on the Internet, or None."""
    for special, why in _SPECIAL_NETS:
        if special.version == net.version and (net.subnet_of(special) or special.subnet_of(net)):  # type: ignore[arg-type]
            if special.subnet_of(net) and not net.subnet_of(special):  # type: ignore[arg-type]
                return f"covers {special} ({why})"
            return why
    if net.version == 6 and not net.subnet_of(_GLOBAL_UNICAST_V6):  # type: ignore[arg-type]
        return "outside the IPv6 global unicast space 2000::/3"
    return None


def covers(outer: Network, inner: Network) -> bool:
    return outer.version == inner.version and inner.subnet_of(outer)  # type: ignore[arg-type]


@dataclass
class Intent:
    """A prefix the operator intends to announce, and its legitimate origins."""

    prefix: Network
    origins: List[int]
    optional: bool = False  # not always announced (backup, DDoS diversion)
    source: str = "command line"
    allow_more_specifics: List[Network] = field(default_factory=list)

    @property
    def key(self) -> str:
        return str(self.prefix)


def parse_intent_spec(spec: str, default_origins: Iterable[int] = (), source: str = "command line") -> Intent:
    """Parse 'PREFIX[=AS1[,AS2...]]' (command line form)."""
    if "=" in spec:
        pfx, _, asns = spec.partition("=")
        origins = [parse_asn(a) for a in asns.split(",") if a.strip()]
        if not origins:
            raise InputError(f"no origin AS after '=' in {spec!r}")
    else:
        pfx, origins = spec, list(default_origins)
    if not origins:
        raise InputError(f"no origin AS for {spec.strip()!r}: use PREFIX=ASN or give --asn")
    return Intent(parse_prefix(pfx), _dedupe(origins), source=source)


def parse_intent_file(text: str, name: str, default_origins: Iterable[int] = ()) -> List[Intent]:
    """Parse an intent file.

    One prefix per line: ``PREFIX [ASN[,ASN...]] [optional] [more-specifics=P1,P2]``.
    '#' starts a comment; the origin defaults to the --asn values.
    """
    intents: List[Intent] = []
    defaults = list(default_origins)
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        where = f"{name}:{lineno}"
        fields = line.split()
        try:
            prefix = parse_prefix(fields[0])
            origins: List[int] = []
            optional = False
            allowed: List[Network] = []
            for tok in fields[1:]:
                low = tok.lower()
                if low == "optional":
                    optional = True
                elif low.startswith("more-specifics="):
                    for item in tok.split("=", 1)[1].split(","):
                        if item:
                            ms = parse_prefix(item)
                            if not covers(prefix, ms) or ms == prefix:
                                raise InputError(f"{ms} is not a more-specific of {prefix}")
                            allowed.append(ms)
                else:
                    origins.extend(parse_asn(a) for a in tok.split(",") if a)
        except InputError as exc:
            raise InputError(f"{where}: {exc}") from None
        if not origins:
            origins = defaults
        if not origins:
            raise InputError(f"{where}: no origin AS for {prefix} (add it to the line or give --asn)")
        intents.append(Intent(prefix, _dedupe(origins), optional, where, allowed))
    return intents


def merge_intents(intents: Iterable[Intent]) -> List[Intent]:
    """Merge duplicate prefixes (origins and options are combined)."""
    merged: dict = {}
    for it in intents:
        cur = merged.get(it.key)
        if cur is None:
            merged[it.key] = Intent(it.prefix, list(it.origins), it.optional, it.source, list(it.allow_more_specifics))
        else:
            cur.origins = _dedupe(cur.origins + it.origins)
            cur.optional = cur.optional and it.optional
            cur.allow_more_specifics = list(dict.fromkeys(cur.allow_more_specifics + it.allow_more_specifics))
    return sorted(merged.values(), key=lambda i: (i.prefix.version, i.prefix.network_address, i.prefix.prefixlen))


def _dedupe(values: List[int]) -> List[int]:
    return list(dict.fromkeys(values))
