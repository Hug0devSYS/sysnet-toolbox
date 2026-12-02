"""RPKI route origin validation (RFC 6811) against a local VRP set."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .model import InputError, Network, covers, parse_asn, parse_prefix

VALID = "valid"
INVALID_ASN = "invalid_asn"
INVALID_LENGTH = "invalid_length"
NOT_FOUND = "not_found"
STATES = (VALID, INVALID_ASN, INVALID_LENGTH, NOT_FOUND)


@dataclass(frozen=True)
class VRP:
    """Validated ROA payload: (prefix, maxLength, origin AS)."""

    prefix: Network
    max_length: int
    asn: int

    def as_dict(self) -> dict:
        return {"prefix": str(self.prefix), "max_length": self.max_length, "asn": self.asn}


@dataclass
class Validation:
    state: str
    covering: List[VRP]  # every VRP whose prefix covers the route
    matched: List[VRP]  # VRPs that make the route valid

    @property
    def invalid(self) -> bool:
        return self.state in (INVALID_ASN, INVALID_LENGTH)

    def as_dict(self) -> dict:
        return {
            "state": self.state,
            "covering_vrps": [v.as_dict() for v in self.covering],
        }


def validate(route: Network, origin: Optional[int], covering: Iterable[VRP]) -> Validation:
    """Apply RFC 6811 section 2 to a route and the VRPs that cover it.

    ``origin`` is None for a route whose origin cannot be determined (AS_SET),
    which can never be Valid. AS0 VRPs (RFC 7607) never match.
    """
    cov = sorted(
        (v for v in covering if covers(v.prefix, route)),
        key=lambda v: (v.prefix.prefixlen, v.max_length, v.asn),
    )
    if not cov:
        return Validation(NOT_FOUND, [], [])
    matched = [
        v for v in cov if origin is not None and v.asn != 0 and v.asn == origin and route.prefixlen <= v.max_length
    ]
    if matched:
        return Validation(VALID, cov, matched)
    same_asn = origin is not None and any(v.asn == origin and v.asn != 0 for v in cov)
    return Validation(INVALID_LENGTH if same_asn else INVALID_ASN, cov, [])


class VRPSet:
    """VRPs indexed by (family, prefix length) for covering lookups."""

    def __init__(self, vrps: Iterable[VRP] = ()) -> None:
        self._by_len: Dict[Tuple[int, int], Dict[Network, Set[VRP]]] = {}
        self.count = 0
        for v in vrps:
            self.add(v)

    def add(self, vrp: VRP) -> None:
        bucket = self._by_len.setdefault((vrp.prefix.version, vrp.prefix.prefixlen), {})
        entries = bucket.setdefault(vrp.prefix, set())
        if vrp not in entries:
            entries.add(vrp)
            self.count += 1

    def covering(self, route: Network) -> List[VRP]:
        found: List[VRP] = []
        for plen in range(route.prefixlen, -1, -1):
            bucket = self._by_len.get((route.version, plen))
            if not bucket:
                continue
            found.extend(bucket.get(route.supernet(new_prefix=plen), ()))
        return found

    def within(self, prefix: Network) -> List[VRP]:
        """VRPs for the prefix itself or more-specifics of it."""
        out: List[VRP] = []
        for (version, plen), bucket in self._by_len.items():
            if version != prefix.version or plen < prefix.prefixlen:
                continue
            out.extend(v for p, vs in bucket.items() if covers(prefix, p) for v in vs)
        return out

    def validate(self, route: Network, origin: Optional[int]) -> Validation:
        return validate(route, origin, self.covering(route))

    def __len__(self) -> int:
        return self.count


def _make_vrp(prefix: str, max_length, asn, where: str) -> VRP:
    try:
        net = parse_prefix(str(prefix))
        ml = net.prefixlen if max_length in (None, "") else int(max_length)
        a = parse_asn(asn)
    except (InputError, ValueError, TypeError) as exc:
        raise InputError(f"{where}: {exc}") from None
    limit = 32 if net.version == 4 else 128
    if not net.prefixlen <= ml <= limit:
        raise InputError(f"{where}: maxLength {ml} outside {net.prefixlen}..{limit} for {net}")
    return VRP(net, ml, a)


def load_vrps(data: bytes, name: str) -> VRPSet:
    """Load VRPs exported by a relying-party validator.

    Accepted formats:
    - JSON with a "roas" list (rpki-client ``-j``, Routinator ``json``/``jsonext``,
      OctoRPKI, FORT): items with asn, prefix, maxLength (or max_length);
    - CSV with a header containing ASN, IP Prefix and Max Length columns
      (Routinator/rpki-client ``csv``) or headerless ``asn,prefix,maxlen`` rows.
    """
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError(f"{name}: not UTF-8 text") from None
    stripped = text.lstrip()
    vrps = VRPSet()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise InputError(f"{name}: invalid JSON: {exc}") from None
        items = doc.get("roas") if isinstance(doc, dict) else doc
        if items is None and isinstance(doc, dict):
            items = doc.get("vrps")
        if not isinstance(items, list):
            raise InputError(f"{name}: no 'roas' list found")
        for i, item in enumerate(items):
            if not isinstance(item, dict):
                raise InputError(f"{name}: roas[{i}] is not an object")
            ml = item.get("maxLength", item.get("max_length", item.get("maxlen")))
            vrps.add(_make_vrp(item.get("prefix", ""), ml, item.get("asn", ""), f"{name}: roas[{i}]"))
        return vrps
    reader = csv.reader(io.StringIO(text))
    header: Optional[List[str]] = None
    cols = (0, 1, 2)
    for lineno, row in enumerate(reader, 1):
        row = [c.strip() for c in row]
        if not row or not any(row) or row[0].startswith("#"):
            continue
        if header is None and not row[0].upper().lstrip("AS").isdigit():
            header = [c.lower().replace("_", " ") for c in row]
            cols = (
                _col(header, ("asn", "as"), name),
                _col(header, ("ip prefix", "prefix"), name),
                _col(header, ("max length", "maxlength", "maxlen"), name),
            )
            continue
        if len(row) <= max(cols):
            raise InputError(f"{name}:{lineno}: expected ASN, prefix and max length")
        vrps.add(_make_vrp(row[cols[1]], row[cols[2]], row[cols[0]], f"{name}:{lineno}"))
    return vrps


def _col(header: List[str], names: Tuple[str, ...], name: str) -> int:
    for n in names:
        if n in header:
            return header.index(n)
    raise InputError(f"{name}: CSV header has no {names[0]!r} column")


def vrp_from_ripestat(item: dict) -> Optional[VRP]:
    """Convert a RIPEstat 'validating_roas' entry; None when incomplete."""
    try:
        return _make_vrp(item["prefix"], item.get("max_length"), item["origin"], "RIPEstat ROA")
    except (KeyError, InputError, TypeError):
        return None


def ripestat_state(status: str) -> Optional[str]:
    """Map RIPEstat rpki-validation status to our states."""
    s = (status or "").strip().lower()
    if s == "valid":
        return VALID
    if s in ("invalid_asn", "invalid-asn"):
        return INVALID_ASN
    if s in ("invalid_length", "invalid-length"):
        return INVALID_LENGTH
    if s in ("unknown", "not_found", "notfound", "not-found"):
        return NOT_FOUND
    if s == "invalid":
        return INVALID_ASN
    return None


def loose_max_length(vrps: Iterable[VRP], prefix: Network, origin: int) -> List[VRP]:
    """VRPs that make ``prefix`` valid for ``origin`` but allow longer routes."""
    return [v for v in vrps if v.asn == origin and covers(v.prefix, prefix) and v.max_length > prefix.prefixlen]


__all__ = [
    "VRP",
    "VRPSet",
    "Validation",
    "validate",
    "load_vrps",
    "vrp_from_ripestat",
    "ripestat_state",
    "loose_max_length",
]
