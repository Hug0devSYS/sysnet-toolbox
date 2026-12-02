"""Per-prefix checks: RPKI, visibility, origins, more-specifics and IRR."""

from __future__ import annotations

import contextlib
import datetime as _dt
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import rpki
from .model import (
    AUTHORITATIVE_IRR,
    MAX_GLOBAL_LEN,
    InputError,
    Intent,
    Network,
    covers,
    fmt_asn,
    parse_asn,
    parse_prefix,
    special_asn,
    special_prefix,
)
from .ripestat import Client, QueryError

CRITICAL, WARNING, UNKNOWN, INFO = "critical", "warning", "unknown", "info"
SEVERITY_RANK = {INFO: 0, WARNING: 1, UNKNOWN: 2, CRITICAL: 3}

# Finding codes, documented in the README. Kept here so --ignore can be validated.
CODES = {
    "special-prefix": "prefix in special-purpose (bogon) space",
    "special-origin": "origin AS is private, reserved or for documentation",
    "too-specific": "longer than /24 (IPv4) or /48 (IPv6), filtered by most networks",
    "rpki-invalid": "RPKI invalid for an intended origin: dropped by ROV networks",
    "rpki-not-found": "no ROA covers the prefix",
    "roa-loose-max-length": "ROA maxLength allows more-specifics that are not announced (RFC 9319)",
    "not-announced": "the prefix is not seen by RIS",
    "low-visibility": "the prefix is seen by too few RIS peers",
    "unexpected-origin": "the prefix is originated by an AS that is not intended",
    "foreign-more-specific": "a more-specific is originated by an AS that is not intended",
    "more-specific-rpki-invalid": "an own more-specific is RPKI invalid",
    "unplanned-more-specific": "an own more-specific is not in the intent",
    "unexpected-announcement": "the AS announces a prefix that is not in the intent",
    "irr-missing": "no IRR route/route6 object for an intended origin",
    "irr-non-authoritative": "route objects only in non-authoritative IRR databases",
    "irr-stale-origin": "IRR route object for another origin, not seen in BGP",
    "query-failed": "a RIPEstat query failed; the check could not be completed",
}


@dataclass
class Finding:
    severity: str
    code: str
    prefix: str
    message: str

    def as_dict(self) -> dict:
        return {"severity": self.severity, "code": self.code, "prefix": self.prefix, "message": self.message}


@dataclass
class Options:
    warn_visibility: float = 80.0
    crit_visibility: float = 50.0
    irr: bool = True
    more_specifics: bool = True
    allowed_origins: Tuple[int, ...] = ()  # e.g. DDoS mitigation provider
    max_more_specifics: int = 50


@dataclass
class PrefixReport:
    intent: Intent
    announced: Optional[bool] = None
    visibility: Optional[Tuple[int, int]] = None
    observed_origins: List[dict] = field(default_factory=list)
    rpki: Dict[int, dict] = field(default_factory=dict)  # intended origin -> validation
    irr: List[dict] = field(default_factory=list)
    more_specifics: List[dict] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def prefix(self) -> str:
        return str(self.intent.prefix)

    def add(self, severity: str, code: str, message: str, prefix: Optional[str] = None) -> None:
        self.findings.append(Finding(severity, code, prefix or self.prefix, message))

    @property
    def visibility_pct(self) -> Optional[float]:
        if not self.visibility or not self.visibility[1]:
            return None
        return 100.0 * self.visibility[0] / self.visibility[1]

    def as_dict(self) -> dict:
        return {
            "prefix": self.prefix,
            "intended_origins": [fmt_asn(a) for a in self.intent.origins],
            "optional": self.intent.optional,
            "source": self.intent.source,
            "announced": self.announced,
            "visibility": None
            if self.visibility is None
            else {
                "ris_peers_seeing": self.visibility[0],
                "total_ris_peers": self.visibility[1],
                "percent": None if self.visibility_pct is None else round(self.visibility_pct, 1),
            },
            "observed_origins": self.observed_origins,
            "rpki": {fmt_asn(k): v for k, v in self.rpki.items()},
            "irr": self.irr,
            "more_specifics": self.more_specifics,
            "findings": [f.as_dict() for f in self.findings],
        }


def _origin(value) -> Optional[int]:
    try:
        return parse_asn(value)
    except InputError:
        return None  # AS_SET or garbage: cannot be valid


def _parse_time(value) -> Optional[_dt.datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        t = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def possible_more_specifics(prefix: Network, max_length: int) -> int:
    return sum(2 ** (n - prefix.prefixlen) for n in range(prefix.prefixlen + 1, max_length + 1))


class Checker:
    def __init__(self, client: Client, options: Options, vrps: Optional[rpki.VRPSet] = None) -> None:
        self.client = client
        self.options = options
        self.vrps = vrps

    # -- RPKI --------------------------------------------------------------

    def validate(self, prefix: Network, origin: Optional[int]) -> rpki.Validation:
        """RFC 6811 state, from the local VRP set or RIPEstat's validator."""
        if self.vrps is not None:
            return self.vrps.validate(prefix, origin)
        if origin is None:
            return rpki.Validation(rpki.INVALID_ASN, [], [])
        data = self.client.get("rpki-validation", resource=str(origin), prefix=str(prefix))
        state = rpki.ripestat_state(str(data.get("status", "")))
        if state is None:
            raise QueryError(f"rpki-validation {prefix} AS{origin}: unknown status {data.get('status')!r}")
        roas = [
            v
            for v in (rpki.vrp_from_ripestat(r) for r in data.get("validating_roas") or [] if isinstance(r, dict))
            if v
        ]
        matched = [v for v in roas if v.asn == origin and v.asn != 0 and prefix.prefixlen <= v.max_length]
        return rpki.Validation(state, roas, matched if state == rpki.VALID else [])

    # -- discovery ---------------------------------------------------------

    def announced_by(self, asn: int) -> List[Network]:
        """Prefixes currently originated by an AS, according to RIS."""
        data = self.client.get("announced-prefixes", resource=f"AS{asn}")
        end = _parse_time(data.get("query_endtime"))
        out: List[Network] = []
        for item in data.get("prefixes") or []:
            if not isinstance(item, dict):
                continue
            try:
                net = parse_prefix(str(item.get("prefix", "")))
            except InputError:
                continue
            timelines = [t for t in item.get("timelines") or [] if isinstance(t, dict)]
            if end is not None and timelines:
                last = max((_parse_time(t.get("endtime")) for t in timelines), default=None, key=lambda t: t or end)
                # RIS dumps every 8 hours: anything not seen in the last 12 hours was withdrawn.
                if last is not None and (end - last).total_seconds() > 12 * 3600:
                    continue
            out.append(net)
        return sorted(set(out), key=lambda n: (n.version, n.network_address, n.prefixlen))

    # -- main entry point --------------------------------------------------

    def check(self, intent: Intent, all_intents: Sequence[Intent] = ()) -> PrefixReport:
        rep = PrefixReport(intent)
        net = intent.prefix
        why = special_prefix(net)
        if why:
            rep.add(CRITICAL, "special-prefix", f"{net} is special-purpose space: {why}; it must not be announced")
            return rep
        origins = []
        for asn in intent.origins:
            reason = special_asn(asn)
            if reason:
                rep.add(CRITICAL, "special-origin", f"intended origin {fmt_asn(asn)} is {reason}")
            else:
                origins.append(asn)
        if net.prefixlen > MAX_GLOBAL_LEN[net.version]:
            rep.add(
                WARNING,
                "too-specific",
                f"/{net.prefixlen} is longer than /{MAX_GLOBAL_LEN[net.version]}: most networks filter it",
            )
        status = self._routing(rep, origins)
        self._rpki(rep, origins, status)
        if self.options.more_specifics and status is not None:
            self._more_specifics(rep, status, all_intents)
        if self.options.irr:
            self._irr(rep, origins)
        return rep

    # -- individual checks -------------------------------------------------

    def _routing(self, rep: PrefixReport, origins: List[int]) -> Optional[dict]:
        net = rep.intent.prefix
        try:
            data = self.client.get("routing-status", resource=str(net))
        except QueryError as exc:
            rep.add(UNKNOWN, "query-failed", f"visibility and origins unknown: {exc}")
            return None
        fam = "v4" if net.version == 4 else "v6"
        vis = (data.get("visibility") or {}).get(fam) or {}
        try:
            seeing, total = int(vis.get("ris_peers_seeing", 0)), int(vis.get("total_ris_peers", 0))
        except (TypeError, ValueError):
            seeing, total = 0, 0
        rep.visibility = (seeing, total)
        seen: Dict[str, dict] = {}
        for item in data.get("origins") or []:
            if not isinstance(item, dict):
                continue
            raw = item.get("origin")
            asn = _origin(raw)
            label = fmt_asn(asn) if asn is not None else str(raw)
            seen.setdefault(
                label, {"origin": label, "asn": asn, "route_objects": list(item.get("route_objects") or [])}
            )
        rep.announced = bool(seen) or seeing > 0
        allowed = set(origins) | set(self.options.allowed_origins)
        for label, entry in sorted(seen.items()):
            asn = entry["asn"]
            entry["intended"] = asn in origins
            entry["allowed"] = asn in allowed
            if asn not in allowed:
                state = self._state_text(net, asn)
                entry["rpki"] = state
                mitigation = (
                    " (RPKI invalid: dropped by networks that enforce ROV, accepted by the others)"
                    if state.startswith("invalid")
                    else f" (RPKI {state.replace('_', ' ')})"
                )
                rep.add(
                    CRITICAL,
                    "unexpected-origin",
                    f"originated by {label}, expected {_asn_list(rep.intent.origins)}: possible hijack, "
                    f"leak or forgotten announcement{mitigation}",
                )
            rep.observed_origins.append({k: v for k, v in entry.items() if k != "asn"})
        if not rep.announced:
            if rep.intent.optional:
                rep.add(INFO, "not-announced", "optional prefix is not announced (not seen by RIS)")
            else:
                last = (data.get("last_seen") or {}).get("time")
                rep.add(
                    CRITICAL,
                    "not-announced",
                    "not seen by any RIS peer" + (f" (last seen {last})" if last else " (never seen)"),
                )
            return data
        pct = rep.visibility_pct
        if pct is not None:
            o = self.options
            text = f"seen by {seeing}/{total} RIS peers ({pct:.1f}%)"
            if pct < o.crit_visibility:
                rep.add(CRITICAL, "low-visibility", f"{text}, below {o.crit_visibility:g}%")
            elif pct < o.warn_visibility:
                rep.add(WARNING, "low-visibility", f"{text}, below {o.warn_visibility:g}%")
        return data

    def _state_text(self, net: Network, asn: Optional[int]) -> str:
        try:
            return self.validate(net, asn).state
        except QueryError:
            return "unknown"

    def _rpki(self, rep: PrefixReport, origins: List[int], status: Optional[dict]) -> None:
        net = rep.intent.prefix
        own_more: Set[Network] = set()
        if status is not None:
            for ms in status.get("more_specifics") or []:
                if isinstance(ms, dict) and _origin(ms.get("origin")) in origins:
                    with contextlib.suppress(InputError):
                        own_more.add(parse_prefix(str(ms.get("prefix"))))
        for asn in origins:
            try:
                val = self.validate(net, asn)
            except QueryError as exc:
                rep.add(UNKNOWN, "query-failed", f"RPKI state for {fmt_asn(asn)} unknown: {exc}")
                continue
            rep.rpki[asn] = val.as_dict()
            if val.state == rpki.VALID:
                for vrp in rpki.loose_max_length(val.matched, net, asn):
                    possible = possible_more_specifics(net, vrp.max_length)
                    seen = sum(
                        1
                        for m in own_more
                        if covers(vrp.prefix, m) and m.prefixlen <= vrp.max_length and covers(net, m)
                    )
                    if seen < possible:
                        rep.add(
                            WARNING,
                            "roa-loose-max-length",
                            f"ROA {vrp.prefix} maxLength {vrp.max_length} {fmt_asn(asn)} also validates "
                            f"{possible - seen} more-specific(s) of {net} that are not announced: a forged-origin "
                            f"sub-prefix hijack would be RPKI valid (RFC 9319: use maxLength = prefix length)",
                        )
            elif val.state == rpki.NOT_FOUND:
                rep.add(WARNING, "rpki-not-found", f"no ROA covers {net}: create one for {fmt_asn(asn)}")
            else:
                rep.add(CRITICAL, "rpki-invalid", _invalid_text(net, asn, val))

    def _more_specifics(self, rep: PrefixReport, status: dict, all_intents: Sequence[Intent]) -> None:
        net = rep.intent.prefix
        intended = set(rep.intent.origins)
        allowed = intended | set(self.options.allowed_origins)
        planned = {i.prefix for i in all_intents} | set(rep.intent.allow_more_specifics)
        items = [m for m in status.get("more_specifics") or [] if isinstance(m, dict)]
        for item in items[: self.options.max_more_specifics]:
            try:
                ms = parse_prefix(str(item.get("prefix", "")))
            except InputError:
                continue
            if not covers(net, ms) or ms == net:
                continue
            raw = item.get("origin")
            asn = _origin(raw)
            label = fmt_asn(asn) if asn is not None else str(raw)
            entry = {"prefix": str(ms), "origin": label}
            if asn not in allowed:
                state = self._state_text(ms, asn)
                entry["rpki"] = state
                rep.add(
                    CRITICAL,
                    "foreign-more-specific",
                    f"more-specific {ms} originated by {label} (RPKI {state.replace('_', ' ')}): sub-prefix hijack, "
                    "or a customer assignment to add with --allow-origin",
                    prefix=str(ms),
                )
            elif asn in intended and ms not in planned:
                try:
                    val = self.validate(ms, asn)
                    entry["rpki"] = val.state
                    if val.invalid:
                        rep.add(
                            CRITICAL,
                            "more-specific-rpki-invalid",
                            _invalid_text(ms, asn, val),
                            prefix=str(ms),
                        )
                except QueryError as exc:
                    rep.add(UNKNOWN, "query-failed", f"RPKI state of {ms} unknown: {exc}", prefix=str(ms))
                if rep.intent.source.startswith("announced by"):
                    pass  # discovery mode: every announced prefix is checked on its own
                else:
                    rep.add(
                        INFO,
                        "unplanned-more-specific",
                        f"more-specific {ms} from {label} is not in the intent (deaggregation or traffic engineering?)",
                        prefix=str(ms),
                    )
            rep.more_specifics.append(entry)

    def _irr(self, rep: PrefixReport, origins: List[int]) -> None:
        net = rep.intent.prefix
        try:
            data = self.client.get("prefix-routing-consistency", resource=str(net))
        except QueryError as exc:
            rep.add(UNKNOWN, "query-failed", f"IRR consistency unknown: {exc}")
            return
        exact: Dict[Optional[int], dict] = {}
        for r in data.get("routes") or []:
            if not isinstance(r, dict):
                continue
            try:
                p = parse_prefix(str(r.get("prefix", "")))
            except InputError:
                continue
            asn = _origin(r.get("origin"))
            sources = sorted({str(s).upper() for s in r.get("irr_sources") or []})
            entry = {
                "prefix": str(p),
                "origin": fmt_asn(asn) if asn is not None else str(r.get("origin")),
                "in_bgp": bool(r.get("in_bgp")),
                "in_whois": bool(r.get("in_whois")),
                "irr_sources": sources,
            }
            if p == net:
                rep.irr.append(entry)
                exact[asn] = entry
            elif covers(net, p) and asn in origins and entry["in_bgp"] and not entry["in_whois"]:
                rep.add(
                    WARNING,
                    "irr-missing",
                    f"more-specific {p} announced by {entry['origin']} has no IRR route object: "
                    "IRR-filtering upstreams and IXP route servers will drop it",
                    prefix=str(p),
                )
        if not origins:
            return
        registered = [a for a in origins if exact.get(a, {}).get("in_whois")]
        missing = [a for a in origins if a not in registered]
        for a in missing:
            rep.add(
                WARNING,
                "irr-missing",
                f"no route{'6' if net.version == 6 else ''} object for {net} origin {fmt_asn(a)} in any IRR: "
                "IRR-filtering upstreams and IXP route servers will drop it",
            )
        for a in registered:
            srcs = exact[a]["irr_sources"]
            if srcs and not AUTHORITATIVE_IRR.intersection(srcs):
                rep.add(
                    INFO,
                    "irr-non-authoritative",
                    f"route object for {fmt_asn(a)} only in {', '.join(srcs)}: not validated by the address holder's "
                    "RIR; create it in the RIR's IRR",
                )
        allowed = set(origins) | set(self.options.allowed_origins)
        for asn, entry in sorted(exact.items(), key=lambda kv: (kv[0] is None, kv[0] or 0)):
            if asn not in allowed and entry["in_whois"] and not entry["in_bgp"]:
                rep.add(
                    WARNING,
                    "irr-stale-origin",
                    f"stale route object for origin {entry['origin']} in {', '.join(entry['irr_sources']) or 'IRR'}: "
                    "it lets that AS pass IRR-based filters for your prefix; delete it",
                )


def _asn_list(asns: Iterable[int]) -> str:
    return "/".join(fmt_asn(a) for a in asns) or "none"


def _invalid_text(net: Network, asn: int, val: rpki.Validation) -> str:
    roas = ", ".join(f"{v.prefix}-{v.max_length} {fmt_asn(v.asn)}" for v in val.covering[:5])
    more = f" (+{len(val.covering) - 5} more)" if len(val.covering) > 5 else ""
    if val.state == rpki.INVALID_LENGTH:
        why = f"/{net.prefixlen} is longer than the ROA maxLength"
    elif any(v.asn == 0 for v in val.covering) and not any(v.asn == asn for v in val.covering):
        why = "covered by an AS0 ROA (RFC 7607) and no ROA for this origin"
    else:
        why = f"no ROA authorises {fmt_asn(asn)}"
    detail = f"; covering ROAs: {roas}{more}" if roas else ""
    return f"{net} from {fmt_asn(asn)} is RPKI invalid: {why}{detail}. Networks enforcing ROV drop it"


def worst(findings: Iterable[Finding]) -> Optional[str]:
    best = None
    for f in findings:
        if best is None or SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]:
            best = f.severity
    return best
