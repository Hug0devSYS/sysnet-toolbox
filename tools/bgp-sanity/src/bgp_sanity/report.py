"""Text, JSON and Nagios rendering."""

from __future__ import annotations

import json
from typing import Dict, List, Sequence

from . import __version__
from .checks import CRITICAL, INFO, SEVERITY_RANK, UNKNOWN, WARNING, Finding, PrefixReport
from .model import fmt_asn

EXIT_OK, EXIT_WARNING, EXIT_CRITICAL, EXIT_UNKNOWN = 0, 1, 2, 3
STATUS_NAMES = {EXIT_OK: "OK", EXIT_WARNING: "WARNING", EXIT_CRITICAL: "CRITICAL", EXIT_UNKNOWN: "UNKNOWN"}
_TAGS = {CRITICAL: "CRIT", WARNING: "WARN", UNKNOWN: "UNKN", INFO: "info"}


def all_findings(reports: Sequence[PrefixReport], extra: Sequence[Finding] = ()) -> List[Finding]:
    out = [f for r in reports for f in r.findings] + list(extra)
    return sorted(out, key=lambda f: -SEVERITY_RANK[f.severity])


def exit_code(findings: Sequence[Finding]) -> int:
    """CRITICAL wins over UNKNOWN: a confirmed problem is more useful than a gap."""
    sev = {f.severity for f in findings}
    if CRITICAL in sev:
        return EXIT_CRITICAL
    if UNKNOWN in sev:
        return EXIT_UNKNOWN
    if WARNING in sev:
        return EXIT_WARNING
    return EXIT_OK


def counts(findings: Sequence[Finding]) -> Dict[str, int]:
    c = {CRITICAL: 0, WARNING: 0, UNKNOWN: 0, INFO: 0}
    for f in findings:
        c[f.severity] += 1
    return c


def _summary_line(findings: Sequence[Finding], n_prefixes: int) -> str:
    c = counts(findings)
    parts = [f"{n_prefixes} prefix{'es' if n_prefixes != 1 else ''}"]
    for sev, word in ((CRITICAL, "critical"), (WARNING, "warning"), (UNKNOWN, "unknown")):
        if c[sev]:
            parts.append(f"{c[sev]} {word}{'s' if sev == WARNING and c[sev] > 1 else ''}")
    return ", ".join(parts)


def _rpki_text(rep: PrefixReport) -> str:
    if not rep.rpki:
        return "RPKI ?"
    return "RPKI " + ", ".join(
        f"{v['state'].replace('_', ' ')}" + (f" ({k})" if len(rep.rpki) > 1 else "")
        for k, v in ((fmt_asn(a), d) for a, d in rep.rpki.items())
    )


def _vis_text(rep: PrefixReport) -> str:
    if rep.announced is None:
        return "visibility ?"
    if not rep.announced:
        return "not announced"
    pct = rep.visibility_pct
    if pct is None:
        return "announced"
    return f"visibility {pct:.1f}% ({rep.visibility[0]}/{rep.visibility[1]})"  # type: ignore[index]


def _irr_text(rep: PrefixReport) -> str:
    srcs = sorted(
        {
            s
            for e in rep.irr
            if e["in_whois"] and e["origin"] in {fmt_asn(a) for a in rep.intent.origins}
            for s in e["irr_sources"]
        }
    )
    return "IRR " + (",".join(srcs) if srcs else "-")


def render_text(
    reports: Sequence[PrefixReport],
    extra: Sequence[Finding],
    rpki_source: str,
    verbose: bool = False,
    min_severity: str = INFO,
) -> str:
    findings = all_findings(reports, extra)
    code = exit_code(findings)
    floor = SEVERITY_RANK[min_severity]
    lines = [
        f"bgp-sanity {__version__}: {STATUS_NAMES[code]} - {_summary_line(findings, len(reports))}",
        f"RPKI source: {rpki_source}",
        "",
    ]
    for rep in reports:
        origins = "/".join(fmt_asn(a) for a in rep.intent.origins)
        head = f"{rep.prefix}  {origins}{'  (optional)' if rep.intent.optional else ''}"
        details = [_vis_text(rep), _rpki_text(rep)]
        if rep.irr or rep.findings:
            details.append(_irr_text(rep))
        shown = [f for f in rep.findings if SEVERITY_RANK[f.severity] >= floor and (verbose or f.severity != INFO)]
        lines.append(f"{head}  [{'; '.join(details)}]")
        for f in sorted(shown, key=lambda f: -SEVERITY_RANK[f.severity]):
            where = "" if f.prefix == rep.prefix else f"{f.prefix}: "
            lines.append(f"  {_TAGS[f.severity]:4} {f.code}: {where}{f.message}")
        if verbose and rep.observed_origins:
            lines.append("       origins seen: " + ", ".join(o["origin"] for o in rep.observed_origins))
        if verbose and rep.more_specifics:
            lines.append(
                "       more-specifics: " + ", ".join(f"{m['prefix']} {m['origin']}" for m in rep.more_specifics)
            )
    if extra:
        lines.append("")
        for f in extra:
            if SEVERITY_RANK[f.severity] >= floor:
                lines.append(f"{_TAGS[f.severity]:4} {f.code}: {f.prefix}: {f.message}")
    hidden = sum(1 for f in findings if f.severity == INFO) if not verbose else 0
    if hidden and floor == 0:
        lines.append("")
        lines.append(f"({hidden} informational finding{'s' if hidden > 1 else ''} hidden, use --verbose)")
    return "\n".join(lines) + "\n"


def render_json(
    reports: Sequence[PrefixReport], extra: Sequence[Finding], rpki_source: str, generated: str, requests: int
) -> str:
    findings = all_findings(reports, extra)
    code = exit_code(findings)
    doc = {
        "tool": "bgp-sanity",
        "version": __version__,
        "generated": generated,
        "status": STATUS_NAMES[code],
        "exit_code": code,
        "rpki_source": rpki_source,
        "summary": {"prefixes": len(reports), **counts(findings), "ripestat_requests": requests},
        "prefixes": [r.as_dict() for r in reports],
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def render_nagios(reports: Sequence[PrefixReport], extra: Sequence[Finding]) -> str:
    findings = all_findings(reports, extra)
    code = exit_code(findings)
    c = counts(findings)
    head = f"BGP-SANITY {STATUS_NAMES[code]} - {_summary_line(findings, len(reports))}"
    top = [f for f in findings if f.severity != INFO][:3]
    if top:
        head += ": " + "; ".join(f"{f.prefix} {f.code}" for f in top)
    perf = f"prefixes={len(reports)} critical={c[CRITICAL]} warning={c[WARNING]} unknown={c[UNKNOWN]}"
    body = [f"{f.severity.upper()} {f.code} {f.prefix}: {f.message}" for f in findings if f.severity != INFO]
    return "\n".join([f"{head} | {perf}", *body]) + "\n"
