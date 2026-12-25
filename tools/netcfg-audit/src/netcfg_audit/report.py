"""Text, summary, JSON and JUnit renderings of an audit."""

from __future__ import annotations

import datetime as _dt
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any, Dict, List, Sequence

from netcfg_diff.model import FAMILIES

from . import __version__
from .engine import ERROR, FAIL, PASS, SKIPPED, WAIVED, Device, Finding, RuleResult, display_path
from .rules import SEVERITIES, SEVERITY_RANK, Policy

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_XML_BAD = re.compile("[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
MAX_SHOWN = 160


def clean(text: str, limit: int = MAX_SHOWN) -> str:
    """One printable line: configurations may carry escape sequences in banners."""
    text = _CTRL.sub(lambda m: f"\\x{ord(m.group()):02x}", text.replace("\n", "\\n"))
    if len(text) > limit:
        text = f"{text[: limit - 20]}...[{len(text)} chars]"
    return text


def _family(device: Device) -> str:
    return FAMILIES.get(device.vendor, "cisco")


def finding_text(device: Device, f: Finding) -> str:
    return f"{clean(display_path(f.path, _family(device)))}: {clean(f.detail)}"


def warnings(devices: Sequence[Device], policy: Policy, today: _dt.date) -> List[str]:
    out = []
    evaluated = {r.rule.id for d in devices for r in d.results}
    parsed = [d for d in devices if d.config is not None]
    if parsed:
        for rule in policy.rules:
            if rule.id not in evaluated:
                out.append(f"rule {rule.id} ({rule.source}) applies to none of the audited devices")
    for w in policy.waivers:
        if w.expired(today):
            out.append(f"waiver for {w.rule} on {w.device} ({w.source}) expired on {w.expires}")
        elif w.used == 0 and parsed:
            out.append(f"waiver for {w.rule} on {w.device} ({w.source}) matched nothing: remove it")
    return out


# --------------------------------------------------------------------------
# Text
# --------------------------------------------------------------------------


class Style:
    def __init__(self, color: bool):
        self.color = color

    def __call__(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.color else text


_SEV_COLOR = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2"}


def _counts(device: Device) -> Counter:
    return Counter(r.status for r in device.results)


def render_text(
    devices: Sequence[Device],
    policy: Policy,
    fail_on: str,
    verbose: bool,
    color: bool,
    today: _dt.date,
    max_findings: int = 20,
) -> str:
    """Human report; at most ``max_findings`` findings per rule and device (0: all)."""
    st = Style(color)

    def bounded(findings):
        shown = findings if max_findings <= 0 else findings[:max_findings]
        return shown, len(findings) - len(shown)

    lines: List[str] = []
    for d in devices:
        if d.error:
            lines.append(f"{st(d.name, '1')}  {clean(d.source)}")
            lines.append(f"  {st('ERROR', '1;31')}  {clean(d.error)}")
            lines.append("")
            continue
        c = _counts(d)
        head = ", ".join(f"{c[s]} {s}" for s in (FAIL, WAIVED, PASS, SKIPPED, ERROR) if c[s])
        status = d.status(fail_on)
        badge = st(status.upper(), "1;31" if status != "compliant" else "1;32")
        lines.append(f"{st(d.name, '1')}  {d.vendor}  {clean(d.source)}  {badge}  ({head or 'no rule applies'})")
        order = sorted(d.results, key=lambda r: (-SEVERITY_RANK[r.rule.severity], r.rule.id))
        for r in order:
            if r.status == FAIL:
                sev = st(f"{r.rule.severity:<8}", _SEV_COLOR[r.rule.severity])
                lines.append(f"  FAIL  {sev} {r.rule.id}  {clean(r.rule.title)}")
                shown, hidden = bounded(r.findings)
                for f in shown:
                    mark = "waived: " if f.waiver else ""
                    lines.append(f"        - {mark}{finding_text(d, f)}")
                if hidden:
                    lines.append(f"        ... and {hidden} more (--max-findings 0 or --json for all)")
                if r.rule.message:
                    lines.append(f"        {st(clean(r.rule.message, 400), '2')}")
                if r.rule.remediation and verbose:
                    lines.append(f"        fix: {clean(r.rule.remediation, 400)}")
            elif r.status == ERROR:
                lines.append(f"  ERROR {'':8} {r.rule.id}  {clean(r.reason)}")
            elif verbose:
                label = {PASS: "ok", WAIVED: "waived", SKIPPED: "skip"}[r.status]
                extra = f"  ({clean(r.reason)})" if r.reason else ""
                lines.append(f"  {label:<5} {r.rule.severity:<8} {r.rule.id}  {clean(r.rule.title)}{extra}")
                if r.status == WAIVED:
                    for f in r.findings:
                        assert f.waiver is not None
                        lines.append(f"        - {finding_text(d, f)} [{clean(f.waiver.reason)}]")
            for w in r.expired_waivers:
                lines.append(f"        ! waiver expired on {w.expires} ({w.source})")
        lines.append("")
    lines.append(summary_line(devices, fail_on))
    for w in warnings(devices, policy, today):
        lines.append(f"warning: {clean(w, 400)}")
    return "\n".join(lines) + "\n"


def summary_line(devices: Sequence[Device], fail_on: str) -> str:
    statuses = Counter(d.status(fail_on) for d in devices)
    sev = Counter(r.rule.severity for d in devices for r in d.results if r.status == FAIL for _ in r.open_findings)
    parts = [f"{len(devices)} device(s): {statuses['compliant']} compliant"]
    parts.append(f"{statuses['non-compliant']} non-compliant")
    if statuses["error"]:
        parts.append(f"{statuses['error']} error(s)")
    findings = ", ".join(f"{sev[s]} {s}" for s in reversed(SEVERITIES) if sev[s])
    return f"{', '.join(parts)}; findings: {findings or 'none'} (fail-on: {fail_on})"


def render_summary(devices: Sequence[Device], policy: Policy, fail_on: str, today: _dt.date) -> str:
    """One line per rule: how many devices fail, pass, are waived or skipped."""
    rows: Dict[str, Counter] = {}
    for d in devices:
        for r in d.results:
            rows.setdefault(r.rule.id, Counter())[r.status] += 1
    by_id = {r.id: r for r in policy.rules}
    width = max([len(i) for i in rows] + [4])
    lines = [f"{'RULE':<{width}}  SEVERITY  FAIL  WAIVED  PASS  SKIP  ERROR  TITLE"]
    for rid in sorted(rows, key=lambda i: (-SEVERITY_RANK[by_id[i].severity], -rows[i][FAIL], i)):
        c = rows[rid]
        lines.append(
            f"{rid:<{width}}  {by_id[rid].severity:<8}  {c[FAIL]:>4}  {c[WAIVED]:>6}  {c[PASS]:>4}"
            f"  {c[SKIPPED]:>4}  {c[ERROR]:>5}  {clean(by_id[rid].title)}"
        )
    for d in devices:
        if d.error:
            lines.append(f"error: {clean(d.source)}: {clean(d.error)}")
    lines.append(summary_line(devices, fail_on))
    lines.extend(f"warning: {clean(w, 400)}" for w in warnings(devices, policy, today))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------


def _finding_json(d: Device, f: Finding) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "path": list(f.path),
        "location": display_path(f.path, _family(d)),
        "detail": f.detail,
        "waived": f.waiver is not None,
    }
    if f.waiver:
        out["waiver"] = {
            "reason": f.waiver.reason,
            "source": f.waiver.source,
            "expires": f.waiver.expires.isoformat() if f.waiver.expires else None,
        }
    return out


def _result_json(d: Device, r: RuleResult) -> Dict[str, Any]:
    rule = r.rule
    out: Dict[str, Any] = {
        "rule": rule.id,
        "title": rule.title,
        "severity": rule.severity,
        "status": r.status,
        "findings": [_finding_json(d, f) for f in r.findings],
    }
    for key in ("message", "remediation"):
        if getattr(rule, key):
            out[key] = getattr(rule, key)
    if rule.references:
        out["references"] = rule.references
    if r.reason:
        out["reason"] = r.reason
    if r.expired_waivers:
        out["expired_waivers"] = [{"source": w.source, "expires": str(w.expires)} for w in r.expired_waivers]
    return out


def render_json(devices: Sequence[Device], policy: Policy, fail_on: str, today: _dt.date) -> str:
    sev = Counter(r.rule.severity for d in devices for r in d.results if r.status == FAIL for _ in r.open_findings)
    statuses = Counter(d.status(fail_on) for d in devices)
    doc = {
        "tool": "netcfg-audit",
        "version": __version__,
        "date": today.isoformat(),
        "fail_on": fail_on,
        "policy": {"sources": policy.sources, "rules": len(policy.rules), "waivers": len(policy.waivers)},
        "summary": {
            "devices": len(devices),
            "compliant": statuses["compliant"],
            "non_compliant": statuses["non-compliant"],
            "errors": statuses["error"],
            "findings": {s: sev[s] for s in reversed(SEVERITIES)},
            "waived": sum(1 for d in devices for r in d.results for f in r.findings if f.waiver),
        },
        "devices": [
            {
                "name": d.name,
                "file": d.source,
                "vendor": d.vendor or None,
                "status": d.status(fail_on),
                **({"error": d.error} if d.error else {}),
                "results": [_result_json(d, r) for r in d.results],
            }
            for d in devices
        ],
        "warnings": warnings(devices, policy, today),
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------
# JUnit
# --------------------------------------------------------------------------


def _x(text: str) -> str:
    return _XML_BAD.sub("\ufffd", text)


def render_junit(devices: Sequence[Device], fail_on: str) -> str:
    """One testsuite per device, one testcase per rule.

    Failures below --fail-on are reported as passing test cases with the
    findings in system-out, so that the CI verdict follows the exit code.
    """
    rank = SEVERITY_RANK[fail_on]
    suites = ET.Element("testsuites", name="netcfg-audit")
    totals = Counter()
    for d in devices:
        suite = ET.SubElement(suites, "testsuite", name=_x(d.name))
        counts = Counter()
        props = ET.SubElement(suite, "properties")
        ET.SubElement(props, "property", name="file", value=_x(d.source))
        if d.vendor:
            ET.SubElement(props, "property", name="vendor", value=d.vendor)
        if d.error:
            case = ET.SubElement(suite, "testcase", classname=_x(f"netcfg-audit.{d.name}"), name="parse")
            ET.SubElement(case, "error", message=_x(d.error), type="ParseError")
            counts["tests"] += 1
            counts["errors"] += 1
        for r in d.results:
            case = ET.SubElement(
                suite, "testcase", classname=_x(f"netcfg-audit.{d.name}"), name=_x(f"{r.rule.id}: {r.rule.title}")
            )
            counts["tests"] += 1
            body = "\n".join(
                ("waived: " if f.waiver else "") + f"{display_path(f.path, _family(d))}: {f.detail}" for f in r.findings
            )
            if r.status == FAIL and SEVERITY_RANK[r.rule.severity] >= rank:
                n = len(r.open_findings)
                el = ET.SubElement(case, "failure", message=f"{n} finding(s)", type=r.rule.severity)
                el.text = _x(body + (f"\n\n{r.rule.message}" if r.rule.message else ""))
                counts["failures"] += 1
            elif r.status == ERROR:
                ET.SubElement(case, "error", message=_x(r.reason), type="RuleError")
                counts["errors"] += 1
            elif r.status == SKIPPED:
                ET.SubElement(case, "skipped", message=_x(r.reason))
                counts["skipped"] += 1
            elif body:
                out = ET.SubElement(case, "system-out")
                out.text = _x(body if r.status == WAIVED else f"below --fail-on {fail_on}:\n{body}")
        for k in ("tests", "failures", "errors", "skipped"):
            suite.set(k, str(counts[k]))
            totals[k] += counts[k]
    for k in ("tests", "failures", "errors", "skipped"):
        suites.set(k, str(totals[k]))
    ET.indent(suites)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suites, encoding="unicode") + "\n"
