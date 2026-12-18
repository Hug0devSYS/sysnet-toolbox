"""Text, JSON and Nagios rendering."""

from __future__ import annotations

import json
from typing import Dict, List, Sequence

from . import __version__
from .checks import duration
from .model import CRITICAL, INFO, LIVE, SEVERITY_RANK, UNKNOWN, WARNING, Finding, Interface, clean

EXIT_OK, EXIT_WARNING, EXIT_CRITICAL, EXIT_UNKNOWN = 0, 1, 2, 3
STATUS_NAMES = {EXIT_OK: "OK", EXIT_WARNING: "WARNING", EXIT_CRITICAL: "CRITICAL", EXIT_UNKNOWN: "UNKNOWN"}
_TAGS = {CRITICAL: "CRIT", WARNING: "WARN", UNKNOWN: "UNKN", INFO: "info"}


def exit_code(findings: Sequence[Finding]) -> int:
    """CRITICAL wins over UNKNOWN: a confirmed problem is more useful than a gap."""
    sev = {f.severity for f in findings}
    for severity, code in ((CRITICAL, EXIT_CRITICAL), (UNKNOWN, EXIT_UNKNOWN), (WARNING, EXIT_WARNING)):
        if severity in sev:
            return code
    return EXIT_OK


def counts(findings: Sequence[Finding]) -> Dict[str, int]:
    c = {CRITICAL: 0, WARNING: 0, UNKNOWN: 0, INFO: 0}
    for f in findings:
        c[f.severity] += 1
    return c


def ordered(findings: Sequence[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: -SEVERITY_RANK[f.severity])


def _summary(interfaces: Sequence[Interface], findings: Sequence[Finding]) -> str:
    c = counts(findings)
    n, peers = len(interfaces), sum(len(i.peers) for i in interfaces)
    parts = [f"{n} interface{'s' if n != 1 else ''}", f"{peers} peer{'s' if peers != 1 else ''}"]
    parts += [f"{c[s]} {s}" for s in (CRITICAL, WARNING, UNKNOWN) if c[s]]
    return ", ".join(parts)


def _peer_line(p, now: int) -> str:
    bits = [", ".join(str(n) for n in p.nets()[:4]) + (" ..." if len(p.allowed) > 4 else "") or "no AllowedIPs"]
    if p.endpoint:
        bits.append("endpoint " + clean(p.endpoint_text))
    if p.keepalive:
        bits.append(f"keepalive {p.keepalive} s")
    if p.handshake is not None:
        bits.append(f"handshake {duration(max(0, now - p.handshake))} ago" if p.handshake else "no handshake")
        bits.append(f"rx {p.rx} tx {p.tx}")
    return f"       {p.label}: " + "; ".join(bits)


def render_text(
    interfaces: Sequence[Interface],
    findings: Sequence[Finding],
    now: int,
    verbose: bool = False,
    min_severity: str = INFO,
) -> str:
    floor = SEVERITY_RANK[min_severity]
    lines = [f"wg-audit {__version__}: {STATUS_NAMES[exit_code(findings)]} - {_summary(interfaces, findings)}"]
    shown = [f for f in ordered(findings) if SEVERITY_RANK[f.severity] >= floor and (verbose or f.severity != INFO)]

    def show(f: Finding) -> None:
        lines.append(f"  {_TAGS[f.severity]:4} {f.code}: {f.peer + ': ' if f.peer else ''}{f.message}")

    for i in interfaces:
        port = f"port {i.listen_port}" if i.listen_port else "random port"
        lines += ["", f"{i.name}  {clean(i.source)}  [{i.kind}; {port}; {len(i.peers)} peers; key {i.public or '?'}]"]
        for f in shown:
            if (f.interface, f.source) == (i.name, i.source):
                show(f)
        if verbose:
            lines += [_peer_line(p, now) for p in i.peers]
    known = {(i.name, i.source) for i in interfaces}
    rest = [f for f in shown if (f.interface, f.source) not in known]
    if rest:
        lines.append("")
        for f in rest:
            show(f)
    hidden = len(findings) - len(shown)
    if hidden:
        lines += ["", f"{hidden} finding(s) not shown (-v shows info findings and peers)"]
    return "\n".join(lines)


def render_json(interfaces: Sequence[Interface], findings: Sequence[Finding], now: int) -> str:
    """Never includes a private or pre-shared key."""
    doc = {
        "tool": "wg-audit",
        "version": __version__,
        "status": STATUS_NAMES[exit_code(findings)],
        "reference_time": now,
        "summary": counts(findings),
        "interfaces": [
            {
                "name": i.name,
                "source": i.source,
                "kind": i.kind,
                "public_key": i.public,
                "listen_port": i.listen_port or None,
                "addresses": [str(a) for a in i.addresses],
                "peers": [
                    {
                        "public_key": p.public,
                        "name": p.name or None,
                        "endpoint": p.endpoint_text or None,
                        "allowed_ips": [str(n) for n in p.nets()],
                        "persistent_keepalive": p.keepalive or None,
                        "preshared_key": p.psk is not None,
                        **(
                            {"latest_handshake": p.handshake or None, "rx_bytes": p.rx, "tx_bytes": p.tx}
                            if i.kind == LIVE
                            else {}
                        ),
                    }
                    for p in i.peers
                ],
            }
            for i in interfaces
        ],
        "findings": [f.to_dict() for f in ordered(findings)],
    }
    return json.dumps(doc, indent=2)


def render_nagios(interfaces: Sequence[Interface], findings: Sequence[Finding]) -> str:
    c = counts(findings)
    top = [f for f in ordered(findings) if f.severity != INFO]
    text = f"WG-AUDIT {STATUS_NAMES[exit_code(findings)]} - {_summary(interfaces, findings)}"
    if top:
        text += ": " + "; ".join(" ".join(x for x in (f.interface, f.peer, f.code) if x) for f in top[:5])
        if len(top) > 5:
            text += f"; +{len(top) - 5} more"
    perf = f"critical={c[CRITICAL]} warning={c[WARNING]} unknown={c[UNKNOWN]}"
    return f"{text.replace('|', '/')} | {perf}"
