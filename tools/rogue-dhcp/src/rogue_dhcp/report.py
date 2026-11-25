"""Text and JSON rendering."""

from __future__ import annotations

import json
import time
from typing import Dict, List, Optional

from . import __version__
from .analysis import Finding, Observation, Server

SEVERITY_LABEL = {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO"}
COLORS = {"critical": "\033[31;1m", "warning": "\033[33m", "info": "\033[36m"}
RESET = "\033[0m"


def _ts(value: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value)) if value else "-"


def _fmt_value(value: object) -> str:
    if isinstance(value, list):
        parts = []
        for item in value:
            if isinstance(item, dict):
                if "prefix" in item and "router" in item:
                    parts.append(f"{item['prefix']} via {item['router']}")
                elif "address" in item:
                    parts.append(str(item["address"]))
                elif "prefix" in item:
                    parts.append(str(item["prefix"]))
                elif "status" in item:
                    parts.append(f"status {item['status']}")
                else:
                    parts.append(json.dumps(item, sort_keys=True))
            else:
                parts.append(str(item))
        return ", ".join(parts)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return str(value)


def config_line(cfg: Dict[str, object]) -> str:
    labels = (
        ("offered", "offers"),
        ("addresses", "addresses"),
        ("delegated-prefixes", "prefixes"),
        ("router", "router"),
        ("dns-servers", "dns"),
        ("domain-name", "domain"),
        ("domain-search", "search"),
        ("lease-time", "lease"),
        ("classless-static-routes", "routes"),
        ("wpad", "wpad"),
        ("tftp-server", "tftp"),
        ("bootfile", "bootfile"),
        ("preference", "preference"),
        ("status", "status"),
        ("message", "message"),
    )
    parts = []
    for key, label in labels:
        if key in cfg:
            val = _fmt_value(cfg[key])
            if key == "lease-time":
                val += "s"
            parts.append(f"{label} {val}")
    return "; ".join(parts)


def event_line(obs: Observation, srv: Server, as_json: bool) -> str:
    """One line for --follow when a server is seen for the first time."""
    if as_json:
        return json.dumps(
            {
                "event": "new-server",
                "time": _ts(obs.ts),
                "status": srv.status,
                "server": srv.to_dict(),
                "message": obs.msg_type,
                "src_mac": obs.src_mac,
                "src_ip": obs.src_ip,
                "vlan": obs.vlan,
            },
            sort_keys=True,
        )
    vlan = f" vlan {obs.vlan}" if obs.vlan is not None else ""
    via = f" via relay {obs.relay}" if obs.relay else ""
    return (
        f"{_ts(obs.ts)} new {srv.family_name} server {srv.label} [{srv.status}] "
        f"mac {obs.src_mac} ip {obs.src_ip}{vlan}{via}: {obs.msg_type}"
        + (f"; {config_line(srv.last_config())}" if srv.last_config() else "")
    )


def render_text(
    meta: Dict[str, object],
    servers: List[Server],
    findings: List[Finding],
    color: bool = False,
    verbose: bool = False,
    observations: Optional[List[Observation]] = None,
) -> str:
    out: List[str] = []
    out.append(
        f"rogue-dhcp {__version__}: {meta['source']}, {meta['mode']}, "
        f"{meta['messages']} server message(s), {len(servers)} server(s)"
        + (" [interrupted]" if meta.get("interrupted") else "")
    )
    if meta.get("probes"):
        out.append(f"probes sent: {meta['probes']}")
    out.append("")
    if findings:
        for f in findings:
            label = SEVERITY_LABEL[f.severity]
            if color:
                label = f"{COLORS[f.severity]}{label}{RESET}"
            out.append(f"{label} {f.code}: {f.message}")
    elif meta.get("interrupted"):
        out.append("UNKNOWN: interrupted before the listening time elapsed, no finding so far")
    else:
        out.append("OK: no finding")
    if servers:
        out.append("")
        out.append("Servers:")
        for srv in servers:
            status = srv.status
            if color and status == "rogue":
                status = f"{COLORS['critical']}{status}{RESET}"
            out.append(f"  {srv.family_name} {srv.label}  [{status}]")
            macs = ", ".join(sorted(srv.source_macs)) or "-"
            out.append(f"      mac {macs}  ip {', '.join(sorted(srv.source_ips))}")
            extra = []
            if srv.relays:
                extra.append(f"via relay {', '.join(sorted(srv.relays))}")
            if srv.vlans:
                extra.append(f"vlan {', '.join(map(str, sorted(srv.vlans)))}")
            extra.append(", ".join(f"{t} x{n}" for t, n in sorted(srv.messages.items())))
            if srv.answered_probe:
                extra.append("answered probe")
            extra.append(f"seen {_ts(srv.first_seen)} .. {_ts(srv.last_seen)}")
            out.append("      " + "; ".join(extra))
            cfg = config_line(srv.last_config())
            if cfg:
                out.append(f"      {cfg}")
            for reason in srv.reasons:
                out.append(f"      ! {reason}")
    if verbose and observations:
        out.append("")
        out.append("Messages:")
        for obs in observations:
            vlan = f" vlan {obs.vlan}" if obs.vlan is not None else ""
            out.append(
                f"  {_ts(obs.ts)} {obs.msg_type:<9} from {obs.src_ip} ({obs.src_mac}){vlan} to {obs.dst_ip} "
                f"xid 0x{obs.xid:08x} client {obs.client or '-'}"
                + (f" offered {obs.offered}" if obs.offered else "")
                + (" [probe]" if obs.probe_reply else "")
            )
    return "\n".join(out) + "\n"


def render_json(
    meta: Dict[str, object],
    servers: List[Server],
    findings: List[Finding],
    code: int,
    observations: Optional[List[Observation]] = None,
) -> str:
    doc: Dict[str, object] = {
        "tool": "rogue-dhcp",
        "version": __version__,
        **meta,
        "exit_code": code,
        "servers": [s.to_dict() for s in servers],
        "findings": [f.to_dict() for f in findings],
    }
    if observations is not None:
        doc["messages"] = [
            {
                "time": _ts(o.ts),
                "family": o.family,
                "type": o.msg_type,
                "identity": o.identity,
                "src_mac": o.src_mac,
                "src_ip": o.src_ip,
                "dst_ip": o.dst_ip,
                "vlan": o.vlan,
                "relay": o.relay,
                "xid": o.xid,
                "client": o.client,
                "offered": o.offered,
                "probe_reply": o.probe_reply,
            }
            for o in observations
        ]
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"
