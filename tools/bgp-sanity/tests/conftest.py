"""A fake RIPEstat: serves data calls from an in-memory routing 'world'.

The RPKI answer is computed here with a deliberately naive, independent
implementation of RFC 6811 so that the tool's own validator is not used to
produce its own test oracle.
"""

from __future__ import annotations

import io
import ipaddress
import json
import urllib.error
import urllib.parse
from typing import Callable, Dict, List, Optional, Tuple

import pytest

from bgp_sanity.ripestat import Client


class FakeResponse(io.BytesIO):
    pass


def naive_rov(prefix: str, origin: int, roas: List[Tuple[str, int, int]]) -> Tuple[str, list]:
    route = ipaddress.ip_network(prefix)
    covering = []
    for p, maxlen, asn in roas:
        n = ipaddress.ip_network(p)
        if n.version == route.version and route.subnet_of(n):
            covering.append((p, maxlen, asn))
    if not covering:
        return "unknown", []
    state = "invalid_asn"
    for _p, maxlen, asn in covering:
        if asn == origin and asn != 0:
            if route.prefixlen <= maxlen:
                state = "valid"
                break
            state = "invalid_length"
    out = [{"origin": str(a), "prefix": p, "max_length": m, "validity": "?"} for p, m, a in covering]
    return state, out


class World:
    def __init__(self) -> None:
        self.routing: Dict[str, dict] = {}
        self.roas: List[Tuple[str, int, int]] = []
        self.irr: Dict[str, List[dict]] = {}
        self.announced: Dict[int, List[dict]] = {}
        self.announced_end = "2026-12-02T08:00:00"
        self.fail: Dict[str, Callable[[], Exception]] = {}  # call name -> exception factory
        self.calls: List[Tuple[str, Dict[str, str]]] = []

    # helpers to populate the world
    def announce(
        self,
        prefix: str,
        *origins: int,
        seeing: int = 330,
        total: int = 335,
        more: Optional[List[Tuple[str, int]]] = None,
    ) -> None:
        fam = "v4" if ":" not in prefix else "v6"
        vis = {
            "v4": {"ris_peers_seeing": 0, "total_ris_peers": total},
            "v6": {"ris_peers_seeing": 0, "total_ris_peers": total},
        }
        vis[fam]["ris_peers_seeing"] = seeing
        self.routing[prefix] = {
            "resource": prefix,
            "visibility": vis,
            "origins": [{"origin": o, "route_objects": ["RIPE"]} for o in origins],
            "more_specifics": [{"prefix": p, "origin": o} for p, o in (more or [])],
            "less_specifics": [],
        }

    def route_object(self, prefix: str, origin: int, *sources: str, in_bgp: bool = True) -> None:
        self.irr.setdefault(prefix, []).append(
            {
                "prefix": prefix,
                "origin": origin,
                "asn_name": "TEST",
                "in_bgp": in_bgp,
                "in_whois": True,
                "irr_sources": list(sources or ("RIPE",)),
            }
        )

    # the HTTP side
    def handle(self, call: str, params: Dict[str, str]) -> dict:
        if call == "routing-status":
            data = self.routing.get(params["resource"])
            if data is None:
                total = 335
                data = {
                    "resource": params["resource"],
                    "visibility": {
                        "v4": {"ris_peers_seeing": 0, "total_ris_peers": total},
                        "v6": {"ris_peers_seeing": 0, "total_ris_peers": total},
                    },
                    "origins": [],
                    "more_specifics": [],
                    "less_specifics": [],
                }
            return data
        if call == "rpki-validation":
            state, roas = naive_rov(params["prefix"], int(params["resource"]), self.roas)
            return {
                "status": state,
                "validating_roas": roas,
                "prefix": params["prefix"],
                "resource": params["resource"],
            }
        if call == "prefix-routing-consistency":
            res = ipaddress.ip_network(params["resource"])
            routes = []
            for p, items in self.irr.items():
                n = ipaddress.ip_network(p)
                if n.version == res.version and n.subnet_of(res):
                    routes.extend(items)
            status = self.routing.get(params["resource"], {})
            seen = [(params["resource"], o["origin"]) for o in status.get("origins", [])]
            seen += [(m["prefix"], m["origin"]) for m in status.get("more_specifics", [])]
            for p, origin in seen:
                if not any(r["prefix"] == p and r["origin"] == origin for r in self.irr.get(p, [])):
                    routes.append({"prefix": p, "origin": origin, "in_bgp": True, "in_whois": False, "irr_sources": []})
            return {"resource": params["resource"], "routes": routes}
        if call == "announced-prefixes":
            asn = int(params["resource"][2:])
            return {
                "resource": str(asn),
                "prefixes": self.announced.get(asn, []),
                "query_starttime": "2026-11-18T08:00:00",
                "query_endtime": self.announced_end,
            }
        raise AssertionError(f"unexpected call {call}")

    def opener(self, req, timeout):
        url = urllib.parse.urlsplit(req.full_url)
        parts = url.path.strip("/").split("/")
        call = parts[-2]
        params = dict(urllib.parse.parse_qsl(url.query))
        assert params.pop("sourceapp") == "sysnet-toolbox-bgp-sanity"
        self.calls.append((call, params))
        if call in self.fail:
            raise self.fail[call]()
        body = {"status": "ok", "status_code": 200, "messages": [], "data": self.handle(call, params)}
        return FakeResponse(json.dumps(body).encode())

    def client(self, **kw) -> Client:
        kw.setdefault("sleep", lambda s: None)
        kw.setdefault("retries", 0)
        return Client(opener=self.opener, **kw)

    def calls_to(self, call: str) -> int:
        return sum(1 for c, _ in self.calls if c == call)


def http_error(code: int) -> Callable[[], Exception]:
    return lambda: urllib.error.HTTPError("https://x", code, "boom", {}, io.BytesIO(b"{}"))  # type: ignore[arg-type]


@pytest.fixture
def world() -> World:
    return World()
