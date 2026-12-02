import io
import json

import pytest
from conftest import World, http_error

from bgp_sanity.cli import run

P = "193.0.0.0/21"


def healthy(world: World, prefix: str = P, asn: int = 3333) -> None:
    world.announce(prefix, asn)
    plen = int(prefix.split("/")[1])
    world.roas.append((prefix, plen, asn))
    world.route_object(prefix, asn, "RIPE")


def go(world: World, *argv, stdin: str = ""):
    out, err = io.StringIO(), io.StringIO()
    code = run(list(argv), stdout=out, stderr=err, stdin=io.StringIO(stdin), client=world.client())
    return code, out.getvalue(), err.getvalue()


def go_json(world: World, *argv, stdin: str = ""):
    code, out, err = go(world, "--json", *argv, stdin=stdin)
    assert err == ""
    doc = json.loads(out)
    assert doc["exit_code"] == code
    return code, doc


def codes(doc):
    return sorted({f["code"] for f in doc["findings"]})


def test_healthy_prefix(world):
    healthy(world)
    code, out, _ = go(world, f"{P}=AS3333")
    assert code == 0
    assert "OK - 1 prefix" in out
    assert "visibility 98.5% (330/335); RPKI valid" in out


def test_json_structure(world):
    healthy(world)
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 0 and doc["status"] == "OK" and doc["tool"] == "bgp-sanity"
    pfx = doc["prefixes"][0]
    assert pfx["prefix"] == P and pfx["announced"] is True
    assert pfx["visibility"] == {"ris_peers_seeing": 330, "total_ris_peers": 335, "percent": 98.5}
    assert pfx["rpki"]["AS3333"]["state"] == "valid"
    assert pfx["observed_origins"][0]["origin"] == "AS3333"
    assert doc["summary"]["ripestat_requests"] == 3


def test_rpki_invalid_length(world):
    healthy(world)
    world.roas[:] = [("193.0.0.0/20", 20, 3333)]
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 2 and "rpki-invalid" in codes(doc)
    msg = [f for f in doc["findings"] if f["code"] == "rpki-invalid"][0]["message"]
    assert "longer than the ROA maxLength" in msg and "193.0.0.0/20-20 AS3333" in msg


def test_rpki_invalid_asn_and_as0(world):
    healthy(world)
    world.roas[:] = [("193.0.0.0/16", 16, 0)]
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 2
    assert "AS0 ROA" in [f for f in doc["findings"] if f["code"] == "rpki-invalid"][0]["message"]


def test_rpki_not_found(world):
    healthy(world)
    world.roas.clear()
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 1 and codes(doc) == ["rpki-not-found"]


def test_loose_max_length(world):
    healthy(world)
    world.roas[:] = [(P, 24, 3333)]
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 1 and codes(doc) == ["roa-loose-max-length"]
    assert "14 more-specific(s)" in doc["findings"][0]["message"]  # 2 /22 + 4 /23 + 8 /24


def test_max_length_fully_used_is_fine(world):
    world.announce("193.0.0.0/23", 3333, more=[("193.0.0.0/24", 3333), ("193.0.1.0/24", 3333)])
    world.roas.append(("193.0.0.0/23", 24, 3333))
    world.route_object("193.0.0.0/23", 3333)
    world.route_object("193.0.0.0/24", 3333)
    world.route_object("193.0.1.0/24", 3333)
    code, doc = go_json(world, "193.0.0.0/23=AS3333", "193.0.0.0/24=AS3333", "193.0.1.0/24=AS3333")
    # the /24s themselves are not in world.routing: they are reported as not announced,
    # but the /23 ROA must not be flagged as loose
    assert "roa-loose-max-length" not in codes(doc)


def test_unexpected_origin_and_allow_origin(world):
    healthy(world)
    world.announce(P, 3333, 64496 + 100000)  # second origin
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 2 and "unexpected-origin" in codes(doc)
    msg = [f for f in doc["findings"] if f["code"] == "unexpected-origin"][0]["message"]
    assert "AS164496" in msg and "RPKI invalid" in msg
    code, doc = go_json(world, f"{P}=AS3333", "--allow-origin", "AS164496")
    assert code == 0, doc["findings"]


def test_foreign_more_specific(world):
    healthy(world)
    world.announce(P, 3333, more=[("193.0.4.0/24", 174)])
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 2
    f = [f for f in doc["findings"] if f["code"] == "foreign-more-specific"][0]
    assert f["prefix"] == "193.0.4.0/24" and "AS174" in f["message"] and "RPKI invalid asn" in f["message"]


def test_own_more_specific_invalid(world):
    healthy(world)
    world.announce(P, 3333, more=[("193.0.4.0/24", 3333)])
    world.route_object("193.0.4.0/24", 3333)
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 2
    assert codes(doc) == ["more-specific-rpki-invalid", "unplanned-more-specific"]


def test_own_more_specific_planned_in_intent_file(world):
    healthy(world)
    world.roas[:] = [(P, 24, 3333)]
    world.announce(P, 3333, more=[("193.0.4.0/24", 3333)])
    world.route_object("193.0.4.0/24", 3333)
    intent = f"{P} AS3333 more-specifics=193.0.4.0/24\n"
    code, doc = go_json(world, "--intent", "-", "--ignore", "roa-loose-max-length", stdin=intent)
    assert code == 0 and codes(doc) == []


def test_more_specific_without_irr(world):
    healthy(world)
    world.roas[:] = [(P, 24, 3333)]
    world.announce(P, 3333, more=[("193.0.4.0/24", 3333)])
    code, doc = go_json(world, f"{P}=AS3333", "--ignore", "roa-loose-max-length", "--ignore", "unplanned-more-specific")
    assert code == 1 and codes(doc) == ["irr-missing"]
    assert doc["findings"][0]["prefix"] == "193.0.4.0/24"


def test_not_announced_and_optional(world):
    world.roas.append((P, 21, 3333))
    world.route_object(P, 3333, in_bgp=False)
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 2 and codes(doc) == ["not-announced"]
    code, doc = go_json(world, "-f", "-", stdin=f"{P} AS3333 optional\n")
    assert code == 0 and [f["severity"] for f in doc["findings"]] == ["info"]


@pytest.mark.parametrize("seeing,code", [(300, 0), (200, 1), (100, 2)])
def test_visibility_thresholds(world, seeing, code):
    healthy(world)
    world.announce(P, 3333, seeing=seeing, total=335)
    got, doc = go_json(world, f"{P}=AS3333")
    assert got == code
    assert ("low-visibility" in codes(doc)) == (code != 0)


def test_visibility_custom_thresholds(world):
    healthy(world)
    world.announce(P, 3333, seeing=300, total=335)
    code, _ = go_json(world, f"{P}=AS3333", "--warn-visibility", "95", "--crit-visibility", "90")
    assert code == 2


def test_irr_checks(world):
    healthy(world)
    world.irr.clear()
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 1 and codes(doc) == ["irr-missing"]
    world.route_object(P, 3333, "RADB")
    world.route_object(P, 65000 + 7000, "RADB", "NTTCOM", in_bgp=False)  # stale object, AS72000
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 1 and codes(doc) == ["irr-non-authoritative", "irr-stale-origin"]
    code, doc = go_json(world, f"{P}=AS3333", "--no-irr")
    assert code == 0 and world.calls_to("prefix-routing-consistency") == 2


def test_special_prefix_and_asn_need_no_queries(world):
    code, doc = go_json(world, "10.0.0.0/8=AS3333", "193.0.0.0/21=AS64512")
    assert code == 2
    assert codes(doc) == ["not-announced", "special-origin", "special-prefix"]
    assert all(call != "rpki-validation" for call, _ in world.calls)
    assert not any(p.get("resource") == "10.0.0.0/8" for _, p in world.calls)


def test_too_specific(world):
    healthy(world, "193.0.0.0/25")
    code, doc = go_json(world, "193.0.0.0/25=AS3333")
    assert code == 1 and codes(doc) == ["too-specific"]


def test_ipv6(world):
    healthy(world, "2001:67c:2e8::/48")
    code, out, _ = go(world, "2001:67c:2e8::/48=AS3333")
    assert code == 0 and "visibility 98.5%" in out


def test_discovery_skips_withdrawn(world):
    healthy(world)
    healthy(world, "2001:67c:2e8::/48")
    world.announced[3333] = [
        {"prefix": P, "timelines": [{"starttime": "2026-11-18T08:00:00", "endtime": "2026-12-02T08:00:00"}]},
        {"prefix": "2001:67c:2e8::/48", "timelines": [{"starttime": "x", "endtime": "2026-12-02T00:00:00"}]},
        {"prefix": "193.0.24.0/24", "timelines": [{"starttime": "x", "endtime": "2026-11-20T00:00:00"}]},
    ]
    code, doc = go_json(world, "--asn", "AS3333")
    assert code == 0
    assert [p["prefix"] for p in doc["prefixes"]] == [P, "2001:67c:2e8::/48"]
    assert doc["prefixes"][0]["source"] == "announced by AS3333"


def test_discovery_nothing_announced(world):
    code, doc = go_json(world, "--asn", "AS3333")
    assert code == 2 and codes(doc) == ["not-announced"]


def test_discover_against_intent(world):
    healthy(world)
    healthy(world, "198.18.0.0/15")  # bogon, announced: must show as unexpected
    world.announced[3333] = [
        {"prefix": P, "timelines": []},
        {"prefix": "193.0.4.0/24", "timelines": []},  # covered by intent: reported by the parent check
        {"prefix": "185.0.0.0/22", "timelines": []},
    ]
    code, doc = go_json(world, "--asn", "3333", "--discover", f"{P}=AS3333")
    assert code == 1
    assert [(f["code"], f["prefix"]) for f in doc["findings"]] == [("unexpected-announcement", "185.0.0.0/22")]


def test_query_failure_is_unknown_unless_critical(world):
    healthy(world)
    world.fail["prefix-routing-consistency"] = http_error(500)
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 3 and codes(doc) == ["query-failed"]
    world.roas.clear()
    world.roas.append(("193.0.0.0/16", 16, 1))
    code, doc = go_json(world, f"{P}=AS3333")
    assert code == 2


def test_routing_status_failure(world):
    healthy(world)
    world.fail["routing-status"] = http_error(503)
    code, out, _ = go(world, f"{P}=AS3333")
    assert code == 3 and "visibility ?" in out and "UNKN query-failed" in out


def test_local_vrps(world, tmp_path):
    healthy(world)
    world.roas.clear()  # RIPEstat would say not found
    vrps = tmp_path / "vrps.json"
    vrps.write_text(json.dumps({"roas": [{"asn": "AS3333", "prefix": P, "maxLength": 21}]}))
    code, doc = go_json(world, f"{P}=AS3333", "--vrps", str(vrps))
    assert code == 0 and world.calls_to("rpki-validation") == 0
    assert "local VRPs" in doc["rpki_source"] and "(1 VRPs)" in doc["rpki_source"]


def test_nagios_output(world):
    healthy(world)
    world.roas.clear()
    code, out, _ = go(world, f"{P}=AS3333", "--nagios")
    first, *rest = out.splitlines()
    assert code == 1
    assert first.startswith("BGP-SANITY WARNING - 1 prefix, 1 warning: 193.0.0.0/21 rpki-not-found | prefixes=1")
    assert rest[0].startswith("WARNING rpki-not-found 193.0.0.0/21:")


def test_text_hides_info_unless_verbose(world):
    healthy(world)
    world.irr.clear()
    world.route_object(P, 3333, "RADB")
    code, out, _ = go(world, f"{P}=AS3333")
    assert code == 0 and "irr-non-authoritative" not in out and "1 informational finding hidden" in out
    code, out, _ = go(world, f"{P}=AS3333", "-v")
    assert "info irr-non-authoritative" in out and "origins seen: AS3333" in out


def test_min_severity(world):
    healthy(world)
    world.roas.clear()
    code, out, _ = go(world, f"{P}=AS3333", "--min-severity", "critical")
    assert code == 1 and "rpki-not-found" not in out


def test_max_prefixes(world):
    healthy(world)
    code, doc = go_json(world, f"{P}=AS3333", "194.0.0.0/22=AS3333", "--max-prefixes", "1")
    assert code == 3 and [p["prefix"] for p in doc["prefixes"]] == [P]


def test_parallel_equals_serial(world):
    for i in range(8):
        healthy(world, f"193.0.{i * 8}.0/21")
    world.roas[3] = ("193.0.24.0/21", 21, 1)
    args = [f"193.0.{i * 8}.0/21=AS3333" for i in range(8)]
    _, a = go_json(world, *args, "--workers", "1")
    _, b = go_json(world, *args, "--workers", "8")
    assert a["prefixes"] == b["prefixes"] and a["findings"] == b["findings"]


@pytest.mark.parametrize(
    "argv,msg",
    [
        ([], "nothing to check"),
        ([f"{P}=AS1", "--crit-visibility", "90"], "must not be above"),
        ([f"{P}"], "no origin AS"),
        ([f"{P}=AS1", "--discover"], "--discover needs"),
        ([f"{P}=AS1", "--replay", "/nonexistent"], "not a directory"),
        ([f"{P}=AS1", "--vrps", "/nonexistent"], "cannot read"),
        (["--intent", "-", "--vrps", "-"], "both read stdin"),
    ],
)
def test_usage_errors(world, argv, msg):
    code, out, err = go(world, *argv)
    assert code == 3 and msg in err and out == ""


@pytest.mark.parametrize(
    "argv", [["--ignore", "nope", P], ["--warn-visibility", "101", P], ["--workers", "0", P], ["--asn", "ASX"]]
)
def test_argparse_errors(world, argv, capsys):
    code, _, _ = go(world, *argv)
    assert code == 3


def test_list_codes(world):
    code, out, _ = go(world, "--list-codes")
    assert code == 0 and "rpki-invalid" in out and "irr-stale-origin" in out


def test_replay_end_to_end(world, tmp_path):
    healthy(world)
    out = io.StringIO()
    rec_client = world.client(record_dir=str(tmp_path))
    assert run([f"{P}=AS3333", "--json"], stdout=out, client=rec_client) == 0
    out2 = io.StringIO()
    code = run([f"{P}=AS3333", "--json", "--replay", str(tmp_path)], stdout=out2, stderr=io.StringIO())
    assert code == 0
    a, b = json.loads(out.getvalue()), json.loads(out2.getvalue())
    assert a["prefixes"] == b["prefixes"]
