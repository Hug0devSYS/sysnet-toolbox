import ipaddress
import json

import pytest
from conftest import World, http_error

from bgp_sanity import rpki
from bgp_sanity.model import (
    InputError,
    merge_intents,
    parse_asn,
    parse_intent_file,
    parse_intent_spec,
    parse_prefix,
    special_asn,
    special_prefix,
)
from bgp_sanity.ripestat import Client, QueryError, record_name

N = ipaddress.ip_network


# -- model -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text,value",
    [("AS3333", 3333), ("as3333", 3333), ("3333", 3333), (3333, 3333), ("1.10", 65546), ("AS4294967295", 4294967295)],
)
def test_parse_asn(text, value):
    assert parse_asn(text) == value


@pytest.mark.parametrize("text", ["AS", "ASX", "-1", "4294967296", "65536.1", "1.2.3", True, "AS 1"])
def test_parse_asn_rejects(text):
    with pytest.raises(InputError):
        parse_asn(text)


def test_special_asn():
    assert special_asn(3333) is None
    assert "RFC 7607" in special_asn(0)
    assert "private" in special_asn(64512)
    assert "private" in special_asn(4200000000)
    assert "AS_TRANS" in special_asn(23456)
    assert "documentation" in special_asn(64500)
    assert special_asn(64495) is None


def test_parse_prefix_strict():
    assert parse_prefix(" 193.0.0.0/21 ") == N("193.0.0.0/21")
    with pytest.raises(InputError, match="host bits"):
        parse_prefix("193.0.0.1/21")
    with pytest.raises(InputError, match="without length"):
        parse_prefix("193.0.0.0")


@pytest.mark.parametrize(
    "prefix,expect",
    [
        ("193.0.0.0/21", None),
        ("2001:67c:2e8::/48", None),
        ("10.1.0.0/16", "RFC 1918"),
        ("100.64.0.0/10", "RFC 6598"),
        ("0.0.0.0/0", "covers"),
        ("2001:db8:1::/48", "documentation"),
        ("4000::/16", "2000::/3"),
        ("fd00::/8", "unique local"),
        ("3fff:1::/32", "RFC 9637"),
    ],
)
def test_special_prefix(prefix, expect):
    why = special_prefix(N(prefix))
    if expect is None:
        assert why is None
    else:
        assert expect in why


def test_intent_spec():
    it = parse_intent_spec("193.0.0.0/21=AS3333,3333,AS1", [])
    assert it.origins == [3333, 1]
    it = parse_intent_spec("193.0.0.0/21", [64600])
    assert it.origins == [64600]
    with pytest.raises(InputError, match="no origin"):
        parse_intent_spec("193.0.0.0/21", [])
    with pytest.raises(InputError, match="no origin AS after"):
        parse_intent_spec("193.0.0.0/21=", [1])


def test_intent_file():
    text = """
# comment
193.0.0.0/21 AS3333
193.0.10.0/23  optional   # backup
2001:67c:2e8::/48 AS3333,AS1 more-specifics=2001:67c:2e8::/49
"""
    intents = parse_intent_file(text, "f", [64600])
    assert [str(i.prefix) for i in intents] == ["193.0.0.0/21", "193.0.10.0/23", "2001:67c:2e8::/48"]
    assert intents[1].optional and intents[1].origins == [64600]
    assert intents[2].origins == [3333, 1]
    assert intents[2].allow_more_specifics == [N("2001:67c:2e8::/49")]
    assert intents[0].source == "f:3"


@pytest.mark.parametrize(
    "line,msg",
    [
        ("193.0.0.0/21", "no origin"),
        ("193.0.0.0/21 ASX", "invalid AS"),
        ("193.0.0.1/21 AS1", "host bits"),
        ("193.0.0.0/21 AS1 more-specifics=10.0.0.0/24", "not a more-specific"),
        ("193.0.0.0/21 AS1 more-specifics=193.0.0.0/21", "not a more-specific"),
    ],
)
def test_intent_file_errors(line, msg):
    with pytest.raises(InputError, match=msg) as exc:
        parse_intent_file("\n" + line, "f.txt")
    assert "f.txt:2" in str(exc.value)


def test_merge_intents():
    a = parse_intent_file("193.0.0.0/21 AS1 optional\n10.0.0.0/8 AS2", "f")
    b = parse_intent_file("193.0.0.0/21 AS3", "g")
    m = merge_intents(a + b)
    assert [str(i.prefix) for i in m] == ["10.0.0.0/8", "193.0.0.0/21"]
    assert m[1].origins == [1, 3] and not m[1].optional


# -- RPKI ------------------------------------------------------------------


def V(p, ml, asn):
    return rpki.VRP(N(p), ml, asn)


@pytest.mark.parametrize(
    "route,origin,vrps,state",
    [
        ("193.0.0.0/21", 3333, [V("193.0.0.0/21", 21, 3333)], rpki.VALID),
        ("193.0.0.0/22", 3333, [V("193.0.0.0/21", 21, 3333)], rpki.INVALID_LENGTH),
        ("193.0.0.0/22", 3333, [V("193.0.0.0/21", 22, 3333)], rpki.VALID),
        ("193.0.0.0/21", 1, [V("193.0.0.0/21", 24, 3333)], rpki.INVALID_ASN),
        ("193.0.0.0/21", 3333, [V("193.0.0.0/22", 24, 3333)], rpki.NOT_FOUND),  # VRP is more specific
        ("193.0.0.0/21", 3333, [V("194.0.0.0/21", 24, 3333)], rpki.NOT_FOUND),
        ("193.0.0.0/21", 3333, [V("193.0.0.0/16", 16, 0)], rpki.INVALID_ASN),  # AS0
        ("193.0.0.0/21", 0, [V("193.0.0.0/16", 24, 0)], rpki.INVALID_ASN),  # AS0 never matches
        ("193.0.0.0/21", None, [V("193.0.0.0/16", 24, 3333)], rpki.INVALID_ASN),  # AS_SET
        # one matching VRP is enough, whatever the others say
        ("193.0.0.0/24", 3333, [V("193.0.0.0/16", 16, 3333), V("193.0.0.0/24", 24, 3333)], rpki.VALID),
        ("2001:db8::/48", 1, [V("2001:db8::/32", 48, 1)], rpki.VALID),
        ("2001:db8::/48", 1, [V("193.0.0.0/8", 32, 1)], rpki.NOT_FOUND),  # other family
    ],
)
def test_rfc6811(route, origin, vrps, state):
    assert rpki.validate(N(route), origin, vrps).state == state
    assert rpki.VRPSet(vrps).validate(N(route), origin).state == state


def test_vrpset_covering_and_within():
    s = rpki.VRPSet([V("10.0.0.0/8", 8, 1), V("10.1.0.0/16", 24, 2), V("10.1.2.0/24", 24, 3), V("10.1.0.0/16", 24, 2)])
    assert len(s) == 3
    assert {v.asn for v in s.covering(N("10.1.2.0/24"))} == {1, 2, 3}
    assert {v.asn for v in s.covering(N("10.2.0.0/16"))} == {1}
    assert {v.asn for v in s.within(N("10.1.0.0/16"))} == {2, 3}


def test_load_vrps_formats():
    rpki_client = json.dumps(
        {
            "metadata": {"buildtime": "x"},
            "roas": [
                {"asn": 3333, "prefix": "193.0.0.0/21", "maxLength": 21, "ta": "ripe", "expires": 1},
                {"asn": "AS3333", "prefix": "2001:67c:2e8::/48", "maxLength": 48, "ta": "ripe"},
            ],
        }
    ).encode()
    s = rpki.load_vrps(rpki_client, "j")
    assert len(s) == 2 and s.validate(N("2001:67c:2e8::/48"), 3333).state == rpki.VALID
    csv_hdr = b"ASN,IP Prefix,Max Length,Trust Anchor\nAS3333,193.0.0.0/21,21,ripe\nAS1,10.0.0.0/8,,arin\n"
    s = rpki.load_vrps(csv_hdr, "c")
    assert s.validate(N("10.0.0.0/8"), 1).state == rpki.VALID
    assert s.validate(N("10.0.0.0/9"), 1).state == rpki.INVALID_LENGTH  # empty max length = prefix length
    s = rpki.load_vrps(b"3333,193.0.0.0/21,22\n", "plain")
    assert s.validate(N("193.0.0.0/22"), 3333).state == rpki.VALID


@pytest.mark.parametrize(
    "data,msg",
    [
        (b'{"roas": [{"asn": 1, "prefix": "10.0.0.0/8", "maxLength": 7}]}', "maxLength 7"),
        (b'{"roas": [{"asn": 1, "prefix": "10.0.0.0/8", "maxLength": 33}]}', "maxLength 33"),
        (b'{"roas": [{"asn": "x", "prefix": "10.0.0.0/8"}]}', "invalid AS"),
        (b'{"foo": 1}', "no 'roas'"),
        (b"{not json", "invalid JSON"),
        (b"ASN,Prefix\n1,10.0.0.0/8\n", "max length"),
        (b"\xff\xfe", "UTF-8"),
    ],
)
def test_load_vrps_errors(data, msg):
    with pytest.raises(InputError, match=msg):
        rpki.load_vrps(data, "f")


def test_ripestat_state_mapping():
    assert rpki.ripestat_state("valid") == rpki.VALID
    assert rpki.ripestat_state("Invalid_Length") == rpki.INVALID_LENGTH
    assert rpki.ripestat_state("unknown") == rpki.NOT_FOUND
    assert rpki.ripestat_state("invalid") == rpki.INVALID_ASN
    assert rpki.ripestat_state("weird") is None


# -- RIPEstat client -------------------------------------------------------


def test_client_success_and_memoisation(world: World):
    world.announce("193.0.0.0/21", 3333)
    c = world.client()
    a = c.get("routing-status", resource="193.0.0.0/21")
    b = c.get("routing-status", resource="193.0.0.0/21")
    assert a is b and world.calls_to("routing-status") == 1 and c.requests == 1


def test_client_retries_server_errors(world: World):
    sleeps = []
    attempts = []

    def flaky():
        attempts.append(1)
        return http_error(503)()

    world.fail["routing-status"] = flaky
    c = world.client(retries=2, sleep=sleeps.append, backoff=0.5)
    with pytest.raises(QueryError, match="HTTP 503.*after 3 attempts"):
        c.get("routing-status", resource="193.0.0.0/21")
    assert len(attempts) == 3 and sleeps == [0.5, 1.0]
    # failures are memoised too: no second burst of requests
    with pytest.raises(QueryError):
        c.get("routing-status", resource="193.0.0.0/21")
    assert len(attempts) == 3


def test_client_does_not_retry_client_errors(world: World):
    world.fail["routing-status"] = http_error(400)
    c = world.client(retries=3)
    with pytest.raises(QueryError, match="HTTP 400"):
        c.get("routing-status", resource="x")
    assert world.calls_to("routing-status") == 1


def test_client_timeout_then_success():
    calls = []

    def opener(req, timeout):
        calls.append(timeout)
        if len(calls) == 1:
            raise TimeoutError()
        return __import__("io").BytesIO(b'{"status": "ok", "data": {"x": 1}}')

    c = Client(opener=opener, retries=1, timeout=7, sleep=lambda s: None)
    assert c.get("x", resource="y") == {"x": 1}
    assert calls == [7, 7]


@pytest.mark.parametrize(
    "body,msg",
    [
        (b"<html>", "not JSON"),
        (b'{"status": "error", "messages": [["error", "Invalid resource"]], "data": {}}', "Invalid resource"),
        (b'{"status": "ok", "data": []}', "no data object"),
        (b"[]", "unexpected answer"),
    ],
)
def test_client_bad_answers(body, msg):
    c = Client(opener=lambda r, t: __import__("io").BytesIO(body), retries=0)
    with pytest.raises(QueryError, match=msg):
        c.get("routing-status", resource="1.0.0.0/24")


def test_record_and_replay(tmp_path, world: World):
    world.announce("193.0.0.0/21", 3333)
    rec = world.client(record_dir=str(tmp_path))
    live = rec.get("routing-status", resource="193.0.0.0/21")
    files = list(tmp_path.iterdir())
    assert [f.name for f in files] == [record_name("routing-status", {"resource": "193.0.0.0/21"})]
    replay = Client(replay_dir=str(tmp_path), opener=lambda r, t: pytest.fail("network used in replay"))
    assert replay.get("routing-status", resource="193.0.0.0/21") == live
    with pytest.raises(QueryError, match="not in replay directory"):
        replay.get("routing-status", resource="10.0.0.0/8")


def test_record_name_is_safe():
    name = record_name("rpki-validation", {"resource": "3333", "prefix": "2001:db8::/32"})
    assert "/" not in name and ":" not in name and name.endswith(".json")
    assert name != record_name("rpki-validation", {"resource": "3333", "prefix": "2001:db8::/33"})
