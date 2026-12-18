import os

import pytest

from wg_audit.checks import CODES, run_all
from wg_audit.parse import load_config, parse_dump, parse_wg_conf

from .conftest import conf, dump_iface, dump_peer, key, peer, pub

NOW = 1_800_000_000


def audit(*texts, dump=None, **kw):
    """Findings for configurations named wg0, wg1... on one host."""
    items = [parse_wg_conf(t, f"wg{n}.conf", f"wg{n}", "h") for n, t in enumerate(texts)]
    if dump:
        items += parse_dump(dump, "dump")
    out = run_all(items, NOW, **kw)
    assert all(f.code in CODES for f in out)
    return out


def sev(findings, code):
    return [f.severity for f in findings if f.code == code]


def actionable(findings):
    return [f.code for f in findings if f.severity != "info"]


def test_clean_server_and_client():
    server = conf(peer("a", "10.0.0.2/32"), peer("b", "10.0.0.3/32, 192.168.7.0/24"))
    assert actionable(audit(server)) == []
    client = conf(
        peer("srv", "10.0.0.0/24", "Endpoint = 203.0.113.1:51820\nPersistentKeepalive = 25"),
        iface="Address = 10.0.0.2/24",
    )
    assert actionable(audit(client)) == []


def test_duplicate_prefix_after_masking():
    f = audit(conf(peer("a", "10.0.0.2/24"), peer("b", "10.0.0.3/24")))
    assert sev(f, "allowedips-host-bits") == ["warning"] * 2
    (dup,) = [x for x in f if x.code == "allowedips-duplicate"]
    assert dup.severity == "critical" and dup.peer_key == pub("b") and pub("a")[:8] in dup.message


def test_overlap_is_grouped_by_outer_prefix():
    f = audit(conf(peer("a", "10.5.0.0/16"), *(peer(f"p{n}", f"10.5.0.{n}/32") for n in range(1, 30))))
    (o,) = [x for x in f if x.code == "allowedips-overlap"]
    assert o.peer_key == pub("a") and "and 26 more" in o.message


def test_default_route_is_broad_not_an_overlap():
    f = audit(conf(peer("a", "0.0.0.0/1, 128.0.0.0/1"), peer("b", "10.0.0.2/32")))
    assert sev(f, "allowedips-broad") == ["warning"]
    f = audit(conf(peer("a", "0.0.0.0/0, ::/0"), peer("b", "10.0.0.2/32")))
    assert actionable(f) == ["allowedips-broad"]


def test_own_prefixes_nested_on_one_peer_are_fine():
    assert actionable(audit(conf(peer("a", "10.5.0.0/16, 10.5.1.0/24, 10.5.0.0/16")))) == []


def test_full_tunnel_client():
    ep = "Endpoint = 203.0.113.1:51820\nPersistentKeepalive = 25"
    f = audit(conf(peer("s", "0.0.0.0/0", ep), iface="Address = 10.0.0.2/32"))
    assert actionable(f) == ["ipv6-not-tunnelled"]  # wg-quick handles the route to the endpoint
    # wg-quick does not recognise the split default route: the endpoint loops.
    f = audit(conf(peer("s", "0.0.0.0/1, 128.0.0.0/1, ::/0", ep), iface="Address = 10.0.0.2/32"))
    assert sev(f, "endpoint-routed-into-tunnel") == ["critical"]
    for extra in ("FwMark = 0x1234", "Table = off"):
        f = audit(conf(peer("s", "203.0.113.0/24", ep), iface=f"Address = 10.0.0.2/32\n{extra}"))
        assert sev(f, "endpoint-routed-into-tunnel") == []


def test_roles():
    f = audit(conf(peer("a", "10.0.0.2/32"), iface="Address = 10.0.0.1/24"))
    assert actionable(f) == ["no-initiator"]
    ep = "Endpoint = vpn.example.net:51820"
    assert actionable(audit(conf(peer("a", "10.0.0.2/32", ep), iface=""))) == ["keepalive-missing"]
    assert actionable(audit(conf(peer("a", "10.0.0.2/32", ep)))) == []
    assert actionable(audit(conf(peer("a", "10.0.0.2/32", ep)), behind_nat=True)) == ["keepalive-missing"]
    assert sev(audit(conf(peer("a", "10.0.0.2/32", "PersistentKeepalive = 600"))), "keepalive-long") == ["info"]


def test_addresses_and_mtu():
    assert actionable(audit(conf(peer("a", "10.0.0.1/32")))) == ["peer-claims-own-address"]
    p = peer("a", "10.0.0.2/32")
    assert sev(audit(conf(p, iface="ListenPort=1\nMTU=1200\nAddress=fd00::1/64")), "mtu") == ["critical"]
    assert sev(audit(conf(p, iface="ListenPort=1\nMTU=1200\nAddress=10.0.0.1/24")), "mtu") == []
    assert sev(audit(conf(p, iface="ListenPort=1\nMTU=1500")), "mtu") == ["warning"]


def test_peer_keys():
    f = audit(conf(peer("self", "10.0.0.2/32"), peer("a", "10.0.0.3/32"), peer("a", "10.0.0.4/32")))
    assert sorted(actionable(f)) == ["peer-duplicate", "peer-is-self"]
    assert actionable(audit(conf(peer("a")))) == ["allowedips-empty"]


def test_reused_keys():
    a = conf(peer("b", "10.0.0.2/32", f"PresharedKey = {key('psk')}"), private="a", iface="ListenPort = 1")
    b = conf(peer("a", "10.0.0.1/32", f"PresharedKey = {key('psk')}"), private="b", iface="ListenPort = 2")
    assert actionable(audit(a, b)) == []  # both ends of one tunnel
    c = conf(peer("c", "10.0.0.9/32", f"PresharedKey = {key('psk')}"), private="a", iface="ListenPort = 3")
    f = audit(a, b, c)
    assert sev(f, "private-key-reused") == ["critical"] and sev(f, "preshared-key-reused") == ["warning"]
    assert not any(key("psk") in x.message or key("a") in x.message for x in f)


def test_same_host_conflicts():
    f = audit(conf(peer("a", "10.0.0.2/32"), private="x"), conf(peer("b", "10.0.0.2/32"), private="y"))
    assert sorted(actionable(f)) == ["listen-port-conflict", "route-conflict"]


@pytest.mark.parametrize(
    "kw, expect, want",
    [
        (dict(handshake=NOW - 100, keepalive="25", endpoint="192.0.2.1:1"), (), []),
        (dict(handshake=NOW - 400, keepalive="25", endpoint="192.0.2.1:1"), (), [("handshake-stale", "warning")]),
        (dict(handshake=NOW - 400), (), []),  # silence is normal without keepalive
        (dict(handshake=NOW - 400), ("all",), [("handshake-stale", "critical")]),
        (dict(), (), [("handshake-never", "info")]),
        (dict(), (pub("a"),), [("handshake-never", "critical")]),
        (dict(keepalive="25"), (), [("handshake-never", "info")]),  # roaming peer not yet connected
        (dict(keepalive="25", endpoint="192.0.2.1:1", tx=148), (), [("handshake-never", "warning")]),
        (dict(handshake=NOW + 4000), (), [("handshake-in-future", "unknown")]),
    ],
)
def test_live(kw, expect, want):
    f = audit(dump=dump_iface() + dump_peer("a", "10.0.0.2/32", psk=key("psk"), **kw), expect_up=expect)
    assert [(x.code, x.severity) for x in f] == want
    if kw.get("tx"):
        assert "none received" in f[0].message


def test_expected_peer_missing_or_named_by_the_file():
    d = dump_iface() + dump_peer("a", "10.0.0.2/32")
    f = audit(dump=d, expect_up=["nobody"])
    assert sev(f, "handshake-never")[0] == "critical"
    f = audit(conf("# lyon\n" + peer("a", "10.0.0.2/32")), dump=d, expect_up=["lyon"])
    assert [x.peer for x in f if x.severity == "critical"] == [f"lyon ({pub('a')[:8]}...)"]


def test_drift():
    c = conf(
        peer("a", "10.0.0.2/32, 10.9.0.0/24", f"PresharedKey = {key('psk')}\nPersistentKeepalive = 25"),
        peer("b", "10.0.0.3/32"),
    )
    d = dump_iface(private="other", port=1) + dump_peer("a", "10.0.0.2/32,10.8.0.0/24") + dump_peer("c", "10.0.0.4/32")
    text = "\n".join(x.message for x in audit(c, dump=d) if x.code == "config-drift")
    for part in (
        "private key is not the one",
        "port 1, the file says 51820",
        "not active: 10.9.0.0/24",
        "not in the file: 10.8.0.0/24",
        "PersistentKeepalive is off, the file says 25",
        "PresharedKey missing from",
        "in the file but not running",
        "running but not in the file",
    ):
        assert part in text
    assert len(text.splitlines()) == 8


def test_drift_uses_kernel_semantics():
    psk = f"PresharedKey = {key('psk')}"
    # Duplicate prefix: last peer wins. Repeated peer: AllowedIPs replaced, rest merged.
    c = conf(
        peer("a", "10.0.0.2/32, 10.0.0.9/32", psk), peer("b", "10.0.0.2/32"), peer("a", "10.0.0.8/32"),
        peer("self", "10.0.0.7/32"),
    )  # fmt: skip
    d = dump_iface() + dump_peer("a", "10.0.0.8/32", psk=key("psk")) + dump_peer("b", "10.0.0.2/32")
    assert sev(audit(c, dump=d), "config-drift") == []


def test_ambiguous_and_unmatched_names():
    c = parse_wg_conf(conf(peer("a", "10.0.0.2/32")), "x/wg0.conf", "wg0", "x")
    c2 = parse_wg_conf(conf(peer("a", "10.0.0.2/32"), private="z"), "y/wg0.conf", "wg0", "y")
    lives = parse_dump(dump_iface() + dump_iface("wg9", "q", 2), "d")
    f = run_all([c, c2, *lives], NOW)
    assert sev(f, "config-drift") == ["unknown"] and sev(f, "interface-without-config") == ["info"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_permissions(write, tmp_path):
    text = conf(peer("a", "10.0.0.2/32"))
    tmp_path.chmod(0o700)

    def perms(i):
        return [f.severity for f in run_all([i], NOW) if f.code == "private-key-readable"]

    assert perms(load_config(write("wg0.conf", text, 0o600))) == []
    assert perms(load_config(write("wg1.conf", text, 0o640))) == ["info"]
    assert perms(load_config(write("wg2.conf", text, 0o644))) == ["warning"]  # directory is 0700
    no_key = text.replace(f"PrivateKey = {key('self')}\n", "")
    assert perms(load_config(write("wg3.conf", no_key, 0o644))) == []
    secret = write("k", key("self"), 0o640)
    unit = f"[NetDev]\nName=wg4\nKind=wireguard\n[WireGuard]\nPrivateKeyFile={secret}\nListenPort=1\n"
    i = load_config(write("wg4.netdev", unit, 0o644))
    assert perms(i) == []  # no secret in the unit, group access is needed by networkd
    os.chmod(secret, 0o644)
    assert perms(i) == ["warning"]


def test_world_readable_is_critical(monkeypatch, write):
    monkeypatch.setattr("wg_audit.checks._blocked_by_directory", lambda _p: False)
    i = load_config(write("wg0.conf", conf(peer("a", "10.0.0.2/32")), 0o644))
    assert sev(run_all([i], NOW), "private-key-readable") == ["critical"]
