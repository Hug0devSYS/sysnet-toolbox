import ipaddress
import struct

import pytest
from conftest import LEGIT2_MAC, LEGIT_MAC, ROGUE_MAC, ROUTER_MAC, advertise_frame, ip4, offer_frame

from rogue_dhcp import dhcp4
from rogue_dhcp.analysis import AllowList, AllowListError, Collector, analyse, exit_code

LEGIT_DUID = bytes.fromhex("000100012c3b4a5b525400000001")
ROGUE_DUID = bytes.fromhex("00030001020000000066")


def allow(*entries):
    a = AllowList()
    for e in entries:
        a.add(e)
    return a


def collect(*frames, families=(4, 6)):
    c = Collector(families)
    for i, f in enumerate(frames):
        c.feed_frame(1000.0 + i, f)
    return c


def codes(findings):
    return sorted(f.code for f in findings)


# --- allow-list ---------------------------------------------------------------


def test_allow_list_entry_kinds():
    a = allow(
        "10.0.0.1",
        "10.1.0.0/24",
        "fe80::1",
        "ip:10.2.0.1",
        "net:2001:db8::/64",
        "mac:52:54:00:00:00:01",
        "5254.0000.0002",
        "duid:00:01:00:01:2c:3b:4a:5b:52:54:00:00:00:01",
        "00030001020000000066",
        "  # comment only",
    )
    assert {str(n) for n in a.networks} == {
        "10.0.0.1/32",
        "10.1.0.0/24",
        "fe80::1/128",
        "10.2.0.1/32",
        "2001:db8::/64",
    }
    assert a.macs == {"52:54:00:00:00:01", "52:54:00:00:00:02"}
    assert a.duids == {LEGIT_DUID.hex(), ROGUE_DUID.hex()}
    assert a.has_identity(4) and a.has_identity(6)


@pytest.mark.parametrize("entry", ["10.0.0.300", "mac:52:54", "duid:zz", "hello", "duid:0001"])
def test_allow_list_rejects(entry):
    with pytest.raises(AllowListError, match="invalid allow-list entry"):
        allow(entry)


def test_allow_file(tmp_path):
    p = tmp_path / "allow"
    p.write_text("# DHCP servers\n10.0.0.1 10.0.0.2  # failover pair\n\nmac:52:54:00:00:00:01\n")
    a = AllowList()
    a.load_file(str(p))
    assert len(a.networks) == 2 and len(a.macs) == 1
    p.write_text("10.0.0.1\nbogus\n")
    with pytest.raises(AllowListError, match=r"allow:2: invalid"):
        AllowList().load_file(str(p))
    with pytest.raises(AllowListError, match="No such file"):
        AllowList().load_file(str(tmp_path / "missing"))


# --- classification -----------------------------------------------------------


def test_authorised_server_only():
    c = collect(offer_frame("10.20.0.1"))
    f = analyse(c, allow("10.20.0.1"))
    assert f == [] and exit_code(f) == 0
    assert c.servers[(4, "10.20.0.1")].status == "authorized"


def test_rogue_server_is_critical():
    c = collect(offer_frame("10.20.0.1"), offer_frame("10.20.0.66", src_mac=ROGUE_MAC, router="10.20.0.66"))
    f = analyse(c, allow("10.20.0.1"))
    rogue = [x for x in f if x.code == "rogue-server"]
    assert len(rogue) == 1 and rogue[0].severity == "critical"
    assert "10.20.0.66" in rogue[0].message and "02:00:00:00:00:66" in rogue[0].message
    assert "router 10.20.0.66" in rogue[0].message
    assert exit_code(f) == 2


def test_spoofed_server_identifier():
    # The rogue claims the legitimate server identifier.
    c = collect(offer_frame("10.20.0.1"), offer_frame("10.20.0.1", src_mac=ROGUE_MAC, src_ip="10.20.0.66"))
    f = analyse(c, allow("10.20.0.1", "mac:52:54:00:00:00:01"))
    assert codes(f) == ["spoofed-server"] and "02:00:00:00:00:66" in f[0].message


def test_same_server_id_from_two_macs_without_mac_policy():
    c = collect(offer_frame("10.20.0.1"), offer_frame("10.20.0.1", src_mac=ROGUE_MAC))
    assert codes(analyse(c, allow("10.20.0.1"))) == ["server-id-multiple-macs"]
    assert codes(analyse(c, AllowList())) == ["server-id-multiple-macs"]


def test_relayed_offers_from_two_routers_are_normal():
    # VRRP pair both relaying for the same server: two MACs, but relayed.
    f1 = offer_frame("10.0.0.10", src_mac=ROUTER_MAC, src_ip="10.20.0.252", giaddr="10.20.0.252")
    f2 = offer_frame("10.0.0.10", src_mac=LEGIT2_MAC, src_ip="10.20.0.253", giaddr="10.20.0.253")
    c = collect(f1, f2)
    f = analyse(c, allow("10.0.0.10"))
    assert f == []
    srv = c.servers[(4, "10.0.0.10")]
    assert srv.relays == {"10.20.0.252", "10.20.0.253"}
    assert srv.source_ips == {"10.20.0.252", "10.20.0.253"}


def test_mac_only_allow_list():
    c = collect(offer_frame("10.20.0.1"), offer_frame("10.20.0.66", src_mac=ROGUE_MAC))
    f = analyse(c, allow("mac:52:54:00:00:00:01"))
    assert codes(f) == ["rogue-server"]
    assert c.servers[(4, "10.20.0.1")].status == "authorized"


def test_no_allow_list_inventory_mode():
    c = collect(offer_frame("10.20.0.1"))
    assert analyse(c, AllowList()) == []
    assert c.servers[(4, "10.20.0.1")].status == "unknown"
    c = collect(offer_frame("10.20.0.1"), offer_frame("10.20.0.66", src_mac=ROGUE_MAC))
    f = analyse(c, AllowList())
    assert codes(f) == ["multiple-servers"] and exit_code(f) == 1


def test_dhcpv6_rogue_with_ipv4_only_allow_list():
    """An allow-list makes the policy strict for both families."""
    c = collect(offer_frame("10.20.0.1"), advertise_frame(ROGUE_DUID, src_mac=ROGUE_MAC, src_ip="fe80::66"))
    f = analyse(c, allow("10.20.0.1"))
    assert codes(f) == ["rogue-server"]
    assert "DHCPv6" in f[0].message and "DUID-LL 02:00:00:00:00:66" in f[0].message


def test_dhcpv6_allowed_by_duid_or_source_address():
    adv = advertise_frame(LEGIT_DUID)
    assert analyse(collect(adv), allow("duid:" + LEGIT_DUID.hex())) == []
    assert analyse(collect(adv), allow("fe80::5054:ff:fe00:1")) == []
    assert codes(analyse(collect(adv), allow("fe80::99"))) == ["rogue-server"]


def test_dhcpv6_inconsistent_dns():
    c = collect(
        advertise_frame(LEGIT_DUID),
        advertise_frame(ROGUE_DUID, src_mac=LEGIT2_MAC, src_ip="fe80::2", dns="fd00::66"),
    )
    f = analyse(c, AllowList())
    assert "inconsistent-options" in codes(f) and "multiple-servers" in codes(f)


def test_inconsistent_options_between_authorised_servers():
    c = collect(
        offer_frame("10.20.0.1", router="10.20.0.254"),
        offer_frame("10.20.0.2", src_mac=LEGIT2_MAC, router="10.20.0.253", yiaddr="10.20.0.170"),
    )
    f = analyse(c, allow("10.20.0.1", "10.20.0.2"))
    assert codes(f) == ["inconsistent-options"]
    assert f[0].details["differences"]["router"] == {
        "10.20.0.1": ["10.20.0.254"],
        "10.20.0.2": ["10.20.0.253"],
    }


def test_different_subnets_are_not_compared():
    c = collect(
        offer_frame("10.0.0.10", router="10.20.0.254", giaddr="10.20.0.254", src_ip="10.20.0.254"),
        offer_frame("10.0.0.11", router="10.30.0.254", yiaddr="10.30.0.10", giaddr="10.30.0.254"),
    )
    assert analyse(c, allow("10.0.0.10", "10.0.0.11")) == []


def test_router_outside_subnet():
    c = collect(offer_frame("10.20.0.1", router="10.99.0.1"))
    assert codes(analyse(c, allow("10.20.0.1"))) == ["router-outside-subnet"]


def test_wide_classless_routes_tunnelvision():
    routes = b"\x01\x00" + ip4("10.20.0.66") + b"\x01\x80" + ip4("10.20.0.66")
    c = collect(offer_frame("10.20.0.1", extra=[(dhcp4.OPT_CLASSLESS_ROUTES, routes)]))
    f = analyse(c, allow("10.20.0.1"))
    assert codes(f) == ["wide-static-routes"] and "0.0.0.0/1, 128.0.0.0/1" in f[0].message
    # A plain default route or specific routes are fine.
    ok = b"\x00" + ip4("10.20.0.254") + b"\x10\x0a\x01" + ip4("10.20.0.250")
    c = collect(offer_frame("10.20.0.1", extra=[(dhcp4.OPT_CLASSLESS_ROUTES, ok)]))
    assert analyse(c, allow("10.20.0.1")) == []


def test_wpad_severity_depends_on_status():
    wpad = [(dhcp4.OPT_WPAD, b"http://wpad.corp/wpad.dat")]
    c = collect(offer_frame("10.20.0.1", extra=wpad))
    f = analyse(c, allow("10.20.0.1"))
    assert [(x.code, x.severity) for x in f] == [("wpad-offered", "info")]
    f = analyse(c, allow("10.20.0.2"))
    assert ("wpad-offered", "warning") in [(x.code, x.severity) for x in f]


def test_bootp_reply_without_server_identifier():
    c = collect(offer_frame("10.20.0.9", msg_type=None, with_sid=False))
    f = analyse(c, allow("10.20.0.1"))
    assert codes(f) == ["no-server-identifier", "rogue-server"]
    assert "(BOOTP)" in [x for x in f if x.code == "no-server-identifier"][0].message


def test_nak_from_rogue():
    c = collect(offer_frame("10.20.0.66", src_mac=ROGUE_MAC, msg_type=dhcp4.NAK, yiaddr="0.0.0.0"))
    f = analyse(c, allow("10.20.0.1"))
    assert codes(f) == ["rogue-server"] and "1 NAK" in f[0].message


def test_probe_answers_and_silent_peer():
    c = Collector()
    c.add_probe(4, 0x1234)
    c.add_probe(6, 0xABCDEF)
    c.feed_frame(1.0, offer_frame("10.20.0.1", xid=0x1234))
    c.feed_frame(2.0, offer_frame("10.20.0.1", xid=0x9999))  # someone else's offer
    f = analyse(c, allow("10.20.0.1", "10.20.0.2", "10.0.0.0/8"), probed=[4, 6])
    assert codes(f) == ["authorized-silent", "no-answer"]
    silent = [x for x in f if x.code == "authorized-silent"][0]
    assert silent.server == "10.20.0.2" and silent.severity == "warning"
    assert [x for x in f if x.code == "no-answer"][0].severity == "info"  # DHCPv6
    assert c.servers[(4, "10.20.0.1")].answered_probe


def test_no_dhcpv4_answer_is_a_warning():
    f = analyse(Collector(), AllowList(), probed=[4])
    assert [(x.code, x.severity) for x in f] == [("no-answer", "warning")] and exit_code(f) == 1


def test_client_traffic_and_decode_errors():
    c = Collector()
    # A relay forwarding a client DISCOVER (67 -> 67) is client traffic.
    from rogue_dhcp import packet

    relayed = packet.build_ipv4_udp_frame(
        ROUTER_MAC, LEGIT_MAC, "10.20.0.254", "10.0.0.10", 67, 67, dhcp4.build_discover(1, ROUTER_MAC)
    )
    assert c.feed_frame(1.0, relayed) is None and c.client_messages == 1
    bad = packet.build_ipv4_udp_frame(ROGUE_MAC, LEGIT_MAC, "10.0.0.1", "10.0.0.2", 67, 68, b"\x02" * 50)
    assert c.feed_frame(1.0, bad) is None
    assert c.feed_frame(1.0, b"\x00" * 10) is None
    f = analyse(c, AllowList())
    assert codes(f) == ["decode-errors"] and f[0].details["errors"]


def test_family_filter():
    c = collect(offer_frame("10.20.0.1"), advertise_frame(LEGIT_DUID), families=(6,))
    assert list(c.servers) == [(6, LEGIT_DUID.hex())]


def test_server_to_dict_and_config():
    c = collect(offer_frame("10.20.0.1"))
    d = c.servers[(4, "10.20.0.1")].to_dict()
    assert d["config"]["offered"] == "10.20.0.150/24"
    assert d["messages"] == {"OFFER": 1} and d["source_macs"] == ["52:54:00:00:00:01"]
    assert ipaddress.ip_address(d["source_ips"][0])


def test_offer_with_bad_mask_keeps_plain_address():
    c = collect(offer_frame("10.20.0.1", mask="255.0.255.0"))
    assert c.observations[0].offered == "10.20.0.150"


def test_xid_field_kept():
    c = collect(offer_frame("10.20.0.1", xid=0xCAFE))
    assert c.observations[0].xid == 0xCAFE
    assert struct.pack("!I", 0xCAFE)
