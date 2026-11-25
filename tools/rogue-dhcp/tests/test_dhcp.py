import struct

import pytest
from conftest import CLIENT_MAC, ip4, offer_payload

from rogue_dhcp import dhcp4, dhcp6

# --- DHCPv4 -----------------------------------------------------------------


def test_discover_layout():
    msg = dhcp4.build_discover(0xDEADBEEF, CLIENT_MAC)
    assert len(msg) == 300
    op, htype, hlen, hops, xid, secs, flags = struct.unpack("!BBBBIHH", msg[:12])
    assert (op, htype, hlen, hops, xid, secs) == (1, 1, 6, 0, 0xDEADBEEF, 0)
    assert flags == 0x8000  # broadcast flag: offers are broadcast
    assert msg[28:34] == CLIENT_MAC
    assert msg[236:240] == dhcp4.MAGIC_COOKIE
    parsed = dhcp4.parse(msg)
    assert parsed.msg_type == dhcp4.DISCOVER and not parsed.is_server_message
    assert parsed.options[dhcp4.OPT_VENDOR_CLASS] == dhcp4.PROBE_VENDOR_CLASS
    assert dhcp4.OPT_CLASSLESS_ROUTES in parsed.options[dhcp4.OPT_PARAM_REQUEST]
    # No client identifier, hostname or requested address: nothing to bind.
    for code in (61, 12, 50):
        assert code not in parsed.options
    with pytest.raises(ValueError):
        dhcp4.build_discover(1, b"\x00" * 5)


def test_offer_parsing_and_decoding():
    msg = dhcp4.parse(offer_payload("10.20.0.1"))
    assert msg.is_server_message and msg.type_name == "OFFER"
    assert msg.server_id == "10.20.0.1"
    assert msg.yiaddr == "10.20.0.150" and msg.chaddr == "52:54:00:00:00:99"
    dec = msg.decoded_options()
    assert dec["router"] == ["10.20.0.254"]
    assert dec["dns-servers"] == ["10.20.0.53"]
    assert dec["subnet-mask"] == "255.255.255.0"
    assert dec["lease-time"] == 600


@pytest.mark.parametrize(
    "mtype,name,server",
    [
        (dhcp4.ACK, "ACK", True),
        (dhcp4.NAK, "NAK", True),
        (dhcp4.FORCERENEW, "FORCERENEW", True),
        (None, "BOOTREPLY", True),
    ],
)
def test_server_message_types(mtype, name, server):
    msg = dhcp4.parse(offer_payload("10.0.0.1", msg_type=mtype))
    assert msg.type_name == name and msg.is_server_message is server


def test_relay_reply_from_port_67_is_not_a_server_message():
    msg = dhcp4.parse(dhcp4.build_discover(1, CLIENT_MAC))
    assert not msg.is_server_message


def test_option_concatenation_rfc3396():
    payload = dhcp4.build_reply(
        1,
        CLIENT_MAC,
        dhcp4.OFFER,
        options=[(dhcp4.OPT_DNS, ip4("10.0.0.1")), (dhcp4.OPT_DNS, ip4("10.0.0.2"))],
    )
    assert dhcp4.parse(payload).decoded_options()["dns-servers"] == ["10.0.0.1", "10.0.0.2"]


def test_option_overload_file_and_sname():
    file_opts = bytes([dhcp4.OPT_ROUTER, 4]) + ip4("10.0.0.254") + b"\xff"
    sname_opts = bytes([dhcp4.OPT_DOMAIN, 4]) + b"corp" + b"\xff"
    payload = dhcp4.build_reply(
        1,
        CLIENT_MAC,
        dhcp4.OFFER,
        options=[(dhcp4.OPT_OVERLOAD, b"\x03")],
        sname=sname_opts,
        file=file_opts,
    )
    msg = dhcp4.parse(payload)
    assert msg.decoded_options()["router"] == ["10.0.0.254"]
    assert msg.decoded_options()["domain-name"] == "corp"
    assert msg.sname == "" and msg.file == ""


def test_sname_and_file_text_are_escaped():
    payload = dhcp4.build_reply(1, CLIENT_MAC, dhcp4.OFFER, sname=b"tftp\x1b[31m", file=b"pxelinux.0")
    msg = dhcp4.parse(payload)
    assert msg.sname == "tftp\\x1b[31m" and msg.file == "pxelinux.0"


def test_domain_search_with_compression():
    # "corp.example." then "lab." + pointer to "corp.example." at offset 0.
    raw = b"\x04corp\x07example\x00" + b"\x03lab\xc0\x00"
    assert dhcp4.decode_dns_names(raw) == ["corp.example.", "lab.corp.example."]
    with pytest.raises(dhcp4.Dhcp4Error):
        dhcp4.decode_dns_names(b"\xc0\x00")  # pointer loop
    with pytest.raises(dhcp4.Dhcp4Error):
        dhcp4.decode_dns_names(b"\x04co")


def test_classless_static_routes_rfc3442():
    raw = (
        b"\x00"
        + ip4("10.0.0.1")  # default route
        + b"\x01\x00"
        + ip4("10.0.0.66")  # 0.0.0.0/1
        + b"\x18\x0a\x0b\x0c"
        + ip4("10.0.0.2")  # 10.11.12.0/24
        + b"\x20\xc0\xa8\x01\x01"
        + ip4("10.0.0.3")  # 192.168.1.1/32
    )
    assert dhcp4.decode_classless_routes(raw) == [
        ("0.0.0.0/0", "10.0.0.1"),
        ("0.0.0.0/1", "10.0.0.66"),
        ("10.11.12.0/24", "10.0.0.2"),
        ("192.168.1.1/32", "10.0.0.3"),
    ]
    with pytest.raises(dhcp4.Dhcp4Error):
        dhcp4.decode_classless_routes(b"\x21" + b"\x00" * 8)
    with pytest.raises(dhcp4.Dhcp4Error):
        dhcp4.decode_classless_routes(b"\x18\x0a\x0b")


def test_malformed_options_are_reported_not_fatal():
    payload = dhcp4.build_reply(1, CLIENT_MAC, dhcp4.OFFER, options=[(dhcp4.OPT_ROUTER, b"\x0a\x00\x00")])
    assert dhcp4.parse(payload).decoded_options()["router"] == {"malformed": "0a0000"}


@pytest.mark.parametrize(
    "payload,match",
    [
        (b"\x02" * 100, "shorter"),
        (b"\x05" + b"\x00" * 239 + dhcp4.MAGIC_COOKIE, "bad op"),
        (b"\x02" + b"\x00" * 235 + dhcp4.MAGIC_COOKIE + b"\x35\x05\x02", "overruns"),
        (b"\x02" + b"\x00" * 235 + dhcp4.MAGIC_COOKIE + b"\x35", "truncated option"),
    ],
)
def test_malformed_messages(payload, match):
    with pytest.raises(dhcp4.Dhcp4Error, match=match):
        dhcp4.parse(payload)


def test_server_id_absent_or_bad():
    assert dhcp4.parse(offer_payload("10.0.0.1", with_sid=False)).server_id is None
    payload = dhcp4.build_reply(1, CLIENT_MAC, dhcp4.OFFER, options=[(dhcp4.OPT_SERVER_ID, b"\x01\x02")])
    assert dhcp4.parse(payload).server_id is None


# --- DHCPv6 -----------------------------------------------------------------


def test_solicit_layout():
    msg = dhcp6.build_solicit(0x123456, CLIENT_MAC, 42)
    assert msg[0] == dhcp6.SOLICIT and msg[1:4] == b"\x12\x34\x56"
    parsed = dhcp6.parse(msg)
    assert parsed.client_duid == "00030001" + CLIENT_MAC.hex()
    assert dhcp6.OPT_RAPID_COMMIT not in parsed.options  # never a REPLY with a binding
    assert struct.unpack("!I", parsed.first(dhcp6.OPT_IA_NA)[:4])[0] == 42
    assert not parsed.is_server_message


def test_advertise_parsing():
    duid = bytes.fromhex("000100012c3b4a5b525400000001")
    payload = dhcp6.build_reply(
        dhcp6.ADVERTISE,
        7,
        duid,
        dhcp6.duid_ll(CLIENT_MAC),
        [
            (dhcp6.OPT_IA_NA, dhcp6.ia_na(1, "fd00::10")),
            (dhcp6.OPT_DNS_SERVERS, bytes(15) + b"\x01" + bytes(15) + b"\x02"),
            (dhcp6.OPT_DOMAIN_LIST, dhcp6.encode_domain_list(["corp.example", "lab.example"])),
            (dhcp6.OPT_PREFERENCE, b"\xff"),
            (dhcp6.OPT_STATUS_CODE, b"\x00\x00ok"),
        ],
    )
    msg = dhcp6.parse(payload)
    assert msg.is_server_message and msg.type_name == "ADVERTISE"
    assert msg.server_duid == duid.hex()
    dec = msg.decoded_options()
    assert dec["dns-servers"] == ["::1", "::2"]
    assert dec["domain-search"] == ["corp.example.", "lab.example."]
    assert dec["preference"] == 255
    assert dec["status"] == "Success: ok"
    assert dec["addresses"] == [{"address": "fd00::10", "preferred": 3600, "valid": 7200}]


def test_ia_pd_and_noaddrsavail():
    iapd = struct.pack("!III", 1, 0, 0) + struct.pack("!HH", dhcp6.OPT_IAPREFIX, 25)
    iapd += struct.pack("!IIB", 100, 200, 56) + bytes.fromhex("20010db8000100") + bytes(9)
    ia = struct.pack("!III", 2, 0, 0) + struct.pack("!HH", dhcp6.OPT_STATUS_CODE, 2) + b"\x00\x02"
    payload = dhcp6.build_reply(dhcp6.REPLY, 1, b"\x00\x03\x00\x01" + CLIENT_MAC, None, [(25, iapd), (3, ia)])
    dec = dhcp6.parse(payload).decoded_options()
    assert dec["delegated-prefixes"] == [{"prefix": "2001:db8:1::/56", "preferred": 100, "valid": 200}]
    assert dec["addresses"] == [{"status": "NoAddrsAvail"}]


def test_relay_messages_are_not_decoded():
    msg = dhcp6.parse(bytes([dhcp6.RELAY_REPL, 0]) + bytes(32))
    assert msg.type_name == "RELAY-REPL" and not msg.is_server_message


@pytest.mark.parametrize(
    "payload", [b"\x02\x00", b"\x02\x00\x00\x01\x00\x02\x00\x10abc", b"\x02\x00\x00\x01\x00"]
)
def test_malformed_dhcp6(payload):
    with pytest.raises(dhcp6.Dhcp6Error):
        dhcp6.parse(payload)


def test_malformed_dhcp6_option_values_are_contained():
    payload = dhcp6.build_reply(
        dhcp6.ADVERTISE, 1, b"\x00\x03\x00\x01" + CLIENT_MAC, None, [(23, b"\x00" * 5)]
    )
    assert "malformed" in dhcp6.parse(payload).decoded_options()


@pytest.mark.parametrize(
    "duid,text",
    [
        ("000100012c3b4a5b525400000001", "DUID-LLT 52:54:00:00:00:01"),
        ("00030001525400000001", "DUID-LL 52:54:00:00:00:01"),
        ("0002000000090102", "DUID-EN enterprise 9"),
        ("0004" + "00" * 16, "DUID-UUID"),
        ("zz", "zz"),
    ],
)
def test_describe_duid(duid, text):
    assert dhcp6.describe_duid(duid) == text


def test_domain_list_edge_cases():
    assert dhcp6.decode_domain_list(b"\x04corp") == ["corp"]
    with pytest.raises(dhcp6.Dhcp6Error):
        dhcp6.decode_domain_list(b"\x09corp")
    assert dhcp6.decode_domain_list(b"\x03a\x1bb\x00") == ["a\\x1bb."]
