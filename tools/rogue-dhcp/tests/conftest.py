"""Frame builders shared by the tests."""

from __future__ import annotations

import ipaddress
import struct

import pytest

from rogue_dhcp import dhcp4, dhcp6, packet

LEGIT_MAC = bytes.fromhex("525400000001")
LEGIT2_MAC = bytes.fromhex("525400000002")
ROGUE_MAC = bytes.fromhex("020000000066")
ROUTER_MAC = bytes.fromhex("00005e000101")
CLIENT_MAC = bytes.fromhex("525400000099")


def ip4(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


def offer_payload(
    server: str,
    yiaddr: str = "10.20.0.150",
    router: str = "10.20.0.254",
    dns: str = "10.20.0.53",
    mask: str = "255.255.255.0",
    xid: int = 0x1234,
    msg_type=dhcp4.OFFER,
    giaddr: str = "0.0.0.0",
    extra=(),
    with_sid: bool = True,
) -> bytes:
    opts = []
    if with_sid:
        opts.append((dhcp4.OPT_SERVER_ID, ip4(server)))
    if mask:
        opts.append((dhcp4.OPT_SUBNET_MASK, ip4(mask)))
    if router:
        opts.append((dhcp4.OPT_ROUTER, ip4(router)))
    if dns:
        opts.append((dhcp4.OPT_DNS, ip4(dns)))
    opts.append((dhcp4.OPT_LEASE_TIME, struct.pack("!I", 600)))
    opts.extend(extra)
    return dhcp4.build_reply(xid, CLIENT_MAC, msg_type, yiaddr=yiaddr, giaddr=giaddr, options=opts)


def offer_frame(
    server: str = "10.20.0.1",
    src_mac: bytes = LEGIT_MAC,
    src_ip=None,
    dst_ip: str = "255.255.255.255",
    **kw,
) -> bytes:
    payload = offer_payload(server, **kw)
    return packet.build_ipv4_udp_frame(
        src_mac, packet.BROADCAST_MAC, src_ip or server, dst_ip, 67, 68, payload
    )


def advertise_frame(
    duid: bytes,
    src_mac: bytes = LEGIT_MAC,
    src_ip: str = "fe80::5054:ff:fe00:1",
    xid: int = 0xABCDEF,
    dns: str = "fd00:20::53",
    address: str = "fd00:20::150",
    msg_type: int = dhcp6.ADVERTISE,
) -> bytes:
    extra = [
        (dhcp6.OPT_IA_NA, dhcp6.ia_na(7, address)),
        (dhcp6.OPT_DNS_SERVERS, ipaddress.IPv6Address(dns).packed),
        (dhcp6.OPT_DOMAIN_LIST, dhcp6.encode_domain_list(["corp.example"])),
    ]
    payload = dhcp6.build_reply(msg_type, xid, duid, dhcp6.duid_ll(CLIENT_MAC), extra)
    return packet.build_ipv6_udp_frame(
        src_mac, CLIENT_MAC, src_ip, "fe80::5054:ff:fe00:99", 547, 546, payload
    )


@pytest.fixture
def frames():
    class F:
        offer = staticmethod(offer_frame)
        advertise = staticmethod(advertise_frame)
        offer_payload = staticmethod(offer_payload)

    return F
