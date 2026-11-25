"""Ethernet / IPv4 / IPv6 / UDP decoding and frame construction.

Only what DHCP monitoring needs: Ethernet II with up to two 802.1Q/802.1ad
tags, Linux cooked captures (SLL/SLL2), unfragmented IPv4 and IPv6 without
extension headers (DHCPv6 servers do not send any) carrying UDP.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Optional

ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_8021Q = 0x8100
ETH_P_8021AD = 0x88A8
ETH_P_QINQ = 0x9100

IPPROTO_UDP = 17

BROADCAST_MAC = b"\xff" * 6
# ff02::1:2 (All_DHCP_Relay_Agents_and_Servers) maps to this MAC address.
DHCP6_SERVERS_MAC = bytes.fromhex("333300010002")
DHCP6_SERVERS_ADDR = ipaddress.IPv6Address("ff02::1:2")

# Link-layer types of pcap / pcapng files.
LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276


class DecodeError(ValueError):
    """The frame is not something this module can decode."""


@dataclass
class UdpDatagram:
    """A UDP datagram with the addressing information around it."""

    src_mac: str
    dst_mac: str
    vlan: Optional[int]
    src_ip: str
    dst_ip: str
    sport: int
    dport: int
    payload: bytes
    family: int  # 4 or 6


def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def parse_mac(text: str) -> bytes:
    """Parse aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff or aabbccddeeff."""
    cleaned = text.strip().lower().replace(":", "").replace("-", "").replace(".", "")
    if len(cleaned) != 12:
        raise ValueError(f"invalid MAC address: {text!r}")
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError(f"invalid MAC address: {text!r}") from None


def checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def decode_frame(frame: bytes, linktype: int = LINKTYPE_ETHERNET) -> Optional[UdpDatagram]:
    """Decode a captured frame into a UDP datagram, or None if it is not UDP.

    Raises DecodeError for truncated or malformed frames.
    """
    src_mac = dst_mac = ""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            raise DecodeError("truncated Ethernet header")
        dst_mac, src_mac = mac_str(frame[0:6]), mac_str(frame[6:12])
        (ethertype,) = struct.unpack("!H", frame[12:14])
        off = 14
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            raise DecodeError("truncated SLL header")
        _pkttype, _hatype, halen = struct.unpack("!HHH", frame[0:6])
        src_mac = mac_str(frame[6 : 6 + min(halen, 8)])
        (ethertype,) = struct.unpack("!H", frame[14:16])
        off = 16
    elif linktype == LINKTYPE_LINUX_SLL2:
        if len(frame) < 20:
            raise DecodeError("truncated SLL2 header")
        (ethertype,) = struct.unpack("!H", frame[0:2])
        halen = frame[11]
        src_mac = mac_str(frame[12 : 12 + min(halen, 8)])
        off = 20
    else:
        raise DecodeError(f"unsupported link-layer type {linktype}")

    vlan: Optional[int] = None
    for _ in range(2):
        if ethertype not in (ETH_P_8021Q, ETH_P_8021AD, ETH_P_QINQ):
            break
        if len(frame) < off + 4:
            raise DecodeError("truncated VLAN tag")
        tci, ethertype = struct.unpack("!HH", frame[off : off + 4])
        # The last tag read is the innermost (customer) VLAN of a QinQ frame.
        vlan = tci & 0x0FFF
        off += 4

    if ethertype == ETH_P_IP:
        return _decode_ipv4(frame[off:], src_mac, dst_mac, vlan)
    if ethertype == ETH_P_IPV6:
        return _decode_ipv6(frame[off:], src_mac, dst_mac, vlan)
    return None


def _decode_ipv4(pkt: bytes, src_mac: str, dst_mac: str, vlan: Optional[int]) -> Optional[UdpDatagram]:
    if len(pkt) < 20:
        raise DecodeError("truncated IPv4 header")
    if pkt[0] >> 4 != 4:
        raise DecodeError("bad IPv4 version")
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl:
        raise DecodeError("bad IPv4 header length")
    (total_len,) = struct.unpack("!H", pkt[2:4])
    (frag,) = struct.unpack("!H", pkt[6:8])
    if pkt[9] != IPPROTO_UDP:
        return None
    if frag & 0x3FFF:
        # Fragments: DHCP replies never need fragmentation on a sane LAN;
        # a fragmented one cannot be decoded without reassembly.
        raise DecodeError("fragmented IPv4 packet")
    if total_len < ihl or total_len > len(pkt):
        raise DecodeError("truncated IPv4 packet")
    pkt = pkt[:total_len]  # drop Ethernet padding
    src = str(ipaddress.IPv4Address(pkt[12:16]))
    dst = str(ipaddress.IPv4Address(pkt[16:20]))
    return _decode_udp(pkt[ihl:], src_mac, dst_mac, vlan, src, dst, 4)


def _decode_ipv6(pkt: bytes, src_mac: str, dst_mac: str, vlan: Optional[int]) -> Optional[UdpDatagram]:
    if len(pkt) < 40:
        raise DecodeError("truncated IPv6 header")
    if pkt[0] >> 4 != 6:
        raise DecodeError("bad IPv6 version")
    (plen,) = struct.unpack("!H", pkt[4:6])
    if pkt[6] != IPPROTO_UDP:
        return None
    if 40 + plen > len(pkt):
        raise DecodeError("truncated IPv6 packet")
    src = str(ipaddress.IPv6Address(pkt[8:24]))
    dst = str(ipaddress.IPv6Address(pkt[24:40]))
    return _decode_udp(pkt[40 : 40 + plen], src_mac, dst_mac, vlan, src, dst, 6)


def _decode_udp(
    seg: bytes, src_mac: str, dst_mac: str, vlan: Optional[int], src: str, dst: str, family: int
) -> UdpDatagram:
    if len(seg) < 8:
        raise DecodeError("truncated UDP header")
    sport, dport, ulen = struct.unpack("!HHH", seg[0:6])
    if ulen < 8 or ulen > len(seg):
        raise DecodeError("bad UDP length")
    return UdpDatagram(src_mac, dst_mac, vlan, src, dst, sport, dport, seg[8:ulen], family)


# --- construction -----------------------------------------------------------


def _udp(src_pseudo: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum(src_pseudo + header + payload)
    if csum == 0:
        csum = 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload


def build_ipv4_udp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
    ident: int = 0,
) -> bytes:
    """Ethernet + IPv4 (TTL 64, DF clear) + UDP with a valid checksum."""
    src = ipaddress.IPv4Address(src_ip).packed
    dst = ipaddress.IPv4Address(dst_ip).packed
    udp_len = 8 + len(payload)
    pseudo = src + dst + struct.pack("!BBH", 0, IPPROTO_UDP, udp_len)
    udp = _udp(pseudo, sport, dport, payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0x10, 20 + len(udp), ident & 0xFFFF, 0, 64, IPPROTO_UDP, 0, src, dst
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return dst_mac + src_mac + struct.pack("!H", ETH_P_IP) + ip + udp


def build_ipv6_udp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
) -> bytes:
    """Ethernet + IPv6 (hop limit 1, as RFC 8415 requires on link) + UDP."""
    src = ipaddress.IPv6Address(src_ip).packed
    dst = ipaddress.IPv6Address(dst_ip).packed
    udp_len = 8 + len(payload)
    pseudo = src + dst + struct.pack("!I3xB", udp_len, IPPROTO_UDP)
    udp = _udp(pseudo, sport, dport, payload)
    ip = struct.pack("!IHBB16s16s", 6 << 28, len(udp), IPPROTO_UDP, 1, src, dst)
    return dst_mac + src_mac + struct.pack("!H", ETH_P_IPV6) + ip + udp
