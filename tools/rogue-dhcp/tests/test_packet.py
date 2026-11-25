import struct

import pytest
from conftest import CLIENT_MAC, LEGIT_MAC, offer_frame

from rogue_dhcp import capture, dhcp4, packet
from rogue_dhcp.packet import DecodeError, checksum, decode_frame


def test_checksum_rfc1071_example():
    # Example from RFC 1071 section 3: sum 0xddf2 -> checksum 0x220d.
    data = bytes.fromhex("0001f203f4f5f6f7")
    assert checksum(data) == 0x220D
    assert checksum(b"\x01") == checksum(b"\x01\x00")


def test_ipv4_frame_round_trip_and_checksums():
    payload = b"hello dhcp"
    frame = packet.build_ipv4_udp_frame(
        LEGIT_MAC, packet.BROADCAST_MAC, "10.0.0.1", "255.255.255.255", 67, 68, payload, 7
    )
    ip = frame[14:34]
    assert checksum(ip) == 0  # header checksum verifies
    udp = frame[34:]
    pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, len(udp))
    assert checksum(pseudo + udp) == 0  # UDP checksum verifies
    d = decode_frame(frame)
    assert (d.src_mac, d.dst_mac) == ("52:54:00:00:00:01", "ff:ff:ff:ff:ff:ff")
    assert (d.src_ip, d.dst_ip, d.sport, d.dport, d.family) == ("10.0.0.1", "255.255.255.255", 67, 68, 4)
    assert d.payload == payload and d.vlan is None


def test_ipv6_frame_round_trip_and_checksum():
    frame = packet.build_ipv6_udp_frame(
        CLIENT_MAC, packet.DHCP6_SERVERS_MAC, "fe80::1", "ff02::1:2", 546, 547, b"x" * 5
    )
    ip = frame[14:54]
    assert ip[7] == 1  # hop limit 1 on link
    udp = frame[54:]
    pseudo = ip[8:40] + struct.pack("!I3xB", len(udp), 17)
    assert checksum(pseudo + udp) == 0
    d = decode_frame(frame)
    assert (d.src_ip, d.dst_ip, d.family, d.payload) == ("fe80::1", "ff02::1:2", 6, b"xxxxx")


def tag(frame: bytes, *tags) -> bytes:
    out = frame[:12]
    for tpid, vid in tags:
        out += struct.pack("!HH", tpid, vid)
    return out + frame[12:]


def test_vlan_and_qinq():
    frame = offer_frame()
    assert decode_frame(tag(frame, (0x8100, 20))).vlan == 20
    # QinQ: the inner (customer) VLAN is reported.
    assert decode_frame(tag(frame, (0x88A8, 100), (0x8100, 30))).vlan == 30


def test_linux_cooked_captures():
    frame = offer_frame()
    ip_part = frame[14:]
    sll = struct.pack("!HHH", 0, 1, 6) + LEGIT_MAC + b"\x00\x00" + struct.pack("!H", 0x0800) + ip_part
    d = decode_frame(sll, packet.LINKTYPE_LINUX_SLL)
    assert d.src_mac == "52:54:00:00:00:01" and d.sport == 67
    sll2 = struct.pack("!HHIHBB", 0x0800, 0, 2, 1, 0, 6) + LEGIT_MAC + b"\x00\x00" + ip_part
    d = decode_frame(sll2, packet.LINKTYPE_LINUX_SLL2)
    assert d.src_mac == "52:54:00:00:00:01" and d.dport == 68


def test_ethernet_padding_is_ignored():
    frame = offer_frame() + b"\x00" * 30
    assert decode_frame(frame).payload.startswith(b"\x02")


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda f: f[:10], "truncated Ethernet"),
        (lambda f: f[:30], "truncated IPv4 header"),
        (lambda f: f[:14] + b"\x55" + f[15:], "bad IPv4 version"),
        (lambda f: f[:14] + b"\x41" + f[15:], "bad IPv4 header length"),
        (lambda f: f[:20] + b"\x20\x00" + f[22:], "fragmented"),
        (lambda f: f[:200], "truncated IPv4 packet"),
        (lambda f: tag(f, (0x8100, 1))[:16], "truncated VLAN"),
    ],
)
def test_malformed_frames(mutate, message):
    with pytest.raises(DecodeError, match=message):
        decode_frame(mutate(offer_frame()))


def test_non_udp_and_non_ip_are_ignored():
    frame = offer_frame()
    tcp = bytearray(frame)
    tcp[23] = 6
    assert decode_frame(bytes(tcp)) is None
    arp = frame[:12] + b"\x08\x06" + frame[14:]
    assert decode_frame(arp) is None


def test_unknown_linktype():
    with pytest.raises(DecodeError, match="unsupported link-layer"):
        decode_frame(b"\x00" * 64, 999)


@pytest.mark.parametrize(
    "text",
    ["52:54:00:00:00:01", "52-54-00-00-00-01", "5254.0000.0001", "525400000001", " 52:54:00:00:00:01 "],
)
def test_parse_mac_formats(text):
    assert packet.parse_mac(text) == LEGIT_MAC


@pytest.mark.parametrize("text", ["52:54:00:00:00", "zz:54:00:00:00:01", ""])
def test_parse_mac_rejects(text):
    with pytest.raises(ValueError):
        packet.parse_mac(text)


# --- the kernel BPF filter, run through a small classic-BPF interpreter ----


def run_bpf(program, pkt: bytes) -> int:
    a = x = 0
    pc = 0
    while True:
        code, jt, jf, k = program[pc]
        pc += 1
        if code == 0x28:  # ldh [k]
            if k + 2 > len(pkt):
                return 0
            a = struct.unpack("!H", pkt[k : k + 2])[0]
        elif code == 0x30:  # ldb [k]
            if k >= len(pkt):
                return 0
            a = pkt[k]
        elif code == 0x48:  # ldh [x + k]
            if x + k + 2 > len(pkt):
                return 0
            a = struct.unpack("!H", pkt[x + k : x + k + 2])[0]
        elif code == 0xB1:  # ldxb 4*([k]&0xf)
            if k >= len(pkt):
                return 0
            x = 4 * (pkt[k] & 0x0F)
        elif code == 0x15:
            pc += jt if a == k else jf
        elif code == 0x45:
            pc += jt if a & k else jf
        elif code == 0x06:
            return k
        else:  # pragma: no cover
            raise AssertionError(f"opcode {code:#x}")


def test_bpf_filter_accepts_dhcp_server_traffic_only():
    f = capture.DHCP_SERVER_FILTER
    assert run_bpf(f, offer_frame()) > 0
    # IPv4 header with options (IHL 6) still finds the UDP source port.
    frame = offer_frame()
    ip = bytearray(frame[14:34])
    ip[0] = 0x46
    with_opts = frame[:14] + bytes(ip) + b"\x01\x01\x01\x00" + frame[34:]
    assert run_bpf(f, with_opts) > 0
    # Client traffic (port 68 -> 67) is dropped.
    disc = packet.build_ipv4_udp_frame(
        CLIENT_MAC,
        packet.BROADCAST_MAC,
        "0.0.0.0",
        "255.255.255.255",
        68,
        67,
        dhcp4.build_discover(1, CLIENT_MAC),
    )
    assert run_bpf(f, disc) == 0
    # Non-first fragments are dropped.
    frag = bytearray(offer_frame())
    frag[20:22] = b"\x00\x10"
    assert run_bpf(f, bytes(frag)) == 0
    # DHCPv6 server -> client accepted, client -> server dropped.
    adv = packet.build_ipv6_udp_frame(LEGIT_MAC, CLIENT_MAC, "fe80::1", "fe80::2", 547, 546, b"\x02abc")
    sol = packet.build_ipv6_udp_frame(
        CLIENT_MAC, packet.DHCP6_SERVERS_MAC, "fe80::2", "ff02::1:2", 546, 547, b""
    )
    assert run_bpf(f, adv) > 0 and run_bpf(f, sol) == 0
    # In-band VLAN tags are passed to user space; ARP is dropped.
    assert run_bpf(f, tag(offer_frame(), (0x8100, 5))) > 0
    assert run_bpf(f, frame[:12] + b"\x08\x06" + frame[14:]) == 0


def test_interface_link_local(tmp_path):
    p = tmp_path / "if_inet6"
    p.write_text(
        "fe80000000000000505400fffe000099 03 40 20 c0     eth0\n"  # tentative
        "fd000020000000000000000000000099 03 40 00 80     eth0\n"
        "fe80000000000000505400fffe000098 03 40 20 80     eth0\n"
        "fe800000000000000000000000000001 04 40 20 80     eth1\n"
    )
    assert capture.interface_link_local("eth0", str(p)) == "fe80::5054:ff:fe00:98"
    assert capture.interface_link_local("eth9", str(p)) is None
    assert capture.interface_link_local("eth0", str(tmp_path / "missing")) is None
