import gzip
import io
import struct

import pytest
from conftest import offer_frame

from rogue_dhcp.pcapfile import PcapError, open_capture, read_records, write_pcap


def test_write_and_read_pcap(tmp_path):
    path = tmp_path / "a.pcap"
    frames = [(1700000000.25, offer_frame()), (1700000001.5, b"\x00" * 60)]
    write_pcap(str(path), frames)
    with open_capture(str(path)) as fh:
        recs = list(read_records(fh))
    assert [(round(ts, 3), lt, data) for ts, lt, data in recs] == [
        (1700000000.25, 1, frames[0][1]),
        (1700000001.5, 1, frames[1][1]),
    ]


def test_big_endian_nanosecond_pcap():
    data = offer_frame()
    raw = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 113)
    raw += struct.pack(">IIII", 10, 500_000_000, len(data), len(data)) + data
    (rec,) = list(read_records(io.BytesIO(raw)))
    assert rec[0] == pytest.approx(10.5) and rec[1] == 113 and rec[2] == data


def test_gzip_and_truncated_tail(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(str(path), [(1.0, offer_frame()), (2.0, offer_frame())])
    raw = path.read_bytes()[:-10]  # tcpdump killed mid-write
    gz = tmp_path / "a.pcap.gz"
    gz.write_bytes(gzip.compress(raw))
    with open_capture(str(gz)) as fh:
        assert len(list(read_records(fh))) == 1


def _block(btype: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    length = 12 + len(body)
    return struct.pack("<II", btype, length) + body + struct.pack("<I", length)


def test_pcapng_with_tsresol_and_two_interfaces():
    data = offer_frame()
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb0 = _block(1, struct.pack("<HHI", 1, 0, 65535))  # default microseconds
    tsresol = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)  # nanoseconds
    idb1 = _block(1, struct.pack("<HHI", 113, 0, 65535) + tsresol)
    ts_us = 1_700_000_000_000_000
    epb0 = _block(6, struct.pack("<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF, len(data), len(data)) + data)
    ts_ns = 2_000_000_000
    epb1 = _block(6, struct.pack("<IIIII", 1, ts_ns >> 32, ts_ns & 0xFFFFFFFF, 3, 3) + b"abc")
    nrb = _block(4, b"\x00" * 4)
    recs = list(read_records(io.BytesIO(shb + idb0 + idb1 + nrb + epb0 + epb1)))
    assert recs[0][0] == pytest.approx(1_700_000_000) and recs[0][1] == 1 and recs[0][2] == data
    assert recs[1][0] == pytest.approx(2.0) and recs[1][1] == 113 and recs[1][2] == b"abc"


@pytest.mark.parametrize(
    "raw,match",
    [
        (b"", "empty"),
        (b"GIF89a....", "not a pcap"),
        (b"\xd4\xc3\xb2\xa1\x02\x00", "truncated"),
        (
            b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 10_000_000, 10),
            "implausible",
        ),
        (b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28) + b"XXXX", "byte-order"),
    ],
)
def test_bad_files(raw, match):
    with pytest.raises(PcapError, match=match):
        list(read_records(io.BytesIO(raw)))


def test_pcapng_packet_before_interface():
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    epb = _block(6, struct.pack("<IIIII", 0, 0, 0, 3, 3) + b"abc")
    with pytest.raises(PcapError, match="undeclared interface"):
        list(read_records(io.BytesIO(shb + epb)))
