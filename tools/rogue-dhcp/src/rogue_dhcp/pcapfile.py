"""Minimal pcap and pcapng readers (no dependency on libpcap)."""

from __future__ import annotations

import gzip
import struct
from typing import BinaryIO, Iterator, List, Tuple

# (timestamp in seconds, link-layer type, frame bytes)
Record = Tuple[float, int, bytes]

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
MAX_RECORD = 256 * 1024


class PcapError(ValueError):
    pass


def open_capture(path: str) -> BinaryIO:
    fh = open(path, "rb")  # noqa: SIM115 - returned to the caller
    head = fh.read(2)
    fh.seek(0)
    if head == b"\x1f\x8b":
        fh.close()
        return gzip.open(path, "rb")  # type: ignore[return-value]
    return fh


def read_records(fh: BinaryIO) -> Iterator[Record]:
    magic = fh.read(4)
    if magic in PCAP_MAGICS:
        yield from _read_pcap(fh, magic)
    elif magic == PCAPNG_SHB:
        yield from _read_pcapng(fh)
    elif not magic:
        raise PcapError("empty capture file")
    else:
        raise PcapError("not a pcap or pcapng file (convert with: editcap -F pcap in.x out.pcap)")


def _read_exact(fh: BinaryIO, n: int, what: str) -> bytes:
    data = fh.read(n)
    if len(data) != n:
        raise PcapError(f"truncated {what}")
    return data


def _read_pcap(fh: BinaryIO, magic: bytes) -> Iterator[Record]:
    endian, scale = PCAP_MAGICS[magic]
    header = _read_exact(fh, 20, "pcap global header")
    _vmaj, _vmin, _zone, _sigfigs, _snaplen, linktype = struct.unpack(endian + "HHiIII", header)
    linktype &= 0x0FFFFFFF  # upper bits may carry FCS information
    while True:
        rec = fh.read(16)
        if not rec:
            return
        if len(rec) != 16:
            # A capture cut short by a killed tcpdump: keep what we have.
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
        if incl > MAX_RECORD:
            raise PcapError(f"implausible record length {incl}")
        data = fh.read(incl)
        if len(data) != incl:
            return
        yield sec + frac * scale, linktype, data


def _read_pcapng(fh: BinaryIO) -> Iterator[Record]:
    endian = "<"
    interfaces: List[Tuple[int, float]] = []  # (linktype, seconds per tick)
    first = True
    while True:
        if first:
            btype_raw = PCAPNG_SHB
            first = False
        else:
            btype_raw = fh.read(4)
            if not btype_raw:
                return
            if len(btype_raw) != 4:
                return
        if btype_raw == PCAPNG_SHB:
            blen_raw = _read_exact(fh, 4, "section header")
            bom = _read_exact(fh, 4, "section header")
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("bad pcapng byte-order magic")
            (blen,) = struct.unpack(endian + "I", blen_raw)
            if blen < 28 or blen > MAX_RECORD:
                raise PcapError("bad pcapng section header length")
            _read_exact(fh, blen - 12, "section header")
            interfaces = []
            continue
        (btype,) = struct.unpack(endian + "I", btype_raw)
        blen_raw = fh.read(4)
        if len(blen_raw) != 4:
            return
        (blen,) = struct.unpack(endian + "I", blen_raw)
        if blen < 12 or blen > MAX_RECORD or blen % 4:
            raise PcapError(f"bad pcapng block length {blen}")
        body = fh.read(blen - 8)
        if len(body) != blen - 8:
            return
        body = body[:-4]  # trailing block length
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[0:2])[0]
            interfaces.append((linktype, _if_tsresol(body[8:], endian)))
        elif btype == 6:  # Enhanced Packet Block
            if len(body) < 20:
                raise PcapError("truncated enhanced packet block")
            ifid, ts_hi, ts_lo, caplen, _orig = struct.unpack(endian + "IIIII", body[:20])
            if ifid >= len(interfaces):
                raise PcapError("packet refers to an undeclared interface")
            linktype, tick = interfaces[ifid]
            yield ((ts_hi << 32) | ts_lo) * tick, linktype, body[20 : 20 + caplen]
        elif btype == 3:  # Simple Packet Block
            if not interfaces:
                raise PcapError("packet refers to an undeclared interface")
            (orig,) = struct.unpack(endian + "I", body[:4])
            yield 0.0, interfaces[0][0], body[4 : 4 + orig]
        # Other blocks (name resolution, statistics, custom) are skipped.


def _if_tsresol(opts: bytes, endian: str) -> float:
    pos = 0
    while pos + 4 <= len(opts):
        code, length = struct.unpack(endian + "HH", opts[pos : pos + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = opts[pos + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0**-v
        pos += 4 + ((length + 3) & ~3)
    return 1e-6


def write_pcap(path: str, frames: List[Tuple[float, bytes]], linktype: int = 1) -> None:
    """Write a classic little-endian pcap file (tests and --write)."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            fh.write(data)
