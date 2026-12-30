"""Live capture and probe transmission on Linux AF_PACKET sockets.

Needs CAP_NET_RAW (root, or a capability granted to the process). A
classic BPF filter is attached so that the kernel only hands over DHCP
server traffic (UDP source port 67 over IPv4, 547 over IPv6) and in-band
VLAN-tagged frames; everything else stays in the kernel.
"""

from __future__ import annotations

import ctypes
import errno
import ipaddress
import os
import select
import socket
import struct
import time
from typing import List, Optional, Tuple

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26

# Classic BPF opcodes.
_LDH_ABS, _LDB_ABS, _LDH_IND, _LDX_MSH = 0x28, 0x30, 0x48, 0xB1
_JEQ, _JSET, _RET = 0x15, 0x45, 0x06


class CaptureError(OSError):
    pass


def assemble(program: List[Tuple]) -> List[Tuple[int, int, int, int]]:
    """Resolve symbolic jump targets of a tiny BPF program.

    Each item is (label or None, opcode, k, jt_label, jf_label); jump labels
    of 0 mean "next instruction".
    """
    labels = {item[0]: idx for idx, item in enumerate(program) if item[0]}
    out = []
    for idx, (_label, code, k, jt, jf) in enumerate(program):

        def rel(target, idx=idx):
            if target in (0, None):
                return 0
            off = labels[target] - idx - 1
            if not 0 <= off <= 255:
                raise ValueError("BPF jump out of range")
            return off

        out.append((code, rel(jt), rel(jf), k))
    return out


DHCP_SERVER_FILTER = assemble(
    [
        (None, _LDH_ABS, 12, 0, 0),  # A = ethertype
        (None, _JEQ, 0x0800, 0, "ipv6"),
        (None, _LDB_ABS, 23, 0, 0),  # A = IPv4 protocol
        (None, _JEQ, 17, 0, "drop"),
        (None, _LDH_ABS, 20, 0, 0),  # fragment offset / MF
        (None, _JSET, 0x1FFF, "drop", 0),
        (None, _LDX_MSH, 14, 0, 0),  # X = IPv4 header length
        (None, _LDH_IND, 14, 0, 0),  # A = UDP source port
        (None, _JEQ, 67, "accept", "drop"),
        ("ipv6", _JEQ, 0x86DD, 0, "vlan"),
        (None, _LDB_ABS, 20, 0, 0),  # A = IPv6 next header
        (None, _JEQ, 17, 0, "drop"),
        (None, _LDH_ABS, 54, 0, 0),  # A = UDP source port
        (None, _JEQ, 547, "accept", "drop"),
        ("vlan", _JEQ, 0x8100, "accept", 0),
        (None, _JEQ, 0x88A8, "accept", "drop"),
        ("accept", _RET, 0x40000, 0, 0),
        ("drop", _RET, 0, 0, 0),
    ]
)


def interface_mac(ifname: str) -> bytes:
    try:
        with open(f"/sys/class/net/{ifname}/address", encoding="ascii") as fh:
            text = fh.read().strip()
    except OSError as exc:
        raise CaptureError(errno.ENODEV, f"{ifname}: no such network interface") from exc
    raw = bytes.fromhex(text.replace(":", ""))
    if len(raw) != 6:
        raise CaptureError(errno.EINVAL, f"{ifname}: not an Ethernet interface (address {text})")
    return raw


def interface_link_local(ifname: str, path: str = "/proc/net/if_inet6") -> Optional[str]:
    """First non-tentative link-local address of the interface."""
    try:
        with open(path, encoding="ascii") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) < 6 or parts[5] != ifname:
            continue
        scope, flags = int(parts[3], 16), int(parts[4], 16)
        if scope == 0x20 and not flags & 0x40:  # link scope, not IFA_F_TENTATIVE
            return str(ipaddress.IPv6Address(bytes.fromhex(parts[0])))
    return None


def interface_state(ifname: str) -> str:
    try:
        with open(f"/sys/class/net/{ifname}/operstate", encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return "unknown"


# recv() errors that only mean "the link is (or was) down".
TRANSIENT_ERRNOS = frozenset({errno.ENETDOWN, errno.ENXIO, errno.ENOBUFS})


class LiveCapture:
    link_errors = 0

    def __init__(self, ifname: str, promisc: bool = False) -> None:
        self.ifname = ifname
        try:
            self.ifindex = socket.if_nametoindex(ifname)
        except OSError as exc:
            raise CaptureError(errno.ENODEV, f"{ifname}: no such network interface") from exc
        try:
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        except PermissionError as exc:
            raise CaptureError(
                errno.EPERM,
                "capturing needs CAP_NET_RAW: run as root, or grant the capability "
                "(see README, 'Privileges'); --pcap works without privileges",
            ) from exc
        try:
            self._attach_filter()
            self.sock.bind((ifname, ETH_P_ALL))
            if promisc:
                mreq = struct.pack("iHH8s", self.ifindex, PACKET_MR_PROMISC, 0, b"")
                self.sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
            self._drain()
        except OSError as exc:
            self.sock.close()
            raise CaptureError(exc.errno or errno.EIO, f"{ifname}: {exc.strerror or exc}") from exc

    def _attach_filter(self) -> None:
        insns = b"".join(struct.pack("HBBI", *i) for i in DHCP_SERVER_FILTER)
        buf = ctypes.create_string_buffer(insns)
        fprog = struct.pack("HL", len(DHCP_SERVER_FILTER), ctypes.addressof(buf))
        self.sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)

    def _drain(self) -> None:
        """Drop frames queued before the filter was attached."""
        self.sock.setblocking(False)
        try:
            while True:
                self.sock.recv(65535)
        except (BlockingIOError, InterruptedError):
            pass
        finally:
            self.sock.setblocking(True)

    def fileno(self) -> int:
        return self.sock.fileno()

    def recv(self, timeout: float) -> Optional[Tuple[float, bytes]]:
        """Next incoming frame, or None after `timeout` seconds."""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                ready, _, _ = select.select([self.sock], [], [], remaining)
                if not ready:
                    return None
                data, addr = self.sock.recvfrom(65535)
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno in TRANSIENT_ERRNOS:
                    # The link went down (cable, switch reboot, VM migration):
                    # AF_PACKET reports it once, then capture resumes when the
                    # link comes back. Keep listening instead of dying.
                    self.link_errors += 1
                    time.sleep(min(max(remaining, 0.0), 0.5))
                    continue
                msg = f"{self.ifname}: receive failed: {exc.strerror or exc}"
                raise CaptureError(exc.errno or errno.EIO, msg) from exc
            if len(addr) > 2 and addr[2] == PACKET_OUTGOING:
                continue  # our own probe
            return time.time(), data

    def send(self, frame: bytes) -> None:
        try:
            self.sock.send(frame)
        except OSError as exc:
            raise CaptureError(exc.errno or errno.EIO, f"{self.ifname}: send failed: {exc.strerror}") from exc

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> LiveCapture:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def random_xid(bits: int = 32) -> int:
    return int.from_bytes(os.urandom(4), "big") & ((1 << bits) - 1) or 1
