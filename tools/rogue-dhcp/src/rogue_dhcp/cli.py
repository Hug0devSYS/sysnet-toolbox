"""Command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import math
import os
import signal
import sys
import time
from typing import Callable, Dict, List, Optional, Sequence, TextIO, Tuple

from . import __version__, dhcp4, dhcp6
from .analysis import AllowList, AllowListError, Collector, analyse, classify, exit_code
from .capture import (
    CaptureError,
    LiveCapture,
    interface_link_local,
    interface_mac,
    interface_state,
    random_xid,
)
from .packet import (
    BROADCAST_MAC,
    DHCP6_SERVERS_ADDR,
    DHCP6_SERVERS_MAC,
    build_ipv4_udp_frame,
    build_ipv6_udp_frame,
)
from .pcapfile import PcapError, open_capture, read_records, write_pcap
from .report import event_line, render_json, render_text

EXIT_OK, EXIT_WARNING, EXIT_CRITICAL, EXIT_UNKNOWN = 0, 1, 2, 3

# --write keeps frames in memory until the end of the run.
MAX_WRITTEN_FRAMES = 100_000

DESCRIPTION = """\
Detect unauthorised DHCPv4 and DHCPv6 servers on a LAN segment.

Listens for DHCP server messages (OFFER, ACK, NAK, BOOTP replies,
ADVERTISE, REPLY, RECONFIGURE) on an interface, or reads them from a
pcap/pcapng capture, and compares every server against an allow-list.
With --probe it also sends one DHCPDISCOVER (broadcast flag set) and/or one
DHCPv6 SOLICIT, so that every server on the segment answers within seconds.
The probe never requests or binds a lease.

Also reports servers that answer from unexpected MAC addresses (spoofed
server identifier), several servers without an allow-list, authorised
servers that hand out inconsistent settings, routers outside the offered
subnet, wide classless static routes (TunnelVision) and WPAD URLs.
"""

EPILOG = """\
allow-list entries (--allow, repeatable, or one per line in --allow-file):
  10.0.0.10, 10.0.0.0/29        IPv4 server identifier (option 54)
  fe80::1, 2001:db8::/64        IPv6 source address of ADVERTISE/REPLY
  duid:00:01:00:01:2c:...       DHCPv6 server DUID
  mac:52:54:00:12:34:56         MAC address replies may come from (the
                                server, or the routers relaying for it)

examples:
  sudo rogue-dhcp -i eth0 --probe --allow 10.0.0.10 --allow 10.0.0.11
  sudo rogue-dhcp -i eth0 --follow --allow-file /etc/rogue-dhcp.allow --syslog
  sudo rogue-dhcp -i eth0.20 --probe -4 --json
  rogue-dhcp --pcap dhcp.pcap --allow 10.0.0.10 --verbose

exit codes: 0 OK, 1 warning, 2 critical (rogue or spoofed server),
            3 unknown (usage, privileges, capture error, interrupted run
            without any finding) -- Nagios/Icinga compatible
"""


class UsageError(Exception):
    pass


def positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not math.isfinite(value) or value <= 0 or value > 31 * 86400:
        raise argparse.ArgumentTypeError(f"must be between 0 and 31 days (seconds): {text!r}")
    return value


def count(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if not 1 <= value <= 10:
        raise argparse.ArgumentTypeError("must be between 1 and 10")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rogue-dhcp",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "-i", "--interface", metavar="IFACE", help="capture live on this interface (CAP_NET_RAW)"
    )
    src.add_argument(
        "--pcap", metavar="FILE", help="read a pcap/pcapng capture (gzip accepted), no privileges"
    )
    fam = p.add_mutually_exclusive_group()
    fam.add_argument("-4", dest="family", action="store_const", const=4, help="DHCPv4 only")
    fam.add_argument("-6", dest="family", action="store_const", const=6, help="DHCPv6 only")
    p.add_argument("--probe", action="store_true", help="send a DHCPDISCOVER / DHCPv6 SOLICIT (live only)")
    p.add_argument("--probe-count", type=count, default=1, metavar="N", help="probes per family (default 1)")
    p.add_argument(
        "--probe-interval", type=positive_float, default=2.0, metavar="SEC", help="between probes (default 2)"
    )
    dur = p.add_mutually_exclusive_group()
    dur.add_argument(
        "-d",
        "--duration",
        type=positive_float,
        metavar="SEC",
        help="listening time (default 10 with --probe, 60 without)",
    )
    dur.add_argument(
        "--follow", action="store_true", help="listen until interrupted, one line per new server"
    )
    p.add_argument("--promisc", action="store_true", help="promiscuous mode (SPAN/mirror port)")
    p.add_argument("-a", "--allow", action="append", default=[], metavar="ENTRY", help="authorised server")
    p.add_argument(
        "--allow-file", action="append", default=[], metavar="FILE", help="file of allow-list entries"
    )
    p.add_argument("--write", metavar="PCAP", help="save the captured DHCP server frames to a pcap file")
    p.add_argument("--syslog", action="store_true", help="also send new-server events and findings to syslog")
    p.add_argument("--json", action="store_true", help="JSON report (JSON lines for --follow events)")
    p.add_argument("-v", "--verbose", action="store_true", help="list every server message")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


class _Stop(Exception):
    pass


class Syslog:
    def __init__(self) -> None:
        import syslog

        self._s = syslog
        syslog.openlog("rogue-dhcp", syslog.LOG_PID, syslog.LOG_DAEMON)

    def send(self, severity: str, text: str) -> None:
        level = {"critical": self._s.LOG_CRIT, "warning": self._s.LOG_WARNING}.get(severity, self._s.LOG_INFO)
        self._s.syslog(level, text)


CaptureFactory = Callable[[str, bool], LiveCapture]


def _probe_frames(
    ifname: str, families: Sequence[int], collector: Collector, notes: List[str]
) -> List[Tuple[str, bytes]]:
    mac = interface_mac(ifname)
    frames: List[Tuple[str, bytes]] = []
    if 4 in families:
        xid = random_xid()
        collector.add_probe(4, xid)
        payload = dhcp4.build_discover(xid, mac)
        frame = build_ipv4_udp_frame(
            mac, BROADCAST_MAC, "0.0.0.0", "255.255.255.255", 68, 67, payload, xid & 0xFFFF
        )
        frames.append(("DHCPDISCOVER", frame))
    if 6 in families:
        lla = interface_link_local(ifname)
        if lla is None:
            notes.append(f"no DHCPv6 probe: {ifname} has no usable IPv6 link-local address")
        else:
            xid = random_xid(24)
            collector.add_probe(6, xid)
            payload = dhcp6.build_solicit(xid, mac, random_xid())
            frame = build_ipv6_udp_frame(
                mac,
                DHCP6_SERVERS_MAC,
                lla,
                str(DHCP6_SERVERS_ADDR),
                dhcp6.CLIENT_PORT,
                dhcp6.SERVER_PORT,
                payload,
            )
            frames.append(("SOLICIT", frame))
    return frames


def main(
    argv: Optional[Sequence[str]] = None,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
    capture_factory: Optional[CaptureFactory] = None,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_UNKNOWN

    def err(msg: str) -> int:
        print(f"rogue-dhcp: {msg}", file=stderr)
        return EXIT_UNKNOWN

    if args.pcap and (args.probe or args.follow or args.promisc or args.duration):
        return err("--probe, --follow, --promisc and --duration need a live interface (-i)")

    allow = AllowList()
    try:
        for path in args.allow_file:
            allow.load_file(path)
        for entry in args.allow:
            allow.add(entry)
    except AllowListError as exc:
        return err(str(exc))

    families = (args.family,) if args.family else (4, 6)
    collector = Collector(families)
    color = args.color == "always" or (
        args.color == "auto" and stdout.isatty() and "NO_COLOR" not in os.environ
    )
    syslog = None
    if args.syslog:
        try:
            syslog = Syslog()
        except (ImportError, OSError) as exc:
            return err(f"syslog unavailable: {exc}")

    written: List[Tuple[float, bytes]] = []
    meta: Dict[str, object] = {}
    notes: List[str] = []
    interrupted = False
    probed: List[int] = []

    write_dropped = [0]

    def keep_frame(ts: float, frame: bytes) -> None:
        if len(written) < MAX_WRITTEN_FRAMES:
            written.append((ts, frame))
        else:
            write_dropped[0] += 1

    def on_server(obs, new) -> None:
        if not new or not args.follow:
            return
        classify(collector, allow)
        srv = collector.servers[(obs.family, obs.identity)]
        print(event_line(obs, srv, args.json), file=stdout, flush=True)
        if syslog:
            sev = "critical" if srv.status == "rogue" else "info"
            syslog.send(sev, event_line(obs, srv, False))

    if args.pcap:
        meta = {"source": f"pcap {args.pcap}", "mode": "offline"}
        try:
            with open_capture(args.pcap) as fh:
                for ts, linktype, frame in read_records(fh):
                    res = collector.feed_frame(ts, frame, linktype)
                    if res and args.write:
                        keep_frame(ts, frame)
        except PcapError as exc:
            return err(f"{args.pcap}: {exc}")
        except (OSError, EOFError) as exc:
            return err(f"{args.pcap}: {getattr(exc, 'strerror', None) or exc}")
    else:
        ifname = args.interface
        duration = args.duration or (10.0 if args.probe else 60.0)
        mode = "follow" if args.follow else f"listen {duration:g}s"
        if args.probe:
            mode += f", probe x{args.probe_count}"
        meta = {"source": f"interface {ifname}", "mode": mode}
        state = interface_state(ifname)
        if state == "down":
            notes.append(f"{ifname} is down")
        factory = capture_factory or (lambda name, promisc: LiveCapture(name, promisc))

        def stop(_signum, _frame):
            raise _Stop()

        old_handlers = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(ValueError):  # not in the main thread (tests)
                old_handlers[sig] = signal.signal(sig, stop)
        cap = None
        try:
            cap = factory(ifname, args.promisc)
            probes: List[Tuple[float, str, bytes]] = []
            if args.probe:
                frames = _probe_frames(ifname, families, collector, notes)
                probed = [4] if any(n == "DHCPDISCOVER" for n, _ in frames) else []
                if any(n == "SOLICIT" for n, _ in frames):
                    probed.append(6)
                start = clock()
                for i in range(args.probe_count):
                    for name, frame in frames:
                        probes.append((start + i * args.probe_interval, name, frame))
                if probe_names := sorted({n for _, n, _ in probes}):
                    meta["probes"] = ", ".join(f"{n} x{args.probe_count}" for n in probe_names)
            start = clock()
            deadline = None if args.follow else start + duration
            while True:
                now = clock()
                while probes and probes[0][0] <= now:
                    _, _, frame = probes.pop(0)
                    cap.send(frame)
                if deadline is not None and now >= deadline:
                    break
                wait = 1.0
                if deadline is not None:
                    wait = min(wait, deadline - now)
                if probes:
                    wait = min(wait, max(0.0, probes[0][0] - now))
                got = cap.recv(wait)
                if got is None:
                    continue
                ts, frame = got
                res = collector.feed_frame(ts, frame)
                if res:
                    if args.write:
                        keep_frame(ts, frame)
                    on_server(*res)
        except _Stop:
            interrupted = True
        except CaptureError as exc:
            return err(exc.strerror or str(exc))
        finally:
            if cap is not None:
                if getattr(cap, "link_errors", 0):
                    notes.append(f"{ifname}: link went down {cap.link_errors} time(s) during the capture")
                cap.close()
            for sig, handler in old_handlers.items():
                signal.signal(sig, handler)
        if interrupted and args.follow:
            interrupted = False  # Ctrl-C is how --follow ends

    if write_dropped[0]:
        notes.append(
            f"--write: only the first {MAX_WRITTEN_FRAMES} frames were saved ({write_dropped[0]} dropped)"
        )
    if collector.dropped_observations and args.verbose:
        notes.append(f"--verbose: only the last {len(collector.observations)} messages are listed")
    if args.write:
        try:
            write_pcap(args.write, written)
        except OSError as exc:
            notes.append(f"--write {args.write}: {exc.strerror or exc}")

    findings = analyse(collector, allow, probed)
    code = exit_code(findings)
    if interrupted and code == EXIT_OK:
        code = EXIT_UNKNOWN
    servers = sorted(collector.servers.values(), key=lambda s: (s.family, s.status != "rogue", s.first_seen))
    meta.update(
        {
            "messages": collector.total_messages,
            "interrupted": interrupted,
            "allow_list": allow.sources,
            "families": [f"DHCPv{f}" for f in families],
            "notes": notes,
        }
    )
    if syslog:
        for f in findings:
            if f.severity != "info":
                syslog.send(f.severity, f"{f.code}: {f.message}")
    if args.json:
        stdout.write(
            render_json(meta, servers, findings, code, collector.observations if args.verbose else None)
        )
    else:
        for note in notes:
            print(f"rogue-dhcp: note: {note}", file=stderr)
        stdout.write(render_text(meta, servers, findings, color, args.verbose, collector.observations))
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
