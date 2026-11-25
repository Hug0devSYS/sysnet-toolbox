import io
import json

import pytest
from conftest import CLIENT_MAC, LEGIT_MAC, ROGUE_MAC, advertise_frame, offer_frame

from rogue_dhcp import cli, dhcp4, dhcp6, packet
from rogue_dhcp.capture import CaptureError
from rogue_dhcp.pcapfile import read_records, write_pcap

LEGIT_DUID = bytes.fromhex("000100012c3b4a5b525400000001")


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class FakeCapture:
    """Answers probes like a segment with a legitimate and a rogue server."""

    def __init__(self, clock, responders=("legit", "rogue"), passive=(), stop_after=None):
        self.clock = clock
        self.responders = responders
        self.queue = [(0.0, f) for f in passive]
        self.sent = []
        self.closed = False
        self.stop_after = stop_after

    def send(self, frame):
        self.sent.append(frame)
        d = packet.decode_frame(frame)
        if d.family == 4:
            xid = dhcp4.parse(d.payload).xid
            if "legit" in self.responders:
                self.queue.append((0.5, offer_frame("10.20.0.1", xid=xid)))
            if "rogue" in self.responders:
                self.queue.append(
                    (1.5, offer_frame("10.20.0.66", src_mac=ROGUE_MAC, router="10.20.0.66", xid=xid))
                )
        else:
            msg = dhcp6.parse(d.payload)
            if "legit6" in self.responders:
                self.queue.append((0.3, advertise_frame(LEGIT_DUID, xid=msg.xid)))

    def recv(self, timeout):
        if self.stop_after is not None and self.clock.now - 100.0 >= self.stop_after:
            raise cli._Stop()
        if self.queue:
            delay, frame = self.queue.pop(0)
            if delay <= timeout:
                self.clock.now += delay
                return 1700000000.0 + self.clock.now, frame
            self.queue.insert(0, (delay - timeout, frame))
        self.clock.now += timeout
        return None

    def close(self):
        self.closed = True


@pytest.fixture
def live(monkeypatch):
    monkeypatch.setattr(cli, "interface_mac", lambda name: CLIENT_MAC)
    monkeypatch.setattr(cli, "interface_link_local", lambda name: "fe80::5054:ff:fe00:99")
    monkeypatch.setattr(cli, "interface_state", lambda name: "up")

    def run(args, **capkw):
        clock = FakeClock()
        caps = []

        def factory(name, promisc):
            cap = FakeCapture(clock, **capkw)
            cap.promisc = promisc
            caps.append(cap)
            return cap

        out, err = io.StringIO(), io.StringIO()
        code = cli.main(args, stdout=out, stderr=err, capture_factory=factory, clock=clock)
        return code, out.getvalue(), err.getvalue(), caps[0] if caps else None, clock

    return run


def test_probe_finds_rogue(live):
    code, out, err, cap, clock = live(["-i", "eth0", "--probe", "--allow", "10.20.0.1", "--color", "never"])
    assert code == 2
    assert "CRITICAL rogue-server: unauthorised DHCPv4 server 10.20.0.66" in out
    assert "probes sent: DHCPDISCOVER x1, SOLICIT x1" in out
    assert "no-answer: no DHCPv6 server answered" in out
    assert cap.closed and len(cap.sent) == 2
    assert clock.now == pytest.approx(110.0)  # default 10 s with --probe
    # The rogue is listed first.
    assert out.index("10.20.0.66  [rogue]") < out.index("10.20.0.1  [authorized]")


def test_probe_frames_are_well_formed(live):
    code, out, err, cap, _ = live(["-i", "eth0", "--probe", "-d", "3"], responders=())
    d4 = packet.decode_frame(cap.sent[0])
    assert (d4.src_ip, d4.dst_ip, d4.sport, d4.dport, d4.dst_mac) == (
        "0.0.0.0",
        "255.255.255.255",
        68,
        67,
        "ff:ff:ff:ff:ff:ff",
    )
    assert dhcp4.parse(d4.payload).msg_type == dhcp4.DISCOVER
    d6 = packet.decode_frame(cap.sent[1])
    assert (d6.src_ip, d6.dst_ip, d6.sport, d6.dport, d6.dst_mac) == (
        "fe80::5054:ff:fe00:99",
        "ff02::1:2",
        546,
        547,
        "33:33:00:01:00:02",
    )
    assert dhcp6.parse(d6.payload).msg_type == dhcp6.SOLICIT
    assert code == 1  # nobody answered DHCPv4


def test_probe_count_and_interval(live):
    code, out, err, cap, _ = live(
        [
            "-i",
            "eth0",
            "--probe",
            "-4",
            "--probe-count",
            "3",
            "--probe-interval",
            "1",
            "--allow",
            "10.20.0.1",
        ],
        responders=("legit",),
    )
    assert len(cap.sent) == 3 and code == 0
    xids = {dhcp4.parse(packet.decode_frame(f).payload).xid for f in cap.sent}
    assert len(xids) == 1  # retransmissions keep the transaction id


def test_dhcpv6_probe_answered(live):
    code, out, err, cap, _ = live(
        ["-i", "eth0", "--probe", "-6", "--allow", "duid:" + LEGIT_DUID.hex(), "--json"],
        responders=("legit6",),
    )
    doc = json.loads(out)
    assert code == 0 and doc["findings"] == []
    assert doc["servers"][0]["answered_probe"] and doc["servers"][0]["duid"] == "DUID-LLT 52:54:00:00:00:01"


def test_no_link_local_skips_dhcpv6_probe(live, monkeypatch):
    monkeypatch.setattr(cli, "interface_link_local", lambda name: None)
    code, out, err, cap, _ = live(["-i", "eth0", "--probe", "--allow", "10.20.0.1", "--allow", "10.20.0.66"])
    assert len(cap.sent) == 1 and "no DHCPv6 probe" in err
    # DHCPv6 was not probed, so its silence is not reported; both DHCPv4
    # servers are allowed but hand out different routers.
    assert "no-answer" not in out and "inconsistent-options" in out and code == 1


def test_passive_follow_events_and_interrupt(live):
    passive = [
        offer_frame("10.20.0.1"),
        offer_frame("10.20.0.66", src_mac=ROGUE_MAC),
        offer_frame("10.20.0.1"),
    ]
    code, out, err, cap, _ = live(
        ["-i", "eth0", "--follow", "--allow", "10.20.0.1", "--json", "--promisc"],
        passive=passive,
        stop_after=5,
    )
    lines = out.splitlines()
    events = [json.loads(line) for line in lines if line.startswith('{"event"')]
    assert [(e["server"]["identity"], e["status"]) for e in events] == [
        ("10.20.0.1", "authorized"),
        ("10.20.0.66", "rogue"),
    ]
    report = json.loads("\n".join(line for line in lines if not line.startswith('{"event"')))
    assert code == 2 and report["interrupted"] is False and cap.promisc
    assert cap.sent == []  # passive: nothing transmitted


def test_text_follow_event_line(live):
    code, out, err, cap, _ = live(
        ["-i", "eth0", "--follow", "--color", "never"], passive=[offer_frame("10.20.0.1")], stop_after=2
    )
    assert "new DHCPv4 server 10.20.0.1 [unknown] mac 52:54:00:00:00:01 ip 10.20.0.1: OFFER" in out
    assert code == 0


def test_interrupted_timed_run_without_finding_is_unknown(live):
    code, out, err, cap, _ = live(["-i", "eth0", "-d", "60", "--color", "never"], stop_after=5)
    assert code == 3 and "[interrupted]" in out and "UNKNOWN: interrupted" in out


def test_interrupted_run_with_rogue_stays_critical(live):
    code, out, *_ = live(
        ["-i", "eth0", "-d", "60", "--allow", "10.20.0.1"],
        passive=[offer_frame("10.20.0.66", src_mac=ROGUE_MAC)],
        stop_after=5,
    )
    assert code == 2


def test_capture_error_is_unknown(monkeypatch):
    def factory(name, promisc):
        raise CaptureError(1, "capturing needs CAP_NET_RAW")

    monkeypatch.setattr(cli, "interface_state", lambda name: "up")
    err = io.StringIO()
    assert cli.main(["-i", "eth0"], stdout=io.StringIO(), stderr=err, capture_factory=factory) == 3
    assert "CAP_NET_RAW" in err.getvalue()


def test_write_capture(live, tmp_path):
    path = tmp_path / "out.pcap"
    code, *_ = live(["-i", "eth0", "--probe", "-4", "--write", str(path)])
    with open(path, "rb") as fh:
        recs = list(read_records(fh))
    assert len(recs) == 2 and code == 1  # two servers, no allow-list


# --- offline mode ---------------------------------------------------------------


def run(args):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def capture_file(tmp_path):
    path = tmp_path / "dhcp.pcap"
    write_pcap(
        str(path),
        [
            (1.0, offer_frame("10.20.0.1")),
            (2.0, offer_frame("10.20.0.66", src_mac=ROGUE_MAC, router="10.20.0.66")),
            (3.0, advertise_frame(LEGIT_DUID)),
            (4.0, b"\x00" * 60),
        ],
    )
    return str(path)


def test_pcap_offline_report(capture_file):
    code, out, err = run(["--pcap", capture_file, "--allow", "10.20.0.1", "--allow", "fe80::/10", "-v"])
    assert code == 2
    assert "pcap " + capture_file in out and "offline" in out
    assert "Messages:" in out and "ADVERTISE" in out


def test_pcap_json(capture_file, tmp_path):
    allow_file = tmp_path / "allow"
    allow_file.write_text("10.20.0.1\nduid:" + LEGIT_DUID.hex() + "\n")
    code, out, err = run(["--pcap", capture_file, "--allow-file", str(allow_file), "--json"])
    doc = json.loads(out)
    assert code == 2 and doc["exit_code"] == 2
    assert [f["code"] for f in doc["findings"]] == ["rogue-server"]
    assert {s["status"] for s in doc["servers"]} == {"authorized", "rogue"}
    assert doc["allow_list"] == ["10.20.0.1", "duid:" + LEGIT_DUID.hex()]
    assert "messages" not in doc or isinstance(doc["messages"], int)


def test_pcap_family_filter(capture_file):
    code, out, err = run(["--pcap", capture_file, "-6", "--allow", "duid:" + LEGIT_DUID.hex()])
    assert code == 0 and "OK: no finding" in out


@pytest.mark.parametrize(
    "args,match",
    [
        (["--pcap", "x.pcap", "--probe"], "need a live interface"),
        (["--pcap", "x.pcap", "--follow"], "need a live interface"),
        (["--pcap", "/nonexistent.pcap"], "No such file"),
        (["--pcap", "x.pcap", "--allow", "nonsense"], "invalid allow-list entry"),
    ],
)
def test_usage_errors(args, match):
    code, out, err = run(args)
    assert code == 3 and match in err


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["-i", "eth0", "--pcap", "x"],
        ["-i", "eth0", "-d", "0"],
        ["-i", "eth0", "-d", "nan"],
        ["-i", "eth0", "--probe-count", "50"],
        ["-i", "eth0", "--follow", "-d", "5"],
    ],
)
def test_argparse_errors(args, capsys):
    assert cli.main(args) == 3


def test_not_a_capture(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hello world\n")
    code, out, err = run(["--pcap", str(p)])
    assert code == 3 and "not a pcap" in err


def test_help_and_version(capsys):
    assert cli.main(["--help"]) == 0
    assert "allow-list entries" in capsys.readouterr().out
    assert cli.main(["--version"]) == 0


def test_hostile_strings_are_escaped(tmp_path):
    path = tmp_path / "evil.pcap"
    evil = [(dhcp4.OPT_DOMAIN, b"corp\x1b[2J\x07"), (dhcp4.OPT_WPAD, b"http://x/\x1b]0;pwn\x07")]
    write_pcap(str(path), [(1.0, offer_frame("10.20.0.66", src_mac=ROGUE_MAC, extra=evil))])
    code, out, err = run(["--pcap", str(path), "--allow", "10.20.0.1", "--color", "never"])
    assert "\x1b" not in out and "\x07" not in out and "\\x1b[2J" in out and code == 2


def test_syslog(capture_file, monkeypatch):
    sent = []

    class FakeSyslog:
        def send(self, severity, text):
            sent.append((severity, text))

    monkeypatch.setattr(cli, "Syslog", FakeSyslog)
    code, out, err = run(["--pcap", capture_file, "--allow", "10.20.0.1", "--syslog"])
    assert code == 2 and sent and sent[0][0] == "critical" and "rogue-server" in sent[0][1]


def test_unused_constant_guard():
    assert LEGIT_MAC != ROGUE_MAC
