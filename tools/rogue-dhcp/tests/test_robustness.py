"""Long-running behaviour: link flaps, memory bounds, --write limits."""

import errno
import io

import pytest
from conftest import offer_frame

from rogue_dhcp import analysis, capture, cli
from rogue_dhcp.analysis import Collector
from rogue_dhcp.capture import CaptureError, LiveCapture
from rogue_dhcp.pcapfile import read_records, write_pcap


class _Sock:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)

    def recvfrom(self, _size):
        item = self.outcomes.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item, ("eth0", 0x0800, 0)


def _capture(monkeypatch, outcomes):
    monkeypatch.setattr(capture.select, "select", lambda r, w, x, t: (r, [], []))
    monkeypatch.setattr(capture.time, "sleep", lambda s: None)
    cap = LiveCapture.__new__(LiveCapture)
    cap.ifname, cap.sock = "eth0", _Sock(outcomes)
    return cap


def test_recv_survives_link_down(monkeypatch):
    cap = _capture(monkeypatch, [OSError(errno.ENETDOWN, "Network is down"), InterruptedError(), b"frame"])
    ts, frame = cap.recv(5.0)
    assert frame == b"frame" and cap.link_errors == 1


def test_recv_other_errors_are_capture_errors(monkeypatch):
    cap = _capture(monkeypatch, [OSError(errno.EBADF, "Bad file descriptor")])
    with pytest.raises(CaptureError, match="receive failed"):
        cap.recv(5.0)


def test_collector_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(analysis, "MAX_OFFERS_PER_SERVER", 3)
    c = Collector(max_observations=4)
    for i in range(10):
        c.feed_frame(float(i), offer_frame("10.20.0.1", xid=i))
    srv = c.servers[(4, "10.20.0.1")]
    assert c.total_messages == 10 and len(c.observations) == 4 and c.dropped_observations == 6
    assert srv.messages["OFFER"] == 10
    assert len(srv.offers) == 3 and srv.offers[-1].xid == 9
    assert srv.last_config()["router"] == ["10.20.0.254"]


def test_write_is_bounded(tmp_path, monkeypatch):
    src = tmp_path / "in.pcap"
    write_pcap(str(src), [(1.0, offer_frame("10.20.0.1", xid=1)), (2.0, offer_frame("10.20.0.1", xid=2))])
    monkeypatch.setattr(cli, "MAX_WRITTEN_FRAMES", 1)
    out, err = io.StringIO(), io.StringIO()
    dst = tmp_path / "out.pcap"
    code = cli.main(["--pcap", str(src), "--write", str(dst), "--json"], stdout=out, stderr=err)
    assert code == 0
    assert '"messages": 2' in out.getvalue()
    assert "only the first 1 frames were saved (1 dropped)" in out.getvalue()
    with open(dst, "rb") as fh:
        assert len(list(read_records(fh))) == 1
