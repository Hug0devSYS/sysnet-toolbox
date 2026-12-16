import os
import stat
import sys
import time
import types

import pytest

from cfg_vault import transport
from cfg_vault.config import Device
from cfg_vault.platforms import PLATFORMS


def device(**kw):
    kw.setdefault("commands", ("show running-config",))
    kw.setdefault("host", "192.0.2.1")
    return Device(name="r1", platform=PLATFORMS["cisco_ios"], netmiko_type="cisco_ios", **kw)


@pytest.fixture
def fake_ssh(tmp_path, monkeypatch):
    def install(script):
        p = tmp_path / "bin" / "ssh"
        p.parent.mkdir(exist_ok=True)
        p.write_text("#!/bin/sh\n" + script)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setenv("PATH", f"{p.parent}:{os.environ['PATH']}")

    return install


def test_openssh_arguments():
    argv = transport.openssh_argv(
        device(username="bk", port=2222, key_file="/k", known_hosts="/a b/kh", ssh_config="/c"), "show run"
    )
    joined = " ".join(argv)
    assert argv[-3:] == ["--", "192.0.2.1", "show run"]
    assert "BatchMode=yes" in argv and "StrictHostKeyChecking=yes" in argv
    assert 'UserKnownHostsFile="/a b/kh"' in argv
    assert "-F /c" in joined and "-i /k" in joined and "-p 2222" in joined and "-l bk" in joined


def test_openssh_output_and_device_status(fake_ssh):
    fake_ssh('for a; do last=$a; done; echo "out of $last"; exit 1\n')
    out = transport.fetch(device(commands=("show a", "show b")))
    assert out == "out of show a\n\nout of show b\n"


@pytest.mark.parametrize(
    "stderr, kind",
    [
        ("bk@192.0.2.1: Permission denied (publickey).", transport.AuthError),
        ("Host key verification failed.", transport.AuthError),
        ("ssh: connect to host 192.0.2.1 port 22: Connection refused", transport.FetchError),
    ],
)
def test_openssh_errors(fake_ssh, stderr, kind):
    fake_ssh(f'echo "{stderr}" >&2; exit 255\n')
    with pytest.raises(transport.FetchError) as e:
        transport.fetch(device())
    assert type(e.value) is kind and stderr in str(e.value)


def test_openssh_timeout_kills_the_whole_group(fake_ssh, tmp_path):
    fake_ssh(f"sleep 30 & echo $! > {tmp_path}/pid; wait\n")
    start = time.monotonic()
    with pytest.raises(transport.FetchError, match="within 1 s"):
        transport.fetch(device(timeout=1))
    assert time.monotonic() - start < 10
    pid = int((tmp_path / "pid").read_text())
    for _ in range(50):
        try:
            with open(f"/proc/{pid}/stat") as fh:
                if fh.read().split()[2] == "Z":
                    break
        except OSError:
            break
        time.sleep(0.1)
    else:
        pytest.fail("child process still running")


def test_openssh_size_limit(fake_ssh, monkeypatch):
    monkeypatch.setattr(transport, "MAX_BYTES", 100)
    fake_ssh("head -c 200 /dev/zero\n")
    with pytest.raises(transport.FetchError, match="larger"):
        transport.fetch(device())


class FakeConnection:
    enabled = False

    def __init__(self, calls):
        self.calls = calls

    def check_enable_mode(self):
        return False

    def enable(self):
        self.calls.append("enable")

    def send_command(self, command, read_timeout):
        self.calls.append(command)
        return "config"

    def disconnect(self):
        self.calls.append("disconnect")


@pytest.fixture
def netmiko(monkeypatch):
    mod, exc = types.ModuleType("netmiko"), types.ModuleType("netmiko.exceptions")
    mod.calls, mod.params, mod.error = [], {}, None
    exc.NetmikoAuthenticationException = type("NetmikoAuthenticationException", (Exception,), {})

    def handler(**params):
        mod.params = params
        if mod.error:
            raise mod.error
        return FakeConnection(mod.calls)

    mod.ConnectHandler = handler
    monkeypatch.setitem(sys.modules, "netmiko", mod)
    monkeypatch.setitem(sys.modules, "netmiko.exceptions", exc)
    mod.exceptions = exc
    return mod


def test_netmiko(netmiko):
    out = transport.fetch(device(transport="netmiko", username="u", known_hosts="/kh"), "pw", "en")
    assert out == "config"
    assert netmiko.calls == ["enable", "show running-config", "disconnect"]
    p = netmiko.params
    assert p["ssh_strict"] is True and p["alt_key_file"] == "/kh" and p["system_host_keys"] is False
    assert p["password"] == "pw" and p["allow_agent"] is False


def test_netmiko_errors(netmiko):
    dev = device(transport="netmiko", username="u")
    netmiko.error = netmiko.exceptions.NetmikoAuthenticationException("Authentication to device failed.\n\nmore")
    with pytest.raises(transport.AuthError, match=r"Authentication to device failed\.$"):
        transport.fetch(dev, "pw")
    netmiko.error = RuntimeError("A paramiko exception\n\nServer '192.0.2.1' not found in known_hosts\n")
    with pytest.raises(transport.AuthError, match="not found in known_hosts"):
        transport.fetch(dev, "pw")
    netmiko.error = RuntimeError("TCP connection to device failed.")
    with pytest.raises(transport.FetchError) as e:
        transport.fetch(dev, "pw")
    assert type(e.value) is transport.FetchError


def test_netmiko_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", None)
    with pytest.raises(transport.FetchError, match="not installed"):
        transport.fetch(device(transport="netmiko", username="u"))


def test_file(tmp_path):
    (tmp_path / "x").write_bytes(b"a\xff")
    assert transport.fetch(device(transport="file", source=str(tmp_path / "x"))) == "a�"
    with pytest.raises(transport.FetchError, match="No such file"):
        transport.fetch(device(transport="file", source=str(tmp_path / "y")))
