import pytest

from cfg_vault.config import ConfigError, load, read_secret

BASE = '[vault]\npath = "v"\n'


def write(tmp_path, text):
    p = tmp_path / "c.toml"
    p.write_text(text)
    return str(p)


def test_levels_are_merged(tmp_path):
    cfg = load(
        write(
            tmp_path,
            BASE
            + """
            [defaults]
            transport = "netmiko"
            username = "backup"
            password_env = "PW"
            [groups.core]
            platform = "cisco_nxos"
            password_file = "core.pw"
            [[devices]]
            name = "n1"
            group = "core"
            timeout = 5
            [[devices]]
            name = "r1"
            platform = "cisco_ios"
            host = "2001:db8::1"
            """,
        )
    )
    n1, r1 = cfg.devices
    assert (n1.platform.name, n1.host, n1.timeout, n1.path) == ("cisco_nxos", "n1", 5, "core/n1.cfg")
    assert n1.password_env is None and n1.password_file == str(tmp_path / "core.pw")
    assert r1.password_env == "PW" and r1.path == "default/r1.cfg"
    assert r1.commands == ("show running-config",) and r1.netmiko_type == "cisco_ios"
    assert cfg.path == str(tmp_path / "v")


def test_csv_inventory(tmp_path):
    (tmp_path / "d.csv").write_text(
        "name,host,platform,group,port,commands\n"
        "sw1,192.0.2.1,arista_eos,access,2222,\n"
        "fw1,192.0.2.2,generic,,,show a; show b\n"
    )
    cfg = load(write(tmp_path, BASE + 'devices_csv = "d.csv"\n'))
    assert [(d.name, d.group, d.port) for d in cfg.devices] == [("sw1", "access", 2222), ("fw1", "default", None)]
    assert cfg.devices[1].commands == ("show a", "show b")


def dev(extra, platform="cisco_ios"):
    return BASE + f'[[devices]]\nname = "a"\nplatform = "{platform}"\n{extra}\n'


@pytest.mark.parametrize(
    "text, message",
    [
        ("[vault]\n", "path is required"),
        (BASE, "no device"),
        (BASE + "[[devices]]\nname='../x'\nplatform='cisco_ios'", "invalid or missing device name"),
        (BASE + "[[devices]]\nname='.git'\nplatform='cisco_ios'", "invalid or missing device name"),
        (dev("group = '.git'"), "invalid group"),
        (dev("host = '-oProxyCommand=x'"), "invalid host"),
        (dev("username = '-x'"), "invalid username"),
        (dev("password = 'x'"), "secrets are not accepted"),
        (dev("pasword_env = 'x'"), "unknown key"),
        (dev("port = '22'"), "must be of type int"),
        (dev("port = true"), "must be of type int"),
        (dev("port = 70000"), "between"),
        (dev("transport = 'telnet'"), "transport must be one of"),
        (dev("password_env = 'x'"), "key or agent"),
        (dev("", "cisco_asa"), "exec channel"),
        (dev("transport = 'netmiko'"), "needs username"),
        (dev("transport = 'netmiko'\nusername = 'u'", "fortinet"), "changes the device configuration"),
        (dev("transport = 'file'"), "needs source"),
        (dev("", "generic"), "needs commands"),
        (dev("", "ios"), "platform must be one of"),
        (dev("[[devices]]\nname='A'\nplatform='cisco_ios'"), "already defined"),
        (dev("[groups.x]\ntimeout=3"), "no device uses"),
        (BASE + "redact='fingerprint'\n" + dev("")[len(BASE) :], "fingerprint_key"),
        (BASE + "redact_patterns=['x(.*)']\n" + dev("")[len(BASE) :], "named group"),
        (BASE + "ignore_lines=['(']\n" + dev("")[len(BASE) :], "invalid regular"),
        ("x = [", "c.toml"),
    ],
)
def test_errors(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        load(write(tmp_path, text))


def test_fortinet_over_netmiko_is_an_explicit_choice(tmp_path):
    extra = "transport = 'netmiko'\nusername = 'u'\nallow_console_change = true"
    assert load(write(tmp_path, dev(extra, "fortinet"))).devices[0].transport == "netmiko"


def test_read_secret(tmp_path, monkeypatch):
    f = tmp_path / "pw"
    f.write_text("s3cret\n")
    f.chmod(0o644)
    with pytest.raises(ConfigError, match="chmod 600"):
        read_secret(None, str(f), "password")
    f.chmod(0o600)
    assert read_secret(None, str(f), "password") == "s3cret"
    monkeypatch.setenv("PW", "x")
    assert read_secret("PW", None, "password") == "x"
    with pytest.raises(ConfigError, match="not set"):
        read_secret("NOPE", None, "password")
    assert read_secret(None, None, "password") is None


def test_the_example_is_valid():
    from pathlib import Path

    cfg = load(str(Path(__file__).parent.parent / "examples" / "cfg-vault.toml"))
    assert [d.transport for d in cfg.devices] == ["openssh", "netmiko", "openssh", "file"]
