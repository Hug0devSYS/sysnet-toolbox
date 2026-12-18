import io
import json
import os
import sys

import pytest

from wg_audit import cli, firewall
from wg_audit.checks import CODES
from wg_audit.model import InputError

from .conftest import conf, dump_iface, dump_peer, key, peer, pub

pytest.importorskip("nftlint", reason="the firewall checks use the nftlint of this repository")


def no_command(cmd, timeout):
    raise AssertionError(f"unexpected command {cmd}")


def run(capsys, *args, runner=no_command):
    rc = cli.main(list(args), runner)
    out = capsys.readouterr()
    return rc, out.out, out.err


def nft(*rules, policy="drop"):
    chain = {"family": "inet", "table": "f", "name": "in", "handle": 1}
    items = [
        {"metainfo": {"json_schema_version": 1}},
        {"table": {"family": "inet", "name": "f", "handle": 1}},
        {"chain": {**chain, "type": "filter", "hook": "input", "prio": 0, "policy": policy}},
    ]
    for n, expr in enumerate(rules, 2):
        items.append({"rule": {"family": "inet", "table": "f", "chain": "in", "handle": n, "expr": expr}})
    return json.dumps({"nftables": items})


def match(proto, field, right):
    return {"match": {"op": "==", "left": {"payload": {"protocol": proto, "field": field}}, "right": right}}


OPEN = [match("udp", "dport", 51820), {"accept": None}]
FROM_ONE = [match("ip", "saddr", "198.51.100.7"), *OPEN]
LIMITED = [match("udp", "dport", 51820), {"limit": {"rate": 5, "per": "second"}}, {"accept": None}]


def fw(capsys, write, config, *rules, policy="drop"):
    c, r = write("wg0.conf", config), write("rules.json", nft(*rules, policy=policy))
    rc, out, _ = run(capsys, c, "--firewall", r, "--json")
    return rc, [
        (f["code"], f["severity"])
        for f in json.loads(out)["findings"]
        if f["code"].startswith(("listen-port", "firewall"))
    ]


def test_firewall_verdicts(capsys, write):
    roaming = conf(peer("a", "10.0.0.2/32"))
    fixed = conf(peer("a", "10.0.0.2/32", "Endpoint = 203.0.113.9:51820"))
    assert fw(capsys, write, roaming) == (2, [("listen-port-filtered", "critical")])
    assert fw(capsys, write, fixed) == (0, [("listen-port-filtered", "info")])
    assert fw(capsys, write, roaming, OPEN) == (0, [])
    assert fw(capsys, write, roaming, policy="accept") == (0, [])
    assert fw(capsys, write, roaming, LIMITED) == (3, [("firewall-unknown", "unknown")])
    rc, got = fw(capsys, write, roaming, FROM_ONE)
    assert rc == 1 and ("listen-port-restricted", "warning") in got
    rc, got = fw(capsys, write, fixed, FROM_ONE)  # 203.0.113.9 is not the accepted source
    assert rc == 1 and ("listen-port-restricted", "warning") in got
    good = conf(peer("a", "10.0.0.2/32", "Endpoint = 198.51.100.7:51820"))
    rc, got = fw(capsys, write, good, FROM_ONE)
    assert rc == 0 and ("listen-port-restricted", "info") in got


def test_iptables_one_family(capsys, write):
    c = write("wg0.conf", conf(peer("a", "10.0.0.2/32")))
    r = write("v4.txt", "*filter\n:INPUT DROP [0:0]\n-A INPUT -p udp --dport 51820 -j ACCEPT\nCOMMIT\n")
    assert run(capsys, c, "--firewall", r)[0] == 0
    r = write("v4.txt", "*filter\n:INPUT DROP [0:0]\nCOMMIT\n")
    rc, out, _ = run(capsys, c, "--firewall", r)
    assert rc == 3 and "no ruleset given for this family" in out


def test_firewall_without_nftlint(capsys, write, monkeypatch):
    for name in [m for m in sys.modules if m.startswith("nftlint")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "nftlint", None)
    assert not firewall.available()
    c = write("wg0.conf", conf(peer("a", "10.0.0.2/32")))
    rc, _, err = run(capsys, c, "--firewall", write("r.json", nft()))
    assert rc == 3 and "pip install" in err


def test_outputs_hide_secrets(capsys, write):
    psk = key("psk")
    c = write("wg0.conf", conf(peer("a", "10.0.0.1/32", f"PresharedKey = {psk}")))
    d = write("wg0.dump", dump_iface() + dump_peer("a", "10.0.0.2/32", psk=psk))
    for mode in ("--json", "--nagios", "-v"):
        rc, out, err = run(capsys, c, "--dump", d, mode)
        assert rc == 1
        assert key("self") not in out + err and psk not in out + err
    _, out, _ = run(capsys, c, "--json")
    doc = json.loads(out)
    assert doc["interfaces"][0]["public_key"] == pub("self")
    assert doc["interfaces"][0]["peers"][0]["preshared_key"] is True


def test_nagios_is_one_line(capsys, write):
    rc, out, _ = run(capsys, write("wg0.conf", conf(peer("a"))), "--nagios")
    assert rc == 1 and out.count("\n") == 1 and "| critical=0 warning=1 unknown=0" in out
    rc, out, _ = run(capsys, "/nonexistent.conf", "--nagios")
    assert rc == 3 and out.startswith("WG-AUDIT UNKNOWN")


def test_terminal_escapes_are_neutralised(capsys, write):
    c = write("wg0.conf", conf("# \x1b[31mred\n" + peer("a", "\x1b]0;x\x07")))
    _, out, _ = run(capsys, c, "-v")
    assert "\x1b" not in out and "\x07" not in out


def test_ignore_and_codes(capsys, write):
    c = write("wg0.conf", conf(peer("a")))
    assert run(capsys, c, "--ignore", "allowedips-empty")[0] == 0
    with pytest.raises(SystemExit) as e:
        cli.main([c, "--ignore", "nope"])
    assert e.value.code == 3
    capsys.readouterr()
    rc, out, _ = run(capsys, "--list-codes")
    assert rc == 0 and len(out.splitlines()) == len(CODES)


def test_usage_errors(capsys, write, tmp_path):
    assert run(capsys)[0] == 3
    assert run(capsys, str(tmp_path))[0] == 3  # empty directory
    assert run(capsys, "-", "--dump", "-")[0] == 3
    c = write("wg0.conf", conf())
    assert run(capsys, c, "--expect-up", "all")[0] == 3
    assert run(capsys, write("b.netdev", "[NetDev]\nName=b\nKind=bridge\n"))[0] == 3


def test_stdin(capsys, monkeypatch):
    stdin = io.TextIOWrapper(io.BytesIO(conf(peer("a", "10.0.0.2/32")).encode()))
    monkeypatch.setattr(sys, "stdin", stdin)
    assert run(capsys, "-")[0] == 0


def test_interface_name_too_long(capsys, write):
    rc, out, _ = run(capsys, write("a-very-long-interface.conf", conf(peer("a", "10.0.0.2/32"))))
    assert rc == 1 and "interface-name" in out


def test_dump_reference_time_is_the_file_date(capsys, write):
    d = write("d.txt", dump_iface() + dump_peer("a", "10.0.0.2/32", handshake=1_700_000_000))
    os.utime(d, (1_700_000_100, 1_700_000_100))
    assert run(capsys, "--dump", d, "--expect-up", "all")[0] == 0
    assert run(capsys, "--dump", d, "--expect-up", "all", "--now", "1700009999")[0] == 2
    other = write("e.txt", dump_iface("wg1", "z", 2))
    assert run(capsys, "--dump", d, "--dump", other)[0] == 3


@pytest.fixture
def system(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "SYSTEM_DIRS", (str(tmp_path / "wireguard"), str(tmp_path / "missing")))


def test_system(capsys, write, system):
    write("wireguard/wg0.conf", conf(peer("a", "10.0.0.2/32")))
    calls = []

    def runner(cmd, timeout):
        calls.append(cmd)
        return nft() if cmd[0] == "nft" else dump_iface() + dump_peer("a", "10.0.0.2/32")

    rc, out, _ = run(capsys, "--system", runner=runner)
    assert calls == [["wg", "show", "all", "dump"], ["nft", "-j", "list", "ruleset"]]
    assert rc == 2 and out.count("listen-port-filtered") == 1


def test_system_unprivileged_is_unknown_not_ok(capsys, write, system):
    write("wireguard/wg0.conf", conf(peer("a", "10.0.0.2/32")))

    def denied(cmd, timeout):
        raise InputError(f"{cmd[0]}: Operation not permitted")

    rc, out, _ = run(capsys, "--system", runner=denied)
    assert rc == 3 and "live state not audited" in out and "listen ports not checked" in out


def test_default_runner(tmp_path):
    with pytest.raises(InputError, match="not found"):
        cli.default_runner(["no-such-command-xyz"], 1)
    with pytest.raises(InputError, match="timed out"):
        cli.default_runner(["sleep", "5"], 0.2)
    with pytest.raises(InputError, match="denied"):
        cli.default_runner(["sh", "-c", "echo denied >&2"], 5)
    assert cli.default_runner(["echo", "x"], 5) == "x\n"


def test_nothing_found_is_not_ok(capsys, system):
    rc, _, err = run(capsys, "--system", runner=lambda cmd, timeout: "")
    assert rc == 3 and "no WireGuard interface found" in err
    assert run(capsys, "--system", "--expect-up", "all", runner=lambda cmd, timeout: "")[0] == 2
