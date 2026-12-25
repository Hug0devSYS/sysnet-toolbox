import io
import json
import xml.etree.ElementTree as ET

import pytest

from netcfg_audit import __version__
from netcfg_audit.cli import EXIT_FAIL, EXIT_INPUT, EXIT_OK, EXIT_USAGE, main
from netcfg_audit.rules import pack_text

from .conftest import FIXTURES, fixture

SITE = fixture("site-policy.yaml")


def cli(capsys, *argv):
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_compliant_device_exits_0(capsys):
    code, out, _ = cli(capsys, "-p", "cisco-ios", "-r", SITE, fixture("ios_good.cfg"))
    assert code == EXIT_OK
    assert "access-sw1" in out and "COMPLIANT" in out
    assert "0 non-compliant" in out


def test_findings_exit_1(capsys):
    code, out, _ = cli(capsys, "-p", "cisco-ios", "-r", SITE, fixture("ios_bad.cfg"), "--color", "never")
    assert code == EXIT_FAIL
    assert "FAIL  high     ios-vty-ssh-only" in out
    assert "line vty 0 4: missing: ^transport input ssh$" in out


def test_fail_on_threshold(capsys, tmp_path):
    c, p = tmp_path / "r1.cfg", tmp_path / "p.yaml"
    c.write_text("hostname r1\n")
    p.write_text(
        "rules:\n  - {id: low1, title: t, severity: low, select: '^service password-encryption$', expect: present}\n"
    )
    assert cli(capsys, "-r", str(p), str(c))[0] == EXIT_FAIL
    assert cli(capsys, "-r", str(p), "--fail-on", "medium", str(c))[0] == EXIT_OK
    code, out, _ = cli(capsys, "-r", str(p), "--fail-on", "medium", "--format", "junit", str(c))
    assert code == EXIT_OK
    root = ET.fromstring(out)
    assert root.get("failures") == "0"
    assert "below --fail-on medium" in root.find(".//system-out").text


def test_json_report(capsys):
    code, out, _ = cli(
        capsys, "-p", "junos", "-r", SITE, "--json", fixture("junos_bad.set"), fixture("junos_good.conf")
    )
    assert code == EXIT_FAIL
    doc = json.loads(out)
    assert doc["tool"] == "netcfg-audit" and doc["version"] == __version__
    assert doc["summary"]["devices"] == 2 and doc["summary"]["compliant"] == 1
    bad = next(d for d in doc["devices"] if d["name"] == "ex-edge2")
    assert bad["status"] == "non-compliant" and bad["vendor"] == "junos"
    telnet = next(r for r in bad["results"] if r["rule"] == "junos-no-cleartext-services")
    assert telnet["severity"] == "high"
    assert [f["location"] for f in telnet["findings"]] == ["system services telnet", "system services ftp"]
    assert telnet["findings"][0]["path"] == ["system", "services", "telnet"]


def test_junit_report_file(capsys, tmp_path):
    junit = tmp_path / "audit.xml"
    code, out, _ = cli(
        capsys,
        "-p",
        "fortios",
        "-r",
        SITE,
        "--junit",
        str(junit),
        "-q",
        fixture("fortios_bad.conf"),
        fixture("fortios_good.conf"),
    )
    assert code == EXIT_FAIL and out == ""
    root = ET.parse(junit).getroot()
    assert root.get("tests") == "16" and root.get("failures") == "8"
    suites = {s.get("name"): s for s in root.findall("testsuite")}
    assert suites["fw-legacy"].get("failures") == "8" and suites["fw-branch1"].get("failures") == "0"
    case = suites["fw-legacy"].find(
        "testcase[@name='fgt-no-any-any-accept: No enabled policy accepts all sources and all services']"
    )
    assert case.find("failure").get("type") == "high"


def test_summary_format(capsys):
    code, out, _ = cli(capsys, "-p", "cisco-ios", "-r", SITE, "--format", "summary", FIXTURES)
    assert code == EXIT_FAIL
    line = next(ln for ln in out.splitlines() if ln.startswith("ios-vty-ssh-only"))
    assert line.split()[1:6] == ["high", "1", "0", "1", "0"]


def test_directory_walk_skips_policy_files_and_names_devices(capsys):
    code, out, _ = cli(capsys, "-p", "cisco-ios", "-p", "junos", "-p", "fortios", "--json", FIXTURES)
    names = sorted(d["name"] for d in json.loads(out)["devices"])
    assert names == ["access-sw1", "ex-edge2", "fw-branch1", "fw-legacy", "legacy-sw2", "mx-core1"]


def test_name_from_file(capsys):
    code, out, _ = cli(capsys, "-p", "cisco-ios", "--name-from", "file", "--json", fixture("ios_good.cfg"))
    assert json.loads(out)["devices"][0]["name"] == "ios_good"


def test_missing_variables_are_skipped_not_failed(capsys):
    code, out, _ = cli(capsys, "-p", "cisco-ios", "-v", "--color", "never", fixture("ios_good.cfg"))
    assert code == EXIT_OK
    assert "skip  medium   ios-ntp-servers" in out and "$ntp_servers is not set" in out


def test_var_on_the_command_line(capsys):
    code, out, _ = cli(
        capsys,
        "-p",
        "cisco-ios",
        "--var",
        "ntp_servers=192.0.2.123, 192.0.2.124",
        "--rule",
        "ios-ntp-*",
        fixture("ios_good.cfg"),
    )
    assert code == EXIT_OK
    code, out, _ = cli(
        capsys, "-p", "cisco-ios", "--var", "ntp_servers=192.0.2.1", "--rule", "ios-ntp-*", fixture("ios_good.cfg")
    )
    assert code == EXIT_FAIL and "unexpected value 192.0.2.123" in out


def test_skip_rule(capsys):
    code, out, _ = cli(capsys, "-p", "fortios", "--skip-rule", "fgt-*", fixture("fortios_bad.conf"))
    assert code == EXIT_OK


@pytest.mark.parametrize(
    "argv, message",
    [
        ([fixture("ios_good.cfg")], "no policy"),
        (["-p", "nope", fixture("ios_good.cfg")], "unknown pack"),
        (["-r", "/nonexistent/policy.yaml", fixture("ios_good.cfg")], "/nonexistent/policy.yaml"),
        (["-p", "junos", "--var", "bad", fixture("ios_good.cfg")], "expected NAME=VALUE"),
        (["-p", "junos", "--today", "tomorrow", fixture("ios_good.cfg")], "--today"),
    ],
)
def test_usage_errors_exit_2(capsys, argv, message):
    code, _, err = cli(capsys, *argv)
    assert code == EXIT_USAGE and message in err


def test_policy_error_exits_2_before_reading_configs(capsys, tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("rules:\n  - {id: r1, title: t, select: '(', expect: absent}\n")
    code, _, err = cli(capsys, "-r", str(p), "/nonexistent.cfg")
    assert code == EXIT_USAGE and "rule r1: invalid pattern" in err


def test_unreadable_or_binary_config_exits_3(capsys, tmp_path):
    binary = tmp_path / "fw.bin"
    binary.write_bytes(b"\x00\x01\x02config")
    code, out, _ = cli(capsys, "-p", "cisco-ios", "--color", "never", str(binary), fixture("ios_bad.cfg"))
    assert code == EXIT_INPUT  # takes precedence over the findings of ios_bad.cfg
    assert "binary file" in out and "legacy-sw2" in out
    code, _, err = cli(capsys, "-p", "cisco-ios", "--json", str(tmp_path / "missing.cfg"))
    assert code == EXIT_INPUT and "missing.cfg" in err


def test_empty_directory_exits_3(capsys, tmp_path):
    assert cli(capsys, "-p", "junos", str(tmp_path))[0] == EXIT_INPUT


def test_stdin(capsys, monkeypatch):
    with open(fixture("junos_good.conf"), "rb") as fh:
        data = fh.read()
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))
    code, out, _ = cli(capsys, "-p", "junos", "-r", SITE, "-")
    assert code == EXIT_OK and "<stdin>" in out


def test_check_list_and_show(capsys, tmp_path):
    code, out, _ = cli(capsys, "-p", "junos", "-p", "fortios", "--check-rules")
    assert code == EXIT_OK and "policy is valid" in out
    code, out, _ = cli(capsys, "-p", "junos", "--list-rules")
    assert "junos-ntp-servers" in out and "[needs $ntp_servers]" in out
    code, out, _ = cli(capsys, "--list-packs")
    assert out.split() == ["cisco-ios", "fortios", "junos"]
    code, out, _ = cli(capsys, "--show-pack", "junos")
    assert out == pack_text("junos")
    copy = tmp_path / "copy.yaml"
    copy.write_text(out)
    assert cli(capsys, "-r", str(copy), "--check-rules")[0] == EXIT_OK


def test_terminal_escapes_in_configs_are_neutralised(capsys, tmp_path):
    cfg = tmp_path / "r.cfg"
    cfg.write_text("hostname r1\nsnmp-server location \x1b[2J\x1b]0;pwned\x07\n")
    p = tmp_path / "p.yaml"
    p.write_text("rules:\n  - {id: loc, title: t, select: '^snmp-server location', expect: absent}\n")
    code, out, _ = cli(capsys, "-r", str(p), "--color", "never", str(cfg))
    assert code == EXIT_FAIL
    assert "\x1b" not in out and "\x07" not in out and "\\x1b[2J" in out


def test_warnings_for_unused_and_expired_waivers(capsys, tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(
        "rules:\n  - {id: http, title: t, vendors: [ios], select: '^ip http server$', expect: absent}\n"
        "  - {id: j, title: t, vendors: [junos], expect: absent}\n"
        "waivers:\n  - {rule: http, device: 'core-*', reason: x}\n"
        "  - {rule: http, reason: y, expires: 2026-01-01}\n"
    )
    code, out, _ = cli(capsys, "-r", str(p), "--today", "2026-06-01", fixture("ios_bad.cfg"))
    assert "rule j (" in out and "applies to none of the audited devices" in out
    assert "matched nothing" in out and "expired on 2026-01-01" in out


def test_output_file(capsys, tmp_path):
    report = tmp_path / "r.txt"
    code, out, _ = cli(capsys, "-p", "cisco-ios", "-o", str(report), fixture("ios_good.cfg"))
    assert code == EXIT_OK and out == "" and "access-sw1" in report.read_text()


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0 and __version__ in capsys.readouterr().out


def test_text_output_bounds_findings_per_rule(capsys, tmp_path):
    cfg = tmp_path / "r.cfg"
    cfg.write_text("hostname r1\n" + "".join(f"interface Gi0/{i}\n switchport mode access\n" for i in range(30)))
    args = ["-p", "cisco-ios", "--rule", "ios-access-bpduguard", "--color", "never", str(cfg)]
    out = cli(capsys, *args)[1]
    assert out.count("missing: ^spanning-tree bpduguard enable$") == 20 and "... and 10 more" in out
    out = cli(capsys, "--max-findings", "0", *args)[1]
    assert out.count("missing: ^spanning-tree bpduguard enable$") == 30 and "more" not in out


def test_nxos_and_eos_configurations_use_the_cisco_paths(capsys, tmp_path):
    nxos = tmp_path / "n9k.cfg"
    nxos.write_text("!Command: show running-config\nfeature ssh\nfeature telnet\nhostname n9k-1\n")
    eos = tmp_path / "eos.cfg"
    eos.write_text("! device: leaf1 (DCS-7050SX3, EOS-4.30.1F)\nhostname leaf1\nmanagement telnet\n   no shutdown\n")
    p = tmp_path / "p.yaml"
    p.write_text(
        "rules:\n"
        "  - {id: nx-telnet, title: t, vendors: [nxos], select: '^feature telnet$', expect: absent}\n"
        "  - {id: eos-telnet, title: t, vendors: [eos], select: '^management telnet$', where: {lacks: ['^shutdown$']},"
        " expect: absent}\n"
    )
    doc = json.loads(cli(capsys, "-r", str(p), "--json", str(nxos), str(eos))[1])
    got = {d["name"]: (d["vendor"], [r["status"] for r in d["results"]]) for d in doc["devices"]}
    assert got == {"n9k-1": ("nxos", ["fail"]), "leaf1": ("eos", ["fail"])}
