import gzip
import json
import os
import shutil

import pytest
from conftest import fixture_path, read_fixture

from netcfg_diff.cli import main


def run(capsys, *args):
    code = main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def test_exit_codes_and_text(capsys):
    code, out, _ = run(capsys, "--color", "never", fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg"))
    assert code == 1
    assert out.startswith("--- ") and "9 change(s)" in out
    code, out, _ = run(capsys, fixture_path("ios_old.cfg"), fixture_path("ios_old.cfg"))
    assert code == 0 and "No semantic differences." in out
    code, out, _ = run(capsys, "-q", fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg"))
    assert code == 1 and out == ""


def test_errors(capsys, tmp_path):
    code, _, err = run(capsys, fixture_path("ios_old.cfg"), str(tmp_path / "missing.cfg"))
    assert code == 2 and "missing.cfg" in err
    code, _, err = run(capsys, fixture_path("ios_old.cfg"), fixture_path("junos_old.conf"))
    assert code == 2 and "cannot compare" in err
    code, _, err = run(capsys, "--format", "set", fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg"))
    assert code == 2 and "Junos" in err
    code, _, err = run(capsys, "--ignore", "(", fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg"))
    assert code == 2 and "invalid regular expression" in err
    bad = tmp_path / "bad.conf"
    bad.write_text("system {\n host-name r1;\n")
    code, _, err = run(capsys, "--vendor", "junos", str(bad), fixture_path("junos_old.conf"))
    assert code == 2 and "bad.conf: line 2" in err
    binary = tmp_path / "bin.cfg"
    binary.write_bytes(b"\x00\x01\x02")
    code, _, err = run(capsys, str(binary), fixture_path("ios_old.cfg"))
    assert code == 2 and "binary" in err
    code, _, err = run(capsys, "-", "-")
    assert code == 2
    code, _, err = run(capsys, str(tmp_path), fixture_path("ios_old.cfg"))
    assert code == 2 and "no such file to compare" in err


def test_corrupt_gzip(capsys, tmp_path):
    data = bytearray(gzip.compress(b"hostname r1\n" * 2000))
    data[20] ^= 0xFF  # damage the deflate stream, not the header
    bad = tmp_path / "bad.cfg.gz"
    bad.write_bytes(bytes(data))
    code, _, err = run(capsys, str(bad), fixture_path("ios_old.cfg"))
    assert code == 2 and "bad.cfg.gz" in err
    trunc = tmp_path / "trunc.cfg.gz"
    trunc.write_bytes(gzip.compress(b"hostname r1\n")[:15])
    code, _, err = run(capsys, str(trunc), fixture_path("ios_old.cfg"))
    assert code == 2 and "trunc.cfg.gz" in err


def test_legacy_encodings(capsys, tmp_path):
    utf8 = tmp_path / "utf8.cfg"
    utf8.write_bytes("\ufeffhostname r1\ninterface Gi1\n description réseau étage\n".encode("utf-8"))
    legacy = tmp_path / "legacy.cfg"
    legacy.write_bytes("hostname r1\ninterface Gi1\n description réseau étage\n".encode("cp1252"))
    code, out, _ = run(capsys, "--color", "never", str(legacy), str(utf8))
    assert code == 0 and "No semantic differences." in out, out
    raw = tmp_path / "raw.cfg"
    raw.write_bytes(b"hostname r1\ninterface Gi1\n description \x81\xe9\n")  # 0x81 undefined in cp1252
    code, out, _ = run(capsys, "--color", "never", str(raw), str(utf8))
    assert code == 1 and "\x81é" in out


def test_file_against_directory(capsys, tmp_path):
    d = tmp_path / "backups"
    d.mkdir()
    shutil.copy(fixture_path("ios_old.cfg"), d / "ios_new.cfg")
    code, out, _ = run(capsys, "--color", "never", fixture_path("ios_new.cfg"), str(d))
    assert code == 1 and f"--- {fixture_path('ios_new.cfg')}" in out and str(d / "ios_new.cfg") in out
    code, out, _ = run(capsys, "--color", "never", str(d), fixture_path("ios_new.cfg"))
    assert code == 1 and out.startswith(f"--- {d / 'ios_new.cfg'}")
    code, _, err = run(capsys, "-", str(d))
    assert code == 2 and "stdin" in err


def test_json_output(capsys):
    code, out, _ = run(capsys, "--json", fixture_path("junos_old.conf"), fixture_path("junos_new.set"))
    doc = json.loads(out)
    assert code == 1 and doc["tool"] == "netcfg-diff" and not doc["identical"]
    assert doc["left"]["format"] == "brace" and doc["right"]["format"] == "set"
    assert doc["summary"]["total"] == len(doc["changes"]) == 9
    mv = [c for c in doc["changes"] if c["op"] == "move" and c["statement"] == "icmp"][0]
    assert mv["commands"] == ["insert firewall family inet filter PROTECT-RE term icmp before term ssh"]
    code, out, _ = run(capsys, "--json", fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg"))
    doc = json.loads(out)
    vlan = [c for c in doc["changes"] if "allowed vlan" in c["statement"]][0]
    assert vlan["detail"] == {"added": [33], "added_ranges": "33"}
    added = [c for c in doc["changes"] if c["op"] == "add"][0]
    assert added["lines"] == [
        "interface Vlan40",
        "  description Guest",
        "  ip address 10.40.0.1 255.255.255.0",
    ]


def test_section_brief_summary(capsys):
    code, out, _ = run(
        capsys,
        "--section",
        "^interface ",
        "--brief",
        fixture_path("ios_old.cfg"),
        fixture_path("ios_new.cfg"),
    )
    assert code == 1
    assert "snmp-server" not in out and "line vty" not in out
    assert "+ interface Vlan40  # 2 sub-statement(s)" in out
    code, out, _ = run(
        capsys, "--format", "summary", fixture_path("fortios_old.conf"), fixture_path("fortios_new.conf")
    )
    assert "config firewall policy" in out and "7 change(s)" in out
    code, out, _ = run(
        capsys, "--section", "^nothing-matches$", fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg")
    )
    assert code == 0


def test_set_format(capsys):
    code, out, _ = run(
        capsys, "--format", "set", fixture_path("junos_old.conf"), fixture_path("junos_new.set")
    )
    lines = out.splitlines()
    assert code == 1 and lines[0].startswith("delete ")
    assert "deactivate interfaces ge-0/0/2" in lines and "activate interfaces ge-0/0/1" in lines


def test_ignore_file_and_order(capsys, tmp_path):
    ign = tmp_path / "ignore.txt"
    ign.write_text("# volatile\n^snmp-server location\n^line vty\n")
    code, out, _ = run(
        capsys,
        "--ignore-file",
        str(ign),
        "--ignore-order",
        "--color",
        "never",
        fixture_path("ios_old.cfg"),
        fixture_path("ios_new.cfg"),
    )
    assert code == 1 and "snmp-server location" not in out and "moved" not in out and "6 change(s)" in out


def test_no_secret_leaks_in_any_format(capsys):
    leaks = ("$9$", "0822455D0A16", "s3cr3t", "$6$abc", "SH2xyz", "AbCdEf", "ZzYyXx")
    for a, b in (
        ("ios_old.cfg", "ios_new.cfg"),
        ("junos_old.conf", "junos_new.set"),
        ("fortios_old.conf", "fortios_new.conf"),
    ):
        for fmt in ("text", "json", "summary") + (("set",) if a.startswith("junos") else ()):
            _, out, _ = run(capsys, "--format", fmt, "--brief", fixture_path(a), fixture_path(b))
            for leak in leaks:
                assert leak not in out, (a, fmt, leak)
    _, out, _ = run(capsys, "--secrets", "show", fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg"))
    assert "$9$cccccccccccccc$" in out


def test_stdin_and_gzip(capsys, tmp_path, monkeypatch):
    gz = tmp_path / "old.cfg.gz"
    with gzip.open(gz, "wb") as fh:
        fh.write(read_fixture("ios_old.cfg").encode())

    class FakeStdin:
        buffer = open(fixture_path("ios_new.cfg"), "rb")  # noqa: SIM115

    monkeypatch.setattr("sys.stdin", FakeStdin)
    code, out, _ = run(capsys, str(gz), "-")
    FakeStdin.buffer.close()
    assert code == 1 and "9 change(s)" in out


@pytest.fixture
def backup_dirs(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "site1").mkdir(parents=True)
    (b / "site1").mkdir(parents=True)
    shutil.copy(fixture_path("ios_old.cfg"), a / "site1" / "r1.cfg")
    shutil.copy(fixture_path("ios_new.cfg"), b / "site1" / "r1.cfg")
    shutil.copy(fixture_path("junos_old.conf"), a / "mx1.conf")
    shutil.copy(fixture_path("junos_old.conf"), b / "mx1.conf")
    shutil.copy(fixture_path("fortios_old.conf"), a / "gone.conf")
    shutil.copy(fixture_path("fortios_new.conf"), b / "new.conf")
    (a / ".git").mkdir()
    (a / ".git" / "HEAD").write_text("ref")
    return str(a), str(b)


def test_directory_mode(capsys, backup_dirs):
    a, b = backup_dirs
    code, out, _ = run(capsys, "--color", "never", a, b)
    assert code == 1
    assert "Only in" in out and "gone.conf" in out and "new.conf" in out
    assert "2 file(s) compared, 1 with differences, 2 unpaired, 0 error(s)" in out
    assert "HEAD" not in out
    code, out, _ = run(capsys, "--json", a, b)
    doc = json.loads(out)
    assert doc["summary"] == {
        "compared": 2,
        "different": 1,
        "only_left": 1,
        "only_right": 1,
        "errors": 0,
        "changes": 9,
    }
    os.remove(os.path.join(b, "new.conf"))
    os.remove(os.path.join(a, "gone.conf"))
    os.remove(os.path.join(b, "site1", "r1.cfg"))
    shutil.copy(fixture_path("ios_old.cfg"), os.path.join(b, "site1", "r1.cfg"))
    code, _, _ = run(capsys, a, b)
    assert code == 0


def test_directory_mode_reports_errors(capsys, backup_dirs):
    a, b = backup_dirs
    with open(os.path.join(b, "mx1.conf"), "w") as fh:
        fh.write("system {\n")
    code, _, err = run(capsys, a, b)
    assert code == 2 and "mx1.conf" in err


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "netcfg-diff 0.1.2" in capsys.readouterr().out


def test_absurd_nesting_is_a_parse_error(capsys, tmp_path):
    # Thousands of indentation levels used to raise RecursionError, which
    # escaped as a traceback with exit status 1 ("differences found").
    deep = tmp_path / "deep.cfg"
    deep.write_text("\n".join(" " * i + f"line {i}" for i in range(3000)) + "\n")
    code, _, err = run(capsys, "--vendor", "ios", str(deep), fixture_path("ios_old.cfg"))
    assert code == 2 and "nested deeper than 64 levels" in err
    junos = tmp_path / "deep.conf"
    junos.write_text("a {\n" * 200 + "}\n" * 200)
    code, _, err = run(capsys, "--vendor", "junos", str(junos), fixture_path("junos_old.conf"))
    assert code == 2 and "nested deeper" in err


def test_internal_error_exits_2(capsys, monkeypatch):
    import netcfg_diff.cli as cli

    def boom(*_a, **_k):
        raise RuntimeError("bug")

    monkeypatch.setattr(cli, "diff_configs", boom)
    code, out, err = run(capsys, fixture_path("ios_old.cfg"), fixture_path("ios_new.cfg"))
    assert code == 2 and out == "" and "internal error: RuntimeError: bug" in err


def test_directory_mode_isolates_internal_errors(capsys, backup_dirs, monkeypatch):
    import netcfg_diff.cli as cli

    real = cli.diff_configs

    def flaky(left, right, ignore_order=False):
        if left.family == "cisco":
            raise RecursionError("maximum recursion depth exceeded")
        return real(left, right, ignore_order)

    monkeypatch.setattr(cli, "diff_configs", flaky)
    a, b = backup_dirs
    code, out, err = run(capsys, "--color", "never", a, b)
    assert code == 2 and "internal error: RecursionError" in err
    assert "1 file(s) compared, 0 with differences, 2 unpaired, 1 error(s)" in out


NON_ROOT_POSIX = hasattr(os, "geteuid") and os.geteuid() != 0


@pytest.mark.skipif(not NON_ROOT_POSIX, reason="needs a non-root POSIX user")
def test_directory_mode_unreadable_subdirectory(capsys, backup_dirs):
    a, b = backup_dirs
    locked = os.path.join(b, "site1")
    os.chmod(locked, 0)
    try:
        code, _, err = run(capsys, a, b)
    finally:
        os.chmod(locked, 0o755)
    assert code == 2 and "site1" in err


def test_walk_is_iterative_and_preorder():
    from netcfg_diff.model import Node

    root = Node("root")
    cur = root
    for i in range(5000):
        cur = cur.add(Node(f"n{i}"))
    assert sum(1 for _ in root.walk()) == 5001
    tree = Node("r")
    a = tree.add(Node("a"))
    a.add(Node("a1"))
    tree.add(Node("b"))
    assert [(d, n.text) for d, n in tree.walk()] == [(0, "r"), (1, "a"), (2, "a1"), (1, "b")]
