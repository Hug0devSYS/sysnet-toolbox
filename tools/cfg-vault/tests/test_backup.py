import json
import os
import threading
import time

import pytest

from cfg_vault import runner, transport
from cfg_vault.config import Device, Settings
from cfg_vault.platforms import PLATFORMS
from cfg_vault.redact import Redactor
from cfg_vault.vault import Vault, VaultError

from .conftest import IOS


def test_full_cycle(lab, capsys):
    assert lab.run("init") == 0
    assert lab.run("init") == 0  # idempotent
    assert os.stat(lab.vault).st_mode & 0o777 == 0o700
    assert lab.commits() == 1

    assert lab.run("backup") == 0
    assert lab.commits() == 2
    stored = lab.git("show", "HEAD:core/core1.cfg")
    assert stored == (lab.vault / "core/core1.cfg").read_text()
    assert "SECRET" not in stored and "4242" not in stored and "hostname core1" in stored
    assert os.stat(lab.vault / "core/core1.cfg").st_mode & 0o077 == 0
    assert "SECRET" not in lab.git("log", "-p", "--all")

    capsys.readouterr()
    lab.source("sw1", IOS.replace("core1", "sw1").replace("4242", "1").replace("alice", "bob"))
    assert lab.run("backup") == 0
    assert lab.commits() == 2  # volatile lines only
    assert "nothing to commit" in capsys.readouterr().out

    lab.source("core1", IOS.replace("description uplink", "description new-uplink"))
    assert lab.run("backup", "--diff") == 0
    out = capsys.readouterr().out
    assert "CHANGED    core1" in out and "+ description new-uplink" in out and "by alice" in out
    log = lab.git("log", "-1", "--format=%an <%ae>%n%B")
    assert log.startswith("cfg-vault <cfg-vault@localhost>\nBackup: core1\n")
    assert "core/core1.cfg: +1 -1 (Last configuration change at" in log
    assert lab.git("show", "--name-only", "--format=").split() == ["core/core1.cfg"]


def test_bad_captures_keep_the_previous_version(lab, capsys):
    lab.run("init")
    lab.run("backup")
    before = lab.git("show", "HEAD:core/core1.cfg")
    lab.source("core1", IOS.replace("\nend\n", "\n"))
    capsys.readouterr()
    assert lab.run("backup", "--json") == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["summary"]["failed"] == 1 and "truncated" in doc["results"][0]["error"]
    assert lab.git("show", "HEAD:core/core1.cfg") == before
    (lab.root / "sw1.txt").unlink()
    assert lab.run("backup") == 2  # nothing at all could be saved


def test_shrink_guard(lab, capsys):
    lab.run("init")
    lab.run("backup")
    lab.source("core1", "version 17.9\nhostname core1\nip routing\nno ip http server\nend\n")
    assert lab.run("backup") == 1
    assert "SUSPICIOUS core1" in capsys.readouterr().out
    assert lab.commits() == 2
    assert lab.run("backup", "--accept-shrink") == 0
    assert lab.commits() == 3


def test_dry_run_writes_nothing(lab, capsys):
    lab.run("init")
    assert lab.run("backup", "--dry-run") == 0
    assert "dry run" in capsys.readouterr().out
    assert lab.commits() == 1
    assert sorted(os.listdir(lab.vault)) == [".cfg-vault", ".git"]
    assert lab.run("status") == 2  # a dry run is not a backup


def test_recovers_from_an_interrupted_run_and_leaves_other_files_alone(lab):
    lab.run("init")
    lab.run("backup")
    (lab.vault / "core/core1.cfg").write_text("half written")
    (lab.vault / "notes.md").write_text("mine")
    lab.git("add", "notes.md")
    lab.source("core1", IOS.replace("uplink", "uplink2"))
    assert lab.run("backup") == 0
    assert "uplink2" in (lab.vault / "core/core1.cfg").read_text()
    assert lab.git("show", "--name-only", "--format=").split() == ["core/core1.cfg"]
    assert lab.git("status", "--porcelain") == "A  notes.md\n"


def test_orphans_and_prune(lab, capsys):
    lab.run("init")
    lab.run("backup")
    lab.configure(lab.config.read_text().replace('group = "core"', 'group = "dc1"'))
    capsys.readouterr()
    assert lab.run("backup") == 0
    assert "ORPHAN     core/core1.cfg" in capsys.readouterr().out
    assert lab.run("backup", "--prune") == 0
    assert set(lab.git("ls-files").split()) == {".cfg-vault", "dc1/core1.cfg", "default/sw1.cfg"}
    assert "core/core1.cfg: removed" in lab.git("log", "-1", "--format=%B")


def test_prune_keeps_the_only_copy_of_a_moved_device(lab):
    lab.run("init")
    lab.run("backup")
    lab.configure(lab.config.read_text().replace('group = "core"', 'group = "dc1"'))
    (lab.root / "core1.txt").unlink()
    assert lab.run("backup", "--prune") == 1
    assert "core/core1.cfg" in lab.git("ls-files")
    assert lab.run("backup", "--prune", "sw1") == 0
    assert "core/core1.cfg" in lab.git("ls-files")


def test_push(lab, capsys):
    remote = lab.root / "remote.git"
    lab.run("init")
    lab.git("init", "-q", "--bare", str(remote))
    assert lab.run("backup", "--push", str(remote)) == 0
    assert lab.git("ls-remote", str(remote), "refs/heads/main").split()[0] == lab.git("rev-parse", "HEAD").strip()
    assert lab.run("backup", "--push", str(lab.root / "nowhere")) == 2
    assert "not pushed" in capsys.readouterr().err


def test_status(lab, capsys, monkeypatch):
    lab.run("init")
    assert lab.run("status") == 2
    assert "0/2 device(s)" in capsys.readouterr().out
    lab.run("backup")
    capsys.readouterr()
    assert lab.run("status") == 0
    assert capsys.readouterr().out.startswith("CFG-VAULT OK - 2/2 device(s) backed up in time | late=0")

    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 30 * 3600)
    (lab.root / "core1.txt").unlink()
    assert lab.run("status") == 1
    monkeypatch.setattr(time, "time", lambda: real() + 8 * 86400)
    capsys.readouterr()
    assert lab.run("status") == 2
    assert "core1: last backup 8d ago" in capsys.readouterr().out
    assert lab.run("status", "--warn", "2d", "--crit", "1d") == 3


def test_selection_and_usage_errors(lab, capsys):
    assert lab.run("backup") == 3  # no vault yet
    lab.run("init")
    assert lab.run("backup", "core*") == 0
    assert lab.git("ls-files").split() == [".cfg-vault", "core/core1.cfg"]
    assert lab.run("backup", "-g", "default") == 0
    assert lab.run("backup", "nope") == 3
    assert lab.run("backup", "-g", "nope") == 3
    assert lab.run("backup", "-g", "core", "sw1") == 3
    assert lab.run("check") == 0
    assert "core/core1.cfg" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        lab.run("backup", "--bogus")
    assert e.value.code == 3


def test_concurrent_runs_are_refused(lab, capsys):
    lab.run("init")
    with Vault(str(lab.vault), "a <b>").lock():
        assert lab.run("backup") == 3
    assert "in progress" in capsys.readouterr().err


def test_init_refuses_a_foreign_directory(lab, tmp_path):
    lab.vault.mkdir()
    (lab.vault / "x").write_text("x")
    with pytest.raises(VaultError, match="not empty"):
        Vault(str(lab.vault), "a <b>").init()


def test_symlinked_directory_is_refused(lab, capsys):
    lab.run("init")
    outside = lab.root / "outside"
    outside.mkdir()
    (lab.vault / "core").symlink_to(outside)
    assert lab.run("backup") == 2
    assert os.listdir(outside) == []


def test_redact_command(lab, capsys):
    lab.source("x", IOS)
    from cfg_vault.cli import main

    assert main(["redact", str(lab.root / "x.txt"), "-p", "cisco_ios"]) == 0
    cap = capsys.readouterr()
    assert "SECRET" not in cap.out and "2 secret(s) redacted" in cap.err


# -- credentials and retries ------------------------------------------------


def remote(name, **kw):
    kw.setdefault("username", "backup")
    return Device(name=name, host=name, platform=PLATFORMS["cisco_ios"], transport="netmiko", **kw)


def settings(devices, **kw):
    return Settings(path="unused", devices=devices, **kw)


def run_all(devices, fetch, limit=3, workers=8):
    cfg = settings(devices, auth_failure_limit=limit)
    breaker = runner.AuthBreaker(limit)
    errors, threads = {}, []
    gate = threading.Semaphore(workers)

    def one(d):
        with gate:
            try:
                runner.capture(d, cfg, Redactor(), breaker, fetch, lambda s: None)
            except transport.FetchError as e:
                errors[d.name] = str(e)

    for d in devices:
        threads.append(threading.Thread(target=one, args=(d,)))
        threads[-1].start()
    for t in threads:
        t.join(20)
        assert not t.is_alive()
    return errors


def test_a_refused_credential_is_not_tried_on_every_device():
    attempts = []

    def refuse(dev, password, enable):
        attempts.append(dev.name)
        time.sleep(0.01)
        raise transport.AuthError("Authentication to device failed.")

    errors = run_all([remote(f"r{i}") for i in range(30)], refuse)
    assert len(attempts) == 3  # never more, even with 8 workers
    assert len(errors) == 30 and sum("skipped" in e for e in errors.values()) == 27


def test_isolated_refusals_do_not_stop_a_working_credential():
    def fetch(dev, password, enable):
        if dev.name in ("r1", "r2", "r3", "r4"):
            raise transport.AuthError("Authentication to device failed.")
        return IOS

    errors = run_all([remote(f"r{i}") for i in range(20)], fetch, workers=1)
    assert set(errors) == {"r1", "r2", "r3", "r4"}


def test_host_key_problems_do_not_count_as_refusals():
    def fetch(dev, password, enable):
        raise transport.AuthError("Host key verification failed.")

    errors = run_all([remote(f"r{i}") for i in range(10)], fetch)
    assert not any("skipped" in e for e in errors.values())


def test_only_connection_errors_are_retried():
    calls = []

    def flaky(dev, password, enable):
        calls.append(dev.name)
        if len(calls) < 2:
            raise transport.FetchError("reset")
        return IOS

    assert run_all([remote("r1", retries=1)], flaky) == {} and len(calls) == 2
    calls.clear()
    assert run_all([remote("r1", retries=0)], flaky) == {"r1": "reset"}


def test_login_password_never_reaches_the_vault(monkeypatch):
    monkeypatch.setenv("PW", "hunter2hunter2")
    text, count, _ = runner.capture(
        remote("r1", password_env="PW"),
        settings([]),
        Redactor(),
        runner.AuthBreaker(3),
        lambda *a: IOS.replace("description uplink", "description hunter2hunter2"),
    )
    assert "hunter2" not in text and count == 3
