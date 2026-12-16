"""Command line interface."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import signal
import sys
import time
from typing import List, Optional, Sequence

from . import __version__
from .config import ConfigError, Device, Settings, load
from .platforms import PLATFORMS, normalize
from .redact import Redactor
from .runner import CHANGED, NEW, Run, backup, make_redactor, safe
from .vault import Vault, VaultError

EPILOG = """exit status:
  backup   0 every device saved, 1 some devices failed, 2 nothing saved or
           commit/push failure, 3 usage or configuration error
  status   Nagios: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN
  others   0 success, 3 error
"""


def _age(text: str) -> int:
    m = re.fullmatch(r"(\d{1,6})([mhd])", text)
    if not m or int(m.group(1)) == 0:
        raise argparse.ArgumentTypeError(f"invalid duration {text!r} (examples: 90m, 26h, 7d)")
    return int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _remote(text: str) -> str:
    if not text or text.startswith("-") or re.search(r"[\x00-\x20]", text):
        raise argparse.ArgumentTypeError("invalid remote")
    return text


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="cfg-vault",
        description="Back up network device configurations into a git repository, without their secrets.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"cfg-vault {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND", parser_class=_Parser)

    def add(name: str, text: str, config: bool = True) -> argparse.ArgumentParser:
        s = sub.add_parser(name, help=text, description=text)
        if config:
            s.add_argument(
                "-c",
                "--config",
                default=os.environ.get("CFG_VAULT_CONFIG", "cfg-vault.toml"),
                help="inventory file (default: $CFG_VAULT_CONFIG or ./cfg-vault.toml)",
            )
        return s

    add("init", "create the git repository of the vault")

    s = add("check", "validate the inventory and list the devices, without connecting")
    s.add_argument("--json", action="store_true", help="JSON output")

    s = add("backup", "fetch, redact, compare and commit the configurations")
    s.add_argument("devices", nargs="*", metavar="PATTERN", help="device names or globs (default: all)")
    s.add_argument("-g", "--group", action="append", default=[], help="only this group (repeatable)")
    s.add_argument("-n", "--dry-run", action="store_true", help="connect and compare, write nothing")
    s.add_argument("-d", "--diff", action="store_true", help="print the (redacted) differences")
    s.add_argument("--accept-shrink", action="store_true", help="accept configurations that lost most lines")
    s.add_argument("--prune", action="store_true", help="remove configurations of devices not in the inventory")
    s.add_argument("--push", metavar="REMOTE", type=_remote, help="push to this git remote afterwards")
    s.add_argument("--json", action="store_true", help="JSON output")
    s.add_argument("-q", "--quiet", action="store_true", help="print only changes and problems")

    s = add("status", "age of the last successful backup of each device (Nagios plugin)")
    s.add_argument("--warn", type=_age, default=_age("26h"), help="warning age (default 26h)")
    s.add_argument("--crit", type=_age, default=_age("7d"), help="critical age (default 7d)")
    s.add_argument("--json", action="store_true", help="JSON output")

    s = add("redact", "redact one configuration (stdout), to test the rules or before sharing it", False)
    s.add_argument("file", help="configuration file, - for stdin")
    s.add_argument("-p", "--platform", required=True, choices=sorted(PLATFORMS))
    s.add_argument("-c", "--config", help="also apply redact_patterns and ignore_lines of this inventory")
    return p


def select(settings: Settings, patterns: Sequence[str], groups: Sequence[str]) -> List[Device]:
    for g in groups:
        if not any(d.group == g for d in settings.devices):
            raise ConfigError(f"no device in group {g!r}")
    for p in patterns:
        if not any(fnmatch.fnmatchcase(d.name, p) for d in settings.devices):
            raise ConfigError(f"no device matches {p!r}")
    return [
        d
        for d in settings.devices
        if (not groups or d.group in groups)
        and (not patterns or any(fnmatch.fnmatchcase(d.name, p) for p in patterns))
    ]


def _print_run(run: Run, diff: bool, quiet: bool) -> None:
    width = max((len(r.device) for r in run.results), default=0)
    for r in run.results:
        if quiet and r.status == "unchanged":
            continue
        note = ""
        if r.status == NEW:
            note = f"{r.added} lines, {r.redacted} secret(s) redacted"
        elif r.status == CHANGED:
            note = f"+{r.added} -{r.removed}" + (f"  {safe(r.last_change)}" if r.last_change else "")
        elif r.error:
            note = safe(r.error)
        print(f"{r.status.upper():<10} {r.device:<{width}}  {note}".rstrip())
        if diff and r.diff:
            print("\n".join("    " + safe(ln) for ln in r.diff.split("\n")))
    for p in run.pruned:
        print(f"{'PRUNED':<10} {p}")
    for p in run.orphans:
        print(f"{'ORPHAN':<10} {p}  not in the inventory (--prune removes it)")
    s = ", ".join(f"{run.count(k)} {k}" for k in ("new", "changed", "unchanged", "failed", "suspicious"))
    if run.dry_run:
        tail = "; dry run, nothing written"
    else:
        tail = f"; commit {run.commit[:10]}" if run.commit else "; nothing to commit"
    if not quiet or run.commit or run.exit_code:
        print(f"{len(run.results)} device(s): {s}{tail}")
    if run.error:
        print(f"cfg-vault: {safe(run.error)}", file=sys.stderr)


def cmd_backup(args: argparse.Namespace, settings: Settings) -> int:
    vault = Vault(settings.path, settings.git_author)
    devices = select(settings, args.devices, args.group)
    if not devices:
        raise ConfigError("no device matches both the patterns and the groups")
    vault.open()
    if args.push and settings.redact == "none":
        print("cfg-vault: warning: pushing configurations with their secrets (redact = 'none')", file=sys.stderr)
    with vault.lock():
        run = backup(
            settings,
            vault,
            devices,
            dry_run=args.dry_run,
            accept_shrink=args.accept_shrink,
            prune=args.prune,
            push=args.push,
        )
    if args.json:
        doc = run.as_dict()
        if not args.diff:
            for r in doc["results"]:
                r.pop("diff")
        print(json.dumps(doc, indent=2))
    else:
        _print_run(run, args.diff, args.quiet)
    return run.exit_code


def _human(seconds: int) -> str:
    if seconds >= 2 * 86400:
        return f"{seconds // 86400}d"
    return f"{seconds // 3600}h" if seconds >= 7200 else f"{seconds // 60}m"


def cmd_status(args: argparse.Namespace, settings: Settings) -> int:
    if args.crit < args.warn:
        raise ConfigError("--crit must not be lower than --warn")
    vault = Vault(settings.path, settings.git_author)
    vault.open()
    state = vault.load_state()
    now = int(time.time())
    rows = []
    for d in settings.devices:
        entry = state.get(d.name, {})
        last = entry.get("last_success")
        age = max(0, now - int(last)) if last else None
        level = 2 if age is None or age > args.crit else 1 if age > args.warn else 0
        rows.append({"device": d.name, "level": level, "age": age, "last_error": entry.get("last_error")})
    worst = max(r["level"] for r in rows)
    late = sorted(
        (r for r in rows if r["level"]), key=lambda r: (-r["level"], -(r["age"] or 1 << 40), r["device"])
    )
    label = ("OK", "WARNING", "CRITICAL")[worst]
    if args.json:
        print(json.dumps({"status": label, "exit_code": worst, "devices": rows}, indent=2))
        return worst
    ages = [r["age"] for r in rows if r["age"] is not None]
    perf = f"late={len(late)};;;0;{len(rows)} oldest={max(ages, default=0)}s;{args.warn};{args.crit};0"
    print(f"CFG-VAULT {label} - {len(rows) - len(late)}/{len(rows)} device(s) backed up in time | {perf}")
    for r in late:
        when = "never" if r["age"] is None else f"{_human(r['age'])} ago"
        error = f" - {safe(r['last_error'])}" if r["last_error"] else ""
        # '|' would start performance data.
        print(f"{r['device']}: last backup {when}{error}".replace("|", "/"))
    return worst


def cmd_redact(args: argparse.Namespace) -> int:
    settings = load(args.config) if args.config else None
    if args.file == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(args.file, "rb") as fh:
            data = fh.read()
    platform = PLATFORMS[args.platform]
    text, _ = normalize(data.decode("utf-8", "replace"), platform, settings.ignore_lines if settings else ())
    redactor = Redactor("remove", None, settings.redact_patterns if settings else ())
    text, count = redactor.redact(text, platform.family, ios_username=args.platform in ("cisco_ios", "cisco_xe"))
    sys.stdout.write(text)
    print(f"cfg-vault: {count} secret(s) redacted", file=sys.stderr)
    return 0


def _run(args: argparse.Namespace) -> int:
    if args.command == "redact":
        return cmd_redact(args)
    settings = load(args.config)
    if args.command == "init":
        created = Vault(settings.path, settings.git_author).init()
        print(f"{settings.path}: " + ("vault created" if created else "already a vault"))
        return 0
    if args.command == "check":
        make_redactor(settings)
        if args.json:
            rows = [
                {
                    "name": d.name,
                    "host": d.host,
                    "platform": d.platform.name,
                    "group": d.group,
                    "transport": d.transport,
                    "commands": list(d.commands),
                    "path": d.path,
                }
                for d in settings.devices
            ]
            print(json.dumps(rows, indent=2))
        else:
            for d in settings.devices:
                where = d.source if d.transport == "file" else d.host
                print(f"{d.path:<40} {d.platform.name:<18} {d.transport:<8} {where}")
            print(f"{len(settings.devices)} device(s), vault {settings.path}, redact = {settings.redact}")
        return 0
    if args.command == "backup":
        return cmd_backup(args, settings)
    return cmd_status(args, settings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    # cron and systemd stop jobs with SIGTERM: unwind like Ctrl-C.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    os.umask(0o077)
    try:
        code = _run(args)
        sys.stdout.flush()
        return code
    except (ConfigError, VaultError) as e:
        print(f"cfg-vault: {e}", file=sys.stderr)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except KeyboardInterrupt:
        print("cfg-vault: interrupted", file=sys.stderr)
        return 130
    except OSError as e:
        print(f"cfg-vault: {e}", file=sys.stderr)
    return 3
