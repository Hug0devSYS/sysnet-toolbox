"""Command line interface."""

from __future__ import annotations

import argparse
import datetime as _dt
import os
import sys
from typing import Dict, List, Optional, Sequence, Tuple

from netcfg_diff.model import VENDORS

from . import __version__
from .devices import expand_inputs, load_device
from .engine import Device, audit
from .report import render_json, render_junit, render_summary, render_text
from .rules import MAX_POLICY_BYTES, SEVERITIES, Policy, PolicyError, list_packs, load_policy, pack_text

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_INPUT = 0, 1, 2, 3

DESCRIPTION = """\
Policy-as-code compliance audit of network device configurations.

Rules are written in YAML and evaluated against the configuration tree
built by netcfg-diff's parsers: Cisco IOS / IOS-XE / NX-OS / IOS-XR,
Arista EOS, Junos (brace or 'display set') and FortiOS. Built-in packs
cover common hardening baselines; site policies add golden lists (NTP,
syslog, AAA servers) and justified, expiring waivers.

Read-only: configurations are files (backups, cfg-vault repositories,
'show running-config' captures), never devices. Secrets are masked before
anything is evaluated or printed.
"""

EPILOG = """\
examples:
  netcfg-audit --pack cisco-ios backups/core/
  netcfg-audit -r site-policy.yaml --var ntp_servers=192.0.2.1,192.0.2.2 /var/lib/cfg-vault/
  netcfg-audit -p junos -p fortios --fail-on high --junit audit.xml configs/
  netcfg-audit -r policy.yaml --format summary configs/
  netcfg-audit -r policy.yaml --json r1.cfg | jq '.devices[].results[] | select(.status=="fail")'
  netcfg-audit -r policy.yaml --check-rules
  netcfg-audit --show-pack cisco-ios > my-baseline.yaml

exit codes: 0 compliant, 1 at least one finding at or above --fail-on,
            2 usage or policy error (nothing evaluated),
            3 a configuration could not be read or parsed, or a rule failed
              to evaluate (takes precedence over 1)
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netcfg-audit",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("configs", nargs="*", metavar="CONFIG", help="configuration files, directories or '-' (stdin)")
    g = p.add_argument_group("policy")
    g.add_argument("-r", "--rules", action="append", default=[], metavar="FILE", help="policy file (repeatable)")
    g.add_argument("-p", "--pack", action="append", default=[], metavar="NAME", help="built-in rule pack (repeatable)")
    g.add_argument(
        "--var",
        action="append",
        default=[],
        metavar="NAME=V1,V2",
        help="set a policy variable (comma-separated list); overrides the policy files",
    )
    g.add_argument("--rule", action="append", default=[], metavar="GLOB", help="evaluate only matching rule ids")
    g.add_argument("--skip-rule", action="append", default=[], metavar="GLOB", help="do not evaluate these rule ids")
    g.add_argument(
        "--include-inactive",
        action="store_true",
        help="also evaluate deactivated Junos statements (ignored by default: not in effect)",
    )
    g.add_argument("--today", metavar="YYYY-MM-DD", help="date used for waiver expiry (default: today)")
    i = p.add_argument_group("input")
    i.add_argument("--vendor", choices=("auto",) + VENDORS, default="auto", help="configuration dialect")
    i.add_argument(
        "--name-from",
        choices=("hostname", "file"),
        default="hostname",
        help="device name: declared hostname (default, file name as fallback) or file name",
    )
    o = p.add_argument_group("output")
    o.add_argument("--format", choices=("text", "summary", "json", "junit"), default="text")
    o.add_argument("--json", action="store_const", const="json", dest="format", help="same as --format json")
    o.add_argument("--junit", metavar="FILE", help="also write a JUnit XML report to FILE")
    o.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    o.add_argument("--fail-on", choices=SEVERITIES, default="low", help="lowest severity that fails (default: low)")
    o.add_argument(
        "--max-findings",
        type=int,
        default=20,
        metavar="N",
        help="text output: findings shown per rule and device (default 20, 0 for all)",
    )
    o.add_argument("-v", "--verbose", action="store_true", help="also list passed, waived and skipped rules")
    o.add_argument("-q", "--quiet", action="store_true", help="print nothing, only set the exit code")
    o.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    m = p.add_argument_group("policy inspection")
    m.add_argument("--list-packs", action="store_true", help="list the built-in packs")
    m.add_argument("--show-pack", metavar="NAME", help="print a built-in pack (a starting point for a site policy)")
    m.add_argument("--list-rules", action="store_true", help="list the rules of the loaded policy")
    m.add_argument("--check-rules", action="store_true", help="validate the policy and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def parse_vars(items: Sequence[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for item in items:
        name, sep, value = item.partition("=")
        name = name.strip()
        if not sep or not name.isidentifier():
            raise PolicyError(f"--var {item!r}: expected NAME=VALUE[,VALUE...]")
        out[name] = [v.strip() for v in value.split(",") if v.strip()]
    return out


def read_policy_file(path: str) -> str:
    try:
        if path == "-":
            data = sys.stdin.buffer.read(MAX_POLICY_BYTES + 1)
        else:
            with open(path, "rb") as fh:
                data = fh.read(MAX_POLICY_BYTES + 1)
    except OSError as exc:
        raise PolicyError(f"{path}: {exc.strerror or exc}") from exc
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyError(f"{path}: larger than {MAX_POLICY_BYTES // (1024 * 1024)} MiB")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PolicyError(f"{path}: not UTF-8 ({exc})") from exc


def build_policy(args) -> Policy:
    docs: List[Tuple[str, str]] = [(f"pack:{name}", pack_text(name)) for name in args.pack]
    docs.extend((path, read_policy_file(path)) for path in args.rules)
    if not docs:
        raise PolicyError("no policy: give --rules FILE and/or --pack NAME (see --list-packs)")
    return load_policy(docs, parse_vars(args.var))


def use_color(mode: str, stream) -> bool:
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def list_rules(policy: Policy) -> str:
    lines = []
    for r in policy.rules:
        vendors = ",".join(sorted(r.vendors)) if r.vendors is not None else "any"
        needs = " ".join(f"${v}" for v in r.variables())
        lines.append(f"{r.id:<32} {r.severity:<8} {vendors:<22} {r.title}{'  [needs ' + needs + ']' if needs else ''}")
    return "\n".join(lines) + "\n"


def _write(path: str, text: str) -> None:
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        return _main(argv)
    except BrokenPipeError:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return EXIT_USAGE
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - a bug must never look like compliance (0) or findings (1)
        print(f"netcfg-audit: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    err = sys.stderr
    if args.list_packs:
        sys.stdout.write("".join(f"{name}\n" for name in list_packs()))
        return EXIT_OK
    try:
        if args.show_pack:
            sys.stdout.write(pack_text(args.show_pack))
            return EXIT_OK
        today = _dt.date.fromisoformat(args.today) if args.today else _dt.date.today()
        policy = build_policy(args)
    except ValueError as exc:
        print(f"netcfg-audit: --today: {exc}", file=err)
        return EXIT_USAGE
    except PolicyError as exc:
        print(f"netcfg-audit: {exc}", file=err)
        return EXIT_USAGE
    if args.list_rules:
        sys.stdout.write(list_rules(policy))
        return EXIT_OK
    if args.check_rules:
        if not args.quiet:
            print(f"{len(policy.rules)} rule(s), {len(policy.waivers)} waiver(s): policy is valid")
        return EXIT_OK
    if not args.configs:
        parser.error("no configuration given")
    if args.configs.count("-") > 1 or ("-" in args.configs and "-" in args.rules):
        parser.error("stdin can be read only once")

    input_errors: List[str] = []
    inputs = expand_inputs(args.configs, input_errors)
    for msg in input_errors:
        print(f"netcfg-audit: {msg}", file=err)
    if not inputs and not input_errors:
        print("netcfg-audit: no configuration file found", file=err)
        return EXIT_INPUT
    devices: List[Device] = [load_device(path, shown, args.vendor, args.name_from) for path, shown in inputs]
    audit(devices, policy, args.rule, args.skip_rule, args.include_inactive, today)

    if args.format == "json":
        text = render_json(devices, policy, args.fail_on, today)
    elif args.format == "junit":
        text = render_junit(devices, args.fail_on)
    elif args.format == "summary":
        text = render_summary(devices, policy, args.fail_on, today)
    else:
        stream_color = use_color(args.color, sys.stdout if not args.output else None)
        text = render_text(devices, policy, args.fail_on, args.verbose, stream_color, today, args.max_findings)
    try:
        if args.junit:
            _write(args.junit, render_junit(devices, args.fail_on))
        if args.output:
            _write(args.output, text)
        elif not args.quiet:
            sys.stdout.write(text)
    except OSError as exc:
        print(f"netcfg-audit: cannot write report: {exc.strerror or exc} ({exc.filename})", file=err)
        return EXIT_USAGE
    if args.format != "text" and not args.quiet:
        for d in devices:
            if d.error:
                print(f"netcfg-audit: {d.source}: {d.error}", file=err)
    statuses = {d.status(args.fail_on) for d in devices}
    if input_errors or "error" in statuses:
        return EXIT_INPUT
    return EXIT_FAIL if "non-compliant" in statuses else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
