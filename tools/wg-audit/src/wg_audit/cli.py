"""Command-line interface."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from typing import Callable, List, Optional, Sequence, Tuple

from . import __version__, firewall
from .checks import CODES, run_all
from .model import INFO, LIVE, SEVERITIES, UNKNOWN, Finding, InputError, Interface, clean
from .parse import decode_text, expand, load_config, parse_dump, read_text
from .report import EXIT_OK, EXIT_UNKNOWN, exit_code, render_json, render_nagios, render_text

Runner = Callable[[List[str], float], str]
SYSTEM_DIRS = ("/etc/wireguard", "/etc/systemd/network", "/run/systemd/network")

DESCRIPTION = """\
Audit WireGuard configurations (wg-quick files, `wg showconf` output,
systemd-networkd .netdev units) and live state (`wg show all dump`):
AllowedIPs conflicts that silently move traffic to another peer, key
hygiene, dead tunnels, routing loops, drift between file and kernel, and
whether the firewall lets peers reach the listen port.

Read-only. Private and pre-shared keys are never printed.
"""

EPILOG = """\
examples:
  sudo wg-audit --system
  wg-audit /etc/wireguard/wg0.conf
  sudo wg show all dump > dump.txt; wg-audit wg0.conf --dump dump.txt
  wg-audit wg0.conf --firewall <(sudo nft -j list ruleset)
  sudo wg-audit --system --expect-up site-lyon --nagios

`wg show all dump` contains the private keys: protect or pipe it.

exit codes: 0 OK, 1 warning, 2 critical, 3 unknown or usage error
            (Nagios/Icinga compatible)
"""


class _Parser(argparse.ArgumentParser):
    """argparse exits with 2 on usage errors, which Nagios reads as CRITICAL."""

    def error(self, message: str):  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_UNKNOWN, f"{self.prog}: error: {message}\n")


def _positive(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if not 0 < value < 2**40:
        raise argparse.ArgumentTypeError(f"out of range: {text!r}")
    return value


def _codes(text: str) -> List[str]:
    codes = [c.strip() for c in text.split(",") if c.strip()]
    for c in codes:
        if c not in CODES:
            raise argparse.ArgumentTypeError(f"unknown finding code {c!r} (see --list-codes)")
    return codes


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="wg-audit",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("configs", nargs="*", metavar="FILE", help="configuration file or directory ('-' for stdin)")
    p.add_argument("--system", action="store_true", help="audit this host: its files, live state and firewall")
    p.add_argument("--dump", action="append", default=[], metavar="FILE", help="`wg show all dump` output ('-': stdin)")
    p.add_argument(
        "--firewall",
        action="append",
        default=[],
        metavar="FILE",
        help="`nft -j list ruleset`, iptables-save or ip6tables-save output (repeatable; needs nftlint)",
    )
    p.add_argument(
        "--expect-up",
        action="append",
        default=[],
        metavar="PEER",
        help="peer (public key, name, or 'all') whose tunnel must be up: critical otherwise (repeatable)",
    )
    p.add_argument(
        "--max-handshake-age", type=_positive, default=300, metavar="SEC", help="tunnel down above this (default 300)"
    )
    p.add_argument("--now", type=_positive, metavar="EPOCH", help="time of the dump (default: its file date)")
    p.add_argument("--behind-nat", action="store_true", help="this host is behind NAT: require PersistentKeepalive")
    p.add_argument("--no-permissions", action="store_true", help="skip file permissions (copies of configurations)")
    p.add_argument("--ignore", action="append", type=_codes, default=[], metavar="CODE[,CODE]", help="drop findings")
    p.add_argument("--min-severity", choices=SEVERITIES, default=INFO, help="text output: hide findings below")
    p.add_argument("--timeout", type=_positive, default=15, metavar="SEC", help="per command, with --system")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="JSON output")
    out.add_argument("--nagios", action="store_true", help="one-line plugin output with perfdata")
    p.add_argument("-v", "--verbose", action="store_true", help="also show info findings and every peer")
    p.add_argument("--list-codes", action="store_true", help="list the finding codes and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def default_runner(cmd: List[str], timeout: float) -> str:
    """Run a read-only listing command."""
    path = os.environ.get("PATH", "") + os.pathsep + os.pathsep.join(("/usr/sbin", "/sbin", "/usr/bin"))
    exe = shutil.which(cmd[0], path=path)
    if exe is None:
        raise InputError(f"{cmd[0]}: command not found")
    try:
        proc = subprocess.run(
            [exe, *cmd[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired:
        raise InputError(f"{' '.join(cmd)}: timed out after {timeout:g} s") from None
    except OSError as exc:
        raise InputError(f"{' '.join(cmd)}: {exc.strerror or exc}") from exc
    err = proc.stderr.decode(errors="replace").strip().splitlines()
    # `wg show` reports each interface it may not read and still exits 0.
    if proc.returncode != 0 or (err and not proc.stdout.strip()):
        raise InputError(f"{' '.join(cmd)}: {clean(err[-1], 160) if err else f'exit status {proc.returncode}'}")
    return decode_text(proc.stdout, " ".join(cmd))


class Inputs:
    def __init__(self) -> None:
        self.interfaces: List[Interface] = []
        self.rulesets: List[Tuple[str, str]] = []
        self.gaps: List[Finding] = []
        self.now: Optional[int] = None

    def gap(self, source: str, message: str, code: str = "not-audited") -> None:
        self.gaps.append(Finding(code, UNKNOWN, message, source))


def collect(args: argparse.Namespace, runner: Runner) -> Inputs:
    inp = Inputs()
    if (args.configs + args.dump + args.firewall).count("-") > 1:
        raise InputError("stdin ('-') can only be used for one input")

    def stdin() -> str:
        return decode_text(sys.stdin.buffer.read(), "stdin")

    files: List[str] = []
    for arg in args.configs:
        if arg == "-":
            iface = load_config("stdin", stdin())
            if iface is None:
                raise InputError("stdin: not a WireGuard device")
            inp.interfaces.append(iface)
            continue
        found = expand(arg)
        if not found:
            raise InputError(f"{clean(arg)}: no .conf or .netdev file in this directory")
        for path in found:
            iface = load_config(path)
            if iface is not None:
                inp.interfaces.append(iface)
                files.append(path)
            elif not os.path.isdir(arg):
                raise InputError(f"{clean(path)}: not a WireGuard device")
    dates = []
    for path in args.dump:
        text = stdin() if path == "-" else read_text(path)
        inp.interfaces += parse_dump(text, path, os.path.basename(path).split(".")[0] if path != "-" else "wg")
        st = os.stat(path) if path != "-" else None
        # A pipe or process substitution is fresh, a regular file has a date.
        dates.append(int(st.st_mtime) if st is not None and os.path.isfile(path) else int(time.time()))
    if len(dates) > 1 and not args.now and max(dates) - min(dates) > 60:
        raise InputError("the dumps were not taken at the same time: audit them separately, or pass --now")
    inp.rulesets = [(p, stdin() if p == "-" else read_text(p)) for p in args.firewall]
    if args.system:
        _collect_system(inp, args, runner, files)
    elif not (args.configs or args.dump):
        raise InputError("nothing to audit: give a configuration file, --dump FILE or --system")
    inp.now = args.now or (dates[0] if dates and not args.system else int(time.time()))
    return inp


def _collect_system(inp: Inputs, args: argparse.Namespace, runner: Runner, seen: List[str]) -> None:
    done = {os.path.realpath(p) for p in seen}
    for folder in SYSTEM_DIRS:
        if not os.path.isdir(folder):
            continue
        try:
            paths = expand(folder)
        except InputError as exc:
            inp.gap(folder, f"configuration directory not audited: {exc}")
            continue
        for path in paths:
            if os.path.realpath(path) in done:
                continue
            try:
                iface = load_config(path)
            except InputError as exc:
                inp.gap(path, f"not audited: {exc}")
                continue
            if iface is not None:
                iface.host = "system"
                inp.interfaces.append(iface)
    if not args.dump:
        try:
            inp.interfaces += parse_dump(runner(["wg", "show", "all", "dump"], args.timeout), "wg show")
        except InputError as exc:
            inp.gap("wg show", f"live state not audited (root is required): {exc}")
    if inp.rulesets or not any(i.listen_port for i in inp.interfaces):
        return
    if not firewall.available():
        inp.gaps.append(Finding("firewall-unknown", INFO, f"listen ports not checked: {firewall.INSTALL_HINT}", "nft"))
        return
    try:
        inp.rulesets.append(("nft", runner(["nft", "-j", "list", "ruleset"], args.timeout)))
    except InputError as exc:
        inp.gap("nft", f"listen ports not checked: {exc}", "firewall-unknown")


def main(argv: Optional[Sequence[str]] = None, runner: Runner = default_runner) -> int:
    args = build_parser().parse_args(argv)
    if args.list_codes:
        for code, text in CODES.items():
            print(f"{code:28} {text}")
        return EXIT_OK
    try:
        inp = collect(args, runner)
        if args.expect_up and not any(i.kind == LIVE for i in inp.interfaces) and not inp.gaps and not args.system:
            raise InputError("--expect-up needs the live state: add --dump FILE or --system")
        if not inp.interfaces and not inp.gaps and not args.expect_up:
            raise InputError("no WireGuard interface found")
        findings = inp.gaps + run_all(
            inp.interfaces,
            inp.now or int(time.time()),
            args.max_handshake_age,
            args.expect_up,
            args.behind_nat,
            not args.no_permissions,
        )
        if inp.rulesets:
            findings += firewall.check(firewall.load(inp.rulesets), inp.interfaces)
    except InputError as exc:
        print(
            f"{'WG-AUDIT UNKNOWN - ' if args.nagios else 'wg-audit: '}{exc}", file=None if args.nagios else sys.stderr
        )
        return EXIT_UNKNOWN
    ignored = {c for group in args.ignore for c in group}
    findings = [f for f in findings if f.code not in ignored]
    now = inp.now or 0
    if args.json:
        print(render_json(inp.interfaces, findings, now))
    elif args.nagios:
        print(render_nagios(inp.interfaces, findings))
    else:
        print(render_text(inp.interfaces, findings, now, args.verbose, args.min_severity))
    return exit_code(findings)
