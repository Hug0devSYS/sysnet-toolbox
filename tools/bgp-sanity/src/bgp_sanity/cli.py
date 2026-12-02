"""Command-line interface."""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as _dt
import math
import os
import sys
from typing import List, Optional, Sequence, TextIO

from . import __version__
from .checks import (
    CODES,
    CRITICAL,
    INFO,
    UNKNOWN,
    WARNING,
    Checker,
    Finding,
    Options,
    PrefixReport,
)
from .model import (
    InputError,
    Intent,
    covers,
    fmt_asn,
    merge_intents,
    parse_asn,
    parse_intent_file,
    parse_intent_spec,
)
from .report import EXIT_UNKNOWN, all_findings, exit_code, render_json, render_nagios, render_text
from .ripestat import DEFAULT_BASE_URL, Client, QueryError
from .rpki import VRPSet, load_vrps

DESCRIPTION = """\
Check that the prefixes you announce are healthy in the global routing table.

For every prefix and intended origin AS: RPKI route origin validation
(RFC 6811, against RIPEstat's validator or your own validator's VRP export),
visibility among RIPE RIS peers, unexpected origins (hijack, leak, forgotten
announcement), more-specifics from foreign origins (sub-prefix hijack) or
RPKI-invalid own more-specifics, over-permissive ROA maxLength (RFC 9319),
IRR route objects (missing, non-authoritative only, stale origins), bogon
space, private origin ASNs and prefixes too long to propagate.

Data comes from the public RIPEstat Data API (read-only HTTPS GET requests).
"""

EPILOG = """\
prefix arguments and intent file lines:
  193.0.0.0/21=AS3333            prefix and its intended origin(s)
  2001:db8::/32=AS64500,AS64501  several legitimate origins (MOAS)
  198.51.100.0/24                origin taken from --asn

  intent file (--intent): one prefix per line, '#' comments:
  193.0.0.0/21        AS3333
  193.0.10.0/23       AS3333  optional        # announced only during DDoS diversion
  2001:67c:2e8::/48   AS3333  more-specifics=2001:67c:2e8::/49,2001:67c:2e8:8000::/49

examples:
  bgp-sanity --asn AS3333                      # check everything AS3333 announces
  bgp-sanity 193.0.0.0/21=AS3333 2001:67c:2e8::/48=AS3333
  bgp-sanity --intent prefixes.txt --asn AS64500 --discover --nagios
  rpki-client -j -d /var/db/rpki-client && \\
    bgp-sanity --vrps /var/db/rpki-client/json --intent prefixes.txt --json

exit codes: 0 OK, 1 warning, 2 critical, 3 unknown (usage error, RIPEstat
            unreachable, interrupted) -- Nagios/Icinga compatible
"""


class UsageError(Exception):
    pass


def _percent(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not math.isfinite(value) or not 0 <= value <= 100:
        raise argparse.ArgumentTypeError(f"must be between 0 and 100: {text!r}")
    return value


def _positive(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not math.isfinite(value) or value <= 0 or value > 600:
        raise argparse.ArgumentTypeError(f"must be > 0 and <= 600: {text!r}")
    return value


def _int_range(low: int, high: int):
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}: {text!r}")
        return value

    return parse


def _asn_arg(text: str) -> int:
    try:
        return parse_asn(text)
    except InputError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _code_arg(text: str) -> str:
    if text not in CODES:
        raise argparse.ArgumentTypeError(f"unknown finding code {text!r} (see --list-codes)")
    return text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bgp-sanity",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("prefixes", nargs="*", metavar="PREFIX[=ASN[,ASN...]]", help="prefix to check")
    p.add_argument(
        "-a",
        "--asn",
        action="append",
        type=_asn_arg,
        default=[],
        metavar="ASN",
        help="your origin AS (repeatable); without prefixes, every prefix it announces is checked",
    )
    p.add_argument("-f", "--intent", metavar="FILE", help="intent file: prefixes and intended origins ('-' = stdin)")
    p.add_argument(
        "--discover",
        action="store_true",
        help="with --asn and an intent, also report prefixes announced by those ASes that are not in the intent",
    )
    p.add_argument(
        "--vrps",
        metavar="FILE",
        help="validate against this VRP export (rpki-client/Routinator JSON or CSV) instead of RIPEstat",
    )
    p.add_argument(
        "--allow-origin",
        action="append",
        type=_asn_arg,
        default=[],
        metavar="ASN",
        help="AS allowed to originate your prefixes or more-specifics (DDoS scrubbing, customers); repeatable",
    )
    p.add_argument(
        "--warn-visibility",
        type=_percent,
        default=80.0,
        metavar="PCT",
        help="warn below this percentage of RIS peers (default 80)",
    )
    p.add_argument(
        "--crit-visibility",
        type=_percent,
        default=50.0,
        metavar="PCT",
        help="critical below this percentage of RIS peers (default 50)",
    )
    p.add_argument("--no-irr", action="store_true", help="skip IRR route object checks")
    p.add_argument("--no-more-specifics", action="store_true", help="skip more-specific checks")
    p.add_argument(
        "--ignore",
        action="append",
        type=_code_arg,
        default=[],
        metavar="CODE",
        help="drop findings with this code (repeatable)",
    )
    p.add_argument(
        "--max-prefixes",
        type=_int_range(1, 100000),
        default=200,
        metavar="N",
        help="check at most N prefixes (default 200; RIPEstat fair use)",
    )
    p.add_argument("--timeout", type=_positive, default=30.0, metavar="SEC", help="per-request timeout (default 30)")
    p.add_argument("--retries", type=_int_range(0, 10), default=2, metavar="N", help="retries per request (default 2)")
    p.add_argument(
        "--workers",
        type=_int_range(1, 16),
        default=4,
        metavar="N",
        help="prefixes checked in parallel (default 4)",
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, metavar="URL", help=argparse.SUPPRESS)
    rec = p.add_mutually_exclusive_group()
    rec.add_argument("--record", metavar="DIR", help="save every RIPEstat answer in DIR")
    rec.add_argument("--replay", metavar="DIR", help="offline: answer every query from a --record directory")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="JSON report")
    out.add_argument("--nagios", action="store_true", help="Nagios/Icinga plugin output")
    p.add_argument(
        "--min-severity",
        choices=[INFO, WARNING, UNKNOWN, CRITICAL],
        default=INFO,
        help="text output: hide findings below this severity",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="show informational findings, origins, more-specifics")
    p.add_argument("--list-codes", action="store_true", help="list finding codes and exit")
    p.add_argument("--version", action="version", version=f"bgp-sanity {__version__}")
    return p


def _read(path: str, stdin: TextIO) -> bytes:
    if path == "-":
        data = stdin.buffer.read() if hasattr(stdin, "buffer") else stdin.read().encode()
        return data
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.strerror}") from None


def _collect_intents(args: argparse.Namespace, stdin: TextIO) -> List[Intent]:
    intents: List[Intent] = []
    for spec in args.prefixes:
        intents.append(parse_intent_spec(spec, args.asn))
    if args.intent:
        raw = _read(args.intent, stdin)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise UsageError(f"{args.intent}: not UTF-8 text") from None
        intents.extend(parse_intent_file(text, "stdin" if args.intent == "-" else args.intent, args.asn))
    return merge_intents(intents)


def run(
    argv: Optional[Sequence[str]] = None,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
    stdin: TextIO = sys.stdin,
    client: Optional[Client] = None,
    now: Optional[_dt.datetime] = None,
) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else EXIT_UNKNOWN
    if args.list_codes:
        for code, text in CODES.items():
            stdout.write(f"{code:28} {text}\n")
        return 0
    try:
        return _run(args, stdout, stderr, stdin, client, now)
    except (UsageError, InputError) as exc:
        stderr.write(f"bgp-sanity: {exc}\n")
        return EXIT_UNKNOWN


def _run(args, stdout, stderr, stdin, client, now) -> int:
    if args.crit_visibility > args.warn_visibility:
        raise UsageError("--crit-visibility must not be above --warn-visibility")
    if args.intent == "-" and args.vrps == "-":
        raise UsageError("--intent and --vrps cannot both read stdin")
    intents = _collect_intents(args, stdin)
    if not intents and not args.asn:
        raise UsageError("nothing to check: give prefixes, --intent or --asn (see --help)")
    if args.discover and not (args.asn and intents):
        raise UsageError("--discover needs --asn and prefixes or --intent")
    for d in (args.record, args.replay):
        if d is not None and not os.path.isdir(d):
            raise UsageError(f"not a directory: {d}")

    vrps: Optional[VRPSet] = None
    rpki_source = "RIPEstat rpki-validation (RIPE NCC validator)"
    if args.vrps:
        vrps = load_vrps(_read(args.vrps, stdin), "stdin" if args.vrps == "-" else args.vrps)
        if not len(vrps):
            raise UsageError(f"{args.vrps}: no VRP found")
        rpki_source = f"local VRPs from {args.vrps} ({len(vrps)} VRPs)"

    if client is None:
        client = Client(
            base_url=args.base_url,
            timeout=args.timeout,
            retries=args.retries,
            record_dir=args.record,
            replay_dir=args.replay,
            user_agent=f"bgp-sanity/{__version__} (+https://github.com/Hug0devSYS/sysnet-toolbox)",
        )
    options = Options(
        warn_visibility=args.warn_visibility,
        crit_visibility=args.crit_visibility,
        irr=not args.no_irr,
        more_specifics=not args.no_more_specifics,
        allowed_origins=tuple(args.allow_origin),
    )
    checker = Checker(client, options, vrps)
    extra: List[Finding] = []

    if args.asn and (not intents or args.discover):
        intents = _discover(checker, args.asn, intents, extra)

    if len(intents) > args.max_prefixes:
        extra.append(
            Finding(
                UNKNOWN,
                "query-failed",
                "-",
                f"{len(intents)} prefixes, only the first {args.max_prefixes} checked (--max-prefixes)",
            )
        )
        intents = intents[: args.max_prefixes]

    reports = _check_all(checker, intents, args.workers)
    if args.ignore:
        ignored = set(args.ignore)
        for rep in reports:
            rep.findings = [f for f in rep.findings if f.code not in ignored]
        extra = [f for f in extra if f.code not in ignored]

    generated = (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if args.json:
        stdout.write(render_json(reports, extra, rpki_source, generated, client.requests))
    elif args.nagios:
        stdout.write(render_nagios(reports, extra))
    else:
        stdout.write(render_text(reports, extra, rpki_source, args.verbose, args.min_severity))
    return exit_code(all_findings(reports, extra))


def _discover(checker: Checker, asns: List[int], intents: List[Intent], extra: List[Finding]) -> List[Intent]:
    found: List[Intent] = []
    for asn in dict.fromkeys(asns):
        try:
            nets = checker.announced_by(asn)
        except QueryError as exc:
            extra.append(Finding(UNKNOWN, "query-failed", fmt_asn(asn), f"announced prefixes unknown: {exc}"))
            continue
        if not nets:
            extra.append(Finding(CRITICAL, "not-announced", fmt_asn(asn), "this AS originates no prefix seen by RIS"))
        found.extend(Intent(n, [asn], source=f"announced by {fmt_asn(asn)}") for n in nets)
    if not intents:
        return merge_intents(found)
    planned = {i.prefix for i in intents}
    for it in found:
        if it.prefix in planned:
            continue
        asn = it.origins[0]
        parent = [i for i in intents if covers(i.prefix, it.prefix) and asn in i.origins]
        if parent:
            continue  # reported by the more-specific check of the parent
        extra.append(
            Finding(
                WARNING,
                "unexpected-announcement",
                str(it.prefix),
                f"announced by {fmt_asn(asn)} but not in the intent (forgotten, leaked or not yet documented)",
            )
        )
    return intents


def _check_all(checker: Checker, intents: List[Intent], workers: int) -> List[PrefixReport]:
    if workers == 1 or len(intents) <= 1:
        return [_safe_check(checker, it, intents) for it in intents]
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        futures = [pool.submit(_safe_check, checker, it, intents) for it in intents]
        return [f.result() for f in futures]
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _safe_check(checker: Checker, intent: Intent, intents: List[Intent]) -> PrefixReport:
    try:
        return checker.check(intent, intents)
    except Exception as exc:  # noqa: BLE001 - one prefix must not abort the run
        rep = PrefixReport(intent)
        rep.add(UNKNOWN, "query-failed", f"internal error: {type(exc).__name__}: {exc}")
        return rep


def main() -> None:
    try:
        code = run()
        sys.stdout.flush()
    except KeyboardInterrupt:
        sys.stderr.write("bgp-sanity: interrupted\n")
        sys.stderr.flush()
        os._exit(EXIT_UNKNOWN)  # do not wait for worker threads blocked on the network
    except BrokenPipeError:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        code = EXIT_UNKNOWN
    sys.exit(code)


__all__ = ["main", "run", "build_parser"]
