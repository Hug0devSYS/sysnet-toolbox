"""Per-platform knowledge: commands, completeness checks, volatile lines.

Everything here is about deciding whether a capture is a *complete*
configuration and about removing lines that change without the
configuration changing. Secret handling lives in redact.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Sequence, Tuple


class CaptureError(Exception):
    """The device answered, but not with a usable configuration."""


@dataclass(frozen=True)
class Platform:
    name: str
    family: str  # redaction and normalisation rules: cisco, junos, fortios, mikrotik, vyos, generic
    commands: Tuple[str, ...]
    netmiko: str  # netmiko device_type
    end: Optional[str] = None  # regex the last non-empty line must match
    exec_ok: bool = True  # accepts "ssh host command" (exec channel)


_ALL = (
    Platform("cisco_ios", "cisco", ("show running-config",), "cisco_ios", r"end"),
    Platform("cisco_xe", "cisco", ("show running-config",), "cisco_xe", r"end"),
    Platform("cisco_nxos", "cisco", ("show running-config",), "cisco_nxos"),
    Platform("cisco_xr", "cisco", ("show running-config",), "cisco_xr", r"end"),
    Platform("cisco_asa", "cisco", ("show running-config",), "cisco_asa", r": end", exec_ok=False),
    Platform("arista_eos", "cisco", ("show running-config",), "arista_eos", r"end"),
    Platform("juniper_junos", "junos", ("show configuration | no-more",), "juniper_junos"),
    Platform("fortinet", "fortios", ("show",), "fortinet", r"end"),
    Platform("mikrotik_routeros", "mikrotik", ("/export terse",), "mikrotik_routeros"),
    Platform("vyos", "vyos", ("show configuration commands",), "vyos"),
    # Anything else: commands (and netmiko_type when needed) come from the inventory.
    Platform("generic", "generic", (), "terminal_server"),
)
PLATFORMS: Dict[str, Platform] = {p.name: p for p in _ALL}

# Lines that differ between two captures of the same configuration.
_VOLATILE: Dict[str, Tuple[str, ...]] = {
    "cisco": (
        r"Building configuration\.\.\.",
        r"Current configuration\s*: \d+ bytes",
        r"!+ ?Last configuration change at .*",
        r"! ?NVRAM config last updated .*",
        r"! ?No configuration change since last restart",
        r"ntp clock-period \d+",
        r"!Time: .*",
        r"!Running configuration last done at: .*",
        r"!! Building configuration.*",
        r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) \w{3} +\d+ \d\d:\d\d:\d\d.*",  # IOS-XR prints the time first
        r": Saved",
        r": Written by .*",
        r"Cryptochecksum:[0-9a-f]+",
    ),
    "junos": (r"## Last (?:commit|changed): .*",),
    "fortios": (r"#conf_file_ver=.*",),
    "mikrotik": (r"# .* by RouterOS .*",),
    "vyos": (),
    "generic": (),
}
VOLATILE: Dict[str, Pattern[str]] = {
    fam: re.compile(r"^\s*(?:" + "|".join(pats) + r")\s*$") if pats else re.compile(r"(?!)")
    for fam, pats in _VOLATILE.items()
}

# "Who changed it last", kept for the report although it is not stored.
LAST_CHANGE = re.compile(
    r"^\s*[!#]+ ?(Last configuration change at .*|Running configuration last done at: .*"
    r"|Last (?:commit|changed): .*)$"
)

# Error answers of the CLIs, only looked for in the first lines: a banner or a
# description further down may legitimately contain such words.
CLI_ERROR = re.compile(
    r"^\s*(?:\^\s*$|% ?(?:Invalid|Incomplete|Ambiguous|Unknown|Authorization|Permission|Error|This command)"
    r"|(?:% )?(?:Command )?authorization (?:failed|denied)|ERROR: %|error: |syntax error|unknown command"
    r"|Unknown action|Command fail\. Return code|Command parse error|bad command name|expected command name"
    r"|Permission denied|Invalid command|Line has invalid autocommand|This command is not authorized)",
    re.I,
)
PAGER = re.compile(r"^ ?(?:--More--|<--- More --->|---\(more(?: \d+%)?\)---|-- MORE --.*)[ \t]*", re.I)
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_terminal(text: str) -> str:
    """Undo terminal artefacts: CRLF, ANSI sequences, pagers erased with CR or backspaces."""
    text = ANSI.sub("", text.lstrip("\ufeff")).replace("\r\n", "\n")
    out: List[str] = []
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if PAGER.match(line):
            # "--More--" then CR or backspaces, blanks, CR or backspaces, then the text.
            line = re.sub(r"^[\s\x08]+(?=[\r\x08])", "", PAGER.sub("", line))
            line = line.rsplit("\r", 1)[-1].lstrip("\x08")
        out.append(CONTROL.sub("", line))
    return "\n".join(out)


def normalize(raw: str, platform: Platform, ignore: Sequence[Pattern[str]] = ()) -> Tuple[str, Optional[str]]:
    """Return (configuration text, "last changed" line if the device gives one)."""
    volatile = VOLATILE[platform.family]
    last_change = None
    lines: List[str] = []
    for line in clean_terminal(raw).split("\n"):
        line = line.rstrip()
        m = LAST_CHANGE.match(line)
        if m and last_change is None:
            last_change = m.group(1)
        if volatile.match(line) or any(p.search(line) for p in ignore):
            continue
        if platform.family == "fortios" and line.startswith("#config-version="):
            line = re.sub(r":user=[^:]*", "", line)  # the account that ran the backup
        lines.append(line)
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return ("\n".join(lines) + "\n" if lines else ""), last_change


def check_complete(text: str, platform: Platform, min_lines: int) -> None:
    """Raise CaptureError unless ``text`` (normalised) looks like a whole configuration."""
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if not lines:
        raise CaptureError("empty configuration")
    for ln in lines[:5]:
        if CLI_ERROR.match(ln):
            raise CaptureError(f"the device refused the command: {ln.strip()[:120]}")
    if len(lines) < min_lines:
        raise CaptureError(f"only {len(lines)} line(s) received (min_lines is {min_lines})")
    if platform.end and not re.fullmatch(platform.end, lines[-1].strip()):
        raise CaptureError(f"truncated: the last line is not {platform.end!r}")
    if platform.family == "junos":
        # Brace format: a cut capture leaves blocks open.
        opened = sum(1 for ln in lines if re.search(r"\{\s*(?:##.*|/\*.*\*/)?$", ln))
        closed = sum(1 for ln in lines if re.match(r"\s*\}", ln))
        if opened != closed:
            raise CaptureError(f"truncated: {opened} block(s) opened, {closed} closed")
