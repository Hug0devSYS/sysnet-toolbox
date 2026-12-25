"""Reading configurations and naming devices."""

from __future__ import annotations

import os
import re
from typing import List, Optional, Sequence, Tuple

from netcfg_diff.cli import InputError, list_files, read_input
from netcfg_diff.loader import load
from netcfg_diff.masking import Masker
from netcfg_diff.model import FAMILIES, Config, ParseError

from .engine import Device

# Files found while walking a directory that are not device configurations
# (a cfg-vault repository holds a README and its own state next to the .cfg).
SKIPPED_SUFFIXES = (".md", ".json", ".yaml", ".yml", ".xml", ".html", ".csv", ".log", ".py", ".sh", ".lock")

_NAME_RE = re.compile(r"[^A-Za-z0-9_.:@/+-]")


def clean_name(name: str) -> str:
    return _NAME_RE.sub("_", name.strip().strip('"'))[:128] or "unnamed"


def hostname(cfg: Config) -> Optional[str]:
    """The device name the configuration declares, if any."""
    family = FAMILIES[cfg.vendor]
    root = cfg.root
    if family == "cisco":
        for c in root.children:
            m = re.match(r"^(?:hostname|switchname)\s+(\S+)", c.text)
            if m:
                return m.group(1)
    elif family == "junos":
        system = root.find("system")
        host = system.find("host-name") if system else None
        if host and host.children:
            return host.children[0].text
    else:
        for c in root.children:
            if c.text == "config system global":
                for s in c.children:
                    m = re.match(r'^set hostname\s+"?([^"\s]+)"?', s.text)
                    if m:
                        return m.group(1)
    return None


def expand_inputs(paths: Sequence[str], errors: List[str]) -> List[Tuple[str, str]]:
    """(path to read, name shown) for files, directories (walked) and '-'."""
    out: List[Tuple[str, str]] = []
    seen = set()
    for p in paths:
        if p != "-" and os.path.isdir(p):
            walk_errors: List[str] = []
            for _, full in list_files(p, walk_errors).items():
                if full.lower().endswith(SKIPPED_SUFFIXES):
                    continue
                real = os.path.realpath(full)
                if real not in seen:
                    seen.add(real)
                    out.append((full, full))
            errors.extend(walk_errors)
        else:
            real = p if p == "-" else os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                out.append((p, "<stdin>" if p == "-" else p))
    return out


def stem(path: str) -> str:
    base = os.path.basename(path)
    for suffix in (".gz", ".cfg", ".conf", ".txt", ".set", ".rsc", ".config"):
        if base.lower().endswith(suffix):
            base = base[: -len(suffix)]
    return base or path


def load_device(path: str, shown: str, vendor: str = "auto", name_from: str = "hostname") -> Device:
    """Parse one configuration; failures are recorded on the device, never raised."""
    try:
        text = read_input(path)
        cfg = load(text, vendor, Masker("presence"))
    except (InputError, ParseError, ValueError, RecursionError) as exc:
        detail = str(exc) if not isinstance(exc, RecursionError) else "configuration nested too deeply"
        if isinstance(exc, InputError) and detail.startswith(f"{path}: "):
            detail = detail[len(path) + 2 :]
        return Device(name=clean_name(stem(shown)), source=shown, error=detail)
    name = hostname(cfg) if name_from == "hostname" else None
    return Device(name=clean_name(name or stem(shown)), source=shown, vendor=cfg.vendor, config=cfg)
