"""Inventory and settings: one TOML file, optionally completed by a CSV of devices."""

from __future__ import annotations

import csv
import os
import re
import stat
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Pattern, Tuple

from .platforms import PLATFORMS, Platform
from .redact import MODES

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib  # type: ignore[no-redef]


class ConfigError(Exception):
    pass


NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
HOST_RE = re.compile(r"[A-Za-z0-9_\[][A-Za-z0-9._:%\[\]-]{0,252}")
TRANSPORTS = ("openssh", "netmiko", "file")

_VAULT_KEYS = {
    "path": str,
    "redact": str,
    "fingerprint_key_file": str,
    "fingerprint_key_env": str,
    "workers": int,
    "min_lines": int,
    "max_shrink_percent": int,
    "auth_failure_limit": int,
    "redact_patterns": list,
    "ignore_lines": list,
    "devices_csv": str,
    "git_author": str,
}
_DEVICE_KEYS = {
    "host": str,
    "port": int,
    "platform": str,
    "group": str,
    "transport": str,
    "username": str,
    "password_env": str,
    "password_file": str,
    "enable_env": str,
    "enable_file": str,
    "key_file": str,
    "known_hosts": str,
    "ssh_config": str,
    "commands": list,
    "netmiko_type": str,
    "timeout": int,
    "retries": int,
    "source": str,
    "min_lines": int,
    "allow_console_change": bool,
}


@dataclass(frozen=True)
class Device:
    name: str
    host: str
    platform: Platform
    group: str = "default"
    transport: str = "openssh"
    port: Optional[int] = None
    username: Optional[str] = None
    password_env: Optional[str] = None
    password_file: Optional[str] = None
    enable_env: Optional[str] = None
    enable_file: Optional[str] = None
    key_file: Optional[str] = None
    known_hosts: Optional[str] = None
    ssh_config: Optional[str] = None
    commands: Tuple[str, ...] = ()
    netmiko_type: str = ""
    timeout: int = 60
    retries: int = 1
    source: Optional[str] = None
    min_lines: int = 5

    @property
    def path(self) -> str:
        """Path of the configuration inside the vault."""
        return f"{self.group}/{self.name}.cfg"


@dataclass
class Settings:
    path: str
    devices: List[Device]
    redact: str = "remove"
    fingerprint_key_file: Optional[str] = None
    fingerprint_key_env: Optional[str] = None
    workers: int = 8
    max_shrink_percent: int = 50
    auth_failure_limit: int = 3
    git_author: str = "cfg-vault <cfg-vault@localhost>"
    redact_patterns: List[Pattern[str]] = field(default_factory=list)
    ignore_lines: List[Pattern[str]] = field(default_factory=list)


def _typed(table: Mapping[str, Any], allowed: Mapping[str, type], where: str) -> Dict[str, Any]:
    out = {}
    for key, value in table.items():
        if key in ("password", "enable", "enable_secret", "secret"):
            raise ConfigError(
                f"{where}: {key!r}: secrets are not accepted in the inventory; "
                "use password_env/password_file (enable_env/enable_file)"
            )
        if key not in allowed:
            raise ConfigError(f"{where}: unknown key {key!r}")
        want = allowed[key]
        if type(value) is not want:
            raise ConfigError(f"{where}: {key} must be of type {want.__name__}")
        if want is list and not all(isinstance(x, str) and x for x in value):
            raise ConfigError(f"{where}: {key} must be a list of non-empty strings")
        out[key] = value
    return out


def _regexes(patterns: List[str], where: str, need_group: bool) -> List[Pattern[str]]:
    out = []
    for p in patterns:
        try:
            rx = re.compile(p)
        except re.error as e:
            raise ConfigError(f"{where}: invalid regular expression {p!r}: {e}") from None
        if need_group and "s" not in rx.groupindex:
            raise ConfigError(f"{where}: {p!r} needs a named group (?P<s>...) around the secret")
        out.append(rx)
    return out


def _range(value: int, low: int, high: int, where: str) -> int:
    if not low <= value <= high:
        raise ConfigError(f"{where} must be between {low} and {high}")
    return value


def _read_csv(path: str) -> List[Tuple[str, Dict[str, Any]]]:
    rows = []
    try:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames or "name" not in reader.fieldnames:
                raise ConfigError(f"{path}: the header line needs a 'name' column")
            for row in reader:
                where = f"{path}:{reader.line_num}"
                if None in row or None in row.values():
                    raise ConfigError(f"{where}: wrong number of columns")
                entry: Dict[str, Any] = {}
                for key, text in row.items():
                    text = text.strip()
                    if not text:
                        continue
                    kind = _DEVICE_KEYS.get(key)
                    if kind is int:
                        if not text.isdigit():
                            raise ConfigError(f"{where}: {key} must be a number")
                        entry[key] = int(text)
                    elif kind is bool:
                        entry[key] = text.lower() in ("1", "true", "yes")
                    elif kind is list:
                        entry[key] = [c.strip() for c in text.split(";") if c.strip()]
                    else:
                        entry[key] = text
                if entry:
                    rows.append((where, entry))
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        raise ConfigError(f"{path}: {e}") from None
    return rows


def _device(name: Any, values: Dict[str, Any], base: str, default_min: int, where: str) -> Device:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ConfigError(f"{where}: invalid or missing device name {name!r} (letters, digits, . _ -)")
    where = f"{where} ({name})"
    platform = PLATFORMS.get(values.pop("platform", ""))
    if platform is None:
        raise ConfigError(f"{where}: platform must be one of {', '.join(PLATFORMS)}")
    group = values.get("group", "default")
    if not NAME_RE.fullmatch(group):
        raise ConfigError(f"{where}: invalid group {group!r}")
    host = values.pop("host", name)
    if not HOST_RE.fullmatch(host):
        raise ConfigError(f"{where}: invalid host {host!r}")
    allow_console = values.pop("allow_console_change", False)
    commands = tuple(values.pop("commands", None) or platform.commands)
    if any(re.search(r"[\x00-\x1f]", c) for c in commands):
        raise ConfigError(f"{where}: control character in commands")
    values.setdefault("min_lines", default_min)
    values.setdefault("netmiko_type", platform.netmiko)
    for key in ("password_file", "enable_file", "key_file", "known_hosts", "ssh_config", "source"):
        if key in values:
            values[key] = os.path.normpath(os.path.join(base, os.path.expanduser(values[key])))
    dev = Device(name=name, host=host, platform=platform, commands=commands, **values)
    _range(dev.timeout, 1, 3600, f"{where}: timeout")
    _range(dev.retries, 0, 5, f"{where}: retries")
    _range(dev.min_lines, 1, 100000, f"{where}: min_lines")
    if dev.port is not None:
        _range(dev.port, 1, 65535, f"{where}: port")
    if dev.username is not None and not re.fullmatch(r"[^\s\x00-\x1f-][^\s\x00-\x1f]*", dev.username):
        raise ConfigError(f"{where}: invalid username")
    if dev.transport not in TRANSPORTS:
        raise ConfigError(f"{where}: transport must be one of {', '.join(TRANSPORTS)}")
    if dev.password_env and dev.password_file or dev.enable_env and dev.enable_file:
        raise ConfigError(f"{where}: use either the _env or the _file variant of a secret, not both")
    if dev.transport == "file":
        if not dev.source:
            raise ConfigError(f"{where}: transport 'file' needs source")
        return dev
    if dev.source:
        raise ConfigError(f"{where}: source is only used by transport 'file'")
    if not commands:
        raise ConfigError(f"{where}: platform {platform.name!r} needs commands")
    if dev.transport == "openssh":
        if not platform.exec_ok:
            raise ConfigError(
                f"{where}: {platform.name} does not run commands over an SSH exec channel; "
                "use transport = 'netmiko'"
            )
        if dev.password_env or dev.password_file or dev.enable_env or dev.enable_file:
            raise ConfigError(
                f"{where}: transport 'openssh' only does key or agent authentication; "
                "use transport = 'netmiko' for passwords and enable secrets"
            )
    elif platform.name == "fortinet" and not allow_console:
        raise ConfigError(
            f"{where}: netmiko disables paging on FortiOS by writing 'config system console', which changes "
            "the device configuration; use transport = 'openssh', or accept it with allow_console_change = true"
        )
    elif not dev.username:
        raise ConfigError(f"{where}: transport 'netmiko' needs username")
    return dev


def load(path: str) -> Settings:
    try:
        with open(path, "rb") as fh:
            doc = tomllib.load(fh)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"{path}: {e}") from None
    base = os.path.dirname(os.path.abspath(path))
    for key, kind in (("vault", dict), ("defaults", dict), ("groups", dict), ("devices", list)):
        if not isinstance(doc.get(key, kind()), kind):
            raise ConfigError(f"{path}: {key} has the wrong type")
    unknown = set(doc) - {"vault", "defaults", "groups", "devices"}
    if unknown:
        raise ConfigError(f"{path}: unknown section {sorted(unknown)[0]!r}")

    vault = _typed(doc.get("vault", {}), _VAULT_KEYS, "[vault]")
    if not vault.get("path"):
        raise ConfigError(f"{path}: [vault] path is required")
    for key in ("path", "fingerprint_key_file", "devices_csv"):
        if key in vault:
            vault[key] = os.path.normpath(os.path.join(base, os.path.expanduser(vault[key])))
    if vault.get("redact", "remove") not in MODES:
        raise ConfigError(f"[vault]: redact must be one of {', '.join(MODES)}")
    if vault.get("redact") == "fingerprint" and not (
        vault.get("fingerprint_key_file") or vault.get("fingerprint_key_env")
    ):
        raise ConfigError(
            "[vault]: redact = 'fingerprint' needs fingerprint_key_file or fingerprint_key_env "
            "(without a key, short secrets could be recovered by brute force)"
        )
    if not re.fullmatch(r"[^<>\n]+ <[^<>\s]+>", vault.get("git_author", "a <b>")):
        raise ConfigError("[vault]: git_author must look like 'Name <mail>'")
    vault["redact_patterns"] = _regexes(vault.get("redact_patterns", []), "[vault] redact_patterns", True)
    vault["ignore_lines"] = _regexes(vault.get("ignore_lines", []), "[vault] ignore_lines", False)
    for key, low, high in (
        ("workers", 1, 64),
        ("max_shrink_percent", 1, 100),
        ("auth_failure_limit", 0, 1000),
    ):
        if key in vault:
            _range(vault[key], low, high, f"[vault]: {key}")
    default_min = vault.pop("min_lines", 5)

    defaults = _typed(doc.get("defaults", {}), _DEVICE_KEYS, "[defaults]")
    groups = {}
    for name, table in doc.get("groups", {}).items():
        if not isinstance(table, dict):
            raise ConfigError(f"[groups.{name}] must be a table")
        groups[name] = _typed(table, _DEVICE_KEYS, f"[groups.{name}]")

    entries: List[Tuple[str, Dict[str, Any]]] = []
    for i, entry in enumerate(doc.get("devices", []), 1):
        if not isinstance(entry, dict):
            raise ConfigError(f"[[devices]] #{i} must be a table")
        entries.append((f"[[devices]] #{i}", dict(entry)))
    csv_path = vault.pop("devices_csv", None)
    if csv_path:
        entries.extend(_read_csv(csv_path))
    if not entries:
        raise ConfigError(f"{path}: no device")

    devices: List[Device] = []
    seen: Dict[str, str] = {}
    for where, entry in entries:
        name = entry.pop("name", None)
        own = _typed(entry, _DEVICE_KEYS, where)
        group = own.get("group", defaults.get("group", "default"))
        # A more specific level that picks one variant of a secret replaces the other one.
        merged: Dict[str, Any] = {}
        for level in (defaults, groups.get(group, {}), own):
            for a, b in (("password_env", "password_file"), ("enable_env", "enable_file")):
                if a in level or b in level:
                    merged.pop(a, None)
                    merged.pop(b, None)
            merged.update(level)
        merged["group"] = group
        dev = _device(name, merged, base, default_min, where)
        # Compared without case: the vault may be cloned on Windows or macOS.
        key = dev.name.lower()
        if key in seen:
            raise ConfigError(f"{where}: device {dev.name!r} is already defined at {seen[key]}")
        seen[key] = where
        devices.append(dev)
    for name in groups:
        if not any(d.group == name for d in devices):
            raise ConfigError(f"[groups.{name}]: no device uses this group")
    return Settings(devices=devices, **vault)


def read_secret(env: Optional[str], file: Optional[str], what: str) -> Optional[str]:
    """Read a secret from the environment or from a file only its owner can read."""
    if env:
        value = os.environ.get(env)
        if not value:
            raise ConfigError(f"{what}: environment variable {env} is not set")
        return value
    if file:
        try:
            with open(file, encoding="utf-8") as fh:
                mode = os.fstat(fh.fileno()).st_mode
                if stat.S_IMODE(mode) & 0o077:
                    raise ConfigError(f"{what}: {file} is accessible by group or others (chmod 600)")
                value = fh.read().rstrip("\r\n")
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigError(f"{what}: {file}: {e}") from None
        if not value:
            raise ConfigError(f"{what}: {file} is empty")
        return value
    return None
