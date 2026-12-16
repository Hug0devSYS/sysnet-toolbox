"""Backup run: fetch, check, redact, compare, commit."""

from __future__ import annotations

import difflib
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import transport
from .config import ConfigError, Device, Settings, read_secret
from .platforms import CaptureError, check_complete, normalize
from .redact import Redactor
from .vault import Vault, VaultError

NEW, CHANGED, UNCHANGED, FAILED, SUSPICIOUS = "new", "changed", "unchanged", "failed", "suspicious"


@dataclass
class Result:
    device: str
    path: str
    status: str
    error: Optional[str] = None
    added: int = 0
    removed: int = 0
    redacted: int = 0
    last_change: Optional[str] = None
    seconds: float = 0.0
    diff: Optional[str] = None


@dataclass
class Run:
    results: List[Result] = field(default_factory=list)
    orphans: List[str] = field(default_factory=list)
    pruned: List[str] = field(default_factory=list)
    commit: Optional[str] = None
    error: Optional[str] = None  # commit or push failure
    dry_run: bool = False

    def count(self, *status: str) -> int:
        return sum(1 for r in self.results if r.status in status)

    @property
    def exit_code(self) -> int:
        bad = self.count(FAILED, SUSPICIOUS)
        if self.error or (self.results and bad == len(self.results)):
            return 2
        return 1 if bad else 0

    def as_dict(self) -> Dict[str, Any]:
        doc = asdict(self)
        doc["summary"] = {s: self.count(s) for s in (NEW, CHANGED, UNCHANGED, FAILED, SUSPICIOUS)}
        doc["exit_code"] = self.exit_code
        return doc


class AuthBreaker:
    """Stops using a credential that keeps being refused.

    With a central AAA server, trying a wrong or expired password on every
    device locks the backup account (and looks like a brute-force attack).
    Until a credential has worked once, at most ``limit`` attempts are in
    flight or failed, whatever the number of workers.
    """

    def __init__(self, limit: int):
        self.limit = limit
        self._cond = threading.Condition()
        self._failures: Counter = Counter()
        self._pending: Counter = Counter()
        self._proven: set = set()

    @staticmethod
    def key(dev: Device) -> Tuple[Any, ...]:
        return (dev.username, dev.password_env, dev.password_file, dev.key_file)

    def enter(self, dev: Device) -> bool:
        """Wait for permission to try; False if the credential must not be used."""
        k = self.key(dev)
        with self._cond:
            while self.limit and k not in self._proven:
                if self._failures[k] >= self.limit:
                    return False
                if self._failures[k] + self._pending[k] < self.limit:
                    break
                self._cond.wait()
            self._pending[k] += 1
            return True

    def leave(self, dev: Device, ok: Optional[bool]) -> None:
        """``ok`` is None when the attempt says nothing about the credential."""
        k = self.key(dev)
        with self._cond:
            self._pending[k] -= 1
            if ok:
                self._proven.add(k)
            elif ok is False:
                self._failures[k] += 1
            self._cond.notify_all()


def safe(text: str) -> str:
    """Neutralise control characters coming from devices before printing."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda m: f"\\x{ord(m.group()):02x}", text)


def capture(
    dev: Device,
    settings: Settings,
    redactor: Redactor,
    breaker: AuthBreaker,
    fetch: Callable[..., str],
    pause: Callable[[float], None] = time.sleep,
) -> Tuple[str, int, Optional[str]]:
    """Fetch one device; returns (clean text, redactions, last change line)."""
    password = read_secret(dev.password_env, dev.password_file, "password")
    enable = read_secret(dev.enable_env, dev.enable_file, "enable secret")
    remote = dev.transport != "file"
    raw = ""
    for attempt in range(dev.retries + 1):
        if remote and not breaker.enter(dev):
            raise transport.AuthError("skipped: this credential was refused by several devices in this run")
        verdict: Optional[bool] = None
        try:
            raw = fetch(dev, password, enable)
            verdict = True
            break
        except transport.AuthError as e:
            # Host key problems say nothing about the credential.
            if not re.search(r"host key|known_hosts|host identification", str(e), re.I):
                verdict = False
            raise
        except transport.FetchError:
            if attempt == dev.retries:
                raise
        finally:
            if remote:
                breaker.leave(dev, verdict)
        pause(2.0 * (attempt + 1))
    text, last_change = normalize(raw, dev.platform, settings.ignore_lines)
    check_complete(text, dev.platform, dev.min_lines)
    text, count = redactor.redact(
        text,
        dev.platform.family,
        [x for x in (password, enable) if x],
        ios_username=dev.platform.name in ("cisco_ios", "cisco_xe"),
    )
    return text, count, last_change


def make_redactor(settings: Settings) -> Redactor:
    key = None
    if settings.redact == "fingerprint":
        value = read_secret(settings.fingerprint_key_env, settings.fingerprint_key_file, "fingerprint key")
        key = (value or "").encode()
        if len(key) < 16:
            raise ConfigError("the fingerprint key must have at least 16 characters")
    return Redactor(settings.redact, key, settings.redact_patterns)


def compare(path: str, old: str, new: str) -> Tuple[int, int, str]:
    diff = list(difflib.unified_diff(old.splitlines(), new.splitlines(), f"a/{path}", f"b/{path}", lineterm=""))
    added = sum(1 for ln in diff[2:] if ln.startswith("+"))
    removed = sum(1 for ln in diff[2:] if ln.startswith("-"))
    return added, removed, "\n".join(diff)


def commit_message(results: Sequence[Result], pruned: Sequence[str]) -> str:
    done = [r for r in results if r.status in (NEW, CHANGED)]
    names = [r.device for r in done] + [f"-{p}" for p in pruned]
    shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
    lines = [f"Backup: {shown}", ""]
    for r in done:
        detail = "new" if r.status == NEW else f"+{r.added} -{r.removed}"
        lines.append(f"{r.path}: {detail}" + (f" ({safe(r.last_change)})" if r.last_change else ""))
    lines.extend(f"{p}: removed, no longer in the inventory" for p in pruned)
    return "\n".join(lines) + "\n"


def backup(
    settings: Settings,
    vault: Vault,
    devices: Sequence[Device],
    *,
    dry_run: bool = False,
    accept_shrink: bool = False,
    prune: bool = False,
    push: Optional[str] = None,
    fetch: Callable[..., str] = transport.fetch,
    now: Callable[[], float] = time.time,
) -> Run:
    redactor = make_redactor(settings)
    run = Run(dry_run=dry_run)
    breaker = AuthBreaker(settings.auth_failure_limit)
    files: Dict[str, str] = {}
    lock = threading.Lock()

    def one(dev: Device) -> Result:
        start = time.monotonic()
        res = Result(dev.name, dev.path, FAILED)
        try:
            text, res.redacted, res.last_change = capture(dev, settings, redactor, breaker, fetch)
            old = vault.head(dev.path)
            if old is None:
                res.status, res.added = NEW, text.count("\n")
            elif old == text:
                res.status = UNCHANGED
            else:
                res.status = CHANGED
                res.added, res.removed, res.diff = compare(dev.path, old, text)
                before, after = old.count("\n"), text.count("\n")
                lost = 100 * (before - after) / max(before, 1)
                if lost > settings.max_shrink_percent and not accept_shrink:
                    res.status = SUSPICIOUS
                    res.error = (
                        f"{before} lines before, {after} now: previous version kept "
                        "(--accept-shrink if the change is real)"
                    )
            if res.status in (NEW, CHANGED):
                with lock:
                    files[dev.path] = text
        except (transport.FetchError, CaptureError, ConfigError, VaultError) as e:
            res.error = str(e)
        except Exception as e:  # one device must never stop the others
            res.error = f"{type(e).__name__}: {e}"
        res.seconds = round(time.monotonic() - start, 2)
        return res

    with ThreadPoolExecutor(max_workers=settings.workers) as pool:
        run.results = list(pool.map(one, devices))

    wanted = {d.path for d in settings.devices}
    run.orphans = [p for p in vault.tracked() if p not in wanted]
    if dry_run:
        return run
    if prune:
        # Keep the old path of a device whose new location was not saved yet
        # (moved to another group, but unreachable in this run).
        unsaved = {r.device for r in run.results if r.status in (FAILED, SUSPICIOUS)}
        unsaved |= {d.name for d in settings.devices} - {d.name for d in devices}
        names = {p: p.split("/")[1][: -len(".cfg")] for p in run.orphans}
        run.pruned = [p for p in run.orphans if names[p] not in unsaved]
        run.orphans = [p for p in run.orphans if names[p] in unsaved]
    committed = True
    try:
        if files or run.pruned:
            vault.write(files)
            run.commit = vault.commit(sorted(files), commit_message(run.results, run.pruned), run.pruned)
    except (VaultError, OSError) as e:
        committed, run.error = False, str(e)

    state = vault.load_state()
    stamp = int(now())
    for r in run.results:
        entry = state.setdefault(r.device, {})
        entry["last_attempt"] = stamp
        if r.status in (FAILED, SUSPICIOUS):
            entry["last_error"] = r.error
        elif committed or r.status == UNCHANGED:
            entry["last_success"] = stamp
            entry.pop("last_error", None)
    known = {d.name for d in settings.devices}
    vault.save_state({k: v for k, v in state.items() if k in known})

    if push and committed:
        try:
            vault.push(push)
        except VaultError as e:
            run.error = f"committed locally but not pushed: {e}"
    return run
