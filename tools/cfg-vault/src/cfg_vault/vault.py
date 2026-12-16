"""The git repository that holds the configurations."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import subprocess
import tempfile
from typing import Any, Dict, Iterator, List, Optional, Sequence

MARKER = ".cfg-vault"


class VaultError(Exception):
    pass


class Vault:
    """Commits are built from the paths cfg-vault wrote and nothing else: files
    that people keep next to the configurations are never touched or committed."""

    def __init__(self, path: str, author: str):
        self.path = path
        name, _, mail = author.rpartition(" <")
        # GIT_DIR & co. would redirect every command when run from a git hook.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") or k.startswith("GIT_SSH")}
        self.env.update(
            GIT_TERMINAL_PROMPT="0",
            GIT_AUTHOR_NAME=name,
            GIT_AUTHOR_EMAIL=mail.rstrip(">"),
            GIT_COMMITTER_NAME=name,
            GIT_COMMITTER_EMAIL=mail.rstrip(">"),
            GIT_LITERAL_PATHSPECS="1",
            LC_ALL="C",
        )

    def git(self, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[bytes]:
        cmd = ["git", "-c", "commit.gpgSign=false", "-c", "core.autocrlf=false", "-C", self.path, *args]
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, env=self.env, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise VaultError(f"git {args[0]}: no answer within {timeout} s") from None
        except OSError as e:
            raise VaultError(f"cannot run git: {e.strerror}") from None
        if check and r.returncode != 0:
            lines = r.stderr.decode("utf-8", "replace").strip().splitlines()
            raise VaultError(f"git {args[0]}: {' | '.join(lines[-3:]) or f'status {r.returncode}'}")
        return r

    # -- life cycle --------------------------------------------------------

    def init(self) -> bool:
        """Create the repository; False if it is already a vault."""
        if os.path.isfile(os.path.join(self.path, MARKER)):
            self.open()
            return False
        if os.path.isdir(self.path) and os.listdir(self.path):
            raise VaultError(f"{self.path} is not empty and is not a vault")
        os.makedirs(self.path, mode=0o700, exist_ok=True)
        os.chmod(self.path, 0o700)
        self.git("init", "-q")
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self._write(MARKER, "Managed by cfg-vault: configurations are written by 'cfg-vault backup'.\n")
        self.commit([MARKER], "Initialise vault")
        return True

    def open(self) -> None:
        if not os.path.isfile(os.path.join(self.path, MARKER)):
            raise VaultError(f"{self.path} is not a vault (run 'cfg-vault init' first)")
        top = self.git("rev-parse", "--show-toplevel").stdout.decode("utf-8", "replace").strip()
        if os.path.realpath(top) != os.path.realpath(self.path):
            raise VaultError(f"{self.path} is inside another git repository ({top})")

    @property
    def _private(self) -> str:
        return os.path.join(self.path, ".git", "cfg-vault")

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """One backup at a time (a slow run must not overlap the next cron job)."""
        os.makedirs(self._private, mode=0o700, exist_ok=True)
        with open(os.path.join(self._private, "lock"), "w") as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise VaultError("another cfg-vault run is in progress") from None
            yield

    # -- content -----------------------------------------------------------

    def head(self, path: str) -> Optional[str]:
        """Last committed content. The work tree is not trusted: an interrupted
        run or a manual edit may have left something else there."""
        r = self.git("cat-file", "blob", f"HEAD:{path}", check=False)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None

    def tracked(self) -> List[str]:
        out = self.git("ls-tree", "-r", "-z", "--name-only", "HEAD").stdout.decode("utf-8", "replace")
        return [p for p in out.split("\0") if p.endswith(".cfg") and p.count("/") == 1]

    def _write(self, path: str, text: str) -> None:
        full = os.path.join(self.path, path)
        folder = os.path.dirname(full)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        if os.path.realpath(folder) != os.path.join(os.path.realpath(self.path), os.path.dirname(path)).rstrip(
            os.sep
        ):
            raise VaultError(f"{path}: the directory is a symbolic link")
        _atomic_write(full, text)

    def write(self, files: Dict[str, str]) -> None:
        for path, text in files.items():
            self._write(path, text)

    def commit(self, paths: Sequence[str], message: str, removed: Sequence[str] = ()) -> Optional[str]:
        """Commit exactly these paths; None if they already match HEAD."""
        for i in range(0, len(paths), 500):
            self.git("add", "-f", "--", *paths[i : i + 500])
        for i in range(0, len(removed), 500):
            self.git("rm", "-q", "-f", "--ignore-unmatch", "--", *removed[i : i + 500])
        every = [*paths, *removed]
        with (
            tempfile.NamedTemporaryFile("w", encoding="utf-8") as msg,
            tempfile.NamedTemporaryFile("w") as spec,
        ):
            msg.write(message)
            msg.flush()
            spec.write("\0".join(every))
            spec.flush()
            args = [f"--pathspec-from-file={spec.name}", "--pathspec-file-nul"]
            # Only our paths count: something else may be staged in the repository.
            chunks = (every[i : i + 500] for i in range(0, len(every), 500))
            if not any(self.git("diff", "--cached", "--name-only", "--", *c).stdout for c in chunks):
                return None
            self.git("commit", "-q", "--cleanup=verbatim", "-F", msg.name, "--only", *args)
        return self.git("rev-parse", "HEAD").stdout.decode().strip()

    def push(self, remote: str) -> None:
        branch = self.git("symbolic-ref", "--short", "HEAD").stdout.decode().strip()
        self.git("push", "-q", "--", remote, f"HEAD:refs/heads/{branch}", timeout=300)

    # -- freshness ---------------------------------------------------------

    def load_state(self) -> Dict[str, Dict[str, Any]]:
        """Last success and last error per device. Unchanged configurations
        create no commit, so git history alone cannot tell "unchanged" from
        "not backed up for a month"."""
        path = os.path.join(self._private, "state.json")
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as e:
            raise VaultError(f"{path}: {e}") from None
        devices = doc.get("devices") if isinstance(doc, dict) else None
        if not isinstance(devices, dict) or not all(isinstance(v, dict) for v in devices.values()):
            raise VaultError(f"{path}: invalid content")
        return devices

    def save_state(self, devices: Dict[str, Dict[str, Any]]) -> None:
        os.makedirs(self._private, mode=0o700, exist_ok=True)
        doc = {"version": 1, "devices": devices}
        _atomic_write(os.path.join(self._private, "state.json"), json.dumps(doc, indent=1, sort_keys=True))


def _atomic_write(path: str, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".tmp-")  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
