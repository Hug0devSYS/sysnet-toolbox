"""Minimal RIPEstat Data API client with timeouts, retries, memoisation and
record/replay of raw responses."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, Mapping, Optional, Tuple

DEFAULT_BASE_URL = "https://stat.ripe.net/data"
SOURCEAPP = "sysnet-toolbox-bgp-sanity"

Opener = Callable[[urllib.request.Request, float], "object"]


class QueryError(Exception):
    """A data call failed (network, HTTP, API error or malformed answer)."""


def _default_opener(req: urllib.request.Request, timeout: float):
    return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - https URL built by us


def record_name(call: str, params: Mapping[str, str]) -> str:
    """Stable, filesystem-safe file name for a (call, params) pair."""
    query = "&".join(f"{k}={params[k]}" for k in sorted(params))
    readable = re.sub(r"[^A-Za-z0-9.-]+", "_", f"{call}__{query}")[:120].strip("_")
    digest = hashlib.sha256(f"{call}?{query}".encode()).hexdigest()[:10]
    return f"{readable}__{digest}.json"


class Client:
    """RIPEstat client. ``get`` returns the ``data`` object of a data call."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 30.0,
        retries: int = 2,
        backoff: float = 1.0,
        record_dir: Optional[str] = None,
        replay_dir: Optional[str] = None,
        opener: Optional[Opener] = None,
        sleep: Callable[[float], None] = time.sleep,
        user_agent: str = "bgp-sanity",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.record_dir = record_dir
        self.replay_dir = replay_dir
        self.opener = opener or _default_opener
        self.sleep = sleep
        self.user_agent = user_agent
        self.requests = 0
        self._cache: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], object] = {}
        self._inflight: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], threading.Event] = {}
        self._lock = threading.Lock()

    def get(self, call: str, **params: str) -> dict:
        key = (call, tuple(sorted((k, str(v)) for k, v in params.items())))
        while True:
            with self._lock:
                if key in self._cache:
                    cached = self._cache[key]
                    if isinstance(cached, QueryError):
                        raise cached
                    return cached  # type: ignore[return-value]
                event = self._inflight.get(key)
                if event is None:
                    event = threading.Event()
                    self._inflight[key] = event
                    break
            event.wait()
        result: object
        try:
            result = self._fetch(call, dict(key[1]))
        except QueryError as exc:
            result = exc
        with self._lock:
            self._cache[key] = result
            self._inflight.pop(key).set()
        if isinstance(result, QueryError):
            raise result
        return result  # type: ignore[return-value]

    # -- transport ---------------------------------------------------------

    def _fetch(self, call: str, params: Dict[str, str]) -> dict:
        name = record_name(call, params)
        if self.replay_dir is not None:
            path = os.path.join(self.replay_dir, name)
            try:
                with open(path, "rb") as fh:
                    raw = fh.read()
            except FileNotFoundError:
                raise QueryError(f"{call} {_fmt(params)}: not in replay directory ({name})") from None
            except OSError as exc:
                raise QueryError(f"{call} {_fmt(params)}: cannot read {path}: {exc.strerror}") from None
            return self._decode(call, params, raw)
        raw = self._download(call, params)
        data = self._decode(call, params, raw)
        if self.record_dir is not None:
            tmp = os.path.join(self.record_dir, f".{name}.{os.getpid()}.{threading.get_ident()}.tmp")
            try:
                with open(tmp, "wb") as fh:
                    fh.write(raw)
                os.replace(tmp, os.path.join(self.record_dir, name))
            except OSError as exc:
                raise QueryError(f"cannot record {call} response: {exc.strerror}") from None
        return data

    def _download(self, call: str, params: Dict[str, str]) -> bytes:
        query = dict(params)
        query["sourceapp"] = SOURCEAPP
        url = f"{self.base_url}/{urllib.parse.quote(call)}/data.json?{urllib.parse.urlencode(query)}"
        req = urllib.request.Request(url, headers={"User-Agent": self.user_agent, "Accept": "application/json"})
        last = "no attempt"
        for attempt in range(self.retries + 1):
            if attempt:
                self.sleep(self.backoff * (2 ** (attempt - 1)))
            self.requests += 1
            try:
                resp = self.opener(req, self.timeout)
                try:
                    return resp.read(64 * 1024 * 1024 + 1)[: 64 * 1024 * 1024]  # type: ignore[attr-defined]
                finally:
                    close = getattr(resp, "close", None)
                    if close:
                        close()
            except urllib.error.HTTPError as exc:
                last = f"HTTP {exc.code} {exc.reason}"
                # 4xx other than throttling will not get better by retrying.
                if exc.code < 500 and exc.code not in (408, 429):
                    body = _error_message(exc)
                    raise QueryError(f"{call} {_fmt(params)}: {last}{': ' + body if body else ''}") from None
            except urllib.error.URLError as exc:
                last = f"connection failed: {exc.reason}"
            except TimeoutError:
                last = f"timed out after {self.timeout:g}s"
            except OSError as exc:
                last = f"network error: {exc.strerror or exc}"
        raise QueryError(
            f"{call} {_fmt(params)}: {last} (after {self.retries + 1} attempt{'s' if self.retries else ''})"
        )

    @staticmethod
    def _decode(call: str, params: Dict[str, str], raw: bytes) -> dict:
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise QueryError(f"{call} {_fmt(params)}: answer is not JSON") from None
        if not isinstance(doc, dict):
            raise QueryError(f"{call} {_fmt(params)}: unexpected answer")
        status = str(doc.get("status", "ok")).lower()
        errors = [m[1] for m in doc.get("messages") or [] if isinstance(m, list) and len(m) > 1 and m[0] == "error"]
        if status not in ("ok", "success") or errors:
            why = "; ".join(str(e) for e in errors) or f"status {doc.get('status')!r}"
            raise QueryError(f"{call} {_fmt(params)}: RIPEstat error: {why}")
        data = doc.get("data")
        if not isinstance(data, dict):
            raise QueryError(f"{call} {_fmt(params)}: answer has no data object")
        return data


def _fmt(params: Mapping[str, str]) -> str:
    return " ".join(f"{k}={v}" for k, v in sorted(params.items()))


def _error_message(exc: urllib.error.HTTPError) -> str:
    try:
        doc = json.loads(exc.read(65536).decode("utf-8"))
    except Exception:  # noqa: BLE001 - best effort only
        return ""
    msgs = doc.get("messages") if isinstance(doc, dict) else None
    if isinstance(msgs, list):
        return "; ".join(str(m[1]) for m in msgs if isinstance(m, list) and len(m) > 1)[:300]
    return ""
