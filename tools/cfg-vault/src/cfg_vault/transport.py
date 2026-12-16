"""Ways to fetch a configuration. None of them writes anything to the device."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import tempfile
from typing import List, Optional

from .config import Device

MAX_BYTES = 64 * 1024 * 1024


class FetchError(Exception):
    """Connection-level failure (worth a retry)."""


class AuthError(FetchError):
    """Authentication or host key failure (never retried: it could lock an account)."""


def fetch(dev: Device, password: Optional[str] = None, enable: Optional[str] = None) -> str:
    if dev.transport == "file":
        return _fetch_file(dev)
    if dev.transport == "openssh":
        return "\n".join(_openssh_run(dev, c) for c in dev.commands)
    return _fetch_netmiko(dev, password, enable)


def _fetch_file(dev: Device) -> str:
    assert dev.source
    try:
        with open(dev.source, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError as e:
        raise FetchError(f"{dev.source}: {e.strerror}") from None
    if len(data) > MAX_BYTES:
        raise FetchError(f"{dev.source}: larger than {MAX_BYTES} bytes")
    return data.decode("utf-8", "replace")


def openssh_argv(dev: Device, command: str) -> List[str]:
    argv = ["ssh", "-T", "-x", "-a"]
    if dev.ssh_config:
        argv += ["-F", dev.ssh_config]
    options = [
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "ClearAllForwardings=yes",
        f"ConnectTimeout={min(dev.timeout, 30)}",
        "ServerAliveInterval=15",
        "LogLevel=ERROR",
    ]
    if dev.known_hosts:
        # Quoted: ssh splits this option on blanks.
        options.append(f'UserKnownHostsFile="{dev.known_hosts}"')
    if dev.key_file:
        options.append("IdentitiesOnly=yes")
        argv += ["-i", dev.key_file]
    for o in options:
        argv += ["-o", o]
    if dev.port:
        argv += ["-p", str(dev.port)]
    if dev.username:
        argv += ["-l", dev.username]
    return [*argv, "--", dev.host, command]


_SSH_AUTH = re.compile(r"Permission denied|Host key verification failed|REMOTE HOST IDENTIFICATION|Too many auth")


def _openssh_run(dev: Device, command: str) -> str:
    # Output goes to a file: a device that floods its output cannot fill the
    # memory, and there is no pipe to keep draining after a timeout.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen(
                openssh_argv(dev, command),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                start_new_session=True,  # so that a ProxyCommand is killed as well
            )
        except OSError as e:
            raise FetchError(f"cannot run ssh: {e.strerror}") from None
        try:
            code = proc.wait(timeout=dev.timeout)
        except subprocess.TimeoutExpired:
            raise FetchError(f"no complete answer within {dev.timeout} s") from None
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        err.seek(0)
        message = err.read(4096).decode("utf-8", "replace").strip()
        if code == 255 or code < 0:
            last = " | ".join(message.splitlines()[-2:]) or f"ssh exited with status {code}"
            if _SSH_AUTH.search(message):
                raise AuthError(last)
            raise FetchError(last)
        # Other statuses are the device's own: many CLIs return garbage here,
        # so the content decides (see platforms.check_complete).
        size = out.seek(0, os.SEEK_END)
        if size > MAX_BYTES:
            raise FetchError(f"answer larger than {MAX_BYTES} bytes")
        out.seek(0)
        text = out.read().decode("utf-8", "replace")
        if not text.strip() and message:
            raise FetchError(message.splitlines()[-1])
        return text


def _fetch_netmiko(dev: Device, password: Optional[str], enable: Optional[str]) -> str:
    try:
        from netmiko import ConnectHandler
        from netmiko.exceptions import NetmikoAuthenticationException
    except ImportError:
        raise FetchError("netmiko is not installed (pip install 'cfg-vault[netmiko]')") from None
    params = {
        "device_type": dev.netmiko_type,
        "host": dev.host,
        "port": dev.port or 22,
        "username": dev.username,
        "password": password,
        "secret": enable or "",
        "conn_timeout": min(dev.timeout, 30),
        "read_timeout_override": dev.timeout,
        # Unknown and changed host keys are refused: a password must not be
        # sent to whoever answers on that address.
        "ssh_strict": True,
        "system_host_keys": not dev.known_hosts,
        "alt_host_keys": bool(dev.known_hosts),
        "alt_key_file": dev.known_hosts or "",
        "use_keys": bool(dev.key_file),
        "key_file": dev.key_file,
        "allow_agent": password is None and not dev.key_file,
        "ssh_config_file": dev.ssh_config,
    }
    try:
        conn = ConnectHandler(**params)
        try:
            if enable and not conn.check_enable_mode():
                conn.enable()
            return "\n".join(str(conn.send_command(c, read_timeout=dev.timeout)) for c in dev.commands)
        finally:
            conn.disconnect()
    except NetmikoAuthenticationException as e:
        raise AuthError(_first_line(e)) from None
    except Exception as e:  # netmiko and paramiko raise many unrelated types
        text = str(e)
        if re.search(r"not found in known_hosts|Host key for server|failed to enter enable mode", text, re.I):
            detail = re.search(r".*(?:known_hosts|Host key for server|enable mode).*", text, re.I)
            raise AuthError(detail.group(0).strip() if detail else _first_line(e)) from None
        raise FetchError(_first_line(e)) from None


def _first_line(e: Exception) -> str:
    lines = [ln.strip() for ln in str(e).splitlines() if ln.strip()]
    return f"{type(e).__name__}: {lines[0] if lines else 'no detail'}"
