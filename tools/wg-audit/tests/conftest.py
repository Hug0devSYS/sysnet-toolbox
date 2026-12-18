import base64
import hashlib

import pytest

from wg_audit.model import encode_key
from wg_audit.x25519 import public_key


def key(seed: str) -> str:
    """Deterministic private key, generated for the tests only."""
    raw = bytearray(hashlib.sha256(seed.encode()).digest())
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    return base64.b64encode(bytes(raw)).decode()


def pub(seed: str) -> str:
    return encode_key(public_key(base64.b64decode(key(seed))))


@pytest.fixture
def write(tmp_path):
    """Write a configuration file with safe permissions and return its path."""

    def _write(name: str, text: str, mode: int = 0o600) -> str:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)
        return str(path)

    return _write


def conf(*peers: str, iface: str = "ListenPort = 51820\nAddress = 10.0.0.1/24", private: str = "self") -> str:
    return f"[Interface]\nPrivateKey = {key(private)}\n{iface}\n" + "".join(f"\n[Peer]\n{p}\n" for p in peers)


def peer(seed: str, allowed: str = "", extra: str = "") -> str:
    return f"PublicKey = {pub(seed)}\n" + (f"AllowedIPs = {allowed}\n" if allowed else "") + extra


def dump_iface(name: str = "wg0", private: str = "self", port: int = 51820) -> str:
    return f"{name}\t{key(private)}\t{pub(private)}\t{port}\toff\n"


def dump_peer(
    seed: str, allowed: str, name="wg0", endpoint="(none)", handshake=0, rx=0, tx=0, keepalive="off", psk="(none)"
) -> str:
    return f"{name}\t{pub(seed)}\t{psk}\t{endpoint}\t{allowed}\t{handshake}\t{rx}\t{tx}\t{keepalive}\n"
