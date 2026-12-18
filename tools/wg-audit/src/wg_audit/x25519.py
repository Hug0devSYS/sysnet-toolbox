"""X25519 public key derivation (RFC 7748), standard library only.

Used to learn the public key of an interface from its private key, so that a
key can be compared without ever being displayed. Python integers are not
constant time: fine for a local audit, not for a network service.
"""

from __future__ import annotations

_P = 2**255 - 19
_A24 = 121665


def public_key(private: bytes) -> bytes:
    """Return the public key of a 32-byte private key (what `wg pubkey` does)."""
    if len(private) != 32:
        raise ValueError("a private key is 32 bytes long")
    k = int.from_bytes(private, "little")
    k &= ~7
    k &= (1 << 254) - 1
    k |= 1 << 254
    x1 = 9
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        da, cb = (x3 - z3) * a % _P, (x3 + z3) * b % _P
        x3, z3 = pow(da + cb, 2, _P), x1 * pow(da - cb, 2, _P) % _P
        x2, z2 = aa * bb % _P, e * (aa + _A24 * e) % _P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")
