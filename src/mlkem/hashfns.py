"""Hash / XOF wrappers used by ML-KEM (FIPS 203, Section 4.1).

These are thin named wrappers so the rest of the code reads like the spec.
"""

import hashlib


def H(data: bytes) -> bytes:
    """H(s) = SHA3-256(s), 32 bytes."""
    return hashlib.sha3_256(data).digest()


def J(data: bytes) -> bytes:
    """J(s) = SHAKE256(s, 32 bytes)."""
    return hashlib.shake_256(data).digest(32)


def G(data: bytes) -> tuple[bytes, bytes]:
    """G(c) = SHA3-512(c), split into two 32-byte halves (rho, sigma)."""
    h = hashlib.sha3_512(data).digest()
    return h[:32], h[32:]


def PRF(eta: int, seed: bytes, nonce: int) -> bytes:
    """PRF_eta(seed, b) = SHAKE256(seed || b, 64*eta bytes)."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    if not (0 <= nonce <= 255):
        raise ValueError("nonce must be one byte")
    return hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)
