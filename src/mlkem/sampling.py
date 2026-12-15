"""FIPS 203 sampling: SampleNTT (Algorithm 7) and SamplePolyCBD (Algorithm 8).

This replaces the earlier "textbook" CBD in spirit: the distribution is the
same, but the bit/byte layout must follow the spec exactly so we can validate
against official KATs in Week 3.

Implementation notes:
  - We use Python's hashlib SHAKE128/SHAKE256. hashlib's .digest(n) returns the
    first n bytes from the start of the XOF output (deterministic), so we
    simulate incremental squeezing by requesting a growing prefix and consuming
    a moving cursor. That is simple and correct for the sizes ML-KEM needs.
  - SampleNTT is rejection sampling: ~19% of 12-bit candidates are >= q and
    discarded. We read 3 bytes at a time (two 12-bit candidates) until we have
    256 accepted coefficients.
  - SamplePolyCBD follows the FIPS 203 byte/bit order (LSB-first per byte).
"""

import hashlib

from src.math.mod import mod
from src.math.ntt import N, Q
from src.mlkem.encoding import bytes_to_bits


# ---------------------------------------------------------------------------
# SHAKE / hash wrappers (FIPS 203 Section 4.1) -- the small subset we need now
# ---------------------------------------------------------------------------

class _ShakeXOF:
    """Tiny incremental-squeeze wrapper over hashlib.shake_128.

    hashlib returns bytes from the START on every digest(n) call, so we keep a
    cursor and grow the request as needed. For ML-KEM's rejection sampler this
    means a handful of small allocations -- totally fine for a study impl.
    """

    def __init__(self, data: bytes):
        self._shake = hashlib.shake_128(data)
        self._pos = 0
        self._buf = b""

    def squeeze(self, n: int) -> bytes:
        need = self._pos + n
        if len(self._buf) < need:
            # pull a bit more than needed to reduce re-digests
            pull = max(need, self._pos + 168)  # SHAKE128 rate is 168 bytes
            self._buf = self._shake.digest(pull)
        out = self._buf[self._pos:self._pos + n]
        self._pos += n
        return out


def prf_eta(seed: bytes, nonce: int, eta: int) -> bytes:
    """PRF_eta(seed, b) = SHAKE256(seed || b, 64*eta)."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    if not 0 <= nonce <= 255:
        raise ValueError("nonce must fit in one byte")
    return hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 7: SampleNTT
# ---------------------------------------------------------------------------

def sample_ntt(rho: bytes, j: int, i: int) -> list[int]:
    """Sample a uniform polynomial in the NTT domain.

    Args:
        rho: 32-byte seed (from the public key).
        j, i: the two index bytes (order matters: B = rho || j || i in FIPS 203).

    Returns:
        256 coefficients in 0..q-1.

    Spec (FIPS 203 Alg. 7):
        d1 = C[0] + 256 * (C[1] mod 16)
        d2 = floor(C[1] / 16) + 16 * C[2]
        accept each if < q
    """
    if len(rho) != 32:
        raise ValueError("rho must be 32 bytes")
    if not (0 <= i <= 255 and 0 <= j <= 255):
        raise ValueError("indices must be bytes")

    xof = _ShakeXOF(rho + bytes([j, i]))
    coeffs: list[int] = []
    while len(coeffs) < N:
        c0, c1, c2 = xof.squeeze(3)
        d1 = c0 + 256 * (c1 & 0x0F)
        d2 = (c1 >> 4) + 16 * c2
        if d1 < Q:
            coeffs.append(d1)
        if d2 < Q and len(coeffs) < N:
            coeffs.append(d2)
    return coeffs


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 8: SamplePolyCBD
# ---------------------------------------------------------------------------

def sample_poly_cbd(eta: int, b: bytes) -> list[int]:
    """Sample a polynomial from the centered binomial distribution D_eta(R_q).

    Args:
        eta: 2 or 3 for ML-KEM parameter sets.
        b:   64*eta bytes of random/PRF output.

    Returns:
        256 coefficients in 0..q-1 representing values in -eta..eta mod q.

    Spec:
        for each coefficient i:
            x = sum of eta bits starting at 2*i*eta
            y = sum of eta bits starting at 2*i*eta + eta
            f[i] = (x - y) mod q
    """
    if eta not in (2, 3):
        raise ValueError("ML-KEM uses eta in {2, 3}")
    expected = 64 * eta
    if len(b) != expected:
        raise ValueError(f"expected {expected} bytes for eta={eta}, got {len(b)}")

    bits = bytes_to_bits(b)
    out: list[int] = []
    for i in range(N):
        base = 2 * i * eta
        x = sum(bits[base + j] for j in range(eta))
        y = sum(bits[base + eta + j] for j in range(eta))
        out.append(mod(x - y, Q))
    return out


def sample_poly_cbd_from_seed(eta: int, seed: bytes, nonce: int) -> list[int]:
    """Convenience: PRF_eta(seed, nonce) then SamplePolyCBD_eta."""
    return sample_poly_cbd(eta, prf_eta(seed, nonce, eta))


# ---------------------------------------------------------------------------
# Keep the old toy sampler available (it was used in Week 1 experiments/tests)
# ---------------------------------------------------------------------------

def sample_cbd(n: int, eta: int, rng) -> list[int]:
    """Toy/non-spec CBD sampler used by the Week 1 experiment.

    Kept for backward compatibility with tests/test_sampling.py and the
    histogram experiment. For ML-KEM use `sample_poly_cbd` instead.
    """
    if eta <= 0:
        raise ValueError("eta must be positive")
    total_bits = n * 2 * eta
    byte_count = (total_bits + 7) // 8
    bits: list[int] = []
    for _ in range(byte_count):
        byte = rng.randrange(256)
        for shift in range(7, -1, -1):  # MSB-first, toy convention
            bits.append((byte >> shift) & 1)
    coefficients: list[int] = []
    pos = 0
    for _ in range(n):
        a = sum(bits[pos:pos + eta])
        bsum = sum(bits[pos + eta:pos + 2 * eta])
        coefficients.append(a - bsum)
        pos += 2 * eta
    return coefficients
