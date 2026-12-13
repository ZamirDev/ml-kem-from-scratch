"""Noise sampling for ML-KEM (centered binomial distribution).

ML-KEM does not use a Gaussian. It uses a **centered binomial distribution**
(CBD) because it is easy to compute exactly from uniform random bits.

Definition (textbook form, per coefficient):
    let eta be a small integer (2 or 3, depends on parameter set)
    draw 2*eta uniform bits, split into two halves a and b (eta bits each)
    value = sum(a) - sum(b)

So each coefficient is a difference of two binomial counts, which lands in
    -eta, -eta+1, ..., 0, ..., eta-1, eta
and is centered on 0.

NOTE: The exact bit-ordering and byte layout are defined by FIPS 203
(Algorithm 8, SamplePolyCBD). We will pin this code to the spec's pseudocode
in Week 2 and validate against known-answer vectors. Until then treat this as
the correct *idea*, not yet the byte-exact version.
"""

import random


def _bits_from_rng(byte_count: int, rng: random.Random) -> list[int]:
    """Get byte_count*8 uniform bits, most-significant bit first per byte."""
    bits: list[int] = []
    for _ in range(byte_count):
        byte = rng.randrange(256)
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def sample_cbd(n: int, eta: int, rng: random.Random) -> list[int]:
    """Sample n coefficients from CBD_eta.

    Each coefficient uses 2*eta bits, so we need n*2*eta bits total.
    """
    if eta <= 0:
        raise ValueError("eta must be positive")

    total_bits = n * 2 * eta
    byte_count = (total_bits + 7) // 8
    bits = _bits_from_rng(byte_count, rng)

    coefficients: list[int] = []
    pos = 0
    for _ in range(n):
        a = sum(bits[pos:pos + eta])
        b = sum(bits[pos + eta:pos + 2 * eta])
        coefficients.append(a - b)
        pos += 2 * eta

    return coefficients
