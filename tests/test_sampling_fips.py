"""Tests for FIPS 203 sampling (SampleNTT, SamplePolyCBD).

These tests pin behavior to the FIPS 203 algorithms (deterministic, range,
distribution) and cross-check against an independent re-implementation of the
same spec formulas. Official NIST KAT validation is a separate Week 3 step.
"""

import hashlib
import random

from src.math.mod import centered
from src.math.ntt import Q, N
from src.mlkem.sampling import prf_eta, sample_ntt, sample_poly_cbd


def _ref_sample_ntt(rho: bytes, j: int, i: int) -> list[int]:
    """Independent reference: FIPS 203 Algorithm 7, written plainly."""
    stream = hashlib.shake_128(rho + bytes([j, i])).digest(4096)
    out = []
    ptr = 0
    while len(out) < 256:
        c0, c1, c2 = stream[ptr], stream[ptr + 1], stream[ptr + 2]
        ptr += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = (c1 // 16) + 16 * c2
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < 256:
            out.append(d2)
    return out


def _ref_sample_cbd(eta: int, b: bytes) -> list[int]:
    """Independent reference: FIPS 203 Algorithm 8 (LSB-first bits)."""
    bits = []
    for byte in b:
        for i in range(8):
            bits.append((byte >> i) & 1)
    out = []
    for i in range(256):
        x = sum(bits[2 * i * eta + k] for k in range(eta))
        y = sum(bits[2 * i * eta + eta + k] for k in range(eta))
        out.append((x - y) % Q)
    return out


def test_sample_ntt_basic_properties():
    rho = bytes(range(32))
    a = sample_ntt(rho, 0, 0)
    assert len(a) == 256
    assert all(0 <= x < Q for x in a)
    # deterministic
    assert sample_ntt(rho, 0, 0) == a
    # different indices -> different output
    assert sample_ntt(rho, 1, 0) != a
    assert sample_ntt(rho, 0, 1) != a


def test_sample_ntt_matches_reference():
    rho = bytes(range(32))
    for j, i in [(0, 0), (0, 1), (1, 0), (3, 2), (2, 3)]:
        assert sample_ntt(rho, j, i) == _ref_sample_ntt(rho, j, i)


def test_sample_ntt_uses_rejection():
    # A rho that forces some rejections still produces 256 valid coefficients.
    # (All-zero seed is as good a stress case as any.)
    rho = b"\x00" * 32
    a = sample_ntt(rho, 0, 0)
    assert len(a) == 256
    assert all(0 <= x < Q for x in a)
    assert a == _ref_sample_ntt(rho, 0, 0)


def test_prf_eta_lengths():
    seed = b"\x42" * 32
    assert len(prf_eta(seed, 0, 2)) == 128
    assert len(prf_eta(seed, 1, 3)) == 192
    # deterministic
    assert prf_eta(seed, 7, 2) == prf_eta(seed, 7, 2)
    # different nonce -> different output
    assert prf_eta(seed, 0, 2) != prf_eta(seed, 1, 2)


def test_sample_poly_cbd_range_and_determinism():
    b = hashlib.shake_256(b"seed").digest(128)  # eta=2
    p = sample_poly_cbd(2, b)
    assert len(p) == N
    # coefficients represent values in -2..2 mod q
    assert all(centered(x, Q) in (-2, -1, 0, 1, 2) for x in p)
    assert sample_poly_cbd(2, b) == p


def test_sample_poly_cbd_matches_reference():
    for eta in (2, 3):
        b = hashlib.shake_256(b"ml-kem-cbd" + bytes([eta])).digest(64 * eta)
        got = sample_poly_cbd(eta, b)
        ref = _ref_sample_cbd(eta, b)
        assert got == ref
        assert all(centered(x, Q) in range(-eta, eta + 1) for x in got)


def test_sample_poly_cbd_distribution_sanity():
    # Not a KAT: just confirm it's centered and uses the full range.
    rng = random.Random(99)
    b = bytes(rng.randrange(256) for _ in range(128))  # eta=2
    # average over several independent samples
    totals = {v: 0 for v in range(-2, 3)}
    trials = 200
    for t in range(trials):
        sample = sample_poly_cbd(2, bytes((x + t) & 0xFF for x in b))
        for coeff in sample:
            totals[centered(coeff, Q)] += 1
    # should see every value and be roughly centered
    assert all(totals[v] > 0 for v in range(-2, 3))
    mean = sum(v * c for v, c in totals.items()) / (trials * N)
    assert abs(mean) < 0.1
