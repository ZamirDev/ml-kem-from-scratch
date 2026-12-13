"""Tests for the NTT in Z_q[x] / (x^256 + 1).

These tests are deliberately paranoid about one thing: the NTT must agree with
the schoolbook multiplication. A self-consistent-but-wrong NTT would pass a
round-trip test and still fail against official KATs in Week 3.
"""

import random

from src.math.ntt import (
    N,
    N_INV,
    Q,
    ZETA,
    ZETAS,
    bitrev7,
    gamma_for_block,
    intt,
    multiply_ntts,
    ntt,
    poly_mul_ntt,
)
from src.math.poly import (
    poly_add,
    poly_from_coeffs,
    poly_one,
    poly_schoolbook_mul,
    poly_zero,
)


# ---------------------------------------------------------------------------
# The root of unity and the table
# ---------------------------------------------------------------------------

def test_zeta_is_a_primitive_256th_root_of_unity():
    assert pow(ZETA, 256, Q) == 1
    assert pow(ZETA, 128, Q) == Q - 1      # zeta^128 = -1
    # no smaller power gives 1
    for d in (2, 4, 8, 16, 32, 64):
        assert pow(ZETA, 256 // d, Q) != 1


def test_bitrev7():
    assert bitrev7(0) == 0
    assert bitrev7(1) == 64
    assert bitrev7(64) == 1
    assert bitrev7(127) == 127


def test_zetas_match_the_published_table_prefix():
    """First 8 entries of the FIPS 203 zetas table."""
    assert ZETAS[:8] == [1, 1729, 2580, 3289, 2642, 630, 1897, 848]


def test_zetas_are_all_distinct_powers():
    assert len(ZETAS) == 128
    assert len(set(ZETAS)) == 128
    assert ZETAS[0] == 1


def test_n_inv():
    assert 128 * N_INV % Q == 1


def test_gamma_for_block_zero_is_zeta():
    assert gamma_for_block(0) == ZETA
    # the 128 block gammas are exactly the odd powers of zeta, all distinct
    gammas = [gamma_for_block(b) for b in range(128)]
    assert len(set(gammas)) == 128
    assert all(g != 1 for g in gammas)


# ---------------------------------------------------------------------------
# Round trip and linearity
# ---------------------------------------------------------------------------

def test_ntt_intt_roundtrip():
    rng = random.Random(10)
    for _ in range(5):
        a = [rng.randrange(Q) for _ in range(N)]
        assert intt(ntt(a)) == a


def test_ntt_roundtrip_on_special_polynomials():
    for p in (poly_zero(), poly_one(), poly_from_coeffs([0, 1])):
        assert intt(ntt(p)) == p


def test_ntt_is_additive():
    """ntt(a + b) == ntt(a) + ntt(b) mod q: the NTT is linear."""
    rng = random.Random(11)
    a = [rng.randrange(Q) for _ in range(N)]
    b = [rng.randrange(Q) for _ in range(N)]
    left = ntt(poly_add(a, b))
    right = [(x + y) % Q for x, y in zip(ntt(a), ntt(b))]
    assert left == right


# ---------------------------------------------------------------------------
# The real test: multiplication must match schoolbook
# ---------------------------------------------------------------------------

def test_ntt_multiply_matches_schoolbook_sparse():
    """Sparse, hand-checkable cases: x^i * x^j with the negacyclic wrap."""
    for i, j in [(0, 1), (0, 0), (1, 1), (255, 1), (200, 100), (128, 128)]:
        a = poly_from_coeffs([0] * i + [1])
        b = poly_from_coeffs([0] * j + [1])
        expected = poly_schoolbook_mul(a, b)
        assert poly_mul_ntt(a, b) == expected, (i, j)


def test_ntt_multiply_matches_schoolbook_random():
    rng = random.Random(12)
    for _ in range(3):
        a = [rng.randrange(Q) for _ in range(N)]
        b = [rng.randrange(Q) for _ in range(N)]
        assert poly_mul_ntt(a, b) == poly_schoolbook_mul(a, b)


def test_ntt_multiply_matches_schoolbook_small_coefficients():
    """Same check with small coefficients, which is what ML-KEM noise looks like."""
    rng = random.Random(13)
    for _ in range(3):
        a = [rng.randrange(-2, 3) % Q for _ in range(N)]
        b = [rng.randrange(-2, 3) % Q for _ in range(N)]
        assert poly_mul_ntt(a, b) == poly_schoolbook_mul(a, b)


def test_ntt_multiply_by_one():
    rng = random.Random(14)
    a = [rng.randrange(Q) for _ in range(N)]
    assert poly_mul_ntt(a, poly_one()) == a


def test_multiply_ntts_is_commutative():
    rng = random.Random(15)
    a = [rng.randrange(Q) for _ in range(N)]
    b = [rng.randrange(Q) for _ in range(N)]
    assert multiply_ntts(ntt(a), ntt(b)) == multiply_ntts(ntt(b), ntt(a))
