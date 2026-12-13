"""Tests for the negacyclic polynomial ring Z_q[x] / (x^256 + 1)."""

import random

import pytest

from src.math.poly import (
    N,
    Q,
    poly_add,
    poly_from_coeffs,
    poly_neg,
    poly_one,
    poly_schoolbook_mul,
    poly_sub,
    poly_zero,
)


def test_constants_are_mlkem():
    # FIPS 203: n = 256, q = 3329
    assert N == 256
    assert Q == 3329


def test_zero_and_one():
    z = poly_zero()
    o = poly_one()
    assert len(z) == N and all(c == 0 for c in z)
    assert o[0] == 1 and all(c == 0 for c in o[1:])


def test_from_coeffs_pads_and_reduces():
    p = poly_from_coeffs([1, 2, -1])
    assert p[0] == 1
    assert p[1] == 2
    assert p[2] == Q - 1        # -1 mod q
    assert all(c == 0 for c in p[3:])
    assert len(p) == N
    with pytest.raises(ValueError):
        poly_from_coeffs([0] * (N + 1))


def test_add_sub_neg():
    a = poly_from_coeffs([1, 2, 3])
    b = poly_from_coeffs([4, 5, 6])

    s = poly_add(a, b)
    assert s[:3] == [5, 7, 9]
    assert poly_sub(s, b) == a

    neg = poly_neg(a)
    assert neg[:3] == [Q - 1, Q - 2, Q - 3]
    assert poly_add(a, neg) == poly_zero()


def test_x_pow_255_times_x_is_minus_one():
    """The defining relation of the ring: x^256 = -1."""
    x = poly_from_coeffs([0, 1])                  # x
    x255 = poly_from_coeffs([0] * 255 + [1])      # x^255
    prod = poly_schoolbook_mul(x255, x)

    expected = poly_from_coeffs([Q - 1])          # -1
    assert prod == expected


def test_schoolbook_is_commutative_and_distributive():
    rng = random.Random(5)
    a = [rng.randrange(Q) for _ in range(N)]
    b = [rng.randrange(Q) for _ in range(N)]
    c = [rng.randrange(Q) for _ in range(N)]

    assert poly_schoolbook_mul(a, b) == poly_schoolbook_mul(b, a)
    left = poly_schoolbook_mul(a, poly_add(b, c))
    right = poly_add(poly_schoolbook_mul(a, b), poly_schoolbook_mul(a, c))
    assert left == right


def test_multiply_by_one_is_identity():
    rng = random.Random(6)
    a = [rng.randrange(Q) for _ in range(N)]
    assert poly_schoolbook_mul(a, poly_one()) == a
    assert poly_schoolbook_mul(a, poly_zero()) == poly_zero()


def test_schoolbook_matches_naive_convolution():
    """Cross-check against a straightforward convolution written differently."""
    rng = random.Random(7)
    a = [rng.randrange(Q) for _ in range(N)]
    b = [rng.randrange(Q) for _ in range(N)]

    out = [0] * N
    for i in range(N):
        for j in range(N):
            k = (i + j) % N
            sign = -1 if i + j >= N else 1
            out[k] = (out[k] + sign * a[i] * b[j]) % Q

    assert poly_schoolbook_mul(a, b) == out
