"""Tests for FIPS 203 encoding: bits/bytes, compress/decompress, ByteEncode/Decode."""

import random

import pytest

from src.math.ntt import N, Q
from src.mlkem.encoding import (
    bits_to_bytes,
    byte_decode,
    byte_encode,
    bytes_to_bits,
    compress,
    decompress,
)


def test_bits_bytes_roundtrip_fips_lsb_first():
    # FIPS 203 bit order: bit 0 is the LSB of byte 0.
    # byte 0b00000001 = 1 has bit0=1, rest 0
    assert bytes_to_bits(b"\x01") == [1, 0, 0, 0, 0, 0, 0, 0]
    # byte 0b10000000 = 128 has bit7=1
    assert bytes_to_bits(b"\x80") == [0, 0, 0, 0, 0, 0, 0, 1]
    # round trip
    data = bytes(range(32))
    assert bits_to_bytes(bytes_to_bits(data)) == data


def test_bits_to_bytes_rejects_bad_input():
    with pytest.raises(ValueError):
        bits_to_bytes([1, 0, 1])         # not multiple of 8
    with pytest.raises(ValueError):
        bits_to_bytes([2, 0, 0, 0, 0, 0, 0, 0])


def test_compress_decompress_roundtrip_small_error():
    # Decompress(Compress_d(x)) should be close to x (lossy but bounded).
    rng = random.Random(0)
    for d in (1, 4, 5, 10, 11):
        for _ in range(500):
            x = rng.randrange(Q)
            y = compress(x, d)
            assert 0 <= y < (1 << d)
            x2 = decompress(y, d)
            # error bound from FIPS 203: |x - Decompress_d(Compress_d(x))| <= round(q / 2^(d+1))
            diff = min((x - x2) % Q, (x2 - x) % Q)
            bound = (Q + (1 << d)) // (1 << (d + 1))  # ceil(q / 2^(d+1))
            assert diff <= bound, (d, x, y, x2, diff, bound)


def test_compress_known_edges():
    # 0 compresses to 0 at any d
    for d in (1, 4, 10, 11):
        assert compress(0, d) == 0
        assert decompress(0, d) == 0
    # values near q-1 should stay in range
    for d in (4, 10):
        y = compress(Q - 1, d)
        assert 0 <= y < (1 << d)


def test_byte_encode_decode_roundtrip():
    rng = random.Random(1)
    for d in (1, 4, 5, 10, 11, 12):
        m = Q if d == 12 else (1 << d)
        poly = [rng.randrange(m) for _ in range(N)]
        encoded = byte_encode(poly, d)
        assert len(encoded) == 32 * d
        decoded = byte_decode(encoded, d)
        assert decoded == [v % Q for v in poly]


def test_byte_decode_12_rejects_noncanonical():
    # d=12 allows 0..4095 in 12 bits, but values >= q must be rejected.
    # Build 256 coefficients all equal to q (3329) -- invalid.
    bad = [Q] + [0] * (N - 1)
    # encode manually at bit level (bypass our encoder's mod for the test)
    bits = []
    for coeff in bad:
        for i in range(12):
            bits.append((coeff >> i) & 1)
    data = bits_to_bytes(bits)
    with pytest.raises(ValueError):
        byte_decode(data, 12)


def test_byte_encode_12_length():
    poly = [0] * N
    poly[0] = Q - 1
    enc = byte_encode(poly, 12)
    assert len(enc) == 384  # 32 * 12
    dec = byte_decode(enc, 12)
    assert dec[0] == Q - 1
    assert all(v == 0 for v in dec[1:])
