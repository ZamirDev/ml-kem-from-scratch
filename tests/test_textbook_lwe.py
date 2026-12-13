import random

from src.lwe.textbook_lwe import (
    bits_to_bytes,
    bytes_to_bits,
    decrypt_bit,
    decrypt_message,
    encrypt_bit,
    encrypt_message,
    keygen,
    _mat_transpose_vec_mul,
)
from src.math.mod import mod
from src.math.vec import dot, mat_vec_mul, vec_add


def test_keygen_shapes_and_equation():
    rng = random.Random(0)
    n, m, q, noise_bound = 4, 6, 17, 1
    (A, b), s = keygen(n, m, q, noise_bound, rng)

    assert len(s) == n
    assert len(A) == m
    assert all(len(row) == n for row in A)
    assert len(b) == m
    assert all(0 <= x < q for x in s)
    assert all(0 <= x < q for row in A for x in row)
    assert all(0 <= x < q for x in b)

    As = mat_vec_mul(A, s, q)
    for i in range(m):
        diff = (b[i] - As[i]) % q
        if diff > q // 2:
            diff = diff - q
        assert diff in (-1, 0, 1)


def test_encrypt_decrypt_toy_example():
    q = 17
    A = [[1, 4], [6, 2], [5, 1]]
    s = [2, 3]
    e = [1, -1, 0]
    b = vec_add(mat_vec_mul(A, s, q), e, q)
    assert b == [15, 0, 13]

    r = [1, 0, 1]
    u = _mat_transpose_vec_mul(A, r, q)
    assert u == [6, 5]
    v = mod(dot(b, r, q) + 1 * (q // 2), q)
    assert v == 2

    assert decrypt_bit(s, (u, v), q) == 1

    v0 = mod(dot(b, r, q) + 0 * (q // 2), q)
    assert decrypt_bit(s, (u, v0), q) == 0


def test_encrypt_decrypt_roundtrip_random():
    rng = random.Random(42)
    n, m, q, noise_bound = 4, 8, 97, 2
    (A, b), s = keygen(n, m, q, noise_bound, rng)

    for bit in [0, 1, 0, 0, 1, 1, 0, 1]:
        ct = encrypt_bit((A, b), bit, q, rng)
        assert decrypt_bit(s, ct, q) == bit


def test_decrypt_fails_when_noise_too_big():
    q = 17
    A = [[1, 4], [6, 2], [5, 1]]
    s = [2, 3]

    e_big = [5, 0, 0]
    b = vec_add(mat_vec_mul(A, s, q), e_big, q)

    r = [1, 0, 0]
    u = _mat_transpose_vec_mul(A, r, q)
    assert u == [1, 4]

    v = mod(dot(b, r, q) + 1 * (q // 2), q)

    # p = 8 + 5 = 13 -> closer to 0 than to 8 -> decrypt says 0 (WRONG)
    assert decrypt_bit(s, (u, v), q) == 0


def test_bytes_bits_roundtrip():
    assert bytes_to_bits(b"A") == [0, 1, 0, 0, 0, 0, 0, 1]
    for data in [b"", b"\x00", b"\xff", b"Hi", bytes(range(8))]:
        assert bits_to_bytes(bytes_to_bits(data)) == data


def test_message_roundtrip():
    rng = random.Random(7)
    n, m, q, noise_bound = 8, 16, 3329, 2
    (A, b), s = keygen(n, m, q, noise_bound, rng)

    for message in [b"", b"Z", b"Hi", b"LWE!"]:
        cts = encrypt_message((A, b), message, q, rng)
        assert len(cts) == 8 * len(message)
        assert decrypt_message(s, cts, q) == message
