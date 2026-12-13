"""Tiny textbook LWE (Regev-style) bit encryption -- educational stepping stone.

This is a TOY implementation to learn the idea. It is NOT secure as configured
with small demo parameters, and it must NEVER be used to protect real data.

Core LWE equation:
    b = A * s + e (mod q)

- A: public random matrix (m rows, n columns)
- s: secret vector (length n)
- e: small noise vector (length m)
- b: public vector (length m)

Public key: (A, b)
Secret key: s
"""

import random

from src.math.mod import mod, centered
from src.math.vec import dot, mat_vec_mul, vec_add


def sample_uniform_vector(n: int, q: int, rng: random.Random) -> list[int]:
    """Sample n values uniformly from 0..q-1."""
    return [rng.randrange(q) for _ in range(n)]


def sample_uniform_matrix(m: int, n: int, q: int, rng: random.Random) -> list[list[int]]:
    """Sample an m x n matrix with values uniformly from 0..q-1."""
    return [sample_uniform_vector(n, q, rng) for _ in range(m)]


def sample_noise_vector(m: int, noise_bound: int, rng: random.Random) -> list[int]:
    """Sample m small noise values from -noise_bound..noise_bound.

    Small noise is the 'errors' in Learning With Errors.
    """
    if noise_bound < 0:
        raise ValueError("noise_bound must be non-negative")
    return [rng.randint(-noise_bound, noise_bound) for _ in range(m)]


def keygen(n: int, m: int, q: int, noise_bound: int, rng: random.Random):
    """Generate a toy LWE keypair.

    Args:
        n: secret dimension (length of s)
        m: number of samples (rows in A)
        q: modulus
        noise_bound: max absolute noise value (small, e.g. 1 or 2)
        rng: random generator (pass random.Random(seed) for reproducible tests)

    Returns:
        ((A, b), s) where (A, b) is the public key and s is the secret key.
    """
    A = sample_uniform_matrix(m, n, q, rng)
    s = sample_uniform_vector(n, q, rng)
    e = sample_noise_vector(m, noise_bound, rng)

    # b = A*s + e (mod q)
    As = mat_vec_mul(A, s, q)
    b = vec_add(As, e, q)

    return (A, b), s


def _mat_transpose_vec_mul(A: list[list[int]], r: list[int], q: int) -> list[int]:
    """Compute u = A^T * r mod q.

    A has m rows and n columns. r has length m.
    Result has length n.

    Easy way to think about it: u is a weighted sum of A's rows.
      u = r[0]*row0 + r[1]*row1 + ... + r[m-1]*row(m-1)  (mod q)

    If r contains only 0/1 values, this just adds the selected rows.
    """
    m = len(A)
    if m == 0:
        return []
    n = len(A[0])
    if len(r) != m:
        raise ValueError("r must have one value per row of A")
    u = [0] * n
    for i in range(m):
        if len(A[i]) != n:
            raise ValueError("all rows of A must have the same length")
        ri = r[i]
        for j in range(n):
            u[j] = mod(u[j] + ri * A[i][j], q)
    return u


def encrypt_bit(public_key, bit: int, q: int, rng: random.Random):
    """Encrypt one bit (0 or 1) with a toy LWE public key.

    Args:
        public_key: (A, b)
        bit: 0 or 1
        q: modulus
        rng: random generator

    Returns:
        (u, v) ciphertext
    """
    if bit not in (0, 1):
        raise ValueError("bit must be 0 or 1")

    A, b = public_key
    m = len(A)

    # r is a small random selector vector (length m). Values in {0,1}.
    r = [rng.randint(0, 1) for _ in range(m)]

    # u = A^T * r mod q (add up selected rows of A)
    u = _mat_transpose_vec_mul(A, r, q)

    # v = b·r + bit * floor(q/2) mod q
    # floor(q/2) places bit=1 "halfway around the clock" from bit=0
    half_q = q // 2
    v = mod(dot(b, r, q) + bit * half_q, q)

    return (u, v)


def decrypt_bit(secret_key, ciphertext, q: int) -> int:
    """Decrypt one bit from a toy LWE ciphertext.

    Args:
        secret_key: s
        ciphertext: (u, v)
        q: modulus

    Returns:
        0 or 1
    """
    s = secret_key
    u, v = ciphertext

    # p = v - s·u mod q
    # Algebra (why this works):
    #   v - s·u = (b·r + bit*q/2) - s·(A^T*r)
    #           = (s·A^T*r + e·r + bit*q/2) - s·A^T*r
    #           = e·r + bit*q/2   (mod q)
    # e·r is small noise, so p is near 0 when bit=0, or near q/2 when bit=1.
    su = dot(s, u, q)
    p = mod(v - su, q)

    # Decide: is p closer to 0 or to q/2? Distance is measured on the
    # mod-q circle, so a value near q-1 is close to 0.
    half_q = q // 2
    dist0 = min(p, q - p)
    dist_half = abs(p - half_q)
    dist_half = min(dist_half, q - dist_half)

    return 0 if dist0 <= dist_half else 1


# ---------------------------------------------------------------------------
# From one bit to a whole message
#
# Teaching note: the toy scheme encrypts ONE bit at a time. To encrypt a
# message we just do it bit by bit, with a fresh random selector r each time.
# (Real ML-KEM/K-PKE packs many bits per ciphertext; that comes in Week 2.)
# ---------------------------------------------------------------------------


def bytes_to_bits(data: bytes) -> list[int]:
    """Turn bytes into a list of bits, most-significant bit first.

    Example: b"A" = 0x41 = 0b01000001 -> [0,1,0,0,0,0,0,1]
    """
    bits = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    """Turn a list of bits (length a multiple of 8) back into bytes."""
    if len(bits) % 8 != 0:
        raise ValueError("number of bits must be a multiple of 8")
    if any(b not in (0, 1) for b in bits):
        raise ValueError("bits must be 0 or 1")

    out = bytearray()
    for start in range(0, len(bits), 8):
        byte = 0
        for offset in range(8):
            byte = (byte << 1) | bits[start + offset]
        out.append(byte)
    return bytes(out)


def encrypt_bits(public_key, bits: list[int], q: int, rng: random.Random):
    """Encrypt a list of bits. Returns one ciphertext (u, v) per bit."""
    return [encrypt_bit(public_key, bit, q, rng) for bit in bits]


def decrypt_bits(secret_key, ciphertexts, q: int) -> list[int]:
    """Decrypt a list of ciphertexts back into a list of bits."""
    return [decrypt_bit(secret_key, ct, q) for ct in ciphertexts]


def encrypt_message(public_key, data: bytes, q: int, rng: random.Random):
    """Encrypt a whole byte string, one bit at a time."""
    bits = bytes_to_bits(data)
    return encrypt_bits(public_key, bits, q, rng)


def decrypt_message(secret_key, ciphertexts, q: int) -> bytes:
    """Decrypt a whole byte string, one bit at a time."""
    bits = decrypt_bits(secret_key, ciphertexts, q)
    return bits_to_bytes(bits)
