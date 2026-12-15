"""Bits, bytes, compression, and byte encoding (FIPS 203, Section 2.3 / 4.2.1).

FIPS 203 convention (important): bits are little-endian inside each byte.
  - bit 0 of a byte is the least-significant bit (value 1)
  - bit 7 is the most-significant bit (value 128)

This is the opposite of the toy bytes_to_bits() we wrote for the LWE demo.
The toy one stays in textbook_lwe.py; ML-KEM code must use the functions here.

Terminology:
  - BitsToBytes / BytesToBits: pack/unpack bit arrays using the FIPS order.
  - ByteEncode_d / ByteDecode_d: serialize a 256-coefficient polynomial into
    32*d bytes (or deserialize back). Coefficients are reduced mod q on decode
    when d == 12; for d < 12 the values are in 0 .. 2^d-1.
  - Compress_d / Decompress_d: map Z_q <-> {0, ..., 2^d-1}. Compression is
    lossy (that's where the KEM's small decryption-failure probability comes
    from); decompression maps back into the middle of the interval.
"""

from src.math.mod import mod
from src.math.ntt import N, Q


def bits_to_bytes(bits: list[int]) -> bytes:
    """FIPS 203 Algorithm 3: BitsToBytes.

    Input: bit array of length 8*ell, bits[0] is the LSB of byte 0.
    """
    if len(bits) % 8 != 0:
        raise ValueError("bit array length must be a multiple of 8")
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        if bit not in (0, 1):
            raise ValueError("bits must be 0 or 1")
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def bytes_to_bits(data: bytes) -> list[int]:
    """FIPS 203 Algorithm 4: BytesToBits.

    Output: bit array, bits[0] is the LSB of data[0].
    """
    bits: list[int] = []
    for byte in data:
        for i in range(8):           # LSB first (FIPS 203)
            bits.append((byte >> i) & 1)
    return bits


# ---------------------------------------------------------------------------
# Compression / decompression  (FIPS 203, Section 4.2.1, eq. 4.5-4.8)
# ---------------------------------------------------------------------------

def compress(x: int, d: int) -> int:
    """Compress a coefficient in 0..q-1 to d bits (0..2^d-1).

    Compress_d(x) = round((2^d / q) * x) mod 2^d
    """
    if not 1 <= d < 12:
        # d == 12 is not a compression case in ML-KEM; d==0 is invalid.
        pass
    m = 1 << d
    # round((m/q) * x) = floor((m*x + q/2) / q)  (all integers)
    return ((m * mod(x, Q)) + Q // 2) // Q % m


def decompress(y: int, d: int) -> int:
    """Decompress a d-bit value back into 0..q-1.

    Decompress_d(y) = round((q / 2^d) * y)
    """
    m = 1 << d
    return (Q * y + (m // 2)) // m % Q


# ---------------------------------------------------------------------------
# ByteEncode / ByteDecode  (FIPS 203, Algorithms 5 and 6)
# ---------------------------------------------------------------------------

def byte_encode(poly: list[int], d: int) -> bytes:
    """FIPS 203 Algorithm 5: ByteEncode_d.

    Encodes N=256 integers (each in 0..2^d-1, or 0..q-1 for d==12) into 32*d bytes.
    """
    if len(poly) != N:
        raise ValueError(f"expected {N} coefficients")
    if d <= 0:
        raise ValueError("d must be positive")

    bits: list[int] = []
    m = Q if d == 12 else (1 << d)
    for coeff in poly:
        a = mod(int(coeff), m)
        for i in range(d):
            bits.append((a >> i) & 1)
    return bits_to_bytes(bits)


def byte_decode(data: bytes, d: int) -> list[int]:
    """FIPS 203 Algorithm 6: ByteDecode_d.

    Decodes 32*d bytes into N=256 integers.
    For d == 12, values are reduced mod q and the spec requires rejecting
    encodings that are not already in 0..q-1 (we enforce that).
    For d < 12, values are in 0..2^d-1.
    """
    expected = 32 * d
    if len(data) != expected:
        raise ValueError(f"expected {expected} bytes for d={d}, got {len(data)}")
    bits = bytes_to_bits(data)
    m = Q if d == 12 else (1 << d)
    out: list[int] = []
    for i in range(N):
        val = 0
        base = i * d
        for j in range(d):
            val += bits[base + j] << j
        if d == 12 and val >= Q:
            raise ValueError("ByteDecode_12: coefficient >= q is invalid")
        out.append(val % m)
    return out
