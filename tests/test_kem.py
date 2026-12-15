"""Tests for ML-KEM (FIPS 203 Algorithms 16-18, the FO transform).

Covers:
  - sizes for all parameter sets
  - deterministic internal functions match an independent formula-level reference
  - round-trip (encaps -> decaps -> same shared key)
  - implicit rejection (tampered ciphertext -> pseudorandom key, not the real one,
    and not an error)
  - basic input validation
"""

import hashlib
import sys
from pathlib import Path

import pytest

from src.mlkem.kem import (
    ml_kem_decaps_internal,
    ml_kem_encaps_internal,
    ml_kem_keygen_internal,
)
from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024


# ---------------------------------------------------------------------------
# Independent reference (same FIPS formulas, separate composition)
# ---------------------------------------------------------------------------

def _ref_keygen(params, d, z):
    from src.mlkem.kpke import kpke_keygen
    from src.mlkem.hashfns import H
    ek, dk_pke = kpke_keygen(params, d)
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


def _ref_encaps(params, ek, m):
    from src.mlkem.kpke import kpke_encrypt
    from src.mlkem.hashfns import G, H
    k, r = G(m + H(ek))
    c = kpke_encrypt(params, ek, m, r)
    return k, c


def _ref_decaps(params, dk, c):
    from src.mlkem.kpke import kpke_decrypt, kpke_encrypt
    from src.mlkem.hashfns import G, J
    k = params.k
    dk_pke = dk[0:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    m_prime = kpke_decrypt(params, dk_pke, c)
    k_prime, r_prime = G(m_prime + h)
    k_bar = J(z + c)
    c_prime = kpke_encrypt(params, ek_pke, m_prime, r_prime)
    return k_bar if c_prime != c else k_prime


ALL = (ML_KEM_512, ML_KEM_768, ML_KEM_1024)


def test_keygen_sizes_all_params():
    for p in ALL:
        d = bytes(range(32))
        z = bytes(range(32, 64))
        ek, dk = ml_kem_keygen_internal(p, d, z)
        assert len(ek) == p.public_key_bytes
        assert len(dk) == p.secret_key_bytes


def test_keygen_encaps_decaps_roundtrip():
    for p in ALL:
        d = bytes(range(32))
        z = bytes(range(100, 132))
        m = bytes((i * 3) % 256 for i in range(32))
        ek, dk = ml_kem_keygen_internal(p, d, z)
        k, c = ml_kem_encaps_internal(p, ek, m)
        assert len(k) == 32
        assert len(c) == p.ciphertext_bytes
        k2 = ml_kem_decaps_internal(p, dk, c)
        assert k2 == k


def test_deterministic():
    p = ML_KEM_1024
    d, z, m = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
    ek1, dk1 = ml_kem_keygen_internal(p, d, z)
    ek2, dk2 = ml_kem_keygen_internal(p, d, z)
    assert (ek1, dk1) == (ek2, dk2)
    k1, c1 = ml_kem_encaps_internal(p, ek1, m)
    k2, c2 = ml_kem_encaps_internal(p, ek2, m)
    assert (k1, c1) == (k2, c2)


def test_matches_independent_reference():
    for p in ALL:
        d = bytes(range(32))
        z = bytes(range(200, 232))
        m = bytes((i * 9 + 7) % 256 for i in range(32))

        ek, dk = ml_kem_keygen_internal(p, d, z)
        ek_r, dk_r = _ref_keygen(p, d, z)
        assert ek == ek_r
        assert dk == dk_r

        k_enc, c = ml_kem_encaps_internal(p, ek, m)
        k_r, c_r = _ref_encaps(p, ek, m)
        assert k_enc == k_r
        assert c == c_r

        k_dec = ml_kem_decaps_internal(p, dk, c)
        assert k_dec == k_r
        assert _ref_decaps(p, dk, c) == k_r


def test_implicit_rejection_on_tampered_ciphertext():
    # FIPS 203: decaps must NOT error on a bad ciphertext. It must return a
    # pseudorandom key derived from z and c (implicit rejection).
    p = ML_KEM_768
    d = bytes(range(32))
    z = bytes(range(50, 82))
    m = b"\x42" * 32
    ek, dk = ml_kem_keygen_internal(p, d, z)
    k_good, c = ml_kem_encaps_internal(p, ek, m)

    bad = bytearray(c)
    bad[0] ^= 0x01
    bad = bytes(bad)

    k_bad = ml_kem_decaps_internal(p, dk, bad)
    assert isinstance(k_bad, (bytes, bytearray))
    assert len(k_bad) == 32
    assert k_bad != k_good                  # not the real shared secret
    assert k_bad == _ref_decaps(p, dk, bad)  # but deterministic / spec-correct

    # different tamper -> different rejection key (bound to c)
    bad2 = bytearray(c)
    bad2[-1] ^= 0x80
    k_bad2 = ml_kem_decaps_internal(p, dk, bytes(bad2))
    assert k_bad2 != k_bad


def test_shared_key_depends_on_message_randomness():
    p = ML_KEM_512
    d, z = b"\xaa" * 32, b"\xbb" * 32
    ek, _dk = ml_kem_keygen_internal(p, d, z)
    k1, c1 = ml_kem_encaps_internal(p, ek, b"\x01" * 32)
    k2, c2 = ml_kem_encaps_internal(p, ek, b"\x02" * 32)
    assert k1 != k2
    assert c1 != c2


def test_rejects_wrong_sizes():
    p = ML_KEM_1024
    d, z, m = b"\x00" * 32, b"\x00" * 32, b"\x00" * 32
    ek, dk = ml_kem_keygen_internal(p, d, z)
    k, c = ml_kem_encaps_internal(p, ek, m)

    with pytest.raises(ValueError):
        ml_kem_keygen_internal(p, b"\x00" * 31, z)
    with pytest.raises(ValueError):
        ml_kem_encaps_internal(p, ek[:-1], m)
    with pytest.raises(ValueError):
        ml_kem_encaps_internal(p, ek, m[:-1])
    with pytest.raises(ValueError):
        ml_kem_decaps_internal(p, dk[:-1], c)
    with pytest.raises(ValueError):
        ml_kem_decaps_internal(p, dk, c[:-1])


def test_ek_modulus_check_rejects_noncanonical():
    # A coefficient >= q in the encoded t_hat is invalid per FIPS 203 input check.
    p = ML_KEM_512
    d, z = bytes(range(32)), bytes(range(32, 64))
    ek, _dk = ml_kem_keygen_internal(p, d, z)
    bad = bytearray(ek)
    # Force the first 12-bit coefficient to q (3329) -- over the modulus.
    # 12 bits LSB-first: value 3329 = 0b1101_0000_0001 -> bits 0,8,10,11 set
    # Clear first 12 bits then set q.
    # Easier: reconstruct the first encoded poly with an invalid coeff.
    from src.mlkem.encoding import byte_encode, bytes_to_bits, bits_to_bytes
    from src.math.ntt import Q, N
    poly = [Q] + [0] * (N - 1)  # invalid first coeff
    # Manually pack (bypass our encoder's mod reduction) to create a non-canonical ek
    bits = []
    for coeff in poly:
        for i in range(12):
            bits.append((coeff >> i) & 1)
    bad[0:384] = bits_to_bytes(bits)
    with pytest.raises(ValueError):
        ml_kem_encaps_internal(p, bytes(bad), b"\x00" * 32)
