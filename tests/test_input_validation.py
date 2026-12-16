"""Negative/input-validation tests (FIPS 203 Section 7.2 / 7.3).

These tests prove the public API rejects malformed inputs with clear errors,
and that tampered ciphertext triggers implicit rejection (a key is returned,
no error) as required by FIPS 203.
"""

import pytest

from src.mlkem.kem import (
    ml_kem_decaps,
    ml_kem_decaps_internal,
    ml_kem_encaps,
    ml_kem_encaps_internal,
    ml_kem_keygen_internal,
)
from src.mlkem.hashfns import H
from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024

ALL = (ML_KEM_512, ML_KEM_768, ML_KEM_1024)
SEED_D = bytes(range(32))
SEED_Z = bytes(range(32, 64))
MSG = bytes(range(100, 132))


@pytest.fixture(params=ALL, ids=lambda p: p.name)
def keypair(request):
    p = request.param
    ek, dk = ml_kem_keygen_internal(p, SEED_D, SEED_Z)
    k, c = ml_kem_encaps_internal(p, ek, MSG)
    return p, ek, dk, k, c


def test_wrong_ek_length_rejected(keypair):
    p, ek, dk, k, c = keypair
    with pytest.raises(ValueError, match="encapsulation key must be"):
        ml_kem_encaps_internal(p, ek[:-1], MSG)
    with pytest.raises(ValueError, match="encapsulation key must be"):
        ml_kem_encaps_internal(p, ek + b"\x00", MSG)


def test_wrong_dk_length_rejected(keypair):
    p, ek, dk, k, c = keypair
    with pytest.raises(ValueError, match="decapsulation key must be"):
        ml_kem_decaps_internal(p, dk[:-1], c)
    with pytest.raises(ValueError, match="decapsulation key must be"):
        ml_kem_decaps_internal(p, dk + b"\x00", c)


def test_wrong_ciphertext_length_rejected(keypair):
    p, ek, dk, k, c = keypair
    with pytest.raises(ValueError, match="ciphertext must be"):
        ml_kem_decaps_internal(p, dk, c[:-1])
    with pytest.raises(ValueError, match="ciphertext must be"):
        ml_kem_decaps_internal(p, dk, b"")


def test_wrong_message_length_rejected(keypair):
    p, ek, dk, k, c = keypair
    with pytest.raises(ValueError, match="m must be 32 bytes"):
        ml_kem_encaps_internal(p, ek, MSG[:-1])


def test_noncanonical_ek_rejected_coeff_ge_q(keypair):
    # FIPS 203 modulus check: a 12-bit coefficient >= q (3329) is invalid.
    p, ek, dk, k, c = keypair
    bad = bytearray(ek)
    # Force the first 12-bit coefficient to 3330 (>= q=3329). The first two
    # bytes in FIPS little-endian bit packing hold coeff0 in their low 12 bits.
    # coeff0 = (byte0 | (byte1<<8)) & 0xfff. Set to 3330 = 0xD02.
    bad[0] = 0x02
    bad[1] = (bad[1] & 0xF0) | 0x0D
    with pytest.raises(ValueError, match="modulus check|non-canonical"):
        ml_kem_encaps_internal(p, bytes(bad), MSG)


def test_dk_hash_mismatch_rejected(keypair):
    # FIPS 203 Section 7.3 decapsulation-key hash check.
    p, ek, dk, k, c = keypair
    bad = bytearray(dk)
    h_off = 768 * p.k + 32
    bad[h_off] ^= 0x01  # corrupt embedded H(ek)
    with pytest.raises(ValueError, match="hash check"):
        ml_kem_decaps_internal(p, bytes(bad), c)


def test_dk_embedded_ek_tampered_but_hash_not_updated_rejected(keypair):
    # Tamper embedded ek but leave stored H(ek) unchanged -> hash check fails.
    p, ek, dk, k, c = keypair
    bad = bytearray(dk)
    ek_off = 384 * p.k
    bad[ek_off] ^= 0x01
    with pytest.raises(ValueError, match="hash check"):
        ml_kem_decaps_internal(p, bytes(bad), c)


def test_dk_with_wrong_hash_recomputed_is_rejected_as_malformed_key(keypair):
    # Even if someone recomputes H over a tampered embedded ek, the embedded ek
    # must itself pass the ek modulus check? Decaps only checks dk hash/length
    # per FIPS 203 7.3; it does not re-validate ek modulus. So this is a useful
    # negative case: wrong key material that passes the hash check is NOT
    # detected by input checks (honest limit) -- it will implicit-reject.
    p, ek, dk, k, c = keypair
    bad = bytearray(dk)
    ek_off = 384 * p.k
    bad[ek_off] ^= 0x01  # tamper embedded ek
    # recompute hash so hash check passes
    ek_pke = bytes(bad[ek_off:768 * p.k + 32])
    h_off = 768 * p.k + 32
    bad[h_off:h_off + 32] = H(ek_pke)
    # Should NOT raise (hash check passes); it should implicit-reject.
    k2 = ml_kem_decaps_internal(p, bytes(bad), c)
    assert isinstance(k2, bytes)
    assert len(k2) == 32
    assert k2 != k


def test_tampered_ciphertext_implicit_rejection_returns_key_not_error(keypair):
    # FIPS 203: decapsulation must not leak failure; it returns a pseudorandom
    # shared key (implicit rejection) instead of raising.
    p, ek, dk, k, c = keypair
    bad = bytearray(c)
    bad[0] ^= 0x01
    k2 = ml_kem_decaps_internal(p, dk, bytes(bad))
    assert isinstance(k2, bytes)
    assert len(k2) == 32
    assert k2 != k  # must not equal the real shared secret


def test_tampered_ciphertext_is_deterministic(keypair):
    p, ek, dk, k, c = keypair
    bad = bytes([c[0] ^ 0xFF]) + c[1:]
    a = ml_kem_decaps_internal(p, dk, bad)
    b = ml_kem_decaps_internal(p, dk, bad)
    assert a == b


def test_wrong_secret_key_decapsulates_to_implicit_reject_key(keypair):
    # A different valid keypair's dk (passes hash check) used on someone else's
    # ciphertext must not return the original shared secret.
    p, ek, dk, k, c = keypair
    other_d = bytes(reversed(SEED_D))
    other_z = bytes(reversed(SEED_Z))
    _, other_dk = ml_kem_keygen_internal(p, other_d, other_z)
    k2 = ml_kem_decaps_internal(p, other_dk, c)
    assert k2 != k
    assert len(k2) == 32


def test_wrong_type_rejected(keypair):
    p, ek, dk, k, c = keypair
    with pytest.raises(TypeError):
        ml_kem_encaps_internal(p, list(ek), MSG)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ml_kem_decaps_internal(p, list(dk), c)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ml_kem_decaps_internal(p, dk, list(c))  # type: ignore[arg-type]


def test_public_wrappers_reject_bad_inputs():
    ek, dk = ml_kem_keygen_internal(ML_KEM_1024, SEED_D, SEED_Z)
    with pytest.raises(ValueError):
        ml_kem_encaps(ML_KEM_1024, ek[:10])
    with pytest.raises(ValueError):
        ml_kem_decaps(ML_KEM_1024, dk, b"short")
