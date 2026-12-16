"""Cross-check ML-KEM-768 against pyca/cryptography (independent implementation).

Scope / limits (honest):
- cryptography 50.x exposes ML-KEM-768 only (no 512/1024 classes), so this
  cross-check covers ML-KEM-768 only.
- cryptography accepts the 64-byte seed (d||z) and exposes raw public-key bytes
  and encaps/decaps; it does NOT expose expanded private-key bytes, so we cannot
  compare dk byte-for-byte here (dk is covered by ACVP/keygen tests instead).
- This is an interoperability sanity check, not a proof of correctness.

Library: pyca/cryptography (https://cryptography.io/), version recorded at test
runtime. liboqs-python was not installed in this environment.
"""

import pytest

from src.mlkem.kem import (
    ml_kem_decaps_internal,
    ml_kem_encaps_internal,
    ml_kem_keygen_internal,
)
from src.mlkem.params import ML_KEM_768


def _crypto_mlkem768():
    mlkem = pytest.importorskip(
        "cryptography.hazmat.primitives.asymmetric.mlkem",
        reason="pyca/cryptography ML-KEM module not installed",
    )
    if not hasattr(mlkem, "MLKEM768PrivateKey"):
        pytest.skip("cryptography build does not expose MLKEM768PrivateKey")
    return mlkem


# Deterministic seeds (d, z) from the official NIST ACVP keyGen prompt
# (ML-KEM-768, tcId 26 and 27) -- independently sourced, real vectors.
_ACVP_768_SEEDS = [
    (
        bytes.fromhex("662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB"),
        bytes.fromhex("C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05"),
    ),
    (
        bytes.fromhex("114F6E375C8201CC037E3CE2D216CF42F6A7735C4658375FE5AC3C697D487073"),
        bytes.fromhex("2C8BF6441A8488118B48FE0C8EC4BD4CD0D10F69642D41089488BBE5948D1402"),
    ),
]


def test_keygen_public_key_matches_cryptography_for_acvp_seeds():
    mlkem = _crypto_mlkem768()
    for d, z in _ACVP_768_SEEDS:
        ek, dk = ml_kem_keygen_internal(ML_KEM_768, d, z)
        their_priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(d + z)
        their_ek = their_priv.public_key().public_bytes_raw()
        assert ek == their_ek


def test_our_ek_can_be_encapsulated_by_cryptography_and_decapped_by_us():
    mlkem = _crypto_mlkem768()
    d, z = _ACVP_768_SEEDS[0]
    ek, dk = ml_kem_keygen_internal(ML_KEM_768, d, z)
    their_pub = mlkem.MLKEM768PublicKey.from_public_bytes(ek)
    shared, ciphertext = their_pub.encapsulate()
    recovered = ml_kem_decaps_internal(ML_KEM_768, dk, ciphertext)
    assert recovered == shared
    assert len(ciphertext) == ML_KEM_768.ciphertext_bytes
    assert len(shared) == 32


def test_their_ek_can_be_encapsulated_by_us_and_decapped_by_them():
    mlkem = _crypto_mlkem768()
    d, z = _ACVP_768_SEEDS[0]
    their_priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(d + z)
    their_ek = their_priv.public_key().public_bytes_raw()
    m = bytes(range(32))  # deterministic message
    k, c = ml_kem_encaps_internal(ML_KEM_768, their_ek, m)
    recovered = their_priv.decapsulate(c)
    assert recovered == k
