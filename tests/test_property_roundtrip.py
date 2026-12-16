"""Randomized round-trip / property tests for ML-KEM (FIPS 203).

These complement the deterministic ACVP/KAT vectors: they exercise many
random (seeded) keys/messages across all parameter sets.

Hypothesis was not installed in this environment, so this uses seeded stdlib
randomness (deterministic, reproducible) as allowed by the task plan.
"""

import random

import pytest

from src.mlkem.kem import (
    ml_kem_decaps_internal,
    ml_kem_encaps_internal,
    ml_kem_keygen_internal,
)
from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024

ALL = (ML_KEM_512, ML_KEM_768, ML_KEM_1024)
CASES_PER_SET = 10  # keep runtime reasonable for pure-Python implementation


def _randbytes(rng: random.Random, n: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


@pytest.mark.parametrize("params", ALL, ids=lambda p: p.name)
def test_randomized_round_trip(params):
    rng = random.Random(f"roundtrip-{params.name}")
    for _ in range(CASES_PER_SET):
        d = _randbytes(rng, 32)
        z = _randbytes(rng, 32)
        m = _randbytes(rng, 32)
        ek, dk = ml_kem_keygen_internal(params, d, z)
        k, c = ml_kem_encaps_internal(params, ek, m)
        k2 = ml_kem_decaps_internal(params, dk, c)
        assert k2 == k
        assert len(k) == 32
        assert len(c) == params.ciphertext_bytes
        assert len(ek) == params.public_key_bytes
        assert len(dk) == params.secret_key_bytes


@pytest.mark.parametrize("params", ALL, ids=lambda p: p.name)
def test_randomized_tampered_ciphertext_implicit_rejects(params):
    rng = random.Random(f"tamper-{params.name}")
    for _ in range(CASES_PER_SET):
        d = _randbytes(rng, 32)
        z = _randbytes(rng, 32)
        m = _randbytes(rng, 32)
        ek, dk = ml_kem_keygen_internal(params, d, z)
        k, c = ml_kem_encaps_internal(params, ek, m)
        # flip one random byte/bit
        bad = bytearray(c)
        idx = rng.randrange(len(bad))
        bit = 1 << rng.randrange(8)
        bad[idx] ^= bit
        k_bad = ml_kem_decaps_internal(params, dk, bytes(bad))
        assert k_bad != k
        assert len(k_bad) == 32


@pytest.mark.parametrize("params", ALL, ids=lambda p: p.name)
def test_randomized_wrong_key_implicit_rejects(params):
    rng = random.Random(f"wrongkey-{params.name}")
    for _ in range(CASES_PER_SET):
        d1 = _randbytes(rng, 32)
        z1 = _randbytes(rng, 32)
        d2 = _randbytes(rng, 32)
        z2 = _randbytes(rng, 32)
        m = _randbytes(rng, 32)
        ek, dk = ml_kem_keygen_internal(params, d1, z1)
        _, dk2 = ml_kem_keygen_internal(params, d2, z2)
        k, c = ml_kem_encaps_internal(params, ek, m)
        k_wrong = ml_kem_decaps_internal(params, dk2, c)
        assert k_wrong != k
        assert len(k_wrong) == 32


@pytest.mark.parametrize("params", ALL, ids=lambda p: p.name)
def test_shared_secret_nondeterminism_across_random_messages(params):
    # Same keypair, different messages -> different ciphertexts/shared secrets
    # with overwhelming probability (property/sanity).
    rng = random.Random(f"nondet-{params.name}")
    d = _randbytes(rng, 32)
    z = _randbytes(rng, 32)
    ek, dk = ml_kem_keygen_internal(params, d, z)
    seen_k = set()
    seen_c = set()
    for _ in range(CASES_PER_SET):
        m = _randbytes(rng, 32)
        k, c = ml_kem_encaps_internal(params, ek, m)
        seen_k.add(k)
        seen_c.add(c)
        assert ml_kem_decaps_internal(params, dk, c) == k
    # collisions would be astronomically unlikely; this catches gross bugs.
    assert len(seen_k) == CASES_PER_SET
    assert len(seen_c) == CASES_PER_SET
