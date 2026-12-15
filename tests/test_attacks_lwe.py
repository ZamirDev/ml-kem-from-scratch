"""Tests for the toy LWE instance generator and LLL attack."""

import pytest

from src.attacks.lwe_attack import (
    attack_lwe,
    candidate_from_row,
    generate_lwe_instance,
    max_residual,
    target_lattice_vector,
    verify_secret,
)
from src.attacks.lattice import lattice_combination


def test_generated_instance_respects_noise_bound():
    A, b, s, e = generate_lwe_instance(6, 12, 97, 3, seed=42)
    assert len(A) == 12 and all(len(row) == 6 for row in A)
    assert len(b) == 12 and len(s) == 6 and len(e) == 12
    assert max_residual(A, b, s, 97) <= 3
    assert verify_secret(A, b, s, 97, 3)


def test_target_vector_lies_in_lattice():
    A, b, s, e = generate_lwe_instance(4, 8, 97, 2, seed=9)
    v = target_lattice_vector(A, b, s, e, 97)
    m, n = len(A), len(s)
    assert v[m:] == [-x for x in s] + [1]
    assert max(abs(x) for x in v[:m]) <= 2


def test_attack_recovers_tiny_secret():
    A, b, s, _ = generate_lwe_instance(4, 8, 97, 1, seed=7)
    result = attack_lwe(A, b, 97, 1, true_secret=s)
    assert result["success"]
    assert result["recovered_secret"] == s


def test_attack_is_defeated_by_large_noise():
    # Same dimension where noise=2 works easily; noise=64 hides the secret.
    A, b, s, _ = generate_lwe_instance(12, 14, 257, 64, seed=204)
    result = attack_lwe(A, b, 257, 64, true_secret=s)
    assert not result["success"]


def test_fitting_samples_is_not_the_same_as_recovering_secret():
    # A wrong secret can still satisfy every sample when the noise bound is
    # large. This is why the experiment scores exact recovery.
    A, b, s, _ = generate_lwe_instance(12, 14, 257, 24, seed=200)
    result = attack_lwe(A, b, 257, 24, true_secret=s)
    assert result["consistent_secret"] is not None
    assert not result["success"]


def test_candidate_from_row_rejects_rows_without_embedding():
    assert candidate_from_row([1, 2, 3, 0], 2, 1, 97) is None
    # last slot 2 => t=2; secret slot 2/2=1 => centered(-1, 97) = -1.
    assert candidate_from_row([1, 2, 2, 2], 2, 1, 97) == [-1]


@pytest.mark.parametrize("n,m,q,noise,seed", [
    (3, 6, 97, 1, 1),
    (5, 10, 257, 2, 2),
    (8, 16, 257, 2, 3),
])
def test_attack_recovers_across_seeds(n, m, q, noise, seed):
    A, b, s, _ = generate_lwe_instance(n, m, q, noise, seed=seed)
    assert attack_lwe(A, b, q, noise, true_secret=s)["success"]
