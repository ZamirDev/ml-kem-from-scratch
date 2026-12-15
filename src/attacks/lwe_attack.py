"""Small LWE instances and the LLL-based recovery attack (educational).

The attack is deliberately simple: embed the LWE instance in the Kannan
lattice, run exact LLL, then look through the reduced basis for a short vector
whose last coordinate is a multiple of K. That vector encodes a candidate
secret, which is accepted only if it reproduces every LWE sample within the
known noise bound.

This is a *toy* attack for small n. It says nothing about the security of
ML-KEM-1024 beyond illustrating how attack cost grows with dimension/noise.
"""

from __future__ import annotations

import random

from src.attacks.lattice import (
    build_lwe_lattice,
    lattice_combination,
    lattice_determinant,
    lll_reduce,
    squared_norm,
)
from src.math.mod import centered, mod


# ---------------------------------------------------------------------------
# Instance generation (with a known secret, so success can be measured)
# ---------------------------------------------------------------------------

def generate_lwe_instance(
    n: int,
    m: int,
    q: int,
    noise_bound: int,
    seed: int,
    secret_bound: int = 1,
) -> tuple[list[list[int]], list[int], list[int], list[int]]:
    """Return (A, b, s, e) with b = A*s + e mod q.

    A is uniform mod q; s and e are small (centered) integers. ``seed`` makes
    every trial reproducible.
    """
    if n <= 0 or m <= 0 or q <= 1:
        raise ValueError("need n > 0, m > 0, q > 1")
    if noise_bound < 0 or secret_bound < 0:
        raise ValueError("bounds must be non-negative")

    rng = random.Random(seed)
    A = [[rng.randrange(q) for _ in range(n)] for _ in range(m)]
    s = [rng.randint(-secret_bound, secret_bound) for _ in range(n)]
    e = [rng.randint(-noise_bound, noise_bound) for _ in range(m)]
    b = [
        mod(sum(A[i][j] * s[j] for j in range(n)) + e[i], q)
        for i in range(m)
    ]
    return A, b, s, e


def max_residual(
    A: list[list[int]], b: list[int], s: list[int], q: int
) -> int:
    """Largest centered error |b_i - (A*s)_i| for a candidate secret."""
    errors = []
    for i in range(len(A)):
        residual = b[i] - sum(A[i][j] * s[j] for j in range(len(s)))
        errors.append(abs(centered(mod(residual, q), q)))
    return max(errors, default=0)


def verify_secret(
    A: list[list[int]], b: list[int], s: list[int], q: int, noise_bound: int
) -> bool:
    """A candidate secret is correct iff it explains all samples within bound."""
    if len(s) != len(A[0]):
        return False
    return max_residual(A, b, s, q) <= noise_bound


# ---------------------------------------------------------------------------
# Recovering a secret from a reduced basis
# ---------------------------------------------------------------------------

def target_lattice_vector(
    A: list[list[int]], b: list[int], s: list[int], e: list[int], q: int, K: int = 1
) -> list[int]:
    """The short vector (e, -s, K) written in lattice coordinates.

    Used by tests to prove the constructed lattice really contains the thing
    the attack is looking for.
    """
    m, n = len(A), len(A[0])
    basis = build_lwe_lattice(A, b, q, K)
    coeffs = [0] * (m + n + 1)
    for i in range(m):
        # b_i - (A*s)_i + q*k_i = e_i, so k_i fixes the q-row coefficient.
        diff = e[i] - (b[i] - sum(A[i][j] * s[j] for j in range(n)))
        if diff % q != 0:
            raise ValueError("inconsistent LWE instance")
        coeffs[i] = diff // q
    for j in range(n):
        coeffs[m + j] = -s[j]
    coeffs[-1] = 1
    return lattice_combination(basis, coeffs)


def candidate_from_row(
    row: list[int], m: int, n: int, q: int, K: int = 1
) -> list[int] | None:
    """Extract a candidate secret from one reduced basis row, if possible.

    A target row has the form ``t*(e, -s, K)``. We read t from the last slot
    and divide the secret slots by it (or simply flip signs when |t| = 1).
    """
    last = row[-1]
    if last == 0 or last % K != 0:
        return None
    t = last // K
    at = abs(t)
    values = []
    for j in range(n):
        val = row[m + j]
        if val % at != 0:  # use abs: Python's % follows the divisor's sign
            return None
        values.append(centered(-(val // t), q))
    return values


def attack_lwe(
    A: list[list[int]],
    b: list[int],
    q: int,
    noise_bound: int,
    K: int = 1,
    delta: float = 0.75,
    true_secret: list[int] | None = None,
    return_basis: bool = False,
) -> dict:
    """Run the LLL attack and report whether the secret was recovered.

    ``true_secret`` is optional but strongly recommended: "explains the
    samples within the noise bound" is a *weak* test when the bound is large
    (many wrong secrets also explain them). With the planted secret supplied,
    ``success`` means exact recovery of the actual secret.

    Returns a dict with at least: recovered_secret, success (exact when the
    planted secret is known, otherwise consistency), consistent, shortest_norm2,
    hermite (||v1|| / det^(1/dim)), and candidates_tried.
    """
    m, n = len(A), len(A[0])
    basis = build_lwe_lattice(A, b, q, K)
    reduced = lll_reduce(basis, delta)

    # Shortest vector in the reduced basis (by squared norm).
    best_row = min(reduced, key=squared_norm)
    best_n2 = squared_norm(best_row)
    dim = m + n + 1
    det = lattice_determinant(m, q, K)
    # A float is fine here: this is only a reported quality metric.
    hermite = (best_n2 ** 0.5) / (det ** (1.0 / dim))

    recovered = None
    consistent = None
    checked = 0
    for row in reduced:
        cand = candidate_from_row(row, m, n, q, K)
        if cand is None:
            continue
        checked += 1
        if verify_secret(A, b, cand, q, noise_bound):
            consistent = cand
            # Keep looking if we know the truth: the first row that merely
            # fits the samples may be a different (wrong) secret.
            if true_secret is None or cand == true_secret:
                recovered = cand
                break

    if true_secret is not None:
        success = recovered == true_secret
    else:
        success = recovered is not None

    result = {
        "recovered_secret": recovered,
        "consistent_secret": consistent,
        "success": success,
        "shortest_norm2": best_n2,
        "shortest_vector": best_row,
        "hermite": hermite,
        "candidates_tried": checked,
        "lattice_dim": dim,
    }
    if return_basis:
        result["reduced_basis"] = reduced
    return result
