"""Small LLL and the LWE embedding lattice (educational).

This is a *study* implementation in pure Python, so it runs on Windows without
fpylll/WSL/Colab. It is meant for the small dimensions in the scaling
experiment, not for attacking real ML-KEM.

Two pieces:

1. ``build_lwe_lattice`` -- the Kannan-style embedding of an LWE instance
   ``b = A*s + e (mod q)``. The short vector is ``(e, +/-s, K)``.

2. ``lll_reduce`` -- the Lenstra-Lenstra-Lovasz basis reduction algorithm.
   The default uses float Gram-Schmidt (fast enough for our sweeps);
   ``lll_reduce_exact`` uses Fractions and is kept for small cross-checks.
"""

from __future__ import annotations

from fractions import Fraction
from math import isqrt


# ---------------------------------------------------------------------------
# The LWE embedding lattice
# ---------------------------------------------------------------------------

def build_lwe_lattice(
    A: list[list[int]], b: list[int], q: int, K: int = 1
) -> list[list[int]]:
    """Build the (m+n+1)-dimensional lattice embedding of an LWE instance.

    Rows (columns: m sample slots | n secret slots | 1 embedding slot):

        m rows  : q * e_i                       (reduce mod q freely)
        n rows  : column j of A, and 1 in slot m+j
        1 row   : b, and K in the final slot

    An integer combination with embedding coefficient t gives

        (q*z + t*b - A*s', s', t*K)

    For t = 1 and s' = s this is ``(e, s, K)`` (up to signs), which is short
    because e and s are small. That is the vector LLL should expose.

    Returns a list of basis rows (each a list of ints).
    """
    m = len(A)
    if m == 0:
        raise ValueError("need at least one LWE sample")
    n = len(A[0])
    if any(len(row) != n for row in A):
        raise ValueError("A must be rectangular")
    if len(b) != m:
        raise ValueError("b must have one entry per row of A")
    if q <= 1 or K <= 0:
        raise ValueError("q > 1 and K > 0 required")

    dim = m + n + 1
    basis: list[list[int]] = []

    # q*I_m block
    for i in range(m):
        row = [0] * dim
        row[i] = q
        basis.append(row)

    # A columns, with identity in the secret slots
    for j in range(n):
        row = [0] * dim
        for i in range(m):
            row[i] = A[i][j] % q
        row[m + j] = 1
        basis.append(row)

    # b row with embedding constant K
    row = [0] * dim
    for i in range(m):
        row[i] = b[i] % q
    row[m + n] = K
    basis.append(row)

    return basis


def lattice_combination(basis: list[list[int]], coeffs: list[int]) -> list[int]:
    """Return sum(coeffs[i] * basis[i]) as an integer vector."""
    if len(coeffs) != len(basis):
        raise ValueError("one coefficient per basis row required")
    width = len(basis[0])
    out = [0] * width
    for c, row in zip(coeffs, basis):
        if c:
            for k in range(width):
                out[k] += c * row[k]
    return out


def lattice_determinant(m: int, q: int, K: int = 1) -> int:
    """Determinant of the embedding lattice = q^m * K.

    The basis is block-triangular: the q-block contributes q^m, the secret
    identity block contributes 1, and the embedding slot contributes K.
    """
    return (q ** m) * K


# ---------------------------------------------------------------------------
# Exact Gram-Schmidt and LLL
# ---------------------------------------------------------------------------

def gram_schmidt(
    basis: list[list[int]],
) -> tuple[list[list[Fraction]], list[list[Fraction]], list[Fraction]]:
    """Exact Gram-Schmidt orthogonalisation.

    Returns ``(B_star, mu, norms)`` where ``B_star[i]`` is the orthogonalised
    vector, ``mu[i][j]`` is the projection coefficient of row i onto B_star[j],
    and ``norms[i] = ||B_star[i]||^2``. All values are exact Fractions.
    """
    dim = len(basis)
    width = len(basis[0]) if dim else 0
    b_star: list[list[Fraction]] = []
    mu = [[Fraction(0)] * dim for _ in range(dim)]
    norms = [Fraction(0)] * dim

    for i in range(dim):
        v = [Fraction(x) for x in basis[i]]
        for j in range(i):
            if norms[j] == 0:
                continue
            numerator = sum(
                Fraction(basis[i][k]) * b_star[j][k] for k in range(width)
            )
            mu[i][j] = numerator / norms[j]
            if mu[i][j]:
                v = [v[k] - mu[i][j] * b_star[j][k] for k in range(width)]
        b_star.append(v)
        norms[i] = sum(x * x for x in v)
    return b_star, mu, norms


def _nearest_int(fr: Fraction) -> int:
    """Nearest integer to a Fraction (ties round up), without float drift."""
    return (2 * fr.numerator + fr.denominator) // (2 * fr.denominator)


def lll_reduce_exact(
    basis: list[list[int]], delta: Fraction = Fraction(3, 4)
) -> list[list[int]]:
    """Exactly LLL-reduce an integer basis (slow; for small cross-checks).

    Uses exact rational Gram-Schmidt. Size-reduction steps subtract the nearest
    integer multiple of an earlier row; the Lovasz condition uses ``delta``.
    """
    B = [list(map(int, row)) for row in basis]
    dim = len(B)
    if dim <= 1:
        return B
    width = len(B[0])
    if any(len(row) != width for row in B):
        raise ValueError("basis rows must have equal length")
    if not (Fraction(1, 2) < delta < 1):
        raise ValueError("delta must satisfy 1/2 < delta < 1")

    k = 1
    while k < dim:
        _, mu, norms = gram_schmidt(B)

        # Size reduction: make |mu[k][j]| <= 1/2 for all j < k.
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                mult = _nearest_int(mu[k][j])
                if mult:
                    B[k] = [B[k][t] - mult * B[j][t] for t in range(width)]
                    _, mu, norms = gram_schmidt(B)

        # Lovasz condition: swap or advance.
        RHS = (delta - mu[k][k - 1] ** 2) * norms[k - 1]
        if norms[k] >= RHS:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            k = max(k - 1, 1)

    return B


def _gram_schmidt_float(basis: list[list[int]]) -> tuple[list[list[float]], list[list[float]], list[float]]:
    """Float Gram-Schmidt. Same math as ``gram_schmidt``, much cheaper."""
    dim = len(basis)
    width = len(basis[0]) if dim else 0
    b_star: list[list[float]] = []
    mu = [[0.0] * dim for _ in range(dim)]
    norms = [0.0] * dim
    for i in range(dim):
        v = [float(x) for x in basis[i]]
        for j in range(i):
            if norms[j] == 0.0:
                continue
            mij = sum(basis[i][k] * b_star[j][k] for k in range(width)) / norms[j]
            mu[i][j] = mij
            if mij:
                v = [v[k] - mij * b_star[j][k] for k in range(width)]
        b_star.append(v)
        norms[i] = sum(x * x for x in v)
    return b_star, mu, norms


def lll_reduce(basis: list[list[int]], delta: float = 0.75) -> list[list[int]]:
    """LLL-reduce an integer basis using incremental float updates (fast path).

    A full Gram-Schmidt is computed once. Afterwards only ``mu`` and the
    squared norms ``B[i] = ||b*_i||^2`` are maintained:

      * size reduction ``b_k -= q*b_j`` only changes the mu entries in row k;
      * swapping b_{k-1} and b_k updates two norms and the affected mu entries
        in closed form (Cohen's swap formulas).

    That avoids an O(dim^2) recomputation on every step, which matters for the
    dimension sweep in the Week 4 experiment. ``lll_reduce_exact`` is the
    slow-but-exact version used to cross-check small cases.
    """
    B = [list(map(int, row)) for row in basis]
    n = len(B)
    if n <= 1:
        return B
    width = len(B[0])
    if any(len(row) != width for row in B):
        raise ValueError("basis rows must have equal length")
    if not (0.5 < delta < 1.0):
        raise ValueError("delta must satisfy 0.5 < delta < 1")

    _, mu, Bn = _gram_schmidt_float(B)  # b* vectors themselves are not needed

    k = 1
    while k < n:
        # Full size reduction of row k against all earlier rows.
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                q = round(mu[k][j])
                if q:
                    B[k] = [B[k][t] - q * B[j][t] for t in range(width)]
                    for t in range(j):
                        mu[k][t] -= q * mu[j][t]
                    mu[k][j] -= q

        # Lovasz condition.
        if Bn[k] >= (delta - mu[k][k - 1] ** 2) * Bn[k - 1]:
            k += 1
            continue

        # Swap b_{k-1} and b_k, updating GS data in closed form.
        B[k - 1], B[k] = B[k], B[k - 1]
        old_mu = mu[k][k - 1]
        Bl, Bk = Bn[k - 1], Bn[k]
        new_Bl = Bk + old_mu * old_mu * Bl
        if new_Bl == 0.0:
            raise ValueError("degenerate Gram-Schmidt norm (rank-deficient basis)")
        Bn[k - 1] = new_Bl
        Bn[k] = Bl * Bk / new_Bl
        mu[k][k - 1] = old_mu * Bl / new_Bl

        for j in range(k - 1):
            mu[k - 1][j], mu[k][j] = mu[k][j], mu[k - 1][j]
        for i in range(k + 1, n):
            t = mu[i][k]
            mu[i][k] = mu[i][k - 1] - old_mu * t
            mu[i][k - 1] = (t * Bk + old_mu * mu[i][k - 1] * Bl) / new_Bl

        k = max(k - 1, 1)

    return B


def is_lll_reduced(
    basis: list[list[int]], delta: Fraction = Fraction(3, 4)
) -> bool:
    """Check the size and Lovasz conditions (used by tests)."""
    if len(basis) <= 1:
        return True
    _, mu, norms = gram_schmidt(basis)
    for i in range(len(basis)):
        for j in range(i):
            if abs(mu[i][j]) > Fraction(1, 2):
                return False
    for i in range(1, len(basis)):
        if norms[i] < (delta - mu[i][i - 1] ** 2) * norms[i - 1]:
            return False
    return True


def squared_norm(v: list[int] | list[Fraction]) -> int | Fraction:
    """Return the squared Euclidean norm of a vector (exact, no sqrt).

    Args:
        v: Integer or Fraction vector.

    Returns:
        Sum of squares of entries.
    """
    return sum(x * x for x in v)


def euclidean_norm_isqrt(v: list[int]) -> int:
    """floor(sqrt(sum of squares)) -- enough for reporting/ordering."""
    return isqrt(sum(x * x for x in v))
