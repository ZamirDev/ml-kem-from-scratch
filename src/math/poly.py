"""Polynomials in the ring Z_q[x] / (x^256 + 1).

This is the object ML-KEM actually computes with. Instead of a vector of
numbers, each "element" is a polynomial with 256 coefficients:

    f(x) = f0 + f1*x + f2*x^2 + ... + f255*x^255

and the rule x^256 = -1 makes the ring finite ("negacyclic").

Representation: a polynomial is just a Python list of 256 ints, lowest
degree first:
    f = [f0, f1, ..., f255]

All arithmetic is mod q = 3329.

NOTE: q and n here are ML-KEM's values (verified against FIPS 203 in the
parameters step). Nothing here is speculative.
"""

from src.math.mod import mod

Q = 3329   # ML-KEM modulus
N = 256    # polynomial degree; ring is Z_q[x]/(x^N + 1)


def poly_zero() -> list[int]:
    """The zero polynomial."""
    return [0] * N


def poly_one() -> list[int]:
    """The constant polynomial 1."""
    p = [0] * N
    p[0] = 1
    return p


def poly_from_coeffs(coeffs: list[int]) -> list[int]:
    """Build a length-N polynomial from a short list, padding with zeros."""
    if len(coeffs) > N:
        raise ValueError(f"at most {N} coefficients allowed")
    return [mod(c, Q) for c in coeffs] + [0] * (N - len(coeffs))


def poly_add(a: list[int], b: list[int]) -> list[int]:
    """Coefficient-wise addition mod q."""
    return [mod(x + y, Q) for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int]) -> list[int]:
    """Coefficient-wise subtraction mod q."""
    return [mod(x - y, Q) for x, y in zip(a, b)]


def poly_neg(a: list[int]) -> list[int]:
    """Negate every coefficient mod q."""
    return [mod(-x, Q) for x in a]


def poly_schoolbook_mul(a: list[int], b: list[int]) -> list[int]:
    """Multiply two polynomials in Z_q[x]/(x^256+1), the slow obvious way.

    Schoolbook convolution, but with the negacyclic twist:
      - term x^i * x^j normally lands at degree i+j
      - if i+j >= 256, then x^(i+j) = x^(i+j-256) * x^256 = -x^(i+j-256)
        so the coefficient is SUBTRACTED instead of added

    This is our reference implementation. The NTT version must agree with it.
    """
    out = [0] * N
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if bj == 0:
                continue
            k = i + j
            prod = ai * bj
            if k < N:
                out[k] += prod
            else:
                out[k - N] -= prod
    return [mod(x, Q) for x in out]


def poly_centered(a: list[int]) -> list[int]:
    """Map coefficients to their centered representatives (for display)."""
    from src.math.mod import centered
    return [centered(x, Q) for x in a]
