"""The Number Theoretic Transform for Z_q[x] / (x^256 + 1), q = 3329.

WHY THIS FILE EXISTS
--------------------
Schoolbook polynomial multiplication costs 256 * 256 = 65536 coefficient
multiplications. In ML-KEM that runs on every encryption and decryption, so it
has to be replaced with something near-linear.

The NTT is the polynomial version of "turn multiplication into pointwise work".
If you could evaluate a polynomial f at 256 known points, multiply the 256
values of f and g pointwise, then interpolate back, you would get f*g. That is
the whole idea.

THE CATCH (and what makes ML-KEM's NTT special)
-----------------------------------------------
In Z_q[x]/(x^256 + 1) there is no set of 256 distinct points inside the base
field mod q. What we do have is a primitive 256th root of unity zeta = 17,
because q = 3329 satisfies q = 1 (mod 256). Using zeta we can split the ring
into 128 *pairs* (degree-1 factors) instead of 256 linear factors. That is why
FIPS 203's NTT output is 128 blocks of 2 coefficients, and why multiplication
in NTT space uses a small "BaseCaseMultiply" on each pair.

CONVENTIONS (FIPS 203)
----------------------
  * zetas[i] = 17 ^ BitRev7(i) mod 3329      for i = 0..127
  * "BitRev7" reverses the 7 bits of i (0..127).
  * The NTT is not normalised. The inverse NTT multiplies by 128^-1 = 3303.

Everything below is written to be readable first, fast second. Do not use this
for real cryptography; it is a study implementation with no side-channel
hardening at all.
"""

from src.math.mod import mod

Q = 3329          # ML-KEM modulus
N = 256           # ring degree
ZETA = 17         # primitive 256th root of unity mod Q  (ZETA^128 = -1)
N_INV = 3303      # 128^-1 mod 3329, used to normalise the inverse NTT


# ---------------------------------------------------------------------------
# The zeta table
# ---------------------------------------------------------------------------

def bitrev7(i: int) -> int:
    """Reverse the low 7 bits of i. Example: bitrev7(1) = 64."""
    if not 0 <= i < 128:
        raise ValueError("bitrev7 expects 0 <= i < 128")
    return int(format(i, "07b")[::-1], 2)


def compute_zetas() -> list[int]:
    """The 128 powers of zeta used by the NTT, in bit-reversed order."""
    return [pow(ZETA, bitrev7(i), Q) for i in range(128)]


ZETAS = compute_zetas()


def gamma_for_block(block: int) -> int:
    """The constant gamma of the degree-2 block at index `block` (0..127).

    The ring splits as a product of 128 rings Z_q[x]/(x^2 - gamma). The
    exponents of gamma run over the odd powers of zeta, visited in
    bit-reversed order:  gamma = zeta ^ (2 * BitRev7(block) + 1).

    For block 0 this gives gamma = zeta = 17.
    """
    return pow(ZETA, 2 * bitrev7(block) + 1, Q)


# ---------------------------------------------------------------------------
# Forward NTT
# ---------------------------------------------------------------------------

def ntt(f: list[int]) -> list[int]:
    """Forward NTT. Input and output are length-256 coefficient lists.

    This is the Cooley-Tukey butterfly repeated for lengths 128, 64, ..., 2.
    At each stage coefficients that are `length` apart are combined with one
    zeta, and the other half is left for a later stage. That is what produces
    the bit-reversed output order.
    """
    if len(f) != N:
        raise ValueError(f"polynomial must have {N} coefficients")

    f = [mod(x, Q) for x in f]
    zeta_index = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[zeta_index]
            zeta_index += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


# ---------------------------------------------------------------------------
# Multiplication in NTT space
# ---------------------------------------------------------------------------

def base_case_multiply(a0: int, a1: int, b0: int, b1: int, gamma: int) -> tuple[int, int]:
    """Multiply two degree-1 polynomials mod (x^2 - gamma).

    (a0 + a1 x)(b0 + b1 x)
        = a0 b0 + (a0 b1 + a1 b0) x + a1 b1 x^2
        = (a0 b0 + a1 b1 gamma) + (a0 b1 + a1 b0) x     because x^2 = gamma
    """
    c0 = (a0 * b0 + a1 * b1 * gamma) % Q
    c1 = (a0 * b1 + a1 * b0) % Q
    return c0, c1


def multiply_ntts(f_hat: list[int], g_hat: list[int]) -> list[int]:
    """Pointwise multiply two NTT representations.

    128 independent degree-2 blocks, each multiplied with its own gamma.
    """
    h_hat = [0] * N
    for block in range(128):
        i = 2 * block
        h_hat[i], h_hat[i + 1] = base_case_multiply(
            f_hat[i], f_hat[i + 1],
            g_hat[i], g_hat[i + 1],
            gamma_for_block(block),
        )
    return h_hat


# ---------------------------------------------------------------------------
# Inverse NTT
# ---------------------------------------------------------------------------

def intt(f_hat: list[int]) -> list[int]:
    """Inverse NTT: undo `ntt` and divide by 128.

    Same butterflies in reverse order, using the zetas in reverse order, then
    multiply every coefficient by N_INV = 128^-1 mod q.
    """
    if len(f_hat) != N:
        raise ValueError(f"NTT input must have {N} coefficients")

    f = [mod(x, Q) for x in f_hat]
    zeta_index = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[zeta_index]
            zeta_index -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * N_INV % Q for x in f]


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def poly_mul_ntt(a: list[int], b: list[int]) -> list[int]:
    """Multiply in the ring using the NTT (the fast path)."""
    return intt(multiply_ntts(ntt(a), ntt(b)))
