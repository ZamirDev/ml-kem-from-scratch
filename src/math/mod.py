"""Modular arithmetic helpers.

ML-KEM does all coefficient arithmetic modulo a fixed integer q.
For ML-KEM, q = 3329 (we will verify this from FIPS 203 when we get there).
"""


def mod(x: int, q: int) -> int:
    """Return x reduced modulo q in the usual range 0 <= r < q.

    Examples (q=17):
        mod(20, 17) == 3
        mod(-5, 17) == 12
    """
    if q <= 0:
        raise ValueError("q must be positive")
    return x % q


def centered(x: int, q: int) -> int:
    """Return the centered representation of x modulo q.

    "Centered" means we pick the value closest to 0 that is equivalent to x mod q.
    For q=17, the usual range is 0..16 and the centered range is -8..8.

    Rule:
        r = x mod q            (usual remainder, 0 <= r < q)
        if r is more than q//2, subtract q so it becomes negative (closer to 0)

    Examples (q=17):
        centered(3, 17)  == 3
        centered(14, 17) == -3   (because 14 > 8, so 14 - 17 = -3)
        centered(16, 17) == -1
    """
    r = mod(x, q)
    half = q // 2
    if r > half:
        return r - q
    return r
