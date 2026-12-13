"""Vector and matrix operations modulo q.

LWE uses vectors and matrices of integers mod q. These helpers do
component-wise arithmetic with reduction mod q.
"""

from .mod import mod


def vec_add(a: list[int], b: list[int], q: int) -> list[int]:
    """Add two vectors component-wise, mod q.

    Example (q=17):
        [4, 15, 2] + [3, 5, 8] = [7, 20, 10] -> mod 17 -> [7, 3, 10]
    """
    if len(a) != len(b):
        raise ValueError("vectors must have the same length")
    return [mod(a[i] + b[i], q) for i in range(len(a))]


def scalar_mul(s: int, a: list[int], q: int) -> list[int]:
    """Multiply every element of vector a by scalar s, mod q.

    Example (q=17):
        2 * [4, 15, 2] = [8, 30, 4] -> mod 17 -> [8, 13, 4]
    """
    return [mod(s * x, q) for x in a]


def dot(a: list[int], b: list[int], q: int) -> int:
    """Dot product of two vectors, mod q.

    Dot product = multiply matching positions, then add them up.
    Example (q=17):
        [4,15,2] . [3,5,8] = (4*3) + (15*5) + (2*8)
                           = 12 + 75 + 16
                           = 103
        103 mod 17 = 1  (because 6*17 = 102, remainder 1)
    """
    if len(a) != len(b):
        raise ValueError("vectors must have the same length")
    total = 0
    for i in range(len(a)):
        total += a[i] * b[i]
    return mod(total, q)


def mat_vec_mul(A: list[list[int]], s: list[int], q: int) -> list[int]:
    """Multiply matrix A by vector s, mod q.

    A is a list of rows. Each row must have the same length as s.
    The result has one element per row:
        result[i] = dot(A_row_i, s) mod q

    Example (q=17):
        A = [[2, 5],
             [1, 3]]
        s = [4, 2]

        row 0: (2*4) + (5*2) = 8 + 10 = 18 mod 17 = 1
        row 1: (1*4) + (3*2) = 4 + 6  = 10 mod 17 = 10

        result = [1, 10]
    """
    if len(A) == 0:
        return []
    if any(len(row) != len(s) for row in A):
        raise ValueError("each matrix row must have the same length as the vector")
    return [dot(row, s, q) for row in A]
