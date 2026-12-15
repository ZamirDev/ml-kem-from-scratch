"""Tests for the educational LWE embedding lattice and LLL."""

from fractions import Fraction

import pytest

from src.attacks.lattice import (
    build_lwe_lattice,
    is_lll_reduced,
    lattice_combination,
    lattice_determinant,
    lll_reduce,
    lll_reduce_exact,
    squared_norm,
)


def test_lattice_shape_and_determinant():
    A = [[3, 5], [7, 11], [13, 17]]
    b = [19, 23, 29]
    basis = build_lwe_lattice(A, b, 97)
    assert len(basis) == 3 + 2 + 1
    assert all(len(row) == 6 for row in basis)
    assert basis[0][0] == 97      # q-block
    assert basis[3][0:3] == [3, 7, 13]  # column 0 of A
    assert basis[3][3] == 1     # secret-slot identity
    assert basis[-1][-1] == 1   # embedding slot
    assert lattice_determinant(3, 97) == 97 ** 3


def test_lll_finds_short_basis_in_2d():
    # Both rows are long but their difference is (0, 1).
    reduced = lll_reduce([[1, 99], [1, 100]])
    assert sorted(squared_norm(r) for r in reduced) == [1, 1]
    assert is_lll_reduced(reduced, Fraction(3, 4))


@pytest.mark.parametrize("basis", [
    [[105, 216], [601, 1152]],
    [[3, 5, 7], [1, 2, 3], [4, 1, 0]],
    [[1, 99], [1, 100]],
])
def test_float_lll_matches_exact_lll_on_small_bases(basis):
    fast = lll_reduce(basis)
    exact = lll_reduce_exact(basis, Fraction(3, 4))
    assert sorted(squared_norm(r) for r in fast) == sorted(
        squared_norm(r) for r in exact
    )


def test_lattice_combination_is_linear():
    basis = [[1, 0], [0, 1]]
    assert lattice_combination(basis, [3, -4]) == [3, -4]
