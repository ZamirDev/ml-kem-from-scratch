import random
import statistics

from src.mlkem.sampling import sample_cbd


def test_cbd_range_and_length():
    rng = random.Random(1)
    coeffs = sample_cbd(1000, eta=2, rng=rng)
    assert len(coeffs) == 1000
    assert min(coeffs) >= -2
    assert max(coeffs) <= 2


def test_cbd_is_centered():
    rng = random.Random(2)
    coeffs = sample_cbd(20000, eta=2, rng=rng)
    mean = statistics.fmean(coeffs)
    assert abs(mean) < 0.05


def test_cbd_deterministic_with_seed():
    a = sample_cbd(50, eta=3, rng=random.Random(99))
    b = sample_cbd(50, eta=3, rng=random.Random(99))
    assert a == b


def test_cbd_eta_1_is_balanced_values():
    rng = random.Random(3)
    coeffs = sample_cbd(500, eta=1, rng=rng)
    assert set(coeffs) <= {-1, 0, 1}


def test_cbd_matches_theory_eta2():
    # Exact CBD_2 probabilities: 1/16, 4/16, 6/16, 4/16, 1/16 for -2..2
    exact = {-2: 1 / 16, -1: 4 / 16, 0: 6 / 16, 1: 4 / 16, 2: 1 / 16}
    rng = random.Random(11)
    n = 20000
    coeffs = sample_cbd(n, eta=2, rng=rng)

    for value, prob in exact.items():
        empirical = coeffs.count(value) / n
        assert abs(empirical - prob) < 0.02, (value, empirical, prob)
