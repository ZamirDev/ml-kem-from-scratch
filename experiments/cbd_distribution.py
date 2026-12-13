"""Experiment: does my CBD sampler actually produce the CBD distribution?

Theory (eta=2): each coefficient = sum(2 bits) - sum(2 bits),
so values -2..2 with probabilities 1/16, 4/16, 6/16, 4/16, 1/16.

This script samples many coefficients and compares empirical frequencies
with those exact values. If the sampler is wrong, the numbers will not match.

Run from the repo root:
    python experiments/cbd_distribution.py
"""

import csv
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.mlkem.sampling import sample_cbd  # noqa: E402

SAMPLES = 20000
SEED = 2026


def exact_cbd_probabilities(eta: int) -> dict[int, float]:
    """Exact CBD_eta probabilities, computed by counting bit patterns.

    For each value v in -eta..eta we count the number of (a, b) pairs of
    eta-bit strings with popcount(a) - popcount(b) == v, then divide by 2^(2*eta).
    """
    from math import comb

    total = 4 ** eta  # number of (a, b) bit-pairs = 2^eta * 2^eta
    probs: dict[int, float] = {}
    for v in range(-eta, eta + 1):
        count = 0
        for a in range(eta + 1):
            b = a - v
            if 0 <= b <= eta:
                # ways to pick a ones out of eta bits, times ways for b
                count += comb(eta, a) * comb(eta, b)
        probs[v] = count / total
    return probs


def main() -> None:
    rng = random.Random(SEED)
    eta = 2

    coeffs = sample_cbd(SAMPLES, eta=eta, rng=rng)
    values = list(range(-eta, eta + 1))

    empirical = {v: coeffs.count(v) / SAMPLES for v in values}
    theory = exact_cbd_probabilities(eta)

    print(f"CBD_{eta} over {SAMPLES} samples\n")
    print(f"{'value':>6} {'empirical':>10} {'theory':>10} {'diff':>8}")
    for v in values:
        print(f"{v:>6} {empirical[v]:>9.4f} {theory[v]:>10.4f} {empirical[v] - theory[v]:>+8.4f}")

    max_diff = max(abs(empirical[v] - theory[v]) for v in values)
    print(f"\nmax |empirical - theory| = {max_diff:.4f}")
    print("sampler looks correct" if max_diff < 0.02 else "MISMATCH - sampler is wrong")

    results_dir = ROOT / "experiments" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    csv_path = results_dir / f"cbd_distribution_eta{eta}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=["eta", "value", "empirical", "theory", "samples"]
        )
        writer.writeheader()
        for v in values:
            writer.writerow({
                "eta": eta, "value": v, "empirical": empirical[v],
                "theory": theory[v], "samples": SAMPLES,
            })
    print(f"wrote {csv_path}")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipping plot")
        return

    fig_dir = ROOT / "reports" / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    width = 0.35
    xs = list(range(len(values)))
    plt.figure(figsize=(7, 4.5))
    plt.bar([x - width / 2 for x in xs], [empirical[v] for v in values],
            width=width, label="empirical")
    plt.bar([x + width / 2 for x in xs], [theory[v] for v in values],
            width=width, label="theory")
    plt.xticks(xs, [str(v) for v in values])
    plt.xlabel("noise value")
    plt.ylabel("probability")
    plt.title(f"CBD_{eta} sampler vs exact distribution ({SAMPLES} samples)")
    plt.legend()
    plt.grid(True, axis="y", alpha=0.3)
    plt.tight_layout()
    png_path = fig_dir / f"cbd_distribution_eta{eta}.png"
    plt.savefig(png_path, dpi=150)
    print(f"wrote {png_path}")


if __name__ == "__main__":
    main()
