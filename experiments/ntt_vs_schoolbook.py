"""Experiment: how much does the NTT actually save?

Two ways to multiply two polynomials in Z_q[x]/(x^256+1):

  schoolbook : 256 * 256 = 65536 coefficient products, i.e. O(n^2)
  NTT        : 7 butterfly layers of 128 + 128 base-case multiplies, O(n log n)

This script (a) checks the two agree on random inputs and (b) times them, so the
speedup is measured rather than claimed.

Run from the repo root:
    python experiments/ntt_vs_schoolbook.py
"""

import csv
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.math.ntt import Q, intt, multiply_ntts, ntt  # noqa: E402
from src.math.poly import N, poly_schoolbook_mul  # noqa: E402

ROUNDS = 20
SEED = 2026


def time_it(fn, rounds: int) -> float:
    """Median seconds per call."""
    samples = []
    for _ in range(rounds):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return statistics.median(samples)


def main() -> None:
    rng = random.Random(SEED)
    a = [rng.randrange(Q) for _ in range(N)]
    b = [rng.randrange(Q) for _ in range(N)]

    slow = poly_schoolbook_mul(a, b)
    fast = intt(multiply_ntts(ntt(a), ntt(b)))

    print(f"n = {N}, q = {Q}")
    print(f"schoolbook == NTT ? {slow == fast}")

    t_slow = time_it(lambda: poly_schoolbook_mul(a, b), ROUNDS)
    t_fast = time_it(lambda: intt(multiply_ntts(ntt(a), ntt(b))), ROUNDS)

    print(f"\nschoolbook : {t_slow * 1e3:8.3f} ms per multiply")
    print(f"NTT        : {t_fast * 1e3:8.3f} ms per multiply")
    print(f"speedup    : {t_slow / t_fast:8.2f}x   (pure Python, no optimisations)")

    results_dir = ROOT / "experiments" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    csv_path = results_dir / "ntt_vs_schoolbook.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["n", "q", "rounds",
                        "schoolbook_ms_median", "ntt_ms_median", "speedup",
                        "results_agree"],
        )
        writer.writeheader()
        writer.writerow({
            "n": N, "q": Q, "rounds": ROUNDS,
            "schoolbook_ms_median": round(t_slow * 1e3, 3),
            "ntt_ms_median": round(t_fast * 1e3, 3),
            "speedup": round(t_slow / t_fast, 2),
            "results_agree": slow == fast,
        })
    print(f"\nwrote {csv_path}")


if __name__ == "__main__":
    main()
