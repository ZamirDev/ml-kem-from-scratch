"""Experiment: how does an LLL-based LWE attack scale? (Week 4)

Three questions, each answered with a measured sweep rather than a claim:

1. COST     -- with the noise fixed small, how does LLL runtime grow with n?
2. NOISE    -- at a fixed n, when does noise stop the attack recovering the
               *planted* secret?
3. SAMPLES  -- at a fixed n and noise, how many samples are needed?

Scoring rule: success means exact recovery of the planted secret, NOT "some
secret that fits the samples". The latter is a weak test: when the noise bound
is large, many wrong secrets fit too (the "wrong but consistent" column shows
this). The attack is deliberately a toy (pure-Python LLL, q=257, small n): the
point is the *shape* of the curves, not any statement about breaking ML-KEM.

Run from the repo root:
    python experiments/lwe_attack_scaling.py
"""

import csv
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.attacks.lwe_attack import (  # noqa: E402
    attack_lwe,
    generate_lwe_instance,
)

Q = 257
RESULTS = ROOT / "experiments" / "results"
FIGURES = ROOT / "reports" / "figures"


def one_trial(n: int, m: int, noise: int, seed: int) -> tuple[bool, bool, float]:
    """Return (exact_recovery, wrong_but_consistent, seconds)."""
    A, b, s, _ = generate_lwe_instance(n, m, Q, noise, seed=seed)
    start = time.perf_counter()
    result = attack_lwe(A, b, Q, noise, true_secret=s)
    elapsed = time.perf_counter() - start
    wrong = result["consistent_secret"] is not None and not result["success"]
    return result["success"], wrong, elapsed


def sweep(name: str, rows: list[dict], fieldnames: list[str]) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"lwe_attack_{name}.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {path}")


def cost_sweep(trials: int) -> list[dict]:
    """Sweep n with m = n+2, noise = 2: isolates reduction cost vs dimension."""
    rows = []
    for n in (4, 8, 12, 16, 20, 24, 28):
        times, exact = [], 0
        for t in range(trials):
            ok, _, dt = one_trial(n, n + 2, 2, 400 + t)
            exact += ok
            times.append(dt)
        rows.append({
            "n": n,
            "m": n + 2,
            "lattice_dim": 2 * n + 3,
            "noise_bound": 2,
            "trials": trials,
            "exact_recoveries": exact,
            "success_rate": round(exact / trials, 3),
            "time_ms_mean": round(statistics.mean(times) * 1e3, 1),
            "time_ms_median": round(statistics.median(times) * 1e3, 1),
        })
    return rows


def noise_sweep(trials: int) -> list[dict]:
    """Sweep noise at fixed n=12, m=14: finds the recovery threshold."""
    rows = []
    for noise in (1, 2, 4, 8, 16, 24, 32, 48, 64):
        exact = wrong = 0
        for t in range(trials):
            ok, bad, _ = one_trial(12, 14, noise, 200 + t)
            exact += ok
            wrong += bad
        rows.append({
            "n": 12,
            "m": 14,
            "q": Q,
            "noise_bound": noise,
            "trials": trials,
            "exact_recoveries": exact,
            "success_rate": round(exact / trials, 3),
            "wrong_but_consistent": wrong,
        })
    return rows


def sample_sweep(trials: int) -> list[dict]:
    """Sweep m at fixed n=12, noise=8: how many samples does LLL need?"""
    rows = []
    for m in (13, 14, 16, 20, 24, 28):
        exact = wrong = 0
        for t in range(trials):
            ok, bad, _ = one_trial(12, m, 8, 500 + t)
            exact += ok
            wrong += bad
        rows.append({
            "n": 12,
            "m": m,
            "q": Q,
            "noise_bound": 8,
            "lattice_dim": 13 + m,
            "trials": trials,
            "exact_recoveries": exact,
            "success_rate": round(exact / trials, 3),
            "wrong_but_consistent": wrong,
        })
    return rows


def plot(cost: list[dict], noise: list[dict], samples: list[dict]) -> None:
    """Optional chart; requires matplotlib (available in the Ada-SI venv)."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed in this interpreter -- skipped chart")
        return

    FIGURES.mkdir(parents=True, exist_ok=True)
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.2))

    ax = axes[0]
    ax.plot([r["n"] for r in cost], [r["time_ms_mean"] for r in cost],
            marker="o", color="#2563eb")
    ax.set_yscale("log")
    ax.set_title("Cost grows with dimension")
    ax.set_xlabel("secret dimension n (m = n+2, noise = 2)")
    ax.set_ylabel("LLL time (ms, log scale)")

    ax = axes[1]
    ax.plot([r["noise_bound"] for r in noise],
            [100 * r["success_rate"] for r in noise],
            marker="o", color="#16a34a", label="exact recovery")
    ax.plot([r["noise_bound"] for r in noise],
            [100 * r["wrong_but_consistent"] / r["trials"] for r in noise],
            marker="s", color="#dc2626", label="wrong secret, fits samples")
    ax.set_title("Noise hides the secret")
    ax.set_xlabel("noise bound (n = 12, m = 14)")
    ax.set_ylabel("trials (%)")
    ax.set_ylim(-5, 105)
    ax.legend(fontsize=8)

    ax = axes[2]
    ax.plot([r["m"] for r in samples],
            [100 * r["success_rate"] for r in samples],
            marker="o", color="#7c3aed")
    ax.set_title("More samples make LWE easier")
    ax.set_xlabel("number of samples m (n = 12, noise = 8)")
    ax.set_ylabel("exact recovery (%)")
    ax.set_ylim(-5, 105)

    fig.suptitle("Toy LWE / LLL scaling study (q = 257) -- educational, not ML-KEM security",
                 fontsize=11)
    fig.tight_layout()
    path = FIGURES / "lwe_attack_scaling.png"
    fig.savefig(path, dpi=150)
    print(f"wrote {path}")


def main() -> None:
    trials = 5
    print(f"Toy LWE attack scaling (q={Q}, {trials} trials per point)\n")

    print("1) cost vs dimension")
    cost = cost_sweep(trials)
    for r in cost:
        print(f"   n={r['n']:2d} dim={r['lattice_dim']:3d} "
              f"time={r['time_ms_mean']:7.1f}ms exact={r['exact_recoveries']}/{trials}")

    print("\n2) exact recovery vs noise")
    noise = noise_sweep(trials)
    for r in noise:
        print(f"   noise={r['noise_bound']:3d} exact={r['exact_recoveries']}/{trials} "
              f"wrong-but-consistent={r['wrong_but_consistent']}")

    print("\n3) exact recovery vs number of samples")
    samples = sample_sweep(trials)
    for r in samples:
        print(f"   m={r['m']:2d} exact={r['exact_recoveries']}/{trials}")

    sweep("dimension", cost,
          ["n", "m", "lattice_dim", "noise_bound", "trials",
           "exact_recoveries", "success_rate", "time_ms_mean", "time_ms_median"])
    sweep("noise", noise,
          ["n", "m", "q", "noise_bound", "trials", "exact_recoveries",
           "success_rate", "wrong_but_consistent"])
    sweep("samples", samples,
          ["n", "m", "q", "noise_bound", "lattice_dim", "trials",
           "exact_recoveries", "success_rate", "wrong_but_consistent"])

    plot(cost, noise, samples)


if __name__ == "__main__":
    main()
