"""Experiment: when does toy-LWE decryption start failing?

We fix the toy parameters and increase the noise width. For each noise width we
generate several independent keys, encrypt random bits, decrypt them, and record
the failure rate.

Why several keys? Because one key can get lucky or unlucky. A single key per
noise level makes the curve jump around for reasons that have nothing to do with
the noise width. Averaging over keys makes the trend honest.

This is the "correctness boundary" you can see with your own eyes:
  - noise small  -> ~0% failures
  - noise medium -> failures start appearing
  - noise large  -> ~50% failures (the output is basically a coin flip)

Note: with this toy scheme, too much noise hurts bit=0 and bit=1 at the *same*
time, because both fail when |e.r| moves p more than q/4 away from its target.

Run from the repo root:
    python experiments/noise_correctness.py
"""

import csv
import random
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.lwe.textbook_lwe import decrypt_bit, encrypt_bit, keygen  # noqa: E402

# --- fixed toy parameters (NOT secure, only for learning) -------------------
N = 8              # secret dimension
M = 16             # number of LWE samples (rows of A)
Q = 3329           # same modulus as ML-KEM, so numbers feel familiar
KEYS_PER_WIDTH = 10
TRIALS_PER_KEY = 100
SEED = 2026

NOISE_WIDTHS = [0, 1, 2, 5, 10, 20, 50, 100, 200, 400, 800, 1600]


def failure_rate_for_key(noise_bound: int, rng: random.Random) -> float:
    """Encrypt/decrypt TRIALS_PER_KEY bits with one fresh key; return fail fraction."""
    public_key, secret_key = keygen(N, M, Q, noise_bound, rng)
    failures = 0
    for _ in range(TRIALS_PER_KEY):
        bit = rng.randint(0, 1)
        ct = encrypt_bit(public_key, bit, Q, rng)
        if decrypt_bit(secret_key, ct, Q) != bit:
            failures += 1
    return failures / TRIALS_PER_KEY


def main() -> None:
    rng = random.Random(SEED)
    rows = []
    for width in NOISE_WIDTHS:
        rates = [failure_rate_for_key(width, rng) for _ in range(KEYS_PER_WIDTH)]
        mean = statistics.fmean(rates)
        rows.append({
            "q": Q, "n": N, "m": M,
            "noise_bound": width,
            "keys": KEYS_PER_WIDTH,
            "trials_per_key": TRIALS_PER_KEY,
            "failure_rate_mean": mean,
            "failure_rate_min": min(rates),
            "failure_rate_max": max(rates),
        })
        print(f"noise_bound={width:5d}   failure_rate={mean:6.2%}"
              f"   (min {min(rates):.0%} / max {max(rates):.0%})")

    results_dir = ROOT / "experiments" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    csv_path = results_dir / "noise_correctness.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nwrote {csv_path}")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipping plot (pip install matplotlib)")
        return

    fig_dir = ROOT / "reports" / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    xs = [r["noise_bound"] for r in rows]
    ys = [r["failure_rate_mean"] for r in rows]
    lo = [r["failure_rate_min"] for r in rows]
    hi = [r["failure_rate_max"] for r in rows]

    plt.figure(figsize=(7, 4.5))
    plt.fill_between(xs, lo, hi, alpha=0.2, label="min..max across keys")
    plt.plot(xs, ys, marker="o", label="mean failure rate")
    plt.xscale("symlog", linthresh=1)
    plt.axhline(0.5, linestyle="--", linewidth=1, alpha=0.5, label="coin flip")
    plt.xlabel("noise bound (max |e| per sample)")
    plt.ylabel("decryption failure rate")
    plt.title(f"Toy LWE correctness boundary (q={Q}, n={N}, m={M})")
    plt.ylim(-0.02, 0.6)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    png_path = fig_dir / "noise_correctness.png"
    plt.savefig(png_path, dpi=150)
    print(f"wrote {png_path}")


if __name__ == "__main__":
    main()
