# LWE attack scaling study (educational, toy parameters)

**Scope:** a small, reproducible experiment showing *how* lattice attacks on toy
LWE instances behave as dimension, noise, and sample count change. It is
educational. It does not break ML-KEM and makes no claim of "unbreakability":
the accurate statement is **no efficient quantum attack is known** against
ML-KEM at recommended parameters.

Why pure Python instead of fpylll? This environment is Windows with no
WSL/Colab setup, so the study uses a self-contained LLL implementation
(`src/attacks/lattice.py`) that runs anywhere. That changes the *absolute*
timings, not the measured shape/trend within this toy range.

---

## 1. What was built

### The embedding lattice

An LWE instance is `b = A*s + e (mod q)`. From it we build the Kannan embedding
basis with `m + n + 1` rows:

```
m rows:  q * e_i                 -> lets us reduce errors modulo q
n rows:  column j of A, with 1 in secret slot m+j
1 row:   b, with K in the last slot
```

An integer combination of these rows can produce

```
(q*z + t*b - A*s',  s',  t*K)
```

For `t = 1` and `s' = s` this is `(e, s, K)`, which is **short** because `e`,
`s` and `K` are small. So recovering the secret becomes the problem of finding
an unusually short vector in a lattice.

### LLL reduction

`lll_reduce` is the Lenstra-Lenstra-Lovasz algorithm with incremental float
Gram-Schmidt updates. `lll_reduce_exact` keeps the same algorithm with exact
`Fraction` arithmetic and is used in tests to cross-check the fast version on
small bases (they produce identical squared norms). The sweeps use the float path.

### The attack

Reduce the embedding basis, then inspect each short row: if its embedding slot
is a multiple of `K`, divide the secret slots by that multiple to get a
candidate secret.

**Important scoring detail.** "A secret that fits the samples" is the wrong
metric: with a large noise bound, many wrong secrets also fit. The experiment
therefore scores **exact recovery of the planted secret**, and separately
records `wrong_but_consistent` cases so the trap is visible in the data.

---

## 2. Results (measured)

All sweeps use `q = 257`, **30 trials per point**, secret entries in `{-1,0,1}`,
and noise uniform in `[-B, B]`. Full data: `experiments/results/lwe_attack_*.csv`.
Chart (optional, requires matplotlib): `reports/figures/lwe_attack_scaling.png`.

Success is reported as exact planted-secret recovery with a 95% Wilson confidence
interval. These are small toy measurements (30 trials/point) on one machine;
they show a trend in this range only. **No extrapolation** beyond the measured range.

### 2.1 Cost grows with dimension (`m = n+2`, noise = 2)

| n | lattice dim | mean LLL time (ms) | median (ms) | exact recovery (95% CI) |
|---:|---:|---:|---:|---|
| 4 | 11 | 0.7 | 0.7 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) |
| 8 | 19 | 5.2 | 4.7 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) |
| 12 | 27 | 17.1 | 16.3 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) |
| 16 | 35 | 40.0 | 39.1 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) |
| 20 | 43 | 85.7 | 85.9 | 29/30 (96.7%, 95% CI [83.3%, 99.4%]) |
| 24 | 51 | 142.8 | 142.6 | 26/30 (86.7%, 95% CI [70.3%, 94.7%]) |
| 28 | 59 | 206.7 | 209.0 | 12/30 (40.0%, 95% CI [24.6%, 57.7%]) |

Observed trend in this measured range: runtime increases quickly with dimension
(about 0.7 ms at n=4 to 206.7 ms at n=28 in this run), while exact recovery
drops at the high end (29/30 at n=20, 26/30 at n=24, 12/30 at n=28) under this
plain LLL attack. The n=28 point is an LLL-quality/parameter limit in this toy
setup, not a noise-limit result.

### 2.2 Noise hides the secret (`n = 12`, `m = 14`)

| noise bound B | exact recovery (95% CI) | wrong but consistent |
|---:|---|---:|
| 1 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) | 0 |
| 2 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) | 0 |
| 4 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) | 0 |
| 8 | 21/30 (70.0%, 95% CI [52.1%, 83.3%]) | 0 |
| 16 | 0/30 (0.0%, 95% CI [0.0%, 11.4%]) | 26 |
| 24 | 0/30 (0.0%, 95% CI [0.0%, 11.4%]) | 30 |
| 32 | 0/30 (0.0%, 95% CI [0.0%, 11.4%]) | 30 |
| 48 | 0/30 (0.0%, 95% CI [0.0%, 11.4%]) | 28 |
| 64 | 0/30 (0.0%, 95% CI [0.0%, 11.4%]) | 30 |

The measured threshold is between `B = 4` and `B = 8` for this setup: recovery
is 30/30 for B<=4, 21/30 for B=8, and 0/30 for B>=16. At high noise, many wrong
secrets still fit the samples (e.g. 26-30 wrong-but-consistent out of 30), which
is why exact recovery is the reported metric.

### 2.3 More samples make LWE easier (`n = 12`, noise = 8)

| samples m | exact recovery (95% CI) | wrong but consistent |
|---:|---|---:|
| 13 | 20/30 (66.7%, 95% CI [48.8%, 80.8%]) | 1 |
| 14 | 22/30 (73.3%, 95% CI [55.6%, 85.8%]) | 0 |
| 16 | 24/30 (80.0%, 95% CI [62.7%, 90.5%]) | 0 |
| 20 | 28/30 (93.3%, 95% CI [78.7%, 98.2%]) | 0 |
| 24 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) | 0 |
| 28 | 30/30 (100.0%, 95% CI [88.6%, 100.0%]) | 0 |

At the same noise level (B=8), more samples improve recovery in this range
(20/30 at m=13 up to 30/30 at m>=24). This supports the qualitative point that
sample count matters, but the numbers are only for this toy setup.

---

## 3. What this does and does not say

**Shows (measured, toy range):** noise size relative to `q`, dimension, and
sample count affect lattice-attack difficulty in the expected directions. The
"wrong but consistent" column shows why naive success metrics are misleading.

**Does not show:** any quantitative security claim about real ML-KEM. This study
uses plain LWE with `q = 257`, small `n`, and a simple LLL attack. ML-KEM uses
Module-LWE (FIPS 203) with much larger structured parameters (e.g. k=2/3/4 over
n=256, q=3329) and different cost models. Do not extrapolate these timings or
recovery rates to ML-KEM security.

Also out of scope: FO/CCA behavior, side channels, and optimized attacks (BKZ/sieving).

---

## 4. Reproduce

```bash
python experiments/lwe_attack_scaling.py --trials 30 --no-plot
python -m pytest --tb=short
```

The experiment writes three CSV files under `experiments/results/` and, if
`matplotlib` is installed, can also write `reports/figures/lwe_attack_scaling.png`.
`matplotlib` is optional (not required for tests/KATs); the script skips the
chart cleanly when it is not available. The committed CSV data is the primary evidence.

## 5. Files

- `src/attacks/lattice.py` - LWE embedding lattice, exact and incremental LLL
- `src/attacks/lwe_attack.py` - instance generation, attack, verification
- `tests/test_attacks_lattice.py`, `tests/test_attacks_lwe.py` - tests
- `experiments/lwe_attack_scaling.py` - the three sweeps (configurable trials, CI)
- `experiments/results/lwe_attack_{dimension,noise,samples}.csv` - measured results
- `reports/figures/lwe_attack_scaling.png` - optional chart (if generated)
