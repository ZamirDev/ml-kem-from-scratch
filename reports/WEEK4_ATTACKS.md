# Week 4 — LWE attack scaling study

**Scope:** a small, reproducible experiment showing *how* lattice attacks on LWE
behave as dimension, noise, and sample count change. It is educational. It does
not break ML-KEM and makes no claim of "unbreakability": the accurate statement
is **no efficient quantum attack is known** against ML-KEM at recommended
parameters.

Why pure Python instead of fpylll? This machine is Windows with no WSL/Colab set
up, so the study uses a self-contained LLL implementation (`src/attacks/lattice.py`)
that runs anywhere. That changes the *absolute* timings, not the *shape* of the
curves.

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

`lll_reduce` is the Lenstra–Lenstra–Lovasz algorithm with incremental float
Gram–Schmidt updates. `lll_reduce_exact` keeps the same algorithm with exact
`Fraction` arithmetic and is used in tests to cross-check the fast version on
small bases (they produce identical squared norms). The exact version was
~25× slower, which is why the sweeps use the float path.

### The attack

Reduce the embedding basis, then inspect each short row: if its embedding slot
is a multiple of `K`, divide the secret slots by that multiple to get a
candidate secret.

**Important scoring detail.** My first version counted success when a candidate
*explained all samples within the noise bound*. That metric is wrong: with a
large bound, many wrong secrets also fit. The experiment therefore scores
**exact recovery of the planted secret**, and separately records the
"wrong but consistent" cases so the trap is visible in the data.

---

## 2. Results

All sweeps use `q = 257`, 5 trials per point, secret entries in `{-1,0,1}`,
and noise uniform in `[-B, B]`. Full data: `experiments/results/lwe_attack_*.csv`.
Chart: `reports/figures/lwe_attack_scaling.png`.

### 2.1 Cost grows with dimension (`m = n+2`, noise = 2)

| n | lattice dim | mean LLL time | exact recoveries |
|---|---|---|---|
| 4 | 11 | 3.9 ms | 5/5 |
| 8 | 19 | 22.8 ms | 5/5 |
| 12 | 27 | 63.0 ms | 5/5 |
| 16 | 35 | 187.3 ms | 5/5 |
| 20 | 43 | 418.7 ms | 5/5 |
| 24 | 51 | 651.2 ms | 4/5 |
| 28 | 59 | 1019.5 ms | 0/5 |

Fitted slope on this small range: **time ∝ n^2.86** — roughly cubic, as expected
for LLL's O(dim^4·log) behaviour with the constants involved. Recovery also
degrades: at `n = 24` it is 4/5 and at `n = 28` it is 0/5 even with tiny noise.
That is an LLL-quality limit, not a noise limit — stronger reduction (BKZ, or
fpylll) would push this boundary out.

### 2.2 Noise hides the secret (`n = 12`, `m = 14`)

| noise bound B | exact recovery | wrong secret that fits samples |
|---|---|---|
| 1 | 5/5 | 0 |
| 2 | 5/5 | 0 |
| 4 | 5/5 | 0 |
| 8 | 2/5 | 0 |
| 16 | 0/5 | 4 |
| 24 | 0/5 | 5 |
| 32 | 0/5 | 5 |
| 48 | 0/5 | 4 |
| 64 | 0/5 | 5 |

The threshold is between `B = 4` and `B = 8`. Above it, the old metric would
have reported "success" 4–5 times out of 5 — while recovering the *wrong*
secret every time. That is the single most useful lesson from this experiment.

A heuristic explains the threshold. For this lattice:

```
dim d = m+n+1 = 27
det = q^m * K  ->  det^(1/d) = 257^(14/27) ≈ 17.77
Gaussian heuristic: shortest expected vector ≈ sqrt(d / (2*pi*e)) * det^(1/d) ≈ 22.34
```

Expected norm of the planted vector `(e, s, 1)` (using `Var(CBD/uniform)`
approximation `E[e²] ≈ B(B+1)/3`, `E[s²] ≈ 2/3`):

| B | expected planted norm |
|---|---|
| 4 | ≈ 10.1 |
| 8 | ≈ 18.6 |
| 16 | ≈ 35.8 |

The planted vector is well below the "random shortest" length at `B ≤ 8` and
above it at `B ≥ 16`, matching the observed collapse. This is a heuristic
estimate, not a proof.

### 2.3 More samples make LWE easier (`n = 12`, noise = 8)

| samples m | exact recoveries |
|---|---|
| 13 | 3/5 |
| 14 | 3/5 |
| 16 | 4/5 |
| 20 | 5/5 |
| 24 | 5/5 |
| 28 | 5/5 |

At the same noise level that broke the attack with 14 samples, 20 samples
restore full recovery. Each extra equation constrains the secret further; this
is why LWE parameter sets must specify both dimension *and* sample count.

---

## 3. What this does and does not say

**Shows:** noise size relative to `q`, dimension, and sample count are the
three levers controlling lattice-attack difficulty. Short planted vectors are
findable by LLL while they are unusually short; as noise grows they disappear
into the lattice's normal short-vector landscape, and wrong secrets begin to
fit the samples.

**Does not show:** anything quantitative about ML-KEM's security. This study
uses plain LWE with `q = 257`, `n ≤ 28`, and LLL only. ML-KEM uses Module-LWE
with rank `k = 4` over the ring `Z_3329[x]/(x^256+1)` — effective dimension
`4 × 256 = 1024` — with CBD noise and compressed ciphertexts. Real security
estimates use BKZ cost models, not extrapolations from a 59-dimensional
pure-Python basis. No efficient quantum attack is known for those parameters.

Also out of scope here: the FO/CCA layer. Attacking decapsulation behaviour is a
different problem from solving the underlying LWE instance.

---

## 4. Reproduce

```bash
python experiments/lwe_attack_scaling.py
python -m pytest --tb=short
```

The experiment writes three CSV files under `experiments/results/` and, if
matplotlib is available in the interpreter, `reports/figures/lwe_attack_scaling.png`.
The interpreter at `C:\Users\zamir\OneDrive\Desktop\new web\Ada-SI\.venv\Scripts\python.exe`
has matplotlib installed; the default `python` does not, and the script skips
the chart cleanly in that case.

## 5. Files

- `src/attacks/lattice.py` — LWE embedding lattice, exact and incremental LLL
- `src/attacks/lwe_attack.py` — instance generation, attack, verification
- `tests/test_attacks_lattice.py`, `tests/test_attacks_lwe.py` — 15 new tests
- `experiments/lwe_attack_scaling.py` — the three sweeps
- `experiments/results/lwe_attack_{dimension,noise,samples}.csv` — raw numbers
- `reports/figures/lwe_attack_scaling.png` — the three-panel chart
