# Benchmarks (measured, educational)

> **Educational measurements only.** These numbers are for this pure-Python,
> not-constant-time reference implementation running on one development machine.
> They are **not** production performance claims, not security claims, and not
> comparable to optimized native implementations.

## How the numbers were produced

- Command (repo root): measured with a small inline Python snippet using
  `time.perf_counter()` (stdlib) calling the public API:
  `ml_kem_keygen`, `ml_kem_encaps`, `ml_kem_decaps`.
- Warmup: 2 iterations per parameter set (not recorded).
- Recorded: 20 iterations per parameter set (each iteration: keygen + encaps + decaps).
- Correctness check during measurement: every iteration asserted `decaps(dk, ct) == ss`.
- Date measured: 2026-12-16 (local run).

To reproduce on your machine (from repo root, with `src/` importable as in tests/CLI):

```bash
python - <<'PY'
import time, statistics, sys
sys.path.insert(0,'src')
from mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from mlkem.kem import ml_kem_keygen, ml_kem_encaps, ml_kem_decaps
for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024]:
    for _ in range(2):
        ek,dk=ml_kem_keygen(p); ss,ct=ml_kem_encaps(p,ek); ml_kem_decaps(p,dk,ct)
    kg=[]; en=[]; de=[]
    for _ in range(20):
        t0=time.perf_counter(); ek,dk=ml_kem_keygen(p); t1=time.perf_counter(); ss,ct=ml_kem_encaps(p,ek); t2=time.perf_counter(); ss2=ml_kem_decaps(p,dk,ct); t3=time.perf_counter()
        assert ss==ss2
        kg.append((t1-t0)*1000); en.append((t2-t1)*1000); de.append((t3-t2)*1000)
    print(p.name, 'keygen median_ms=', statistics.median(kg), 'encaps median_ms=', statistics.median(en), 'decaps median_ms=', statistics.median(de))
PY
```

## Environment

| Field | Value |
|---|---|
| OS | Windows 11 10.0.26300 (SP0) |
| Machine | AMD64 |
| Processor | Intel64 Family 6 Model 141 Stepping 1, GenuineIntel |
| Python | CPython 3.12.1 (64-bit) |
| Implementation | Pure Python (this repo), `src/` layout |
| Power/turbo state | Not controlled/recorded (OS default) |

## Results (milliseconds, 20 iterations, 2 warmup)

| Parameter set | keygen median (ms) | encaps median (ms) | decaps median (ms) | keygen min-max (ms) | encaps min-max (ms) | decaps min-max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512  | 5.91 | 8.63 | 9.36 | 5.30-10.33 | 7.79-9.48 | 8.45-11.67 |
| ML-KEM-768  | 9.36 | 13.32 | 14.32 | 8.73-11.01 | 12.08-15.36 | 12.80-16.02 |
| ML-KEM-1024 | 13.26 | 18.02 | 19.31 | 12.39-15.12 | 17.36-19.74 | 18.54-22.30 |

## Sizes (from FIPS 203 parameter set / implementation)

| Parameter set | ek (bytes) | dk (bytes) | ciphertext (bytes) | shared secret (bytes) |
|---|---:|---:|---:|---:|
| ML-KEM-512  | 800  | 1632 | 768  | 32 |
| ML-KEM-768  | 1184 | 2400 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 |

## Caveats (read this)

- **Not constant-time.** Timing/branching may depend on secrets; do not use for real data.
- **Pure Python.** This is intentionally simple/educational; real implementations use optimized native code and side-channel hardening.
- **Small sample.** 20 iterations on one machine with no CPU pinning/turbo control; numbers will vary across machines/OS/load.
- **Not a security benchmark.** Speed here says nothing about cryptographic security. The accurate claim for ML-KEM is: *no efficient quantum attack is known* for recommended parameters (not "unbreakable").
- **No extrapolation.** Do not extrapolate these timings to other environments or to "real-world" performance.
