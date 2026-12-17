# ML-KEM from Scratch (Educational)

An educational, from-scratch Python implementation of **ML-KEM** (FIPS 203,
ML-KEM-512/768/1024) plus a small toy-LWE and lattice-attack scaling study.

> **Educational only.** Do not use this code to protect real data.
> This implementation is **not constant-time** and is not a production
> cryptography library.
> ML-KEM is standardized by NIST; the accurate security claim is:
> **no efficient quantum attack is known** for the recommended parameters
> (not "unbreakable").

## What this repository contains

- A small **textbook LWE** bit-encryption toy (learning stepping stone).
- A from-scratch **ML-KEM** implementation (FIPS 203): parameters, encoding,
  NTT/polynomial math, sampling, K-PKE, and the FO-transform KEM.
- **Validation**: official/reference KAT vectors (300/300), NIST ACVP FIPS 203
  vectors (pinned + SHA-256 verified), negative/input-validation tests, seeded
  round-trip property tests, and a limited independent ML-KEM-768 cross-check.
- A small **LWE lattice-attack scaling** experiment (toy parameters only).

## Quick start

```bash
python -m venv .venv
# Windows (PowerShell): .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Run tests:

```bash
python -m pytest --tb=short
```

Run the full reference KAT gate (300 vectors):

```bash
python scripts/verify_kat.py
```

Run the end-to-end demo:

```bash
python scripts/demo_kem.py
```

Run the educational CLI (hex keygen/encaps/decaps):

```bash
python scripts/cli.py keygen --params ML-KEM-768
python scripts/cli.py encaps --params ML-KEM-768 --ek <ek-hex>
python scripts/cli.py decaps --params ML-KEM-768 --dk <dk-hex> --ct <ct-hex>
# also works: python -m src.mlkem --help
```

## Public API

Run from the repository root (the project uses a `src/` layout):

```python
from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from src.mlkem.kem import ml_kem_keygen, ml_kem_encaps, ml_kem_decaps

ek, dk = ml_kem_keygen(ML_KEM_768)      # generates randomness internally
shared_secret, ciphertext = ml_kem_encaps(ML_KEM_768, ek)
shared_secret2 = ml_kem_decaps(ML_KEM_768, dk, ciphertext)
assert shared_secret2 == shared_secret
```

- `ml_kem_keygen(params)` -> `(ek, dk)`
- `ml_kem_encaps(params, ek)` -> `(shared_secret, ciphertext)`
- `ml_kem_decaps(params, dk, ciphertext)` -> `shared_secret` (32 bytes)

Deterministic `*_internal` variants exist for test-vector validation (KAT/ACVP).

## Validation and evidence

- Reference KATs: `data/kat/` (100 vectors per parameter set), verified by
  recorded SHA-256 before use. Source/provenance is documented in
  `src/mlkem/kat.py` and the KAT files are checked by the harness.
- NIST ACVP FIPS 203 vectors: `data/acvp/` (pinned `usnistgov/ACVP-Server`
  commit + per-file SHA-256 manifest in `data/acvp/README.md`).
- Negative tests: wrong lengths/types, non-canonical encapsulation-key encoding,
  decapsulation-key hash mismatch, and tampered-ciphertext implicit rejection.
- Property/round-trip tests: seeded randomized cases across 512/768/1024.
- Limited independent cross-check: pyca/cryptography ML-KEM-768 interop
  (ML-KEM-768 only in that environment; `liboqs` was not installed).

## Repository layout

- `src/math/` ? modular arithmetic, polynomial ring, NTT
- `src/lwe/` ? textbook LWE stepping stone
- `src/mlkem/` ? ML-KEM (params, encoding, sampling, hashes, K-PKE, KEM, KAT/ACVP)
- `src/attacks/` ? small LWE attack-study code (toy parameters)
- `tests/` ? pytest tests
- `scripts/` ? KAT gate and demo scripts
- `data/kat/` ? reference KAT files (integrity-checked)
- `data/acvp/` ? NIST ACVP vectors (integrity-checked, provenance recorded)
- `docs/` ? math notes and learning guide
- `experiments/` ? small experiments and recorded CSV results
- `reports/` ? attack-scaling notes/figures

## Documentation

- `docs/LEARNING_GUIDE.md` ? read-in-order guide (per-file FIPS 203 refs, math,
  plain-English explanations, and self-check questions).
- `docs/MATH_SUMMARY.md` ? consolidated math reference.
- `docs/MATH_NOTES.md` ? earlier detailed math notes.
- `reports/WEEK4_ATTACKS.md` ? toy LWE attack-scaling study (measured, limited).

## Lattice attack scaling study (toy)

The attack study uses a pure-Python LLL implementation and small toy LWE
instances so it runs on a normal machine. It is **not** a security estimate for
real ML-KEM parameters.

```bash
python experiments/lwe_attack_scaling.py
```

The script writes CSVs under `experiments/results/`. The chart is optional and
requires `matplotlib` (not required for tests/KATs).

## Notes on scope and limits

- Educational implementation; not constant-time; no side-channel hardening.
- Correctness is supported by tests/vectors, not by formal proof.
- Do not use for real data or production systems.
- The attack study demonstrates scaling trends on toy parameters only.

## AI assistance

Parts of this repository were developed with AI assistance (code drafting,
refactoring, documentation drafting, and test scaffolding). All algorithm
parameters/claims are intended to be grounded in FIPS 203 and verified by real
test vectors; validation commands (`pytest`, `scripts/verify_kat.py`) are the
project's evidence gate.

## License

MIT (see `LICENSE`).
