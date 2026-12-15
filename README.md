# ML-KEM-1024 from Scratch (Educational)

An educational, from-scratch Python project to understand and implement **ML-KEM-1024** (per NIST FIPS 203) and run a small **LWE attack-scaling study**.

## Important disclaimers

- **Educational only.** Do not use this code to protect real data.
- This project is **not** "unbreakable." The accurate statement is: **no efficient quantum attack is known** against ML-KEM when used with recommended parameters.
- Parameters and behavior must be verified against the official NIST FIPS 203 specification and official known-answer test vectors (KATs). This repo is a learning project, not a production cryptography library.

## Goals

1. Build a small **textbook LWE (Regev-style)** bit-encryption scheme as a stepping stone.
2. Implement **ML-KEM-1024** from scratch (configurable for 512/768/1024), including ring arithmetic, NTT, sampling, encoding, K-PKE, and the Fujisaki-Okamoto transform.
3. Validate against official KATs and (optionally) cross-check with a trusted library.
4. Run small LWE attack experiments (LLL/BKZ) and write a short report on how attack cost scales.

## Setup

```bash
python -m venv .venv
# Windows (PowerShell): .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Running tests

```bash
python -m pytest --tb=short
```

### Official KAT validation (Week 3 gate)

`data/kat/` holds 100 known-answer vectors per parameter set, generated from
the **official pq-crystals/kyber reference implementation** with the NIST
PQCgenKAT generator (gist:
<https://gist.github.com/itzmeanjan/c8f5bc9640d0f0bdd2437dfe364d7710>).
`src/mlkem/kat.py` verifies each file's published SHA-256 before using it, so
modified or invented vectors cannot pass.

```bash
python scripts/verify_kat.py            # full gate: 300 vectors, ~60s
python scripts/verify_kat.py --set 1024 # just ML-KEM-1024
python scripts/verify_kat.py --limit 5  # quick subset
```

Normal `pytest` also checks a few vectors per set by default; set
`MLKEM_KAT_LIMIT=100` to make pytest run the full set.

Current status: **300/300 vectors pass** (KeyGen, Encaps, and Decaps for
512/768/1024).

## Math reference

- `docs/MATH_SUMMARY.md` — one consolidated note: all math used in the project
  and why each layer works (mod arithmetic → LWE → NTT → K-PKE → FO/KEM → KATs).
- `docs/MATH_NOTES.md` — the longer beginner revision sheet from Week 1.
- `reports/WEEK4_ATTACKS.md` — Week 4 LWE attack-scaling study: embedding
  lattice, LLL, noise/dimension/sample sweeps, and what the results do not say.

## Repo layout

- `src/math/` — modular arithmetic, polynomial ring, NTT
- `src/lwe/` — textbook LWE stepping stone
- `src/mlkem/` — ML-KEM components (params, sampling, encode, K-PKE, KEM)
- `src/attacks/` — small LWE attack experiments
- `tests/` — pytest tests (including KAT validation)
- `experiments/` — scaling experiments and results
- `reports/` — attack-scaling report and figures
- `data/kat/` — official KAT files (source documented)
- `DAILY_LOG.md` — learning log

## Week 4 attack study

A pure-Python LLL / LWE-embedding experiment that runs on Windows without
fpylll, WSL, or Colab:

```bash
python experiments/lwe_attack_scaling.py
```

It writes CSVs to `experiments/results/` and a chart to
`reports/figures/lwe_attack_scaling.png` (matplotlib needed only for the chart;
the `Ada-SI` venv in the parent folder has it). Headline: exact recovery drops
from 5/5 to 0/5 as noise grows from 4 to 16 at `n=12, m=14, q=257`, while LLL
cost grows roughly as `n^2.86`. See `reports/WEEK4_ATTACKS.md` for the full
analysis and the limits of this toy study. A draft LinkedIn write-up is in
`reports/LINKEDIN_POST.md`.

## Status

All four weeks of the learning plan are complete.

- Week 1: toy LWE + math helpers — done
- Week 2: ring/NTT, sampling, encoding, K-PKE, FO/ML-KEM — done
- Week 3: official KAT validation — done (300/300 pass) + end-to-end demo
- Week 4: LWE attack scaling + report — done (LLL, 3 measured sweeps)
