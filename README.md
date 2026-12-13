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
pytest -q
```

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

## Status

Project in progress (4-week learning plan).
