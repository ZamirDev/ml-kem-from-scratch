# NIST ACVP ML-KEM (FIPS 203) test vectors

Source (real, fetched):
- Repository: https://github.com/usnistgov/ACVP-Server
- Path: `gen-val/json-files/ML-KEM-keyGen-FIPS203/` and `gen-val/json-files/ML-KEM-encapDecap-FIPS203/`
- Commit (pinned): `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (master, fetched 2026-12-15)
- Raw base URL: `https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/`

Files were downloaded with PowerShell `Invoke-WebRequest` and verified by SHA-256.

## SHA-256 manifest

| file | bytes | sha256 |
|---|---:|---|
| `ML-KEM-encapDecap-FIPS203/expectedResults.json` | 190940 | `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | 1466549 | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `ML-KEM-encapDecap-FIPS203/prompt.json` | 624189 | `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d` |
| `ML-KEM-encapDecap-FIPS203/registration.json` | 311 | `757a5c1f79c1204fe9caaf88f3effc978f89f985cdae67450eeddc9b4fdd6975` |
| `ML-KEM-keyGen-FIPS203/expectedResults.json` | 544032 | `f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f` |
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | 558841 | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-keyGen-FIPS203/prompt.json` | 16066 | `41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec` |
| `ML-KEM-keyGen-FIPS203/registration.json` | 187 | `a8f94edf439d1fcb31e8e65e27426eb86ef8335b3a569b2be1cfe9f75460d271` |

## What these cover

- `keyGen` AFT: 25 cases per parameter set (ML-KEM-512/768/1024) = 75 cases.
  Inputs: `d`, `z`. Expected: `ek`, `dk`.
- `encapDecap` AFT encapsulation: 25 cases per set = 75 cases.
  Inputs: `ek`, `m` (deterministic). Expected: `c`, `k`.
- `encapDecap` VAL decapsulation: 10 cases per set = 30 cases.
  Inputs: `dk`, `c`. Expected: `k` (includes modified-ciphertext implicit rejection
  and valid decapsulation; reasons recorded in `internalProjection.json`).
- `encapDecap` VAL key checks: 10 dk-check + 10 ek-check cases per set = 60 cases.
  Expected: `testPassed` boolean with reason (`modified H`,
  `noisy linear system values too large`, or valid). These require FIPS 203
  input validation (task 2).

Notes:
- These are ACVP gen-val vectors (the NIST-hosted reference test material), not
  invented vectors.
- `internalProjection.json` is kept for provenance (contains the full generated
  values and failure reasons); the harness uses `prompt.json` +
  `expectedResults.json`.
