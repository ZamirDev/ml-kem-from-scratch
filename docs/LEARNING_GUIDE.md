# Learning Guide (ML-KEM from scratch)

This guide explains how to read this repo in order. It is written for learning,
not for production use.

## Safety / honesty

- This code is **educational**. Do not use it to protect real data.
- It is **not constant-time** and does not defend against side-channel attacks.
- ML-KEM (FIPS 203) is believed to be secure for its recommended parameters;
  the accurate claim is **"no efficient quantum attack is known"**, not
  "unbreakable."

## Reading order

Read in this order (each layer builds on the previous one):

1. `src/mlkem/params.py` ? the three FIPS 203 parameter sets (sizes/numbers only).
2. `src/math/mod.py` ? modular reduction used everywhere.
3. `src/math/vec.py` ? tiny vector helpers used by the toy LWE code.
4. `src/lwe/textbook_lwe.py` ? toy LWE (the core idea, before ML-KEM complexity).
5. `src/math/poly.py` ? polynomial representation/add/multiply in the ML-KEM ring.
6. `src/math/ntt.py` ? NTT fast polynomial multiplication.
7. `src/mlkem/encoding.py` ? bit/byte packing, compress/decompress, ByteEncode/ByteDecode.
8. `src/mlkem/hashfns.py` ? hash/XOF wrappers (G/H/J/PRF).
9. `src/mlkem/sampling.py` ? SampleNTT and SamplePolyCBD.
10. `src/mlkem/kpke.py` ? K-PKE (the IND-CPA PKE inside ML-KEM).
11. `src/mlkem/kem.py` ? ML-KEM keygen/encaps/decaps (FO transform + input checks).
12. `src/mlkem/kat.py` and `src/mlkem/acvp.py` ? test-vector harnesses (how correctness is checked).
13. `tests/` ? executable specs (KAT, ACVP, negative/input checks, property round-trips).

## Glossary

- **Ring**: here, the polynomial ring `Z_q[x] / (x^256 + 1)`. "Ring" means you
  can add/subtract/multiply polynomials and stay inside the same system; the
  quotient `/(x^256 + 1)` means `x^256` wraps around to `-1` (keeps degree < 256).
- **NTT (Number Theoretic Transform)**: a finite-field analogue of the FFT. It
  converts a polynomial into a form where multiplication is pointwise, making
  polynomial multiplication fast.
- **CBD (Centered Binomial Distribution)**: a small-noise distribution produced
  by subtracting two sums of random bits. It gives small integers around 0 (e.g.
  -2..2), which is the "error" in LWE/ML-KEM.
- **FO transform (Fujisaki-Okamoto)**: a construction that turns a weaker
  (IND-CPA) public-key encryption scheme into a KEM with stronger chosen-ciphertext
  security by re-encrypting during decapsulation and rejecting bad ciphertexts.
- **Implicit rejection**: when decapsulation detects an invalid/tampered
  ciphertext, ML-KEM does not return an error; it returns a pseudorandom 32-byte
  key derived from a secret value. This avoids leaking validity information.
- **KEM (Key Encapsulation Mechanism)**: a public-key scheme used to establish a
  shared secret key. The sender encapsulates to get (shared_secret, ciphertext);
  the receiver decapsulates the ciphertext to recover the same shared secret.

## Per-source-file guide

Each entry below lists: FIPS 203 reference, the math concept, a plain-English
explanation, and questions you should be able to answer (questions only).

### `src/math/mod.py`
- **FIPS 203 algorithm numbers:** none (supporting arithmetic; used by all FIPS algorithms).
- **Math concept:** modular reduction (including centered representatives).
- **Plain English:** ML-KEM arithmetic is done modulo `q = 3329`, so values wrap
  around a fixed range. `mod(a, q)` returns the canonical representative in
  `0 <= r < q`. `centered(r, q)` maps that value into a signed range around zero,
  which is useful for displaying small noise. Getting this wrong silently breaks
  every higher layer, so it is isolated and tested first.
- **Can I explain this?**
  1. What does `a mod q` mean, and why does ML-KEM fix `q = 3329`?
  2. Why is a centered representative helpful when looking at noise values?
  3. What goes wrong if a negative number is reduced incorrectly?
  4. Where do the results of `mod` show up in polynomial/NTT math?
  5. Why keep this as a tiny separate function instead of repeating `%` everywhere?

### `src/math/vec.py`
- **FIPS 203 algorithm numbers:** none (toy-LWE helper, not a FIPS 203 algorithm).
- **Math concept:** dot product and matrix-vector multiplication mod q.
- **Plain English:** The toy LWE scheme is written with vectors and matrices, so
  we need dot products and `A*s` in modular arithmetic. These helpers keep the
  textbook formula readable (`b = A*s + e mod q`) and make shape mistakes obvious.
  They are intentionally small and only support the toy path. ML-KEM itself uses
  polynomial vectors/matrices instead.
- **Can I explain this?**
  1. How does a dot product appear in the LWE equation `b = A*s + e`?
  2. What does a matrix-vector multiply compute, row by row?
  3. Why do we pass `q` into these helpers?
  4. What dimension/shape checks prevent silent bugs here?
  5. Why is this enough for toy LWE but not for ML-KEM's polynomial vectors?

### `src/lwe/textbook_lwe.py`
- **FIPS 203 algorithm numbers:** none (Regev-style toy LWE stepping stone, not FIPS 203).
- **Math concept:** Learning With Errors (LWE) public-key bit encryption; noise hides the secret.
- **Plain English:** This toy shows the core idea ML-KEM is built on: publish
  `A` and `b = A*s + e (mod q)`, where `s` is secret and `e` is small noise.
  Encrypting a bit adds `q/2` when the bit is 1; decryption subtracts `s*u` and
  the remaining term is close to 0 or `q/2` because the noise is small. It is
  intentionally insecure/small-parameter and only for learning. Real ML-KEM uses
  structured module-LWE over polynomial rings plus encoding/NTT/FO transform.
- **Can I explain this?**
  1. Why is `b = A*s + e (mod q)` easy to compute but hard to invert when `e` is unknown?
  2. What role does the small noise `e` play in security?
  3. Why does placing bit 1 near `q/2` help decryption?
  4. Why can decryption still work even though noise was added?
  5. What are the main differences between this toy and ML-KEM?

### `src/math/poly.py`
- **FIPS 203 algorithm numbers:** none directly (implements arithmetic in the ring used by FIPS 203 algorithms).
- **Math concept:** polynomials in `Z_q[x] / (x^256 + 1)`; add/sub/multiply (schoolbook reference).
- **Plain English:** ML-KEM works with degree-255 polynomials whose coefficients
  are mod `q`. Addition/subtraction are coefficient-wise. Multiplication is done
  modulo `x^256 + 1`, which means when powers reach `x^256` they wrap to `-1`
  (the negacyclic rule). The schoolbook multiplier is slow but simple, so it is
  kept as a reference/oracle for the faster NTT multiplier.
- **Can I explain this?**
  1. What does "reduce modulo `x^256 + 1`" mean in concrete coefficient terms?
  2. Why do coefficients wrap mod `q` while exponents wrap by `x^256 = -1`?
  3. Why is a simple schoolbook multiplier useful even if it is slow?
  4. How is a polynomial represented in this code?
  5. What invariant should every polynomial coefficient satisfy?

### `src/math/ntt.py`
- **FIPS 203 algorithm numbers:** Algorithm 9 (NTT), Algorithm 10 (MultiplyNTTs), Algorithm 11 (BaseCaseMultiply), Algorithm 12 (NTT^-1 / INTT) (FIPS 203 Section 4.3).
- **Math concept:** Number Theoretic Transform for fast negacyclic polynomial multiplication mod q.
- **Plain English:** The NTT is an FFT-like transform over integers mod `q` that
  turns polynomial multiplication into simpler pointwise work. FIPS 203 uses a
  256-point NTT with a base-case multiply because of the `x^256 + 1` structure.
  We compute NTTs, multiply in the NTT domain, then run inverse NTT to get back.
  The result must match schoolbook multiplication; tests enforce that.
- **Can I explain this?**
  1. Why is NTT faster than schoolbook multiplication for these polynomials?
  2. What does "pointwise multiplication in the NTT domain" mean?
  3. Why does ML-KEM need a base-case multiply instead of a full 256-way split?
  4. What is the role of inverse NTT after multiplication?
  5. How do we know the NTT implementation is correct (what do we compare it to)?

### `src/mlkem/encoding.py`
- **FIPS 203 algorithm numbers:** Algorithm 2 (BytesToBits), Algorithm 3 (BitsToBytes), Algorithm 5 (ByteEncode_d), Algorithm 6 (ByteDecode_d); compress/decompress (FIPS 203 eqs. 4.7/4.8, Section 4.2/4.2.1).
- **Math concept:** bit packing (LSB-first), integer encoding, lossy compression/decompression.
- **Plain English:** ML-KEM needs exact byte layouts so implementations interoperate.
  BitsToBytes/BytesToBits define the FIPS bit order (LSB first). ByteEncode/ByteDecode
  serialize 256 coefficients into bytes and back. Compress/Decompress map mod-q
  values to fewer bits and back (lossy), which shrinks ciphertexts but introduces
  small rounding error. For `d == 12`, ByteDecode also enforces the modulus check
  (coefficients must be < q).
- **Can I explain this?**
  1. What does "LSB-first" bit order mean, and why does it matter?
  2. Why is compression lossy, and why is that acceptable here?
  3. What does ByteEncode/ByteDecode guarantee about sizes?
  4. Why does the `d == 12` modulus/canonicality check matter for public keys?
  5. How is this different from the toy bit helpers in `textbook_lwe.py`?

### `src/mlkem/hashfns.py`
- **FIPS 203 algorithm numbers:** FIPS 203 Section 4.1 hash/XOF primitives (G, H, J, PRF) used by Algorithms 13-18.
- **Math concept:** cryptographic hashing / extendable-output functions (XOFs) as domain-separated building blocks.
- **Plain English:** ML-KEM uses standard hashes as building blocks with fixed
  roles: `G` (SHA3-512) expands seeds, `H` (SHA3-256) hashes public data, `J`
  (SHAKE256) derives the implicit-rejection key, and `PRF` (SHAKE256) expands
  seeds into pseudorandom bytes for sampling noise. Wrapping them by name makes
  the K-PKE/KEM code read like the spec and reduces parameter mistakes. These
  wrappers do not invent cryptography; they call Python's standard library.
- **Can I explain this?**
  1. What is the difference between a fixed-output hash and an XOF?
  2. Where are `G`, `H`, `J`, and `PRF` each used in the ML-KEM flow?
  3. Why does using named wrappers reduce spec-implementation mistakes?
  4. Why must the PRF include the nonce/counter byte?
  5. Why is hash correctness critical for KAT/ACVP compatibility?

### `src/mlkem/sampling.py`
- **FIPS 203 algorithm numbers:** Algorithm 7 (SampleNTT), Algorithm 8 (SamplePolyCBD); uses PRF (Section 4.1) / XOF input formatting per spec.
- **Math concept:** rejection sampling for uniform coefficients; centered binomial noise sampling.
- **Plain English:** ML-KEM needs two kinds of random-looking polynomials: uniform
  public-matrix polynomials and small-noise polynomials. SampleNTT reads SHAKE128
  output and rejection-samples 12-bit values below `q` to get uniform coefficients
  in NTT form. SamplePolyCBD turns PRF bytes into small centered coefficients by
  subtracting bit-sums. The byte/bit order must match FIPS 203 exactly or vectors
  will diverge.
- **Can I explain this?**
  1. Why does SampleNTT reject values >= q instead of reducing them mod q?
  2. How does CBD produce small centered values from random bits?
  3. Why is the exact byte/bit order important for KAT compatibility?
  4. What is the difference between uniform sampling and noise sampling here?
  5. Why does SampleNTT take `(rho, j, i)` as inputs?

### `src/mlkem/params.py`
- **FIPS 203 algorithm numbers:** FIPS 203 Table 2 / Section 8 parameter sets (ML-KEM-512/768/1024).
- **Math concept:** parameterization (module rank/noise/compression sizes) controlling security and sizes.
- **Plain English:** This file is the single source of truth for the numeric
  parameters `k, eta1, eta2, du, dv` (and fixed `n=256, q=3329`) for ML-KEM-512,
  ML-KEM-768, and ML-KEM-1024. It also computes expected key/ciphertext sizes.
  Keeping parameters isolated prevents accidental "almost ML-KEM" variants. The
  values are copied from FIPS 203, not invented.
- **Can I explain this?**
  1. What does `k` change in the scheme, and why is 1024 the highest level here?
  2. Which parameters affect noise, and which affect ciphertext/key sizes?
  3. Why should parameters be centralized instead of hard-coded across modules?
  4. What stays the same across ML-KEM-512/768/1024?
  5. How can a wrong parameter still produce "a working" but non-compliant scheme?

### `src/mlkem/kpke.py`
- **FIPS 203 algorithm numbers:** Algorithm 13 (K-PKE.KeyGen), Algorithm 14 (K-PKE.Encrypt), Algorithm 15 (K-PKE.Decrypt) ? FIPS 203 Section 5.2.
- **Math concept:** module-LWE public-key encryption (IND-CPA building block).
- **Plain English:** K-PKE is the encryption core inside ML-KEM. KeyGen creates a
  public matrix from a seed and publishes `t = A*s + e` (in NTT form) as the key.
  Encrypt uses fresh randomness/noise to hide a 32-byte message, producing a
  compressed ciphertext. Decrypt uses the secret to recover an approximate value
  and rounds/compresses back to the message bits. K-PKE alone is not the final
  CCA-secure KEM; ML-KEM wraps it.
- **Can I explain this?**
  1. What secret does K-PKE protect, and what does it publish?
  2. How is K-PKE related to the toy LWE scheme?
  3. Why are there two noise vectors (`e1`, `e2`) during encryption?
  4. Why does decryption work despite compression/noise?
  5. Why is K-PKE not used directly as the final CCA KEM?

### `src/mlkem/kem.py`
- **FIPS 203 algorithm numbers:** Algorithm 16 (ML-KEM.KeyGen_internal), Algorithm 17 (ML-KEM.Encaps_internal), Algorithm 18 (ML-KEM.Decaps_internal); uses FIPS 203 Section 7.2 encapsulation-key checks and Section 7.3 decapsulation-key checks.
- **Math concept:** Fujisaki-Okamoto (FO) transform for CCA-style protection; key/ciphertext validation; implicit rejection.
- **Plain English:** ML-KEM wraps K-PKE to make a safe key-encapsulation API.
  Encapsulation derives randomness from the message and public key, encrypts, and
  outputs a shared secret + ciphertext. Decapsulation decrypts, re-encrypts to
  verify the ciphertext, and returns the real shared secret only on match;
  otherwise it returns a pseudorandom key (implicit rejection) instead of an
  error. The API also rejects malformed keys/ciphertexts (wrong length, non-canonical
  ek coefficients, dk hash mismatch) with clear errors.
- **Can I explain this?**
  1. What security problem does the FO transform solve beyond K-PKE?
  2. Why does decapsulation re-encrypt the decrypted message?
  3. What is implicit rejection, and why is returning an error dangerous?
  4. Which input checks happen before decapsulation uses a key?
  5. Why are there deterministic `*_internal` functions and randomized wrappers?

### `src/mlkem/kat.py`
- **FIPS 203 algorithm numbers:** validates Algorithms 16-18 behavior against official/reference KAT vectors (FIPS 203 parameter sets 512/768/1024).
- **Math concept:** deterministic test-vector verification (reproducibility / spec conformance).
- **Plain English:** This harness parses known-answer test (KAT) files and checks
  that our implementation reproduces the expected keys/ciphertexts/shared secrets.
  Before using a KAT file it verifies its SHA-256 hash against recorded values so
  a modified or fake vector file cannot silently pass. It runs keygen, encaps,
  and decaps comparisons for every vector. Passing KATs is strong evidence of byte-
  exact FIPS 203 behavior, but not a proof of security.
- **Can I explain this?**
  1. Why are deterministic test vectors useful for crypto implementations?
  2. What does the SHA-256 file check protect against?
  3. Which three operations does each KAT vector validate?
  4. Why is "passes KATs" different from "is secure"?
  5. How would you run the full 300-vector gate locally?

### `src/mlkem/acvp.py`
- **FIPS 203 algorithm numbers:** validates Algorithm 16 (keyGen AFT) and Algorithms 17/18 (encap/decap AFT/VAL) against NIST ACVP FIPS 203 vectors; includes key-check cases aligned with Section 7.2/7.3.
- **Math concept:** independent conformance testing (known inputs/outputs + validation cases).
- **Plain English:** This harness loads NIST ACVP gen-val JSON vectors (pinned to a
  specific usnistgov/ACVP-Server commit and SHA-256 verified) and checks our
  implementation against them. It covers keygen, encapsulation, decapsulation
  (including modified-ciphertext implicit-rejection cases), and key-validation
  pass/fail cases. Using an independent official vector source reduces the risk
  that our tests and code were accidentally matched to the same wrong assumption.
  The file records provenance so results are auditable.
- **Can I explain this?**
  1. How is ACVP different from the pq-crystals/NIST-style KAT files?
  2. Why do we pin a commit and verify SHA-256 hashes for the vector files?
  3. What does a decapsulation "VAL" case with modified ciphertext test?
  4. What do the key-validation cases check?
  5. Why is an independent vector source valuable even when KATs already pass?

### `src/attacks/lattice.py` (attack-study support)
- **FIPS 203 algorithm numbers:** none (not part of ML-KEM; analysis/attack-study code).
- **Math concept:** LWE-to-lattice embedding and LLL basis reduction.
- **Plain English:** This module builds a small lattice that encodes a toy LWE
  instance and runs LLL to find short vectors, which can sometimes reveal the
  secret/error for tiny parameters. It exists to study how attack effort changes
  with dimension and noise, not to attack real ML-KEM. The implementation is pure
  Python for portability and learning. Its results must not be extrapolated into
  claims about ML-KEM-1024 security.
- **Can I explain this?**
  1. Why can an LWE problem be turned into a lattice short-vector problem?
  2. What does LLL try to do to a basis?
  3. Why does this toy attack not apply directly to real ML-KEM parameters?
  4. What does "recovered the secret" mean in this code?
  5. Why do we measure trends (scaling) instead of claiming breakability?

### `src/attacks/lwe_attack.py` (attack-study support)
- **FIPS 203 algorithm numbers:** none (not part of ML-KEM).
- **Math concept:** experimental attack harness (instance generation, LLL recovery attempt, metrics).
- **Plain English:** This script-facing module generates toy LWE instances,
  runs the lattice attack, and records whether the secret was recovered and how
  much work was needed. It supports the small scaling experiments reported in
  `reports/WEEK4_ATTACKS.md`. The point is to show why larger dimension/noise make
  attacks harder, in a measurable way. It is deliberately limited to small toy
  sizes so it runs on a normal machine.
- **Can I explain this?**
  1. What inputs define a toy LWE attack instance here?
  2. What does a "successful recovery" mean in the experiment?
  3. Why are small parameters used?
  4. Which metrics are reported (and which are not claimed)?
  5. How should these results be interpreted honestly?

### Package marker files (`src/__init__.py`, `src/math/__init__.py`, `src/mlkem/__init__.py`, `src/lwe/__init__.py`, `src/attacks/__init__.py`)
- **FIPS 203 algorithm numbers:** none.
- **Math concept:** none (Python package structure only).
- **Plain English:** These empty `__init__.py` files mark directories as Python
  packages so imports like `from mlkem.kem import ...` work when `src/` is on
  the import path. They contain no algorithm logic and no cryptographic
  decisions. Keeping them empty avoids side effects at import time. The real
  behavior lives in the modules listed above.
- **Can I explain this?**
  1. What does an `__init__.py` file do in a Python package?
  2. Why does this project set `pythonpath = ["src"]` for tests?
  3. Why is it good practice to keep package markers free of logic?
  4. Which module would you import for the public ML-KEM API?
  5. Where does the real implementation live relative to these marker files?

## Public API (the functions you would actually call)

```python
from mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from mlkem.kem import ml_kem_keygen, ml_kem_encaps, ml_kem_decaps

ek, dk = ml_kem_keygen(ML_KEM_768)      # generates randomness internally
shared_secret, ciphertext = ml_kem_encaps(ML_KEM_768, ek)
shared_secret2 = ml_kem_decaps(ML_KEM_768, dk, ciphertext)
assert shared_secret2 == shared_secret
```

- `ml_kem_keygen(params)` -> `(ek, dk)`
- `ml_kem_encaps(params, ek)` -> `(shared_secret, ciphertext)`
- `ml_kem_decaps(params, dk, ciphertext)` -> `shared_secret` (32 bytes)

There are also deterministic `*_internal` variants that take explicit randomness;
they exist for test-vector validation (KAT/ACVP) and should not be used as a
general-purpose API.

## Validation (what gives confidence this is correct)

- Official pq-crystals/NIST-style reference KATs: 100/100 per parameter set
  (300 total) ? `scripts/verify_kat.py` / `tests/test_kat.py`.
- NIST ACVP gen-val vectors (pinned usnistgov/ACVP-Server commit, SHA-256-verified):
  keyGen + encaps + decaps (incl. implicit rejection) + key-validation cases ?
  `tests/test_acvp.py`, provenance in `data/acvp/README.md`.
- Independent cross-check (limited): pyca/cryptography ML-KEM-768 interop
  (public-key/encaps/decaps; 768 only on this machine) ? `tests/test_crosscheck_cryptography.py`.
- Negative tests: wrong lengths, non-canonical encodings, tampered dk hash,
  tampered ciphertext => implicit rejection, wrong key/type errors.
- Seeded randomized round-trip/property tests across 512/768/1024.

Run everything:

```bash
python -m pytest --tb=short
python scripts/verify_kat.py
```

## What this project does NOT prove

- It does not prove ML-KEM is secure; it implements the spec and checks vectors.
- It does not measure or resist side channels.
- The attack study (`reports/WEEK4_ATTACKS.md`) is a toy, pure-Python LWE scaling
  demo on tiny parameters ? it shows the *direction* (more noise/dimension =
  harder), not real ML-KEM security.
