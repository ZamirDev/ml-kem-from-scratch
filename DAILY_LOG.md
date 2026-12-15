# Daily Log

## How to use this log
After each session, record:
- **What we did**
- **What I understood**
- **What's unclear**
- **Where AI helped**

---

## Day 1
- **Date:** 2026-12-12
- **What we did:**
  - Set the 4-week plan (20 hrs/week, Windows, VS Code). Created repo skeleton `ml-kem-from-scratch/` (no crypto logic, just structure).
  - Learned modular arithmetic (mod q, usual remainder, centered representation mod 17).
  - Built `src/math/mod.py` (`mod`, `centered`) and `tests/test_mod.py`.
  - Learned vectors mod q: component-wise add, scalar multiply, dot product.
  - Built `src/math/vec.py` (`vec_add`, `scalar_mul`, `dot`) and `tests/test_vec.py`.
  - Learned matrix-vector multiply (A*s as row dot products).
  - Added `mat_vec_mul` and a test.
  - Learned the textbook LWE idea: `b = A*s + e (mod q)` (public key (A,b), secret s, small noise e).
  - Built `src/lwe/textbook_lwe.py` (keygen, encrypt_bit, decrypt_bit) and `tests/test_textbook_lwe.py`.
  - Did a noise/correctness example showing decryption fails when noise is too big.
- **What I understood:**
  - `x mod q` is the remainder after dividing x by q; result is in `0 <= r <= q-1`.
  - Centered representation maps upper-half values to negatives so "small noise" looks small (e.g. 14 mod 17 -> -3).
  - Dot product multiplies matching positions and sums to one number; vec_add keeps components as a list.
  - In LWE, `A*s` is mixable but solvable without noise; adding small noise `e` makes `s` hard to recover while still allowing decryption.
  - Decryption gives `p = e*r + bit*(q//2) mod q`; small noise keeps p near 0 or q/2.
- **What's unclear:**
  - The encrypt/decrypt formulas feel tricky to remember (especially A^T*r / dimensions and why cancellation works). Need more practice.
  - Why decrypt returned the wrong bit when noise was too big (need to restate clearly).
- **Where AI helped:**
  - Explained concepts with small mod-17 examples.
  - Checked my hand calculations and corrected mistakes (centered rep, dot product, noise/correctness).
  - Wrote repo scaffold and small helper/test code after I attempted the exercises; explained each line.

---

## Day 2
- **Date:** 2026-12-13
- **What we did:**
  - Extended toy LWE from one bit to whole messages (bit packing: `bytes_to_bits` / `bits_to_bytes`, `encrypt_message` / `decrypt_message`).
  - Cleaned up `decrypt_bit` (removed unused variables; distance now measured on the mod-q circle).
  - Ran a noise/correctness experiment (`experiments/noise_correctness.py`) that sweeps the noise bound and records the decryption failure rate. Averaged over 10 keys per noise level so the curve is honest.
  - Result table saved to `experiments/results/noise_correctness.csv`, graph to `reports/figures/noise_correctness.png`.
  - Added a centered binomial (CBD) sampler in `src/mlkem/sampling.py` with tests - first piece of the ML-KEM code path.
  - Tests: 19 passed.
- **What I understood:**
  - Encrypting a message = encrypt each bit separately with a fresh random selector `r`.
  - The failure condition for BOTH bit values is the same: decrypt fails when |e.r| pushes p more than q/4 away from its target.
  - As noise grows, failure rate goes 0% -> ~15% -> ~45% -> ~50% (coin flip).
  - One key can be lucky/unlucky; experiments must average over several keys.
- **What's unclear:**
  - Still want more practice with the A^T*r dimension bookkeeping.
  - CBD bit ordering: textbook version vs FIPS 203 Algorithm 8 exact byte layout (to pin in Week 2).
- **Where AI helped:**
  - Wrote the message-encryption wrappers and the experiment harness.
  - Diagnosed a weird experiment curve (a single unlucky key had a large mean noise) and fixed it by averaging over keys.

---

## Day 3 - Week 2 starts (code day)
- **Date:** 2026-12-13
- **What we did:**
  - Built the ring `Z_q[x]/(x^256+1)` in `src/math/poly.py`: add, sub, neg, schoolbook (negacyclic) multiply.
  - Wrote `tests/test_poly.py`, including the defining relation `x^255 * x = -1`.
  - Built the NTT in `src/math/ntt.py`: `bitrev7`, zeta table (`17^BitRev7(i) mod 3329`), forward `ntt`, `intt`, `multiply_ntts` with `base_case_multiply`, and `poly_mul_ntt`.
  - Wrote `tests/test_ntt.py`: root-of-unity checks, published zeta prefix, round trip, linearity, and NTT-vs-schoolbook equality on random AND small-coefficient inputs.
  - Ran `experiments/ntt_vs_schoolbook.py`: schoolbook 6.843 ms, NTT 0.746 ms -> 9.17x faster in pure Python, results identical.
  - Tests: 42 passed.
- **What I understood (so far, before the math lesson):**
  - The NTT is "evaluate at roots of unity, multiply pointwise, interpolate back".
  - `q = 3329` is `1 mod 256`, which is exactly why a 256th root of unity (17) exists.
  - ML-KEM's NTT is not a full 256-point transform: it produces 128 degree-2 blocks, so multiplication uses a two-coefficient base case.
  - The published `zetas` table starts `1, 1729, 2580, 3289, ...` and my computed table reproduces it, which is good evidence the ordering is spec-correct before KATs.
- **What's unclear (for tomorrow's math lesson):**
  - Why bit-reversal ordering appears at all, and why the output is bit-reversed.
  - Why the inverse NTT normalises by `128^-1` and not `256^-1`.
  - Why the block constant is `zeta^(2*BitRev7(i)+1)` and not just `zeta^i`.
- **Where AI helped:**
  - Wrote the ring and NTT implementations with tests first.
  - Caught the NTT/zeta-ordering risk early by testing against a published table prefix rather than only round-tripping.

---

## Day 4 - Week 2 (code day 2): K-PKE + FO/ML-KEM
- **Date:** 2026-12-15
- **What we did:**
  - Added FIPS 203 parameter sets in `src/mlkem/params.py` (single source of truth, Table 2 sizes/params for 512/768/1024).
  - Added FIPS 203 bit/byte encoding in `src/mlkem/encoding.py` (LSB-first BitsToBytes/BytesToBits, Compress/Decompress, ByteEncode/ByteDecode with d==12 non-canonical reject).
  - Added hash wrappers in `src/mlkem/hashfns.py` (H/G/J/PRF) and spec sampling in `src/mlkem/sampling.py` (SampleNTT Alg.7 + SHAKE128 rejection; SamplePolyCBD Alg.8 + PRF_eta). Kept the Week 1 toy CBD for old tests/experiment.
  - Built K-PKE in `src/mlkem/kpke.py` (Alg. 13-15): keygen/encrypt/decrypt on top of the ring+NTT.
  - Built ML-KEM (FO transform) in `src/mlkem/kem.py` (Alg. 16-18): KeyGen_internal / Encaps_internal / Decaps_internal with implicit rejection, plus os.urandom convenience wrappers.
  - Cross-checked SampleNTT/SamplePolyCBD, K-PKE, and ML-KEM outputs against an independent formula-level FIPS-203 reference on fixed seeds for all 3 parameter sets (matched). Also checked implicit-rejection key matches the reference.
  - Tests: 71 passed.
- **What I understood:**
  - K-PKE is the "math" encryption; ML-KEM wraps it with the Fujisaki-Okamoto transform so a bad ciphertext returns a pseudorandom key (implicit rejection) instead of leaking info.
  - The decapsulation key packs (dk_pke || ek || H(ek) || z) so decaps can re-encrypt and compare.
  - Byte/bit order and the A-matrix index order (rho || j || i) are easy places to be "self-consistent but wrong", so cross-checks matter before KATs.
- **What's unclear / next:**
  - Still need to validate against OFFICIAL NIST ACVP/ML-KEM known-answer test vectors (Week 3 gate) - the current cross-check is not the same thing as official KATs.
  - FO/CCA security intuition and the constant-time caveat deserve a real math/crypto lesson (tomorrow).
  - Need to wire the public convenience API shape to match the spec naming/usage cleanly and add a small CLI/demo.
- **Where AI helped:**
  - Implemented K-PKE + ML-KEM and wrote cross-checks against an independent reference to catch ordering/encoding bugs early.

---

## Day 5 - Week 3 (code): official KAT harness
- **Date:** 2026-12-15
- **What we did:**
  - Downloaded official KAT files from the gist that generated them from the pq-crystals/kyber reference implementation (commit where `standard` merged to `main`) using the NIST PQCgenKAT generator.
  - Verified SHA-256 of all 3 files against published digests (exact match). Files: 100 cases each, fields d/z/pk/sk/m/ct/ss.
  - Added `src/mlkem/kat.py`: parser, integrity check, field-size check, and KeyGen+Encaps+Decaps verification against each vector.
  - Added `tests/test_kat.py` (fast subset by default, `MLKEM_KAT_LIMIT` env var for full run) and `scripts/verify_kat.py` CLI for full verification.
  - Updated README with KAT provenance and commands.
- **What I understood:**
  - This is the real gate: our earlier cross-check was against an independent formula-level reference; KATs compare against the official implementation's exact bytes.
  - Hashing the vector files before use means we cannot accidentally validate against modified/invented data.
  - KAT input is the actual seeds (d, z, m), not precomputed keys, so it exercises the whole deterministic pipeline.
- **Results:**
  - `pytest`: 77 passed.
  - `python scripts/verify_kat.py`: 300/300 vectors PASS (100 per set; ~60s total). KeyGen, Encaps, and Decaps all match official output for ML-KEM-512/768/1024.
- **What's unclear / next:**
  - FO/CCA security intuition and implicit rejection deserve a proper math lesson (deferred).
  - Need a small demo/CLI showing the convenience API end-to-end.
  - Week 4: LWE attack scaling study + report (cut attack depth first if behind).
- **Where AI helped:**
  - Located and verified the official KAT source, built the harness, and ran the full 300-vector gate.
- Added `scripts/demo_kem.py`: tiny end-to-end ML-KEM-1024 demo (keygen -> encaps -> decaps) using the os.urandom convenience API, plus tampered-ciphertext implicit rejection. Verified: shared secret match True, tampered key differs, sizes 1568/3168/1568.
- Wrote `docs/MATH_SUMMARY.md`: one consolidated reference note covering ALL math in the project and how it works (mod arithmetic/vectors -> CBD probability -> lattices/LWE + toy cancellation proof -> ring Z_q[x]/(x^256+1) -> partial NTT with zeta=17, BitRev7, gamma blocks, 128^-1=3303 -> FIPS sampling + LSB-first bit order -> compress/decompress error bounds -> K-PKE cancellation identity -> FO transform + implicit rejection -> KAT validation -> Week 4 attack preview). No interactive lesson, just the written note requested.
- Verified facts before writing: q-1 = 3328 = 256*13 (so 256 | q-1 but 512 does not; zeta=17 is a primitive 256th root, zeta^128=-1); FIPS 203 failure rates 2^-138.8 / 2^-164.8 / 2^-174.8; bit 1 encodes to ceil(q/2)=1665.
- Fixed a wrong claim in `docs/MATH_NOTES.md` (it said q = 1 mod 512; corrected to q = 1 mod 256, 512 does not divide q-1).
- Linked both notes from README.
## Day 6
- **Date:** 2026-12-15
- **What we did:**
  - Started Week 4 despite fpylll being unavailable on Windows: wrote a pure-Python LLL so the study runs without WSL/Colab.
  - `src/attacks/lattice.py`: Kannan LWE embedding lattice (`q*I`, A columns, b row with embedding constant K), exact `Fraction` LLL, then an incremental float LLL (~25x faster) with the standard mu/norm swap updates; tests confirm fast and exact versions agree on small bases.
  - `src/attacks/lwe_attack.py`: seeded LWE instance generation, planted-secret verification, target-vector construction, candidate extraction from reduced rows, and the attack driver.
  - Added `tests/test_attacks_lattice.py` and `tests/test_attacks_lwe.py` (15 new tests; full suite now 92 passing).
  - `experiments/lwe_attack_scaling.py`: three sweeps (dimension cost, noise threshold, sample count) writing CSVs plus a 3-panel chart.
  - Wrote `reports/WEEK4_ATTACKS.md`, linked it from README, and updated the Week 4 section of `docs/MATH_SUMMARY.md` from preview to measured results.
- **What I understood:**
  - LWE secret recovery becomes a shortest-vector problem via the embedding lattice; the target is `(e, s, K)` and LLL exposes it only while it is unusually short.
  - Measurement trap found and fixed: "candidate fits samples within noise bound" is NOT recovery — at high noise 4-5/5 trials fit samples while recovering the *wrong* secret. Now scoring exact planted-secret recovery, with wrong-but-consistent reported separately.
  - Measured (q=257, 5 trials): cost 3.9 ms -> 1020 ms for n=4 -> 28 (fit n^2.86), recovery 5/5 at noise<=4, 2/5 at noise=8, 0/5 at noise>=16; more samples (m=20 vs 14) restore 5/5 at noise=8.
  - Gaussian heuristic explains the threshold: det^(1/27)=17.77, expected shortest ~22.34, planted norm ~10.1 (B=4) -> 18.6 (B=8) -> 35.8 (B=16).
  - Absolute timings from pure Python are not comparable to fpylll; only curve shapes transfer. ML-KEM-1024 is rank-4 module-LWE over degree-256 ring (effective dim 1024), q=3329 — no efficient quantum attack is known.
- **What's unclear / next:**
  - Optional follow-up: BKZ/fpylll in WSL/Colab to push the dimension boundary, and a formal security-estimate section using BKZ blocksize cost models.
  - Pending LinkedIn post draft about progress and the two Week 1-2 charts (now also the new attack chart).
- **Where AI helped:**
  - Diagnosed the weak success metric, implemented incremental LLL updates after the recompute-every-step version timed out, and verified the heuristic threshold against measured results.
