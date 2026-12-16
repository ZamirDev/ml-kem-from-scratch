# The math behind this project — one consolidated note

This is a **reference note, not a lesson**: it says what mathematics each layer
of the project uses and *why the construction works*. It covers everything from
the toy LWE exercise in Week 1 to the KAT-verified ML-KEM implementation in Week
3 and the measured LWE attack-scaling study in Week 4.

**Framing:** this is educational code. Nothing here is "unbreakable". The
accurate claim is: **no efficient quantum attack is known** against ML-KEM at
the recommended parameters.

---

## 0. Map of the project

| Layer | Math used | Code |
|---|---|---|
| Toy LWE | modular arithmetic, vectors/matrices, CBD, Regev bit encryption | `src/math/mod.py`, `src/math/vec.py`, `src/lwe/textbook_lwe.py` |
| Ring | polynomials mod `x^256 + 1`, negacyclic multiplication | `src/math/poly.py` |
| NTT | roots of unity, bit-reversal, butterflies, base-case multiply | `src/math/ntt.py` |
| Sampling/representation | SHAKE XOFs, rejection sampling, CBD, LSB-first bits, compression | `src/mlkem/hashfns.py`, `src/mlkem/sampling.py`, `src/mlkem/encoding.py` |
| K-PKE | Module-LWE equations, re-encryption cancellation | `src/mlkem/kpke.py` |
| ML-KEM (FO) | hashes H/G/J, implicit rejection, CCA transform | `src/mlkem/kem.py` |
| Validation | deterministic seeds, SHA-256 integrity, exact byte comparison | `src/mlkem/kat.py` |
| Week 4 | lattices, SVP/CVP, LLL reduction, LWE embedding, cost scaling | `src/attacks/`, `experiments/lwe_attack_scaling.py` |

Parameters come from **FIPS 203** (`src/mlkem/params.py` is the single source of
truth). They are never guessed.

---

## 1. Modular arithmetic

`x mod q` is the remainder on a clock of size `q`. Values live in `0..q-1`.

- `25 mod 17 = 8`, `-1 mod 17 = 16`.
- **Centered form** writes the same value as the number closest to zero:
  `r = x mod q`; if `r > q//2`, use `r - q`. For `q=17`: `14 → -3`, `16 → -1`.
  Centered form reveals the true *size* of noise, which is what correctness
  arguments care about.

Arithmetic mod a prime `q` is a closed finite field: addition, subtraction,
multiplication and (for nonzero values) division all stay inside the set. That
is the foundation of lattice cryptography.

## 2. Vectors and matrices

- `vec_add`, `scalar_mul`: component-wise operations returning a vector.
- `dot`: multiply matching entries and sum into **one number**.
- Matrix-vector product `(A*s)[i]` = dot of row `i` with `s`.
- Transpose product `u = A^T*r` = weighted sum of the rows of `A`:
  `u = r[0]*row0 + r[1]*row1 + ...`. This is the form encryption uses.

Shape rule: `A` is `m x n`, `s` has length `n`, `r` has length `m`, `u` has
length `n`.

## 3. Probability: where the noise comes from

**Uniform** — every value equally likely. Used for the public matrix `A`.

**Centered binomial distribution CBD_eta** — the noise ML-KEM actually uses:

```
draw 2*eta fair bits
a = popcount(first eta bits)
b = popcount(last eta bits)
noise = a - b
```

Properties: range is exactly `-eta..eta` (a **hard bound**), mean 0, variance
`eta/2`. For `eta=2`:

| noise | -2 | -1 | 0 | +1 | +2 |
|---|---|---|---|---|---|
| probability | 1/16 | 4/16 | 6/16 | 4/16 | 1/16 |

(the numerators are row 4 of Pascal's triangle).

**Why bounded noise matters:** it gives a worst case we can reason about. A
Gaussian has infinite tails, so correctness is only probabilistic; with CBD the
error bound is exact. Noise must be **small** (legitimate decryption must still
work) but **nonzero** (otherwise `b = A*s` is just a solvable linear system).
That tension is why parameters are tuned.

Measured in `experiments/results/cbd_distribution_eta2.csv` (20,000 samples):
empirical frequencies match the table above.

---

## 4. Lattices, LWE, and the toy scheme

### Lattices

A lattice is all integer combinations of basis vectors:
`L = { i1*b1 + ... + in*bn }`. It is a regular grid of points.

- **SVP** (Shortest Vector Problem): find the shortest nonzero lattice point.
- **CVP** (Closest Vector Problem): given a target, find the nearest point.

Easy in 2D, believed hard in high dimension. Lattice reduction (LLL, BKZ)
turns a bad basis into a shorter, more orthogonal one — the core tool of Week 4.

### Learning With Errors

```
b = A*s + e   (mod q)
```

`A` (public random matrix), `b` (public), `s` (secret), `e` (small secret noise).
Without `e` this is linear algebra. With `e`, recovering `s` is a closest-vector
problem: `A*s` is *close to* `b`, and the short gap is exactly the "short vector"
attacks hunt for.

### Regev-style toy bit encryption

Encode a bit as `0` or `⌊q/2⌋` (opposite sides of the mod-`q` clock).

```
encrypt:  u = A^T*r          (r: small random 0/1 selector)
          v = b·r + bit*(q//2)
          ciphertext = (u, v)

decrypt:  p = v - s·u
```

**Why it works (the cancellation):**

```
v - s·u = (b·r + bit*q/2) - s·(A^T r)
        = ((A s + e)·r + bit*q/2) - s·(A^T r)
        = s·(A^T r) + e·r + bit*q/2 - s·(A^T r)
        = e·r + bit*q/2                       (mod q)
```

The secret-dependent terms cancel *exactly*. Only small noise plus the encoded
bit remains, so rounding recovers the bit when `|e·r| < q/4`.

Measured in `experiments/results/noise_correctness.csv` (`q=3329, n=8, m=16`):
failure rate 0% up to bound 100, ~1% at 200, ~15% at 400, ~45% at 800. Too much
noise hurts bit 0 and bit 1 equally, because both fail the same inequality.

A per-bit failure rate `eps` becomes `1 - (1-eps)^L` for an `L`-bit message, and
bit-by-bit encryption costs 8 ciphertexts per byte. That is why real systems use
a KEM to agree on one key and then a symmetric cipher for the data.

---

## 5. The ring `R_q = Z_q[x] / (x^256 + 1)`

ML-KEM replaces each scalar with a **polynomial** of 256 coefficients, and each
vector with a vector of polynomials.

```
f(x) = f0 + f1*x + ... + f255*x^255        (coefficients mod q = 3329)
```

The rule `x^256 = -1` (negacyclic) makes the ring finite. In schoolbook
multiplication, a product landing at degree `i+j >= 256` wraps to degree
`i+j-256` **with a minus sign**, because `x^(i+j) = -x^(i+j-256)`.

One ring element carries 256 coefficients at once, so the toy LWE style becomes
**Module-LWE** with rank `k`: the secret, noise and public matrix entries are
polynomials, and `k = 4` for ML-KEM-1024 gives effective dimension `4*256 =
1024`.

## 6. The NTT — multiplication without `256*256` products

Schoolbook multiplication costs 65,536 coefficient products. The NTT is the
polynomial analogue of the FFT: evaluate at known points, multiply pointwise,
interpolate back.

**Why it is a *partial* NTT here:** `q-1 = 3328 = 256*13`, so `256 | q-1` but
`512 ∤ q-1`. The field therefore has a primitive 256th root of unity,
`zeta = 17` (with `zeta^128 = -1` mod `q`), but no primitive 512th root. So
`x^256+1` splits into **128 quadratic factors** `x^2 - gamma`, not 256 linear
factors. The NTT output is 128 blocks of 2 coefficients.

Key details (all in `src/math/ntt.py`):

```
zetas[i]       = zeta ^ BitRev7(i)              for i = 0..127
gamma(block)   = zeta ^ (2*BitRev7(block) + 1)  (per-block constant)
base case:     (a0+a1 x)(b0+b1 x) mod (x^2 - gamma)
             = (a0*b0 + a1*b1*gamma) + (a0*b1 + a1*b0)*x
```

- `BitRev7` reverses the 7 low bits of a block index; it is what puts the
  twiddle factors in the order the iterative butterflies need.
- Forward NTT (Algorithm 9): Cooley–Tukey butterflies at lengths
  `128, 64, ..., 2`.
- Inverse NTT (Algorithm 10): Gentleman–Sande butterflies in reverse, then
  scale every coefficient by `128^-1 = 3303 mod 3329` (the transform is not
  normalised, so the inverse divides by 128).
- `multiply_ntts` does 128 independent degree-2 multiplications, each with its
  own `gamma`.

Measured in `experiments/results/ntt_vs_schoolbook.csv`: **9.17x faster** than
schoolbook, and both methods agree on every test input.

## 7. Sampling and representation (FIPS 203 details)

- **H** = SHA3-256, **J** = SHAKE256(·,32), **G** = SHA3-512 split into two
  32-byte halves, **PRF_eta** = SHAKE256(seed||nonce, `64*eta` bytes).
- **SampleNTT (Alg. 7):** expand `rho || j || i` with SHAKE128. Each 3 bytes give
  two 12-bit candidates; candidates `>= q` are rejected (~19%). Fill 256
  coefficients. `A[i][j] = SampleNTT(rho, j, i)` — note the index order `j,i`.
- **SamplePolyCBD (Alg. 8):** use the `64*eta` PRF bytes; each coefficient is
  `popcount(eta bits) - popcount(next eta bits)`.
- **Bit order:** FIPS 203 is **LSB-first within each byte**. The toy LWE helpers
  are MSB-first; the two are intentionally separate so the KEM matches the spec
  (and the KATs).

The matrix `A` is *expanded from a 32-byte seed* rather than stored, which is
why public keys are small. The seeds `d`, `z` and the message `m` fully determine
a KAT run.

## 8. Compression and byte encoding

```
Compress_d(x)   = round((2^d / q) * x) mod 2^d
Decompress_d(y) = round((q / 2^d) * y)
```

Compression is **lossy** — it drops low-order bits to shrink the ciphertext,
and its rounding error is part of the correctness budget. The round-trip error
satisfies approximately `|x - Decompress(Compress(x))| <= q / 2^(d+1)`:

| parameter | d | max error ≈ |
|---|---|---|
| `du` (512/768) | 10 | 1.63 |
| `du` (1024) | 11 | 0.81 |
| `dv` (512/768) | 4 | 104.0 |
| `dv` (1024) | 5 | 52.0 |

- **ByteEncode_d / ByteDecode_d:** pack 256 coefficients into `32*d` bytes,
  LSB-first. `d=12` stores values in `0..q-1`; a decoded coefficient `>= q` is
  rejected (non-canonical encoding check on public keys).
- Message bit `1` encodes to `ceil(q/2) = 1665`, bit `0` to `0`.

---

## 9. Module-LWE and K-PKE (FIPS 203 Algs. 13–15)

Parameters (FIPS 203 Table 2):

| set | k | eta1 | eta2 | du | dv | ek | dk | ct | failure prob. |
|---|---|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 2 | 3 | 2 | 10 | 4 | 800 | 1632 | 768 | 2^-138.8 |
| ML-KEM-768 | 3 | 2 | 2 | 10 | 4 | 1184 | 2400 | 1088 | 2^-164.8 |
| ML-KEM-1024 | 4 | 2 | 2 | 11 | 5 | 1568 | 3168 | 1568 | 2^-174.8 |

**KeyGen:** `rho, sigma = G(d || k)`; `A_hat` from `rho`; `s, e` from
CBD_eta1 via `PRF(sigma, nonce)`; `t_hat = A_hat*s_hat + e_hat`.

```
ek_pke = ByteEncode_12(t_hat) || rho
dk_pke = ByteEncode_12(s_hat)
```

**Encrypt(m; r):** `y` from CBD_eta1, `e1, e2` from CBD_eta2; `mu =
Decompress_1(m)`;

```
u = A^T*y + e1
v = t·y + e2 + mu
ct = ByteEncode_du(Compress_du(u)) || ByteEncode_dv(Compress_dv(v))
```

All matrix/vector products run in the NTT domain, then `intt` back.

**Decrypt:** decompress `u, v`, then

```
w = v - s·u
```

**Why decryption works (the ring-level cancellation):**

```
w = (t·y + e2 + mu + dv) - s·(A^T*y + e1 + du_err)
  = ((A*s + e)·y + e2 + mu + dv) - (s·A^T*y + s·e1 + s·du_err)
  = e·y + e2 - s·e1 + (dv - s·du_err) + mu
```

Because `(A*s)·y = s·(A^T*y)`, every secret-dependent term cancels. What is
left is a **sum of products of small polynomials** plus compression error. If
each coefficient of that error stays within roughly `q/4 = 832` of the encoded
value, `Compress_1(w)` recovers `m` exactly. Otherwise a decryption failure
occurs — the tiny probabilities in the table above.

Note the asymmetry: `dv` enters directly, while `du_err` is amplified through
multiplication by the secret. That is why the spec spends more bits on `u`
(`du=11`) than on `v` (`dv=5`) for ML-KEM-1024.

## 10. From K-PKE to ML-KEM: the Fujisaki–Okamoto transform

K-PKE is only CPA-secure. An attacker who submits modified ciphertexts and
observes decryption behaviour could learn about the secret. FO turns it into a
CCA-secure KEM by making decapsulation **re-encrypt and check its own work**.

**KeyGen (Alg. 16):**

```
(ek_pke, dk_pke) = K-PKE.KeyGen(d)
ek = ek_pke
dk = dk_pke || ek || H(ek) || z
```

`z` is the 32-byte implicit-rejection seed.

**Encaps (Alg. 17):**

```
(K, r) = G(m || H(ek))          # 64 bytes split in two
c      = K-PKE.Encrypt(ek, m, r)
return (K, c)                   # K is the 32-byte shared secret
```

**Decaps (Alg. 18):**

```
m'      = K-PKE.Decrypt(dk_pke, c)
(K', r')= G(m' || H(ek))                 # H(ek) is stored in dk
k_bar   = J(z || c)
c'      = K-PKE.Encrypt(ek, m', r')
if c' == c: return K'
else:       return k_bar                 # implicit rejection
```

**Why this gives CCA security:** for a *valid* ciphertext the recomputed `c'`
matches, so the caller gets the genuine key. For *any* modified ciphertext the
check fails and the caller gets `J(z||c)` — a pseudorandom value that depends on
the ciphertext but leaks nothing about `m'`, `s`, or which internal check
failed. The attacker sees the same behaviour (a 32-byte key, no error) for every
invalid input, so decryption failures cannot be used as an oracle. A real
implementation must also make this branch **constant-time**; ours does not.

The top-level convenience functions use `os.urandom` for `d, z, m`; the
`*_internal` functions take them explicitly and are deterministic.

## 11. How validation works

Because `d, z, m` determine everything, an official KAT can specify the exact
expected `pk, sk, ct, ss`. Our harness:

1. verifies the published SHA-256 of the vector file (so it cannot silently
   test modified or invented data);
2. runs `KeyGen(d,z)` and compares `pk`/`sk`;
3. runs `Encaps(ek,m)` and compares `ct`/`ss`;
4. runs `Decaps(dk,ct)` and compares `ss`.

Result: **300/300 official vectors pass** across all three sets.

---

## 12. Attack-scaling study (measured, toy parameters)

The toy LWE exercise shows *why* noise hides the secret. The attack-scaling study measures *how
much* noise is needed to defeat a lattice attack.

**Embedding.** From `b = A*s + e (mod q)` build the Kannan basis whose rows are
`q*e_i`, the columns of `A` (with an identity block), and `b` (with embedding
constant `K`). A combination with embedding coefficient `t` gives
`(q*z + t*b - A*s', s', t*K)`. For `t=1, s'=s` this is `(e, s, K)` — short
because all three pieces are small. Recovering `s` is now a shortest-vector
problem. **LLL** (or the stronger BKZ) reduces the basis to expose that vector.

**Scoring matters.** "Candidate explains all samples within the noise bound"
is not recovery: at high noise many wrong secrets also fit. The experiment
scores exact recovery of the planted secret and reports wrong-but-consistent
candidates separately.

**Measured at `q=257`, 5 trials/point** (full tables in
`reports/WEEK4_ATTACKS.md`):

| sweep | result |
|---|---|
| cost, `m=n+2`, noise 2, `n=4..28` | 3.9 ms → 1020 ms, fit `time ∝ n^2.86`; recovery 5/5 down to 0/5 at `n=28` |
| noise, `n=12, m=14` | exact recovery 5/5 at `B≤4`, 2/5 at `B=8`, 0/5 at `B≥16` |
| samples, `n=12`, noise 8 | 3/5 at `m=13` → 5/5 at `m=20` |

The noise threshold has a heuristic explanation: the lattice has
`det^(1/d) ≈ 17.77` and Gaussian-heuristic shortest length `≈ 22.34`, while the
planted vector's expected norm rises from `≈10.1` at `B=4` to `≈18.6` at `B=8`
and `≈35.8` at `B=16`. When it stops being unusually short, LLL stops finding
it.

This is plain LWE with `n ≤ 28` and LLL only. ML-KEM-1024's Module-LWE has
effective dimension `4 × 256 = 1024`, `q = 3329`, and CBD noise; its security
estimates use BKZ cost models, not extrapolation from this toy. No efficient
quantum attack is known for ML-KEM at recommended parameters.

## 13. Quick formula sheet

```
mod / centered     r = x mod q;  if r > q//2 then r - q
dot / mat-vec      (A*s)[i] = row_i . s;  u = A^T*r = sum(r[i]*row_i)
CBD_eta            popcount(eta bits) - popcount(next eta bits);  -eta..eta
LWE                b = A*s + e (mod q)                    [public (A,b), secret s]
toy dec            v - s.u = e.r + bit*(q//2)              succeeds if |e.r| < q/4
ring               x^256 = -1  ->  wrap with a minus sign
NTT                zetas = zeta^BitRev7(i); gamma = zeta^(2*BitRev7(b)+1)
                   intt scales by 128^-1 = 3303
Compress/Decomp    round((2^d/q)x) mod 2^d ; round((q/2^d)y);  err <= q/2^(d+1)
K-PKE dec          w = v - s.u = small_error + mu;  Compress_1(w) -> m
ML-KEM             K,r = G(m||H(ek));  c = Enc(ek,m,r)
                   bad c -> J(z||c)   (implicit rejection)
LWE embedding      (q*z + t*b - A*s', s', t*K);  t=1,s'=s -> (e,s,K) is short
attack scoring     exact planted-secret recovery, not "fits the samples"
```

**Sources:** NIST FIPS 203 (final, Aug 2024) for all constants and algorithms;
official KAT vectors generated from the pq-crystals/kyber reference
implementation; measured values from this repo's `experiments/results/`.
