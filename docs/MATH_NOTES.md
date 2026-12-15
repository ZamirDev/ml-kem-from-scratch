# Math Notes — everything we learned (no code)

A revision sheet for the math behind the project. Written for someone who had not
seen modular arithmetic, vectors, or probability before this project.

**Disclaimer:** this is educational material for a toy/learning implementation.
Nothing here is "unbreakable". For ML-KEM the accurate statement is: **no efficient
quantum attack is known** at the recommended parameters.

---

## 1. Modular arithmetic

### Definition
`x mod q` = the **remainder** when you divide `x` by `q`.

- Result is always in `0, 1, 2, ..., q-1` (so `0 <= r < q`).
- Example: `25 mod 17 = 8`, because `25 = 1*17 + 8`.
- Example: `5 mod 17 = 5`, because `17` goes into `5` zero times.
- Example: `34 mod 17 = 0`.

### Negative numbers
For negative `x`, add `q` (or a multiple of it) until you land in `0..q-1`.

- `-5 mod 17 = 12` (because `-5 + 17 = 12`)
- `-1 mod 17 = 16`
- `-18 mod 17 = 16` (because `-18 + 34 = 16`)

### Centered representation
Same value, written as the number **closest to 0**.

For `q = 17` the usual range is `0..16`; the centered range is `-8..8`.

Rule:
1. Compute `r = x mod q` (usual remainder, `0 <= r < q`).
2. Let `half = q // 2` (integer division; `17 // 2 = 8`).
3. If `r > half`, subtract `q`: `r - q`. Otherwise keep `r`.

Examples (`q = 17`):
- `14 -> 14 > 8 -> 14 - 17 = -3`
- `16 -> 16 > 8 -> 16 - 17 = -1`
- `9  -> 9 > 8  -> 9 - 17 = -8`
- `8  -> 8 is not > 8 -> 8`
- `3  -> 3`

`14` and `-3` are the same point on a mod-17 clock. Centered form shows the true
size of small values, which is why it is used for noise.

### Why a fixed modulus
1. **Practical:** values stay in a finite range, so a computer can store and
   operate on them with bounded size.
2. **Structural:** mod a prime `q` gives a clean, closed arithmetic system, which
   is the foundation lattice schemes are built on.

---

## 2. Vectors mod q

A vector is an ordered list of numbers: `a = [2, 5, 14]`.

### Component-wise addition
Add matching positions, then reduce mod `q`.

```
[2, 5, 14] + [3, 16, 1] = [5, 21, 15] -> mod 17 -> [5, 4, 15]
```

### Scalar multiplication
Multiply every element by one number, then reduce mod `q`.

```
3 * [2, 5, 14] = [6, 15, 42] -> mod 17 -> [6, 15, 8]
```

### Dot product
Multiply matching positions, then **add everything into one number**, then reduce
mod `q`.

```
[2,5,14] . [3,16,1] = (2*3) + (5*16) + (14*1) = 6 + 80 + 14 = 100
100 mod 17 = 15
```

Key distinction:
- **vec_add** and **scalar_mul** return a **list**.
- **dot** returns a **single number**.

---

## 3. Matrices mod q

A matrix is a table of numbers, written as a list of rows.

### Matrix-vector multiply `A * s`
Each output element is the **dot product of one row of `A` with `s`**.

```
A = [[1, 2, 3],          s = [1, 2, 3]
     [4, 5, 6]]

row 0: (1*1) + (2*2) + (3*3) = 1 + 4 + 9  = 14 -> 14
row 1: (4*1) + (5*2) + (6*3) = 4 + 10 + 18 = 32 -> 32 mod 17 = 15

A * s = [14, 15]
```

Shape rule: if `A` is `m x n` and `s` has length `n`, the result has length `m`
(one entry per row).

### The transpose form `A^T * r` (used in encryption)
If `A` is `m x n` and `r` has length `m`, then `u = A^T * r` has length `n`.

Practical reading: **`u` is a weighted sum of the rows of `A`**:

```
u = r[0]*row0 + r[1]*row1 + ... + r[m-1]*row(m-1)   (mod q)
```

If `r` contains only 0s and 1s, this simply **adds the selected rows**.

Example (`q = 17`), `A = [[1,4],[6,2],[5,1]]`, `r = [1,1,0]`:

```
u = 1*[1,4] + 1*[6,2] + 0*[5,1] = [7, 6]
```

Why the shapes differ: `r` lives in the "number of samples" space (`m`), `u` lives
in the "secret" space (`n`).

---

## 4. Probability

### Uniform
Every value equally likely. `randrange(q)` gives each value in `0..q-1` with
probability `1/q`. Used for the public matrix `A` and the secret `s`.

### Centered binomial distribution (CBD)
The noise distribution ML-KEM actually uses. For each coefficient, with parameter
`eta`:

```
draw 2*eta fair bits
a = number of 1s in the first eta bits
b = number of 1s in the last  eta bits
noise = a - b
```

Properties:
- Range is exactly `-eta .. eta` (a **hard bound**, no rare huge values).
- Symmetric around 0, mean 0.
- Variance `eta / 2`.

**eta = 1** (2 bits per coefficient, 4 patterns):

| noise | probability |
|---|---|
| -1 | 1/4 |
| 0 | 2/4 |
| +1 | 1/4 |

**eta = 2** (4 bits per coefficient, 16 patterns):

| noise | probability |
|---|---|
| -2 | 1/16 |
| -1 | 4/16 |
| 0 | 6/16 |
| +1 | 4/16 |
| +2 | 1/16 |

The numerators `1, 4, 6, 4, 1` are row 4 of Pascal's triangle: CBD_eta is a
centered binomial(2*eta).

Note the small trap: `P(|noise| = 2) = 2/16`, because it includes **both** `+2`
and `-2`.

### Discrete Gaussian
Weights proportional to `exp(-x^2 / (2*sigma^2))`. Centered, but the tails never
truly end, so a very large value is possible (just unlikely). Used by older
lattice schemes; **not** used by ML-KEM.

### Why ML-KEM chooses CBD
The hard bound `|noise| <= eta` means the worst case is known in advance, so
correctness ("decryption never fails") can be **proved** with clean inequalities.
A Gaussian only gives a probabilistic statement.

### Why noise must be small *and* nonzero
- **Nonzero / unknown:** if `e = 0`, then `b = A*s` is just linear equations and
  `s` can be solved directly.
- **Small:** the legitimate decryptor must still be able to cancel `A*s` and read
  the message. Large noise breaks decryption.

Both the attacker and the legitimate user are affected by noise size, in opposite
directions — this tension is why parameters are tuned carefully.

---

## 5. Lattices

### Definition
A lattice is the set of all **integer combinations** of a set of basis vectors:

```
L = { i1*b1 + i2*b2 + ... + in*bn : all integers i1..in }
```

It is a regular grid of points with nothing in between.

### Example
`b1 = (3, 1)`, `b2 = (1, 2)`, point = `i*b1 + j*b2`:

- `(3,1)`, `(1,2)`, `(2,-1) = (3,1)-(1,2)`, `(1,-3) = (3,1)-2(1,2)`, `(0,0)`

Squared lengths: `10, 5, 5, 10`. The shortest nonzero vector has length² `= 5`.

### Same lattice, different bases
`{(1,2), (2,-1)}` generates exactly the same lattice as `{(3,1), (1,2)}`, but it
is shorter and closer to perpendicular — a **better basis**. Lattice reduction
(LLL, BKZ) transforms an ugly basis into a better one. That is the core operation
behind the attack experiments in Week 4.

### Axis-aligned example
`b1 = (2,0)`, `b2 = (0,3)` → points are `(2i, 3j)`, i.e. `x` even, `y` a multiple
of 3. `(2,0)` has length² 4, `(0,3)` has length² 9, `(2,3)` has length² 13,
`(6,3)` has length² 45. `(1,1)` is **not** in the lattice because `x` must be even.

### The hard problems
- **SVP** — Shortest Vector Problem: find the shortest nonzero vector.
- **CVP** — Closest Vector Problem: given a target, find the nearest lattice point.

Easy in 2D, believed hard in high dimension. Lattice-based cryptography rests on
this.

---

## 6. Learning With Errors (LWE)

### The equation
```
b = A * s + e   (mod q)
```

| Symbol | Meaning | Who knows it |
|---|---|---|
| `A` | random `m x n` matrix | public |
| `b` | resulting vector, length `m` | public |
| `s` | secret vector, length `n` | **secret** |
| `e` | small noise vector, length `m` | **secret** |

Public key: `(A, b)`. Secret key: `s`.

### Why it is hard
- **Without noise** (`b = A*s`): it is a linear system mod `q`. Solvable.
- **With noise**: the equations are each slightly off by an unknown small amount.
  Rewriting, `A*s` is *close to* `b` — a closest-vector (CVP) problem. The short
  gap `e` is exactly what lattice algorithms hunt for.

So the same small `e` that hides `s` is also the "short vector" the attack looks
for.

### The toy bit-encryption scheme (Regev-style)
Encode a bit: bit 0 → `0`, bit 1 → `floor(q/2)` (halfway around the mod-`q` clock).

Encrypt:
```
pick a small random selector r
u = A^T * r                 (adds selected rows of A)
v = (b . r) + bit * (q//2)  (mod q)
ciphertext = (u, v)
```

Decrypt:
```
p = v - s . u   (mod q)
```
Then decide: is `p` closer to `0` or to `q//2`?

### Why decryption works (the cancellation)
```
v - s.u = (b.r + bit*q/2) - s.(A^T r)
        = ((A s + e).r + bit*q/2) - s.(A^T r)
        = s.(A^T r) + e.r + bit*q/2 - s.(A^T r)
        = e.r + bit*q/2                      (mod q)
```

The `s.(A^T r)` terms cancel exactly. What remains is **small noise + the bit
encoding**.

### Correctness condition
Decryption succeeds when the leftover noise is small compared with the distance
between the two targets:

```
|e . r| < q / 4        (approximately)
```

Because `e.r` is a sum of selected noise values, its worst case is bounded by
`sum |e_i|` over selected rows. That bound is what a hard-bounded noise
distribution makes provable.

Observed behaviour in the toy experiment (q=3329, n=8, m=16):

| noise bound | failure rate |
|---|---|
| 0 – 100 | 0% |
| 200 | ~1% |
| 400 | ~15% |
| 800 | ~45% |
| 1600 | ~50% (coin flip) |

Also: too much noise hurts bit 0 and bit 1 **at the same time**, because both fail
by the same condition `|e.r| > q/4`.

### Message-level effect
Per-bit failure rate `eps` stays constant, but the chance that a message of `L`
bits has at least one wrong bit is:

```
1 - (1 - eps)^L
```

Longer messages are more fragile even though each bit is equally reliable.
Separately, encrypting bit-by-bit makes ciphertext size **linear** in message
length (8 ciphertexts per byte). This is why real systems use a KEM to agree on
one key and then encrypt data with a symmetric cipher.

---

## 7. How this connects to ML-KEM-1024

The toy scheme above works on **vectors** of numbers mod `q`. ML-KEM replaces each
number with a **polynomial**, and each vector with a vector of polynomials:

- Ring: `Z_q[x] / (x^256 + 1)` — polynomials of degree < 256, with
  `x^256 = -1`. One ring element holds 256 coefficients at once.
- `q = 3329`, and `q - 1 = 3328 = 256 * 13`: so `256` divides `q-1` (there is a
  primitive 256th root of unity, `zeta = 17`) but `512` does not. That is what
  allows the fast NTT (Number Theoretic Transform) and why it splits into 128
  degree-2 blocks instead of 256 linear factors.
- ML-KEM-1024 uses `k = 4` such polynomials, so the effective dimension is
  `4 * 256 = 1024`.
- Noise comes from CBD with a spec-defined `eta`; parameters must be read from
  **FIPS 203**, not guessed.
- The bit-encryption scheme becomes **K-PKE**, and then the Fujisaki-Okamoto
  transform turns it into a full KEM (key encapsulation) using SHA3/SHAKE.

All of that gets built and validated against official known-answer test vectors in
Weeks 2-3.

---

## 8. Formula cheat sheet

```
mod:            x mod q  in  0 .. q-1
centered:       r = x mod q;  if r > q//2 then r - q
dot:            a.b = sum(a[i]*b[i]) mod q
mat-vec:        (A*s)[i] = row_i . s mod q          (len(s) = cols of A)
transpose-vec:  u = A^T*r = sum(r[i]*row_i) mod q   (len(r) = rows of A)

CBD:            noise = popcount(first eta bits) - popcount(last eta bits)
                range -eta..eta, variance eta/2

LWE:            b = A*s + e (mod q)      public (A,b), secret s
encrypt bit:    u = A^T*r,  v = b.r + bit*(q//2)
decrypt:        p = v - s.u = e.r + bit*(q//2)
decides:        p closer to 0  -> bit 0
                p closer to q//2 -> bit 1
succeeds when:  |e.r| < q/4
```
