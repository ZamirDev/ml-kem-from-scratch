# LinkedIn post draft (Week 4 update)

Last week I finished a from-scratch ML-KEM implementation that passes all 300
official known-answer vectors (512/768/1024). This week I asked a different
question: **how hard is the LWE problem underneath it, really?**

I built a small lattice-attack lab in pure Python — an LWE embedding lattice
plus LLL reduction — so it runs on plain Windows with no fpylll, WSL, or Colab.

Three measured results (toy parameters, q=257, 5 trials per point):

- **Cost grows fast.** Reducing lattices from n=4 to n=28 went from ~4 ms to
  ~1 second — roughly n^2.86.
- **Noise is the shield.** At n=12 the attack recovered the planted secret 5/5
  times with noise ≤4, 2/5 at noise 8, and 0/5 from noise 16 upward.
- **More samples help.** At noise 8, recovery went from 3/5 with 13 samples to
  5/5 with 20.

The most useful lesson wasn't in the expected results. My first "success"
metric asked whether a candidate secret explained the samples within the noise
bound. At high noise that test was wrong 4–5 times out of 5: many *incorrect*
secrets also fit. I switched to exact recovery of the planted secret and kept
the misleading metric as a separate column in the data. Measuring the right
thing changed the conclusion.

Charts:
- `reports/figures/cbd_distribution_eta2.png` — empirical noise matches the
  centered-binomial distribution.
- `reports/figures/noise_correctness.png` — decryption failure rises with noise.
- `reports/figures/lwe_attack_scaling.png` — cost, noise, and sample curves.

Honest framing: this is a toy study (n ≤ 28, LLL only). ML-KEM-1024 uses
module-LWE with effective dimension 1024; real security estimates use BKZ cost
models. Nothing here "breaks" ML-KEM, and I avoid the word unbreakable — the
accurate claim is that no efficient quantum attack is known.

Repo: https://github.com/ZamirDev/ml-kem-from-scratch

#cryptography #postquantum #MLKEM #learninginpublic #python
