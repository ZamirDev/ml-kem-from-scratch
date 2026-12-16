"""K-PKE: the public-key encryption scheme inside ML-KEM (FIPS 203, Section 5.2).

K-PKE is NOT the final KEM. It is the building block:
  - ML-KEM.KeyGen uses K-PKE.KeyGen
  - ML-KEM.Encaps/Decaps use K-PKE.Encrypt/Decrypt plus the Fujisaki-Okamoto
    transform (to get CCA security)

This module works with "vectors of polynomials" (length k) and "matrices of
polynomials" (k x k). We represent them as plain Python lists:
  poly   = list[int]           length 256
  vector = list[poly]          length k
  matrix = list[list[poly]]    k x k

All polynomial arithmetic is in Z_q[x]/(x^256 + 1), q = 3329.
"""

from src.math.ntt import N, Q, intt, multiply_ntts, ntt
from src.math.poly import poly_add
from src.mlkem.encoding import byte_decode, byte_encode, compress, decompress
from src.mlkem.hashfns import G, PRF
from src.mlkem.params import MLKEMParams
from src.mlkem.sampling import sample_ntt, sample_poly_cbd


# ---------------------------------------------------------------------------
# Small polynomial-vector helpers
# ---------------------------------------------------------------------------

def _vec_add(a: list[list[int]], b: list[list[int]]) -> list[list[int]]:
    return [poly_add(x, y) for x, y in zip(a, b)]


def _mat_vec_mul_ntt(mat_hat: list[list[list[int]]],
                     vec_hat: list[list[int]]) -> list[list[int]]:
    """(mat_hat * vec_hat) where both operands are already in NTT domain."""
    k = len(vec_hat)
    out = [[0] * N for _ in range(k)]
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(mat_hat[i][j], vec_hat[j]))
        out[i] = acc
    return out


def _mat_t_vec_mul_ntt(mat_hat: list[list[list[int]]],
                       vec_hat: list[list[int]]) -> list[list[int]]:
    """(mat_hat^T * vec_hat) in NTT domain."""
    k = len(vec_hat)
    out = [[0] * N for _ in range(k)]
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            # transpose: use mat_hat[j][i] instead of mat_hat[i][j]
            acc = poly_add(acc, multiply_ntts(mat_hat[j][i], vec_hat[j]))
        out[i] = acc
    return out


def _dot_ntt(a_hat: list[list[int]], b_hat: list[list[int]]) -> list[int]:
    """Dot product of two NTT-domain vectors -> NTT-domain polynomial."""
    acc = [0] * N
    for x, y in zip(a_hat, b_hat):
        acc = poly_add(acc, multiply_ntts(x, y))
    return acc


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 13: K-PKE.KeyGen
# ---------------------------------------------------------------------------

def kpke_keygen(params: MLKEMParams, d: bytes) -> tuple[bytes, bytes]:
    """Generate a K-PKE key pair (FIPS 203 Alg. 13).

    K-PKE is the IND-CPA PKE inside ML-KEM (not the final KEM).

    Args:
        params: ML-KEM parameter set.
        d: 32-byte random seed.

    Returns:
        ``(ek_pke, dk_pke)`` as bytes.
    """
    if len(d) != 32:
        raise ValueError("d must be 32 bytes")
    k = params.k

    rho, sigma = G(d + bytes([k]))
    n = 0

    # A_hat[i][j] = SampleNTT(rho || j || i)   (FIPS 203 Alg. 13)
    a_hat = [[None] * k for _ in range(k)]
    for i in range(k):
        for j in range(k):
            a_hat[i][j] = sample_ntt(rho, j, i)

    s = [None] * k
    for i in range(k):
        s[i] = sample_poly_cbd(params.eta1, PRF(params.eta1, sigma, n))
        n += 1

    e = [None] * k
    for i in range(k):
        e[i] = sample_poly_cbd(params.eta1, PRF(params.eta1, sigma, n))
        n += 1

    s_hat = [ntt(poly) for poly in s]
    e_hat = [ntt(poly) for poly in e]

    t_hat = _vec_add(_mat_vec_mul_ntt(a_hat, s_hat), e_hat)

    ek_pke = b"".join(byte_encode(poly, 12) for poly in t_hat) + rho
    dk_pke = b"".join(byte_encode(poly, 12) for poly in s_hat)
    return ek_pke, dk_pke


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 14: K-PKE.Encrypt
# ---------------------------------------------------------------------------

def kpke_encrypt(params: MLKEMParams, ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    """Encrypt a 32-byte message under a K-PKE public key (FIPS 203 Alg. 14).

    Args:
        params: ML-KEM parameter set.
        ek_pke: Encryption key (``384*k + 32`` bytes).
        m: 32-byte message.
        r: 32-byte randomness seed.

    Returns:
        Ciphertext bytes (``32*(du*k + dv)``).
    """
    k = params.k
    expected_ek = 384 * k + 32
    if len(ek_pke) != expected_ek:
        raise ValueError(f"ek_pke must be {expected_ek} bytes")
    if len(m) != 32:
        raise ValueError("m must be 32 bytes")
    if len(r) != 32:
        raise ValueError("r must be 32 bytes")

    n = 0
    # unpack ek: k polynomials (12-bit each, 384 bytes) + 32-byte rho
    t_hat = [byte_decode(ek_pke[384 * i:384 * (i + 1)], 12) for i in range(k)]
    rho = ek_pke[384 * k:384 * k + 32]

    # regenerate A_hat from rho (same as keygen)
    a_hat = [[None] * k for _ in range(k)]
    for i in range(k):
        for j in range(k):
            a_hat[i][j] = sample_ntt(rho, j, i)

    y = [None] * k
    for i in range(k):
        y[i] = sample_poly_cbd(params.eta1, PRF(params.eta1, r, n))
        n += 1

    e1 = [None] * k
    for i in range(k):
        e1[i] = sample_poly_cbd(params.eta2, PRF(params.eta2, r, n))
        n += 1

    e2 = sample_poly_cbd(params.eta2, PRF(params.eta2, r, n))

    y_hat = [ntt(poly) for poly in y]

    # u = NTT^{-1}(A_hat^T * y_hat) + e1
    u = [intt(poly_hat) for poly_hat in _mat_t_vec_mul_ntt(a_hat, y_hat)]
    u = _vec_add(u, e1)

    # mu = Decompress_1(ByteDecode_1(m))
    mu = [decompress(x, 1) for x in byte_decode(m, 1)]

    # v = NTT^{-1}(t_hat^T * y_hat) + e2 + mu
    v = intt(_dot_ntt(t_hat, y_hat))
    v = poly_add(v, e2)
    v = poly_add(v, mu)

    c1 = b"".join(byte_encode([compress(x, params.du) for x in poly], params.du)
                  for poly in u)
    c2 = byte_encode([compress(x, params.dv) for x in v], params.dv)
    return c1 + c2


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 15: K-PKE.Decrypt
# ---------------------------------------------------------------------------

def kpke_decrypt(params: MLKEMParams, dk_pke: bytes, c: bytes) -> bytes:
    """Decrypt a K-PKE ciphertext (FIPS 203 Alg. 15).

    Args:
        params: ML-KEM parameter set.
        dk_pke: Decryption key (``384*k`` bytes).
        c: Ciphertext (``32*(du*k + dv)`` bytes).

    Returns:
        Decrypted 32-byte message.
    """
    k = params.k
    expected_dk = 384 * k
    expected_c = 32 * (params.du * k + params.dv)
    if len(dk_pke) != expected_dk:
        raise ValueError(f"dk_pke must be {expected_dk} bytes")
    if len(c) != expected_c:
        raise ValueError(f"ciphertext must be {expected_c} bytes")

    c1_len = 32 * params.du * k
    c1 = c[:c1_len]
    c2 = c[c1_len:]

    u = []
    for i in range(k):
        start = i * 32 * params.du
        end = start + 32 * params.du
        u.append([decompress(x, params.du)
                  for x in byte_decode(c1[start:end], params.du)])

    v = [decompress(x, params.dv) for x in byte_decode(c2, params.dv)]

    s_hat = [byte_decode(dk_pke[384 * i:384 * (i + 1)], 12) for i in range(k)]

    # w = v - NTT^{-1}(s_hat^T * NTT(u))
    u_hat = [ntt(poly) for poly in u]
    inner = intt(_dot_ntt(s_hat, u_hat))
    w = [(vv - ii) % Q for vv, ii in zip(v, inner)]

    m = byte_encode([compress(x, 1) for x in w], 1)
    return m
