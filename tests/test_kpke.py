"""Tests for K-PKE (FIPS 203 Algorithms 13-15).

Two kinds of checks:
  1. Round-trip and shape/size checks (our code agrees with itself).
  2. Cross-check against an independent, formula-level reference for a fixed
     seed (our code agrees with the spec's arithmetic as written).

Official NIST ACVP / KAT vectors are the Week 3 gate. These tests catch
ordering/packing bugs now so Week 3 is about wiring, not debugging.
"""

import hashlib

from src.math.ntt import Q
from src.mlkem.encoding import byte_decode, byte_encode
from src.mlkem.hashfns import G, PRF
from src.mlkem.kpke import kpke_decrypt, kpke_encrypt, kpke_keygen
from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from src.mlkem.sampling import sample_ntt, sample_poly_cbd


# ---------------------------------------------------------------------------
# Independent mini-reference (same formulas, separate code path)
# ---------------------------------------------------------------------------

def _ref_kpke_keygen(k, eta1, d):
    rho, sigma = G(d + bytes([k]))
    n = 0
    # A_hat
    A = [[sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]
    s = [sample_poly_cbd(eta1, PRF(eta1, sigma, n + i)) for i in range(k)]
    n += k
    e = [sample_poly_cbd(eta1, PRF(eta1, sigma, n + i)) for i in range(k)]
    # NTT
    from src.math.ntt import ntt, multiply_ntts
    from src.math.poly import poly_add
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(k):
        acc = e_hat[i][:]
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(A[i][j], s_hat[j]))
        t_hat.append(acc)
    ek = b"".join(byte_encode(p, 12) for p in t_hat) + rho
    dk = b"".join(byte_encode(p, 12) for p in s_hat)
    return ek, dk


def _ref_kpke_encrypt(k, eta1, eta2, du, dv, ek, m, r):
    from src.math.ntt import ntt, intt, multiply_ntts
    from src.math.poly import poly_add
    from src.mlkem.encoding import compress, decompress

    n = 0
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
    rho = ek[384 * k:384 * k + 32]
    A = [[sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]

    y = [sample_poly_cbd(eta1, PRF(eta1, r, n + i)) for i in range(k)]
    n += k
    e1 = [sample_poly_cbd(eta2, PRF(eta2, r, n + i)) for i in range(k)]
    n += k
    e2 = sample_poly_cbd(eta2, PRF(eta2, r, n))

    y_hat = [ntt(p) for p in y]
    # u = NTT^-1(A^T * y_hat) + e1
    u = []
    for i in range(k):
        acc = [0] * 256
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(A[j][i], y_hat[j]))
        u.append(poly_add(intt(acc), e1[i]))

    mu = [decompress(x, 1) for x in byte_decode(m, 1)]
    v_acc = [0] * 256
    for j in range(k):
        v_acc = poly_add(v_acc, multiply_ntts(t_hat[j], y_hat[j]))
    v = poly_add(poly_add(intt(v_acc), e2), mu)

    c1 = b"".join(byte_encode([compress(x, du) for x in poly], du) for poly in u)
    c2 = byte_encode([compress(x, dv) for x in v], dv)
    return c1 + c2


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_kpke_keygen_sizes():
    for p, ek_len, dk_len in [(ML_KEM_512, 800, 768),
                               (ML_KEM_768, 1184, 1152),
                               (ML_KEM_1024, 1568, 1536)]:
        d = bytes(range(32))
        ek, dk = kpke_keygen(p, d)
        assert len(ek) == ek_len
        assert len(dk) == dk_len
        # rho is the last 32 bytes of ek
        assert len(ek[-32:]) == 32


def test_kpke_roundtrip_all_params():
    for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024):
        d = bytes(range(32))
        m = bytes((i * 7 + 3) & 0xFF for i in range(32))
        r = bytes((255 - i) for i in range(32))
        ek, dk = kpke_keygen(p, d)
        c = kpke_encrypt(p, ek, m, r)
        assert len(c) == p.ciphertext_bytes
        m2 = kpke_decrypt(p, dk, c)
        assert m2 == m


def test_kpke_deterministic():
    p = ML_KEM_1024
    d = b"\x11" * 32
    m = b"\x22" * 32
    r = b"\x33" * 32
    ek1, dk1 = kpke_keygen(p, d)
    ek2, dk2 = kpke_keygen(p, d)
    assert ek1 == ek2 and dk1 == dk2
    c1 = kpke_encrypt(p, ek1, m, r)
    c2 = kpke_encrypt(p, ek2, m, r)
    assert c1 == c2


def test_kpke_different_randomness_gives_different_ciphertext():
    p = ML_KEM_768
    d = bytes(range(32))
    ek, dk = kpke_keygen(p, d)
    m = b"\x00" * 32
    c1 = kpke_encrypt(p, ek, m, bytes(range(32)))
    c2 = kpke_encrypt(p, ek, m, bytes(range(1, 33)))
    assert c1 != c2
    # but both decrypt to the same message
    assert kpke_decrypt(p, dk, c1) == m
    assert kpke_decrypt(p, dk, c2) == m


def test_kpke_matches_independent_reference():
    # Fixed vectors, independent formula-level reference above.
    for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024):
        d = bytes(range(32))
        m = bytes(reversed(range(32)))
        r = bytes((i * 31) % 256 for i in range(32))

        ek, dk = kpke_keygen(p, d)
        ek_r, dk_r = _ref_kpke_keygen(p.k, p.eta1, d)
        assert ek == ek_r
        assert dk == dk_r

        c = kpke_encrypt(p, ek, m, r)
        c_r = _ref_kpke_encrypt(p.k, p.eta1, p.eta2, p.du, p.dv, ek, m, r)
        assert c == c_r

        assert kpke_decrypt(p, dk, c) == m
