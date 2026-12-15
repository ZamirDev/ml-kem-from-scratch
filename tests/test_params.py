"""Tests for FIPS 203 parameter sets."""

from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024, PARAMS_BY_NAME


def test_ml_kem_1024_values_match_fips203_table():
    p = ML_KEM_1024
    assert p.name == "ML-KEM-1024"
    assert p.n == 256
    assert p.q == 3329
    assert p.k == 4
    assert p.eta1 == 2
    assert p.eta2 == 2
    assert p.du == 11
    assert p.dv == 5
    # FIPS 203 Table 2 sizes
    assert p.public_key_bytes == 1568
    assert p.secret_key_bytes == 3168
    assert p.ciphertext_bytes == 1568
    assert p.shared_secret_bytes == 32


def test_all_parameter_sets_sizes():
    # FIPS 203 Table 2 (encapsulation/decapsulation key/ciphertext sizes)
    expected = {
        "ML-KEM-512":  (2, 3, 2, 10, 4, 800, 1632, 768),
        "ML-KEM-768":  (3, 2, 2, 10, 4, 1184, 2400, 1088),
        "ML-KEM-1024": (4, 2, 2, 11, 5, 1568, 3168, 1568),
    }
    for name, (k, e1, e2, du, dv, ek, dk, ct) in expected.items():
        p = PARAMS_BY_NAME[name]
        assert (p.k, p.eta1, p.eta2, p.du, p.dv) == (k, e1, e2, du, dv)
        assert p.public_key_bytes == ek
        assert p.secret_key_bytes == dk
        assert p.ciphertext_bytes == ct
