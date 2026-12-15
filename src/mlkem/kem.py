"""ML-KEM (FIPS 203, Section 7) -- the actual Key Encapsulation Mechanism.

This is the FO-transformed, CCA-secure wrapper around K-PKE:
  - KeyGen_internal  (Algorithm 16)
  - Encaps_internal  (Algorithm 17)
  - Decaps_internal  (Algorithm 18)

The *_internal functions are deterministic (they take randomness as input).
The top-level wrappers generate randomness with os.urandom for convenience.

IMPORTANT: This is an educational implementation.
  - NOT constant-time (no side-channel hardening).
  - NOT a production cryptography library.
  - Correctness is being validated by tests and (later) official KATs.
"""

import os

from src.mlkem.encoding import byte_decode, byte_encode
from src.mlkem.hashfns import G, H, J
from src.mlkem.kpke import kpke_decrypt, kpke_encrypt, kpke_keygen
from src.mlkem.params import MLKEMParams


# ---------------------------------------------------------------------------
# Input checks (FIPS 203 type / modulus checks -- the cheap, essential ones)
# ---------------------------------------------------------------------------

def _check_ek(params: MLKEMParams, ek: bytes) -> None:
    expected = params.public_key_bytes
    if len(ek) != expected:
        raise ValueError(f"encapsulation key must be {expected} bytes")
    # Modulus/type check: encoded polynomial coefficients must decode and
    # re-encode canonically (i.e. no coefficient >= q). ByteDecode_12 already
    # rejects >= q, but we also require canonical re-encoding.
    k = params.k
    for i in range(k):
        chunk = ek[384 * i:384 * (i + 1)]
        decoded = byte_decode(chunk, 12)          # raises if any coeff >= q
        if byte_encode(decoded, 12) != chunk:
            raise ValueError("encapsulation key is not canonically encoded")


def _check_dk(params: MLKEMParams, dk: bytes) -> None:
    expected = params.secret_key_bytes
    if len(dk) != expected:
        raise ValueError(f"decapsulation key must be {expected} bytes")


def _check_ciphertext(params: MLKEMParams, c: bytes) -> None:
    expected = params.ciphertext_bytes
    if len(c) != expected:
        raise ValueError(f"ciphertext must be {expected} bytes")


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal
# ---------------------------------------------------------------------------

def ml_kem_keygen_internal(params: MLKEMParams, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """Deterministic ML-KEM key generation.

    Args:
        d: 32-byte seed.
        z: 32-byte implicit-rejection seed.

    Returns:
        (ek, dk)
    """
    if len(d) != 32:
        raise ValueError("d must be 32 bytes")
    if len(z) != 32:
        raise ValueError("z must be 32 bytes")

    ek_pke, dk_pke = kpke_keygen(params, d)
    ek = ek_pke
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 17: ML-KEM.Encaps_internal
# ---------------------------------------------------------------------------

def ml_kem_encaps_internal(params: MLKEMParams, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Deterministic ML-KEM encapsulation.

    Args:
        ek: encapsulation (public) key.
        m:  32-byte random message.

    Returns:
        (K, c) where K is the 32-byte shared key and c is the ciphertext.
    """
    _check_ek(params, ek)
    if len(m) != 32:
        raise ValueError("m must be 32 bytes")

    k, r = G(m + H(ek))
    c = kpke_encrypt(params, ek, m, r)
    # K is the shared secret
    return k, c


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 18: ML-KEM.Decaps_internal
# ---------------------------------------------------------------------------

def ml_kem_decaps_internal(params: MLKEMParams, dk: bytes, c: bytes) -> bytes:
    """ML-KEM decapsulation (implicit rejection).

    Returns the shared key K. On ciphertext mismatch it returns a pseudorandom
    key derived from (z, c) instead of raising -- this is the FO transform's
    implicit rejection, and it is required by FIPS 203.

    NOTE: this implementation is not constant-time.
    """
    _check_dk(params, dk)
    _check_ciphertext(params, c)

    k = params.k
    dk_pke = dk[0:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]

    m_prime = kpke_decrypt(params, dk_pke, c)
    k_prime, r_prime = G(m_prime + h)
    k_bar = J(z + c)
    c_prime = kpke_encrypt(params, ek_pke, m_prime, r_prime)

    # Implicit rejection: return k_bar when ciphertext does not round-trip.
    # A real implementation must make this selection constant-time.
    if c_prime != c:
        k_prime = k_bar
    return k_prime


# ---------------------------------------------------------------------------
# Convenience wrappers (randomness from the OS)
# ---------------------------------------------------------------------------

def ml_kem_keygen(params: MLKEMParams) -> tuple[bytes, bytes]:
    """Generate an ML-KEM keypair using os.urandom for d and z.

    Educational convenience wrapper. For deterministic / test use, call
    ml_kem_keygen_internal directly.
    """
    d = os.urandom(32)
    z = os.urandom(32)
    return ml_kem_keygen_internal(params, d, z)


def ml_kem_encaps(params: MLKEMParams, ek: bytes) -> tuple[bytes, bytes]:
    """Encapsulate using os.urandom for m.

    Returns (shared_key, ciphertext).
    """
    m = os.urandom(32)
    return ml_kem_encaps_internal(params, ek, m)


def ml_kem_decaps(params: MLKEMParams, dk: bytes, c: bytes) -> bytes:
    """Decapsulate (same as internal; no randomness needed)."""
    return ml_kem_decaps_internal(params, dk, c)
