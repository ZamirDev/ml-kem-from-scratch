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
# Input checks (FIPS 203 Section 7.2 / 7.3)
# ---------------------------------------------------------------------------

def _check_ek(params: MLKEMParams, ek: bytes) -> None:
    """FIPS 203 encapsulation-key check: type (length) + modulus check.

    The modulus check decodes each 12-bit polynomial coefficient and rejects
    the key if any coefficient is >= q or not canonically encoded.
    """
    if not isinstance(ek, (bytes, bytearray)):
        raise TypeError("encapsulation key must be bytes")
    expected = params.public_key_bytes
    if len(ek) != expected:
        raise ValueError(
            f"encapsulation key must be {expected} bytes for {params.name}, got {len(ek)}"
        )
    # Modulus/type check (FIPS 203, Section 7.2): ByteDecode_12 rejects
    # coefficients >= q; also require canonical re-encoding.
    k = params.k
    for i in range(k):
        chunk = bytes(ek[384 * i:384 * (i + 1)])
        try:
            decoded = byte_decode(chunk, 12)
        except ValueError as e:
            raise ValueError(
                f"encapsulation key failed modulus check (non-canonical coefficient encoding): {e}"
            ) from e
        if byte_encode(decoded, 12) != chunk:
            raise ValueError("encapsulation key is not canonically encoded (modulus check failed)")


def _check_dk(params: MLKEMParams, dk: bytes) -> None:
    """FIPS 203 decapsulation-key check: type (length) + hash check.

    The hash check verifies the embedded H(ek) value matches the embedded
    encapsulation key (FIPS 203, Section 7.3). This is required before use.
    """
    if not isinstance(dk, (bytes, bytearray)):
        raise TypeError("decapsulation key must be bytes")
    expected = params.secret_key_bytes
    if len(dk) != expected:
        raise ValueError(
            f"decapsulation key must be {expected} bytes for {params.name}, got {len(dk)}"
        )
    k = params.k
    ek_pke = bytes(dk[384 * k:768 * k + 32])
    h = bytes(dk[768 * k + 32:768 * k + 64])
    if H(ek_pke) != h:
        raise ValueError(
            "decapsulation key hash check failed: embedded H(ek) does not match "
            "embedded encapsulation key (FIPS 203 Section 7.3)"
        )


def _check_ciphertext(params: MLKEMParams, c: bytes) -> None:
    """FIPS 203 ciphertext type check: length must match the parameter set."""
    if not isinstance(c, (bytes, bytearray)):
        raise TypeError("ciphertext must be bytes")
    expected = params.ciphertext_bytes
    if len(c) != expected:
        raise ValueError(
            f"ciphertext must be {expected} bytes for {params.name}, got {len(c)}"
        )


# ---------------------------------------------------------------------------
# FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal
# ---------------------------------------------------------------------------

def ml_kem_keygen_internal(params: MLKEMParams, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """Generate an ML-KEM keypair deterministically (FIPS 203 Alg. 16).

    This is the testable, no-randomness form used by official KAT/ACVP vectors.
    For normal use, prefer :func:`ml_kem_keygen`, which generates `d` and `z`
    securely with ``os.urandom``.

    Args:
        params: One of ``ML_KEM_512``, ``ML_KEM_768``, ``ML_KEM_1024``.
        d: 32-byte seed.
        z: 32-byte seed used for implicit rejection.

    Returns:
        ``(ek, dk)`` where ``ek`` is the encapsulation (public) key and ``dk``
        is the decapsulation (secret) key, as bytes.

    Raises:
        ValueError: If ``d`` or ``z`` is not exactly 32 bytes.
    """
    if len(d) != 32 or len(z) != 32:
        raise ValueError("d and z must be 32-byte seeds")
    ek_pke, dk_pke = kpke_keygen(params, d)
    ek = ek_pke
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


def ml_kem_keygen(params: MLKEMParams) -> tuple[bytes, bytes]:
    """Generate a fresh ML-KEM keypair (randomized convenience wrapper).

    Args:
        params: One of ``ML_KEM_512``, ``ML_KEM_768``, ``ML_KEM_1024``.

    Returns:
        ``(ek, dk)`` (encapsulation key, decapsulation key).

    Security note:
        This implementation is educational and not constant-time. Do not use it
        to protect real data.
    """
    return ml_kem_keygen_internal(params, os.urandom(32), os.urandom(32))


def ml_kem_encaps_internal(params: MLKEMParams, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a shared secret deterministically (FIPS 203 Alg. 17).

    This is the testable, no-randomness form used by official KAT/ACVP vectors.
    For normal use, prefer :func:`ml_kem_encaps`.

    Args:
        params: One of ``ML_KEM_512``, ``ML_KEM_768``, ``ML_KEM_1024``.
        ek: Encapsulation (public) key bytes.
        m: 32-byte random message.

    Returns:
        ``(shared_secret, ciphertext)`` ? both bytes. ``shared_secret`` is 32 bytes.

    Raises:
        ValueError: If ``ek`` has the wrong length, fails the FIPS 203 modulus/
            canonicality check, or ``m`` is not 32 bytes.
        TypeError: If ``ek`` is not bytes-like.
    """
    _check_ek(params, ek)
    if len(m) != 32:
        raise ValueError("m must be 32 bytes")
    k, r = G(m + H(ek))
    c = kpke_encrypt(params, ek, m, r)
    # shared key is k (32 bytes). (Spec also allows deriving from k; k is the key.)
    return k, c


def ml_kem_encaps(params: MLKEMParams, ek: bytes) -> tuple[bytes, bytes]:
    """Encapsulate: produce a shared secret and a ciphertext for a public key.

    This is the normal "sender" operation. Give it someone's encapsulation key
    (ek); it returns a fresh shared secret and a ciphertext to send to them.

    Args:
        params: One of ``ML_KEM_512``, ``ML_KEM_768``, ``ML_KEM_1024``.
        ek: Encapsulation (public) key bytes.

    Returns:
        ``(shared_secret, ciphertext)`` ? both bytes.

    Raises:
        ValueError: If ``ek`` is the wrong size or not a canonically encoded
            ML-KEM public key (FIPS 203 modulus check).
        TypeError: If ``ek`` is not bytes-like.

    Security note:
        Educational, not constant-time implementation. Do not use for real data.
    """
    return ml_kem_encaps_internal(params, ek, os.urandom(32))


def ml_kem_decaps_internal(params: MLKEMParams, dk: bytes, c: bytes) -> bytes:
    """Decapsulate a ciphertext deterministically (FIPS 203 Alg. 18).

    IMPORTANT behavior (implicit rejection): if the ciphertext is invalid or has
    been tampered with, this does **not** raise an error. It returns a
    pseudorandom 32-byte key derived from the secret ``z`` value. This prevents
    attackers from learning anything from error behavior. A wrong-length/malformed
    *key* or *ciphertext size* IS rejected with a clear error.

    Args:
        params: One of ``ML_KEM_512``, ``ML_KEM_768``, ``ML_KEM_1024``.
        dk: Decapsulation (secret) key bytes.
        c: Ciphertext bytes.

    Returns:
        The 32-byte shared secret. Equals the encapsulator's secret only when
        ``dk`` and ``c`` are the matching, untampered pair.

    Raises:
        ValueError: If ``dk``/``c`` have the wrong length, or ``dk`` fails the
            FIPS 203 hash check (embedded H(ek) mismatch).
        TypeError: If inputs are not bytes-like.
    """
    _check_dk(params, dk)
    _check_ciphertext(params, c)
    k = params.k

    dk_pke = dk[:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]

    m_prime = kpke_decrypt(params, dk_pke, c)
    k_prime, r_prime = G(m_prime + h)
    k_bar = J(z + c)

    c_prime = kpke_encrypt(params, ek_pke, m_prime, r_prime)
    if c_prime == c:
        return k_prime
    # implicit rejection: return pseudorandom key, do NOT raise
    return k_bar


def ml_kem_decaps(params: MLKEMParams, dk: bytes, c: bytes) -> bytes:
    """Decapsulate: recover the shared secret from a ciphertext.

    This is the normal "receiver" operation. Use the decapsulation key (dk) that
    matches the encapsulation key used by the sender.

    Args:
        params: One of ``ML_KEM_512``, ``ML_KEM_768``, ``ML_KEM_1024``.
        dk: Decapsulation (secret) key bytes.
        c: Ciphertext bytes.

    Returns:
        The 32-byte shared secret. If ``c`` was tampered with, a pseudorandom
        key is returned (implicit rejection) rather than an error ? this is
        required by FIPS 203 and is intentional.

    Raises:
        ValueError: If ``dk``/``c`` have the wrong length, or ``dk`` fails the
            FIPS 203 hash check.
        TypeError: If inputs are not bytes-like.

    Security note:
        Educational, not constant-time implementation. Do not use for real data.
    """
    return ml_kem_decaps_internal(params, dk, c)
