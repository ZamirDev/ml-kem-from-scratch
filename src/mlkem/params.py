"""ML-KEM parameter sets (FIPS 203, Table 2 / Section 8).

This file is the single source of truth for numeric parameters.
Values are taken from FIPS 203 (final, Aug 2024) -- not guessed.

ML-KEM-1024 is the main target of this project:
  k = 4  -> 4 polynomial vectors -> dimension 4 * 256 = 1024
  n = 256, q = 3329
  eta1 = 2, eta2 = 2
  du = 11, dv = 5
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class MLKEMParams:
    """One ML-KEM parameter set (FIPS 203, Table 2).

    Pick one of the ready-made constants below (ML_KEM_512/768/1024) instead of
    constructing this yourself. The field names match the spec.

    Attributes:
        name: Parameter-set name ("ML-KEM-512/768/1024").
        k: Module rank (number of polynomials in a vector).
        eta1: CBD noise parameter for s, e, r, e1.
        eta2: CBD noise parameter for e2.
        du: Compression bits for u (ciphertext part).
        dv: Compression bits for v (ciphertext part).
        n: Ring degree (always 256).
        q: Modulus (always 3329).
    """
    name: str
    k: int      # module rank (number of polynomials in a vector)
    eta1: int   # CBD parameter for s, e, r, e1
    eta2: int   # CBD parameter for e2
    du: int     # compression bits for u
    dv: int     # compression bits for v

    # Fixed across all ML-KEM parameter sets (FIPS 203)
    n: int = 256
    q: int = 3329

    @property
    def public_key_bytes(self) -> int:
        """Size of the encapsulation key (ek) in bytes."""
        # ek = ByteEncode_12(t_hat) || rho  (32 bytes for rho)
        return 384 * self.k + 32

    @property
    def secret_key_bytes(self) -> int:
        """Size of the decapsulation key (dk) in bytes."""
        # dk = ek || ByteEncode_12(s_hat) || H(ek) || z
        return 768 * self.k + 96

    @property
    def ciphertext_bytes(self) -> int:
        """Size of the ciphertext in bytes."""
        # c = ByteEncode_du(Compress_du(u)) || ByteEncode_dv(Compress_dv(v))
        return 32 * (self.du * self.k + self.dv)

    @property
    def shared_secret_bytes(self) -> int:
        """Size of the shared secret in bytes (always 32)."""
        return 32


# FIPS 203 Table 2
ML_KEM_512 = MLKEMParams(name="ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4)
ML_KEM_768 = MLKEMParams(name="ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4)
ML_KEM_1024 = MLKEMParams(name="ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5)

PARAMS_BY_NAME = {
    p.name: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)
}
