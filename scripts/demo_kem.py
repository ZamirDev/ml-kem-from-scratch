"""Tiny end-to-end ML-KEM-1024 demo using the convenience API.

Run from the repo root:

    python scripts/demo_kem.py

Uses os.urandom for the seeds/message (unlike the deterministic KAT harness).
Educational only -- not constant-time, not for protecting real data.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.mlkem.kem import ml_kem_decaps, ml_kem_encaps, ml_kem_keygen  # noqa: E402
from src.mlkem.params import ML_KEM_1024  # noqa: E402


def main() -> None:
    p = ML_KEM_1024

    ek, dk = ml_kem_keygen(p)
    K, c = ml_kem_encaps(p, ek)
    K2 = ml_kem_decaps(p, dk, c)

    print(f"{p.name}")
    print(f"  ek: {len(ek)} bytes")
    print(f"  dk: {len(dk)} bytes")
    print(f"  ct: {len(c)} bytes")
    print(f"  shared secret match (K == K'): {K == K2}")

    bad = bytearray(c)
    bad[0] ^= 0x01
    K_bad = ml_kem_decaps(p, dk, bytes(bad))
    print(f"  tampered ciphertext -> different key: {K_bad != K}")
    print("  (no error raised: FIPS 203 implicit rejection)")


if __name__ == "__main__":
    main()
