"""Known Answer Test (KAT) harness for ML-KEM.

Provenance
----------
The files in ``data/kat/`` were generated from the OFFICIAL pq-crystals/kyber
reference implementation (the commit where the ``standard`` branch was merged
into ``main``, commit 10b478fc3cc4ff6215eb0b6a11bd758bf0929cbd) using the NIST
PQCgenKAT generator. They were published in this gist:

    https://gist.github.com/itzmeanjan/c8f5bc9640d0f0bdd2437dfe364d7710

The SHA-256 hashes below are the ones published alongside those files. We
verify them before use, so this harness cannot silently test against modified
or invented vectors.

Each file contains 100 cases of seven hex fields::

    d = <32 bytes>      keygen seed
    z = <32 bytes>      implicit-rejection seed
    pk = <...>          encapsulation key  (ek)
    sk = <...>          decapsulation key  (dk)
    m = <32 bytes>      message
    ct = <...>          ciphertext
    ss = <32 bytes>     shared secret

This module is deliberately dependency-free (stdlib only) so it can be used
from tests and from the CLI script alike.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from src.mlkem.kem import (
    ml_kem_decaps_internal,
    ml_kem_encaps_internal,
    ml_kem_keygen_internal,
)
from src.mlkem.params import (
    ML_KEM_512,
    ML_KEM_768,
    ML_KEM_1024,
    MLKEMParams,
)

# Project root: src/mlkem/kat.py -> parents[2] is the repo root.
KAT_DIR = Path(__file__).resolve().parents[2] / "data" / "kat"

KAT_FILES: dict[MLKEMParams, str] = {
    ML_KEM_512: "ml_kem_512.kat",
    ML_KEM_768: "ml_kem_768.kat",
    ML_KEM_1024: "ml_kem_1024.kat",
}

# Published SHA-256 digests (see provenance note above).
KAT_SHA256: dict[str, str] = {
    "ml_kem_512.kat": "ff4efa2b73bafc459d6fb0557d90b05c4bc50cf5d02e30b383edf2e88fa969d8",
    "ml_kem_768.kat": "dcbe58987a95fdbb4823755c4ae42098a94d9d6cdc78829d5424dbbbcb7ce440",
    "ml_kem_1024.kat": "12eb413b3aaf8fc4b972f71a98e30906a21c77b13ac0ca0d972bc524d8f0b27b",
}

KAT_FIELDS = ("d", "z", "pk", "sk", "m", "ct", "ss")


@dataclass(frozen=True)
class KATVector:
    """One parsed KAT case. All fields are raw bytes."""

    d: bytes
    z: bytes
    pk: bytes
    sk: bytes
    m: bytes
    ct: bytes
    ss: bytes


@dataclass(frozen=True)
class KATResult:
    """Result of running one vector through the full KEM pipeline."""

    index: int
    keygen_ok: bool  # ek == pk and dk == sk
    encaps_ok: bool  # K == ss and c == ct
    decaps_ok: bool  # K' == ss

    @property
    def ok(self) -> bool:
        return self.keygen_ok and self.encaps_ok and self.decaps_ok


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_file_integrity(path: Path) -> None:
    """Raise ValueError if the KAT file hash differs from the published one."""
    name = Path(path).name
    expected = KAT_SHA256.get(name)
    if expected is None:
        raise ValueError(f"no published SHA-256 registered for {name!r}")
    actual = sha256_file(path)
    if actual != expected:
        raise ValueError(
            f"KAT file integrity check failed for {name}: "
            f"expected {expected}, got {actual}"
        )


def parse_kat_file(path: Path) -> list[KATVector]:
    """Parse a PQCgenKAT-style ``key = hexvalue`` file into KAT vectors."""
    path = Path(path)
    vectors: list[KATVector] = []
    current: dict[str, bytes] = {}

    def finish() -> None:
        if not current:
            return
        missing = [f for f in KAT_FIELDS if f not in current]
        if missing:
            raise ValueError(f"{path}: case {len(vectors)} missing {missing}")
        vectors.append(KATVector(**{f: current[f] for f in KAT_FIELDS}))
        current.clear()

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line:
            finish()
            continue
        if "=" not in line:
            raise ValueError(f"{path}:{lineno}: expected 'key = hexvalue'")
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key not in KAT_FIELDS:
            raise ValueError(f"{path}:{lineno}: unknown field {key!r}")
        if key in current:
            raise ValueError(f"{path}:{lineno}: duplicate field {key!r}")
        current[key] = bytes.fromhex(value)
    finish()
    return vectors


def verify_vector(params: MLKEMParams, vec: KATVector, index: int = 0) -> KATResult:
    """Run one KAT case through KeyGen -> Encaps -> Decaps and compare."""
    ek, dk = ml_kem_keygen_internal(params, vec.d, vec.z)
    keygen_ok = (ek == vec.pk and dk == vec.sk)

    k, c = ml_kem_encaps_internal(params, ek, vec.m)
    encaps_ok = (k == vec.ss and c == vec.ct)

    k2 = ml_kem_decaps_internal(params, dk, vec.ct)
    decaps_ok = (k2 == vec.ss)

    return KATResult(index, keygen_ok, encaps_ok, decaps_ok)


def verify_kat_file(
    params: MLKEMParams, path: Path | None = None, limit: int | None = None
) -> tuple[int, list[KATResult]]:
    """Verify a whole KAT file (or the first ``limit`` cases).

    Returns ``(total_cases_in_file, results)``. File integrity is checked
    first, always.
    """
    if path is None:
        path = KAT_DIR / KAT_FILES[params]
    path = Path(path)
    check_file_integrity(path)
    vectors = parse_kat_file(path)
    chosen = vectors if limit is None else vectors[:limit]
    return len(vectors), [verify_vector(params, v, i) for i, v in enumerate(chosen)]


def expected_sizes_for(params: MLKEMParams) -> dict[str, int]:
    """Sanity-check helper: field sizes a parsed vector must have."""
    return {
        "d": 32,
        "z": 32,
        "pk": params.public_key_bytes,
        "sk": params.secret_key_bytes,
        "m": 32,
        "ct": params.ciphertext_bytes,
        "ss": 32,
    }
