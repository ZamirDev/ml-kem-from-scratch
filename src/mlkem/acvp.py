"""NIST ACVP ML-KEM (FIPS 203) test-vector harness.

Source
------
Official NIST ACVP gen-val reference vectors:
  https://github.com/usnistgov/ACVP-Server
  path: gen-val/json-files/ML-KEM-keyGen-FIPS203/
        gen-val/json-files/ML-KEM-encapDecap-FIPS203/
  commit: c719d09ba78c58c8a2083f0967c23fafb2e088bc (master)

Downloaded 2026-12-15. Every file's SHA-256 is recorded in data/acvp/README.md
and verified before use, so modified or invented vectors cannot pass silently.

This module uses only the Python stdlib.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from src.mlkem.kem import (
    ml_kem_decaps_internal,
    ml_kem_encaps_internal,
    ml_kem_keygen_internal,
)
from src.mlkem.params import MLKEMParams, PARAMS_BY_NAME

ACVP_DIR = Path(__file__).resolve().parents[2] / "data" / "acvp"

# Published SHA-256 digests for the pinned ACVP-Server commit (see README.md).
ACVP_SHA256: dict[str, str] = {
    "ML-KEM-encapDecap-FIPS203/expectedResults.json": "47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122",
    "ML-KEM-encapDecap-FIPS203/internalProjection.json": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
    "ML-KEM-encapDecap-FIPS203/prompt.json": "ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d",
    "ML-KEM-encapDecap-FIPS203/registration.json": "757a5c1f79c1204fe9caaf88f3effc978f89f985cdae67450eeddc9b4fdd6975",
    "ML-KEM-keyGen-FIPS203/expectedResults.json": "f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f",
    "ML-KEM-keyGen-FIPS203/internalProjection.json": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "ML-KEM-keyGen-FIPS203/prompt.json": "41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec",
    "ML-KEM-keyGen-FIPS203/registration.json": "a8f94edf439d1fcb31e8e65e27426eb86ef8335b3a569b2be1cfe9f75460d271",
}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_acvp_integrity(base: Path = ACVP_DIR) -> None:
    """Raise ValueError if any pinned ACVP file is missing or hash-mismatched."""
    for rel, expected in ACVP_SHA256.items():
        path = base / rel
        if not path.is_file():
            raise ValueError(f"missing ACVP file: {rel}")
        actual = _sha256_file(path)
        if actual != expected:
            raise ValueError(
                f"ACVP integrity check failed for {rel}: "
                f"expected {expected}, got {actual}"
            )


def _load_json(base: Path, rel: str) -> dict:
    return json.loads((base / rel).read_text(encoding="utf-8"))


def _by_tcid(items: list[dict]) -> dict[int, dict]:
    return {int(item["tcId"]): item for item in items}


def _param(name: str) -> MLKEMParams:
    try:
        return PARAMS_BY_NAME[name]
    except KeyError as e:
        raise ValueError(f"unknown ACVP parameterSet {name!r}") from e


@dataclass(frozen=True)
class CaseResult:
    """Outcome of one ACVP test case.

    Attributes:
        case: Case category/name (e.g. ``keyGen/ML-KEM-768``).
        tc_id: ACVP test case id.
        ok: Whether the case passed.
        detail: Short failure reason (empty on success).
    """
    case: str
    tc_id: int
    ok: bool
    detail: str = ""


# ---------------------------------------------------------------------------
# keyGen (AFT)
# ---------------------------------------------------------------------------

def verify_keygen(base: Path = ACVP_DIR, limit_per_group: int | None = None) -> list[CaseResult]:
    """Verify NIST ACVP ML-KEM keyGen (AFT) vectors for all parameter sets.

    Args:
        base: Directory containing the downloaded ACVP JSON folders.
        limit_per_group: Optional max cases per group (for quick runs).

    Returns:
        List of :class:`CaseResult` records (one per test case).
    """
    check_acvp_integrity(base)
    prompt = _load_json(base, "ML-KEM-keyGen-FIPS203/prompt.json")
    expected = _load_json(base, "ML-KEM-keyGen-FIPS203/expectedResults.json")
    exp_groups = {g["tgId"]: _by_tcid(g["tests"]) for g in expected["testGroups"]}

    results: list[CaseResult] = []
    for group in prompt["testGroups"]:
        params = _param(group["parameterSet"])
        tests = group["tests"][:limit_per_group] if limit_per_group else group["tests"]
        for t in tests:
            tc = int(t["tcId"])
            exp = exp_groups[group["tgId"]][tc]
            ek, dk = ml_kem_keygen_internal(params, bytes.fromhex(t["d"]), bytes.fromhex(t["z"]))
            ok = ek == bytes.fromhex(exp["ek"]) and dk == bytes.fromhex(exp["dk"])
            detail = "" if ok else "ek/dk mismatch"
            results.append(CaseResult(f"keyGen/{params.name}", tc, ok, detail))
    return results


# ---------------------------------------------------------------------------
# encapsDecap (AFT encapsulation + VAL decapsulation)
# ---------------------------------------------------------------------------

def verify_encap_decap(
    base: Path = ACVP_DIR,
    limit_per_group: int | None = None,
    include_key_checks: bool = False,
) -> list[CaseResult]:
    """Verify encap/decap ACVP cases.

    - AFT groups (ek,m -> c,k): deterministic encapsulation.
    - VAL groups (dk,c -> k): decapsulation, including implicit-rejection cases.
    - VAL key-check groups (ek/dk -> testPassed): only when
      ``include_key_checks`` is True, because they require FIPS 203 input
      validation (task 2).
    """
    check_acvp_integrity(base)
    prompt = _load_json(base, "ML-KEM-encapDecap-FIPS203/prompt.json")
    expected = _load_json(base, "ML-KEM-encapDecap-FIPS203/expectedResults.json")
    exp_groups = {g["tgId"]: _by_tcid(g["tests"]) for g in expected["testGroups"]}

    results: list[CaseResult] = []
    for group in prompt["testGroups"]:
        params = _param(group["parameterSet"])
        tests = group["tests"][:limit_per_group] if limit_per_group else group["tests"]
        for t in tests:
            tc = int(t["tcId"])
            exp = exp_groups[group["tgId"]][tc]
            kind = group["testType"]

            if kind == "AFT":
                # Deterministic encapsulation.
                k, c = ml_kem_encaps_internal(
                    params, bytes.fromhex(t["ek"]), bytes.fromhex(t["m"])
                )
                ok = k == bytes.fromhex(exp["k"]) and c == bytes.fromhex(exp["c"])
                results.append(CaseResult(f"encapAFT/{params.name}", tc, ok,
                                          "" if ok else "c/k mismatch"))

            elif kind == "VAL" and "dk" in t and "c" in t:
                # Decapsulation (valid or modified ciphertext -> implicit reject).
                k = ml_kem_decaps_internal(
                    params, bytes.fromhex(t["dk"]), bytes.fromhex(t["c"])
                )
                ok = k == bytes.fromhex(exp["k"])
                results.append(CaseResult(f"decapVAL/{params.name}", tc, ok,
                                          "" if ok else "k mismatch"))

            elif kind == "VAL" and ("ek" in t or "dk" in t) and "c" not in t:
                # Encapsulation-key / decapsulation-key validation case.
                if not include_key_checks:
                    continue
                results.append(_verify_key_check_case(params, t, exp))

            else:
                raise ValueError(
                    f"unhandled ACVP case shape: tg={group['tgId']} "
                    f"type={kind} keys={sorted(t.keys())}"
                )
    return results


def _verify_key_check_case(params: MLKEMParams, t: dict, exp: dict) -> CaseResult:
    """One ACVP key-validation case (expects testPassed true/false)."""
    expected_pass = bool(exp["testPassed"])
    tc = int(t["tcId"])
    # ek-only group: encapsulation key check (modulus / type).
    if "ek" in t and "dk" not in t:
        ok = _ek_is_valid(params, bytes.fromhex(t["ek"])) == expected_pass
        return CaseResult(f"ekCheck/{params.name}", tc, ok,
                          "" if ok else f"expected testPassed={expected_pass}")
    # dk-only group: decapsulation key check (hash / type).
    if "dk" in t and "c" not in t:
        ok = _dk_is_valid(params, bytes.fromhex(t["dk"])) == expected_pass
        return CaseResult(f"dkCheck/{params.name}", tc, ok,
                          "" if ok else f"expected testPassed={expected_pass}")
    raise ValueError(f"unrecognized key-check case keys={sorted(t.keys())}")


def _ek_is_valid(params: MLKEMParams, ek: bytes) -> bool:
    """FIPS 203 encapsulation-key check: type (length) + modulus check."""
    # Local import so task-1 harness works before task-2 wiring is finalized.
    from src.mlkem.encoding import byte_decode, byte_encode

    if len(ek) != params.public_key_bytes:
        return False
    k = params.k
    try:
        for i in range(k):
            chunk = ek[384 * i : 384 * (i + 1)]
            decoded = byte_decode(chunk, 12)  # rejects coeff >= q
            if byte_encode(decoded, 12) != chunk:
                return False
    except Exception:
        return False
    return True


def _dk_is_valid(params: MLKEMParams, dk: bytes) -> bool:
    """FIPS 203 decapsulation-key check: type (length) + hash check."""
    from src.mlkem.hashfns import H

    if len(dk) != params.secret_key_bytes:
        return False
    k = params.k
    ek_pke = dk[384 * k : 768 * k + 32]
    h = dk[768 * k + 32 : 768 * k + 64]
    return H(ek_pke) == h
