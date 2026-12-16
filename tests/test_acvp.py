"""NIST ACVP ML-KEM (FIPS 203) reference vectors.

Source (fetched, pinned): usnistgov/ACVP-Server
  gen-val/json-files/ML-KEM-keyGen-FIPS203/
  gen-val/json-files/ML-KEM-encapDecap-FIPS203/
  commit c719d09ba78c58c8a2083f0967c23fafb2e088bc (master, 2026-12-15)

The harness verifies each JSON file's recorded SHA-256 before use.
We run the required cases: keyGen AFT, encapsulation AFT, decapsulation VAL
(including modified-ciphertext / implicit-rejection cases). The ACVP
encapsulation-key / decapsulation-key validation groups are covered by
task 2 (FIPS 203 input checks), not here.
"""

import pytest

from src.mlkem.acvp import check_acvp_integrity, verify_encap_decap, verify_keygen
from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024

ALL = {p.name for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}


def test_acvp_files_have_recorded_hashes():
    check_acvp_integrity()  # raises on mismatch/missing


def test_acvp_keygen_aft_all_parameter_sets():
    results = verify_keygen()
    assert results
    assert {r.case.split("/", 1)[1] for r in results} == ALL
    failures = [(r.case, r.tc_id, r.detail) for r in results if not r.ok]
    assert not failures, f"ACVP keyGen failures: {failures[:10]}"


def test_acvp_encapsulation_aft_all_parameter_sets():
    results = [r for r in verify_encap_decap() if r.case.startswith("encapAFT/")]
    assert len(results) == 75  # 25 per parameter set
    assert {r.case.split("/", 1)[1] for r in results} == ALL
    failures = [(r.case, r.tc_id, r.detail) for r in results if not r.ok]
    assert not failures, f"ACVP encapsulation failures: {failures[:10]}"


def test_acvp_decapsulation_val_all_parameter_sets():
    # Includes valid decapsulation and modified-ciphertext implicit-rejection.
    results = [r for r in verify_encap_decap() if r.case.startswith("decapVAL/")]
    assert len(results) == 30  # 10 per parameter set
    assert {r.case.split("/", 1)[1] for r in results} == ALL
    failures = [(r.case, r.tc_id, r.detail) for r in results if not r.ok]
    assert not failures, f"ACVP decapsulation failures: {failures[:10]}"


def test_acvp_key_validation_cases_all_parameter_sets():
    # FIPS 203 encapsulation-key modulus check and decapsulation-key hash check.
    results = [r for r in verify_encap_decap(include_key_checks=True)
               if r.case.startswith(("ekCheck/", "dkCheck/"))]
    assert len(results) == 60  # 10 dk-check + 10 ek-check per parameter set
    assert {r.case.split("/", 1)[1] for r in results} == ALL
    failures = [(r.case, r.tc_id, r.detail) for r in results if not r.ok]
    assert not failures, f"ACVP key-validation failures: {failures[:10]}"
