"""Official NIST-style KAT validation for ML-KEM (FIPS 203).

These are real vectors generated from the official pq-crystals reference
implementation -- not vectors we made up. The harness checks the published
SHA-256 of each file before using it.

Default: verify the first few vectors per parameter set so ``pytest`` stays
quick. Set ``MLKEM_KAT_LIMIT=100`` (or use ``scripts/verify_kat.py``) for the
full 100-vector-per-set gate.
"""

import os

import pytest

from src.mlkem.kat import (
    KAT_DIR,
    KAT_FILES,
    KAT_SHA256,
    check_file_integrity,
    expected_sizes_for,
    parse_kat_file,
    verify_kat_file,
)
from src.mlkem.params import ML_KEM_512, ML_KEM_768, ML_KEM_1024

ALL = (ML_KEM_512, ML_KEM_768, ML_KEM_1024)
LIMIT = int(os.environ.get("MLKEM_KAT_LIMIT", "3"))


def test_kat_files_exist_and_have_published_hashes():
    for name, digest in KAT_SHA256.items():
        path = KAT_DIR / name
        assert path.is_file(), f"missing KAT file: {path}"
        check_file_integrity(path)  # raises on mismatch
        assert len(digest) == 64


def test_kat_files_parse_100_cases_with_correct_field_sizes():
    for p in ALL:
        path = KAT_DIR / KAT_FILES[p]
        vectors = parse_kat_file(path)
        assert len(vectors) == 100
        expected = expected_sizes_for(p)
        for v in vectors:
            for field, size in expected.items():
                assert len(getattr(v, field)) == size, (p.name, field)


def test_integrity_check_rejects_modified_file(tmp_path):
    src = KAT_DIR / KAT_FILES[ML_KEM_512]
    tampered = tmp_path / src.name
    data = bytearray(src.read_bytes())
    data[0] ^= 0x01  # change one hex character '7' -> '6'
    tampered.write_bytes(data)
    with pytest.raises(ValueError, match="integrity"):
        check_file_integrity(tampered)


@pytest.mark.parametrize("params", ALL, ids=lambda p: p.name)
def test_official_kat_vectors(params):
    total, results = verify_kat_file(params, limit=LIMIT)
    assert total == 100
    assert len(results) == LIMIT
    failures = [
        (r.index, r.keygen_ok, r.encaps_ok, r.decaps_ok)
        for r in results
        if not r.ok
    ]
    assert not failures, f"{params.name} KAT failures (index, kg, enc, dec): {failures}"
