"""Full official-KAT verification for ML-KEM (FIPS 203).

Run from the repo root:

    python scripts/verify_kat.py                # all 3 sets, all 100 vectors
    python scripts/verify_kat.py --set 1024     # just ML-KEM-1024
    python scripts/verify_kat.py --limit 5      # first 5 vectors per set

The KAT files are checked against their published SHA-256 hashes before any
vector is run, so a modified/invented file cannot pass silently.
"""

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.mlkem.kat import KAT_FILES, verify_kat_file  # noqa: E402
from src.mlkem.params import (  # noqa: E402
    ML_KEM_512,
    ML_KEM_768,
    ML_KEM_1024,
)

SETS = {"512": ML_KEM_512, "768": ML_KEM_768, "1024": ML_KEM_1024}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--set", choices=("all", "512", "768", "1024"), default="all")
    ap.add_argument("--limit", type=int, default=None,
                    help="only verify the first N vectors (default: all 100)")
    args = ap.parse_args()

    chosen = list(SETS.values()) if args.set == "all" else [SETS[args.set]]

    total_failures = 0
    for params in chosen:
        path = ROOT / "data" / "kat" / KAT_FILES[params]
        start = time.perf_counter()
        total, results = verify_kat_file(params, path, limit=args.limit)
        elapsed = time.perf_counter() - start

        failures = [r for r in results if not r.ok]
        total_failures += len(failures)
        status = "PASS" if not failures else "FAIL"
        print(f"[{status}] {params.name}: {len(results)}/{total} vectors "
              f"in {elapsed:.1f}s")
        for r in failures[:5]:
            print(f"    case {r.index}: keygen={r.keygen_ok} "
                  f"encaps={r.encaps_ok} decaps={r.decaps_ok}")
        if len(failures) > 5:
            print(f"    ... and {len(failures) - 5} more failures")

    print("\nOVERALL:", "PASS" if total_failures == 0 else f"FAIL ({total_failures})")
    return 0 if total_failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
