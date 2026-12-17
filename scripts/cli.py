"""Run the educational ML-KEM CLI from the repository root.

Examples:
  python scripts/cli.py keygen --params ML-KEM-768
  python scripts/cli.py encaps --params ML-KEM-768 --ek <hex>
  python scripts/cli.py decaps --params ML-KEM-768 --dk <hex> --ct <hex>

Educational only. Not constant-time. Do not use to protect real data.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.mlkem.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
