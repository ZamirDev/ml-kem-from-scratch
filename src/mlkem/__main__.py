"""Module entry point: `python -m mlkem ...` (when src/ is on PYTHONPATH).

This is an educational CLI. It is not constant-time and not for protecting real data.
"""

try:
    from mlkem.cli import main
except ModuleNotFoundError:
    from src.mlkem.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
