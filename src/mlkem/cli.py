"""Small educational CLI for ML-KEM (FIPS 203).

Run from the repository root (src/ layout):
  python -m mlkem --help          (if src is on PYTHONPATH)
  python scripts/cli.py --help

Educational only. Not constant-time. Do not use to protect real data.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running as a script from the repo root without installing the package.
_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.mlkem.kem import ml_kem_decaps, ml_kem_encaps, ml_kem_keygen  # noqa: E402
from src.mlkem.params import PARAMS_BY_NAME  # noqa: E402

BANNER = """\
ML-KEM educational demo (FIPS 203) - NOT for protecting real data.
This implementation is not constant-time. No efficient quantum attack is known
for recommended ML-KEM parameters, but this code is for learning only.
"""


def _param(name: str):
    try:
        return PARAMS_BY_NAME[name]
    except KeyError as exc:
        choices = ", ".join(PARAMS_BY_NAME)
        raise SystemExit(f"unknown parameter set {name!r}; choose one of: {choices}") from exc


def _read_hex(value: str, *, label: str) -> bytes:
    s = value.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if len(s) % 2 != 0:
        raise SystemExit(f"{label}: hex value must have an even number of characters")
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise SystemExit(f"{label}: invalid hex value") from exc


def _read_hex_arg_or_file(value: str, *, label: str) -> bytes:
    # Convenience: allow @path to read hex from a file.
    if value.startswith("@"):
        path = Path(value[1:])
        try:
            text = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SystemExit(f"{label}: could not read {path}: {exc}") from exc
        return _read_hex(text, label=label)
    return _read_hex(value, label=label)


def cmd_keygen(args: argparse.Namespace) -> int:
    p = _param(args.params)
    ek, dk = ml_kem_keygen(p)
    print(BANNER)
    print(f"parameter-set: {p.name}")
    print(f"ek-bytes: {len(ek)}")
    print(f"dk-bytes: {len(dk)}")
    print(f"ek-hex: {ek.hex()}")
    print(f"dk-hex: {dk.hex()}")
    if args.out_ek:
        Path(args.out_ek).write_text(ek.hex() + "\n", encoding="utf-8")
        print(f"wrote-ek: {args.out_ek}")
    if args.out_dk:
        Path(args.out_dk).write_text(dk.hex() + "\n", encoding="utf-8")
        print(f"wrote-dk: {args.out_dk}")
    return 0


def cmd_encaps(args: argparse.Namespace) -> int:
    p = _param(args.params)
    ek = _read_hex_arg_or_file(args.ek, label="ek")
    ss, ct = ml_kem_encaps(p, ek)
    print(BANNER)
    print(f"parameter-set: {p.name}")
    print(f"ciphertext-bytes: {len(ct)}")
    print(f"shared-secret-bytes: {len(ss)}")
    print(f"ciphertext-hex: {ct.hex()}")
    print(f"shared-secret-hex: {ss.hex()}")
    if args.out_ct:
        Path(args.out_ct).write_text(ct.hex() + "\n", encoding="utf-8")
        print(f"wrote-ciphertext: {args.out_ct}")
    return 0


def cmd_decaps(args: argparse.Namespace) -> int:
    p = _param(args.params)
    dk = _read_hex_arg_or_file(args.dk, label="dk")
    ct = _read_hex_arg_or_file(args.ct, label="ciphertext")
    ss = ml_kem_decaps(p, dk, ct)
    print(BANNER)
    print(f"parameter-set: {p.name}")
    print(f"shared-secret-bytes: {len(ss)}")
    print(f"shared-secret-hex: {ss.hex()}")
    print("note: for a tampered/wrong ciphertext FIPS 203 decapsulation returns an implicit-rejection key (no error).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mlkem",
        description="Educational ML-KEM (FIPS 203) hex CLI. Not for protecting real data.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="Generate an encapsulation/decapsulation keypair")
    p_keygen.add_argument("--params", default="ML-KEM-768", choices=sorted(PARAMS_BY_NAME))
    p_keygen.add_argument("--out-ek", help="Write ek hex to this file")
    p_keygen.add_argument("--out-dk", help="Write dk hex to this file")
    p_keygen.set_defaults(func=cmd_keygen)

    p_enc = sub.add_parser("encaps", help="Encapsulate to an encapsulation key (ek)")
    p_enc.add_argument("--params", default="ML-KEM-768", choices=sorted(PARAMS_BY_NAME))
    p_enc.add_argument("--ek", required=True, help="Encapsulation key as hex (or @file)")
    p_enc.add_argument("--out-ct", help="Write ciphertext hex to this file")
    p_enc.set_defaults(func=cmd_encaps)

    p_dec = sub.add_parser("decaps", help="Decapsulate a ciphertext with a decapsulation key (dk)")
    p_dec.add_argument("--params", default="ML-KEM-768", choices=sorted(PARAMS_BY_NAME))
    p_dec.add_argument("--dk", required=True, help="Decapsulation key as hex (or @file)")
    p_dec.add_argument("--ct", required=True, help="Ciphertext as hex (or @file)")
    p_dec.set_defaults(func=cmd_decaps)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
