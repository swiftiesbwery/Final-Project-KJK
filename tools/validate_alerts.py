#!/usr/bin/env python3
"""Validasi alert terhadap kontrak schema/alert.schema.json.

Pemakaian:
  python3 tools/validate_alerts.py FILE [FILE ...]          # cek format
  python3 tools/validate_alerts.py --final FILE [FILE ...]  # + wajib ada triage note
  cat alerts.jsonl | python3 tools/validate_alerts.py -     # baca dari stdin

FILE berformat JSONL (satu alert per baris). Baris kosong diabaikan.
Exit code 0 kalau semua lolos, 1 kalau ada yang gagal. Cocok dipakai di harness/CI.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "alert.schema.json"


def load_validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def check_alert(alert: dict, validator: Draft202012Validator, final: bool) -> list[str]:
    """Kembalikan daftar pesan kesalahan (kosong = lolos)."""
    errors = [
        f"{'/'.join(map(str, e.path)) or '(root)'}: {e.message}"
        for e in sorted(validator.iter_errors(alert), key=lambda e: list(e.path))
    ]
    if errors:
        return errors
    # Aturan tambahan yang tidak bisa dinyatakan di JSON Schema
    ev = alert["evidence"]
    if ev["window_start"] > ev["window_end"]:  # aman dibandingkan sebagai string: format ISO UTC seragam
        errors.append("evidence: window_start lebih besar dari window_end")
    if final and alert["triage"] is None:
        errors.append("triage: wajib terisi pada alert final (syarat 'a note per alert')")
    return errors


def iter_lines(name: str):
    stream = sys.stdin if name == "-" else open(name, encoding="utf-8")
    with stream:
        for lineno, line in enumerate(stream, 1):
            if line.strip():
                yield lineno, line


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--final", action="store_true", help="wajibkan triage terisi")
    args = ap.parse_args()

    validator = load_validator()
    total = bad = 0
    for name in args.files:
        for lineno, line in iter_lines(name):
            total += 1
            try:
                alert = json.loads(line)
            except json.JSONDecodeError as e:
                bad += 1
                print(f"FAIL {name}:{lineno} bukan JSON valid: {e}")
                continue
            errs = check_alert(alert, validator, args.final)
            if errs:
                bad += 1
                print(f"FAIL {name}:{lineno} id={alert.get('id', '?')}")
                for msg in errs:
                    print(f"     - {msg}")
    mode = "final" if args.final else "format"
    print(f"{total - bad}/{total} alert lolos (mode {mode})")
    return 1 if bad or total == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
