#!/usr/bin/env python3
"""CLI smoke for the in-process native logical-output path."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_output.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


native = run(
    "run", str(SOURCE), "--engine", "native",
    "--function", "emit", "--argument", "4",
)
if native.returncode != 0 or native.stdout.strip().splitlines() != ["4", "5"]:
    raise SystemExit(
        f"native output failed: rc={native.returncode} "
        f"stdout={native.stdout!r} stderr={native.stderr!r}"
    )

freestanding = run(
    "build", str(SOURCE), "--target", "x86_64-linux", "--emit", "exe",
    "--function", "emit", "--argument", "4", "-o", "/tmp/judecca-native-output-elf",
)
if freestanding.returncode == 0 or "E9001" not in freestanding.stderr:
    raise SystemExit(
        f"freestanding output rejection failed: rc={freestanding.returncode} "
        f"stdout={freestanding.stdout!r} stderr={freestanding.stderr!r}"
    )

print("PASS native logical output: in-process stdout=4,5; freestanding runtime rejected")
