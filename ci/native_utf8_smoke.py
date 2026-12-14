#!/usr/bin/env python3
"""CLI differential smoke for native UTF-8 validation and measurement."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "utf8.jud"
EXPECTED = ["1", "1", "3", "3"]


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


for label, args in ((
    "vm", ("run", str(SOURCE), "--engine", "vm")),
    ("native", ("run", str(SOURCE), "--engine", "native")),
    ("native-auto-metered", ("run", str(SOURCE), "--engine", "native", "--jit", "auto", "--fuel", "1000")),
):
    result = run(*args)
    if result.returncode != 0 or result.stdout.strip().splitlines() != EXPECTED:
        raise SystemExit(
            f"{label} UTF-8 run failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

print("PASS native UTF-8: validation/scalar length/byte length/copy/free match VM")
