#!/usr/bin/env python3
"""CLI differential smoke for native fixed-width arithmetic/comparison."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_fixed_arith.jud"
ERROR_SOURCE = ROOT / "examples" / "native_fixed_arith_error.jud"
EXPECTED = ["3", "1", "6", "1", "1", "3", "2", "3", "8", "2", "1", "1", "0", "203", "123"]


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


for label, args in (
    ("vm", ("run", str(SOURCE), "--engine", "vm")),
    ("native", ("run", str(SOURCE), "--engine", "native")),
    (
        "native-auto-metered",
        ("run", str(SOURCE), "--engine", "native", "--jit", "auto", "--fuel", "5000"),
    ),
):
    result = run(*args)
    if result.returncode != 0 or result.stdout.strip().splitlines() != EXPECTED:
        raise SystemExit(
            f"{label} fixed arithmetic failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

for label, engine_args in (("vm", ("--engine", "vm")), ("native", ("--engine", "native"))):
    result = run("run", str(ERROR_SOURCE), *engine_args)
    if result.returncode == 0 or "E3001" not in result.stderr:
        raise SystemExit(
            f"{label} fixed arithmetic error failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

print("PASS native fixed arithmetic: u16/u32/u64 wrap, comparison, metered path, and E3001 match VM")
