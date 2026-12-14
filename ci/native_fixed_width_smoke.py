#!/usr/bin/env python3
"""CLI differential smoke for native fixed-width byte conversions."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "fixed_width.jud"
ERROR_SOURCE = ROOT / "examples" / "native_fixed_width_error.jud"
EXPECTED = ["52", "18", "120", "86", "52", "18", "136", "119", "102", "85", "68", "51", "34", "17"]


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
            f"{label} fixed-width run failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

for label, engine_args in (("vm", ("--engine", "vm")), ("native", ("--engine", "native"))):
    result = run("run", str(ERROR_SOURCE), *engine_args)
    if result.returncode == 0 or "E3001" not in result.stderr:
        raise SystemExit(
            f"{label} fixed-width error failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

print("PASS native fixed-width bytes: u16/u32/u64 output and E3001 length error match VM")
