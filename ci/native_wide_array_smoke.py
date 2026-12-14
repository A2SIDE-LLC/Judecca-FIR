#!/usr/bin/env python3
"""CLI differential smoke for native u16/u32/u64 array runtime helpers."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_array_wide.jud"
EXPECTED = ["42", "2", "43", "2", "44", "2"]


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


vm = run("run", str(SOURCE), "--engine", "vm")
native = run("run", str(SOURCE), "--engine", "native")
metered = run("run", str(SOURCE), "--engine", "native", "--fuel", "1000")
for label, result in (("vm", vm), ("native", native), ("native-metered", metered)):
    if result.returncode != 0 or result.stdout.strip().splitlines() != EXPECTED:
        raise SystemExit(
            f"{label} typed-array run failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

print("PASS native typed arrays: u16/u32/u64 output and memory cleanup match VM")
