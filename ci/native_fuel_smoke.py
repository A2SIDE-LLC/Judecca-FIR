#!/usr/bin/env python3
"""CLI smoke for explicit native fuel metering."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_repeat.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


native = run(
    "run", str(SOURCE), "--engine", "native", "--function", "acc",
    "--argument", "40", "--fuel", "8",
)
for label, result in (("native", native),):
    if result.returncode != 0 or result.stdout.strip().splitlines() != ["43"]:
        raise SystemExit(
            f"{label} fuel success failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

exhausted = run(
    "run", str(SOURCE), "--engine", "native", "--function", "acc",
    "--argument", "40", "--fuel", "7",
)
if exhausted.returncode == 0 or "E6001" not in exhausted.stderr:
    raise SystemExit(
        f"native fuel exhaustion failed: rc={exhausted.returncode} "
        f"stdout={exhausted.stdout!r} stderr={exhausted.stderr!r}"
    )

jit = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "acc", "--argument", "40", "--fuel", "8",
)
if jit.returncode != 0 or jit.stdout.strip().splitlines() != ["43"]:
    raise SystemExit(
        f"jit fuel success failed: rc={jit.returncode} "
        f"stdout={jit.stdout!r} stderr={jit.stderr!r}"
    )

jit_exhausted = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "acc", "--argument", "40", "--fuel", "7",
)
if jit_exhausted.returncode == 0 or "E6001" not in jit_exhausted.stderr:
    raise SystemExit(
        f"jit fuel exhaustion failed: rc={jit_exhausted.returncode} "
        f"stdout={jit_exhausted.stdout!r} stderr={jit_exhausted.stderr!r}"
    )

main = run(
    "run", str(ROOT / "examples" / "native_main.jud"), "--engine", "native",
    "--jit", "auto", "--initial-state", "7", "--fuel", "4",
)
if main.returncode != 0 or main.stdout.strip().splitlines() != ["16"]:
    raise SystemExit(
        f"jit main fuel success failed: rc={main.returncode} "
        f"stdout={main.stdout!r} stderr={main.stderr!r}"
    )

print("PASS native fuel: direct/cache success=43, direct/cache exhaustion=E6001, main cache success=16")
