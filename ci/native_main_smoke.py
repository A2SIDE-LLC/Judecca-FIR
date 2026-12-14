#!/usr/bin/env python3
"""CLI smoke for native execution of a source-level top-level main."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_main.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


vm = run("run", str(SOURCE), "--initial-state", "7")
native = run("run", str(SOURCE), "--engine", "native", "--initial-state", "7")
warm = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto", "--initial-state", "7"
)
for label, result in (("vm", vm), ("native", native), ("native-jit", warm)):
    if result.returncode != 0 or result.stdout.strip().splitlines() != ["16"]:
        raise SystemExit(
            f"{label} main failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )

bad = run(
    "run", str(SOURCE), "--engine", "native", "--argument", "1"
)
if bad.returncode == 0 or "E1001" not in bad.stderr:
    raise SystemExit(
        f"main argument rejection failed: rc={bad.returncode} "
        f"stdout={bad.stdout!r} stderr={bad.stderr!r}"
    )

print("PASS native top-level main: VM/native/jit output=16; arguments rejected")
