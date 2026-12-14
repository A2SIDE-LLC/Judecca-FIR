#!/usr/bin/env python3
"""Run the checked-arithmetic native CLI evidence set."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    ("half", "9", 4),
    ("remainder", "10", 1),
    ("shift_left", "3", 12),
    ("shift_right", "12", 3),
    ("bad_div", "9", 1),
    ("bad_shift", "9", 1),
)

for function, argument, expected in CASES:
    output = Path("/tmp") / f"judecca-native-{function}"
    build = subprocess.run(
        [
            "cargo", "run", "--quiet", "--", "build",
            "examples/native_checked.jud", "--target", "x86_64-linux",
            "--emit", "exe", "--function", function, "--argument", argument,
            "-o", str(output),
        ],
        cwd=ROOT,
        check=False,
        text=True,
        capture_output=True,
    )
    if build.returncode != 0:
        raise SystemExit(
            f"{function}: build failed ({build.returncode})\n"
            f"{build.stdout}{build.stderr}"
        )
    run = subprocess.run([str(output)], cwd=ROOT, check=False)
    print(f"{function}: exit={run.returncode} expected={expected}")
    if run.returncode != expected:
        raise SystemExit(f"{function}: unexpected exit status {run.returncode}")
