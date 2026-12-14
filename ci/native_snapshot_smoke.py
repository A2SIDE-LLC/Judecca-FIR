#!/usr/bin/env python3
"""Run the native snapshot capture and single-commit evidence set."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    ("shared0", "19", 22),
    ("shared1", "19", 142),
    ("shared2", "19", 74),
    ("shared3", "19", 5),
    ("after", "19", 58),
    ("capture_only", "19", 28),
    ("bad", "19", 1),
)

for function, argument, expected in CASES:
    output = Path("/tmp") / f"judecca-native-{function}"
    build = subprocess.run(
        [
            "cargo", "run", "--quiet", "--", "build",
            "examples/native_snapshot.jud", "--target", "x86_64-linux",
            "--emit", "exe", "--function", function,
            "--argument", argument, "--initial-state", "7",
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
