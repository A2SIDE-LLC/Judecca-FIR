#!/usr/bin/env python3
"""Run the native context/state-operation evidence set."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    ("twice0", ["19"], 36),
    ("twice1", ["19"], 66),
    ("twice2", ["19"], 0),
    ("twice3", ["19"], 36),
    ("six", ["1", "2", "3", "4", "5", "6"], 10),
)

for function, arguments, expected in CASES:
    output = Path("/tmp") / f"judecca-native-{function}"
    build = subprocess.run(
        [
            "cargo", "run", "--quiet", "--", "build",
            "examples/native_state.jud", "--target", "x86_64-linux",
            "--emit", "exe", "--function", function,
            *sum((["--argument", argument] for argument in arguments), []),
            "--initial-state", "7", "-o", str(output),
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
