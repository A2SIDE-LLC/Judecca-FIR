#!/usr/bin/env python3
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command):
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
    if result.returncode != 0:
        raise SystemExit(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="judecca-layout-") as tmp:
        root = Path(tmp)
        same_a = root / "same-a.jbc"
        same_b = root / "same-b.jbc"
        other = root / "other.jbc"
        run([
            "cargo", "run", "--quiet", "--", "build", "examples/native_call.jud",
            "--emit", "bytecode", "--layout-seed", "41", "-o", str(same_a)
        ])
        run([
            "cargo", "run", "--quiet", "--", "build", "examples/native_call.jud",
            "--emit", "bytecode", "--layout-seed", "41", "-o", str(same_b)
        ])
        run([
            "cargo", "run", "--quiet", "--", "build", "examples/native_call.jud",
            "--emit", "bytecode", "--layout-seed", "42", "-o", str(other)
        ])
        if same_a.read_bytes() != same_b.read_bytes():
            raise SystemExit("same layout seed was not byte-identical")
        if same_a.read_bytes() == other.read_bytes():
            raise SystemExit("different layout seeds produced identical artifacts")
        run([
            "cargo", "run", "--quiet", "--", "verify", str(same_a), "--json"
        ])
        executable = root / "after"
        run([
            "cargo", "run", "--quiet", "--", "build", "examples/native_call.jud",
            "--target", "x86_64-linux", "--emit", "exe", "--layout-seed", "41",
            "--function", "after", "--argument", "41", "-o", str(executable)
        ])
        result = subprocess.run([str(executable)], cwd=ROOT)
        if result.returncode != 43:
            raise SystemExit(f"layout native meaning changed: exit={result.returncode}")
        digest = hashlib.sha256(same_a.read_bytes()).hexdigest()[:16]
    print(f"PASS layout seed: reproducible={digest}, alternate artifact and native exit 43")


if __name__ == "__main__":
    main()
