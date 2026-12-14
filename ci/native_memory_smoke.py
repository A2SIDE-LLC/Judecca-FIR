#!/usr/bin/env python3
"""CLI smoke for the in-process native bytes runtime."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_memory.jud"

def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


ok = run("run", str(SOURCE), "--engine", "native", "--function", "memory", "--argument", "3")
if ok.returncode != 0 or ok.stdout.strip() != "42":
    raise SystemExit(f"native memory success failed: rc={ok.returncode} stdout={ok.stdout!r} stderr={ok.stderr!r}")

array = run("run", str(SOURCE), "--engine", "native", "--function", "array_memory", "--argument", "3")
if array.returncode != 0 or array.stdout.strip() != "17":
    raise SystemExit(f"native array success failed: rc={array.returncode} stdout={array.stdout!r} stderr={array.stderr!r}")

mixed = run(
    "run", str(SOURCE), "--engine", "native", "--function", "mixed",
    "--argument", "3", "--initial-state", "7",
)
if mixed.returncode != 0 or mixed.stdout.strip() != "42":
    raise SystemExit(f"native context+memory success failed: rc={mixed.returncode} stdout={mixed.stdout!r} stderr={mixed.stderr!r}")

bad = run("run", str(SOURCE), "--engine", "native", "--function", "bad", "--argument", "1")
if bad.returncode == 0 or "E3101" not in bad.stderr:
    raise SystemExit(f"native memory bounds trap failed: rc={bad.returncode} stdout={bad.stdout!r} stderr={bad.stderr!r}")

stale = run("run", str(SOURCE), "--engine", "native", "--function", "stale", "--argument", "1")
if stale.returncode == 0 or "E3101" not in stale.stderr:
    raise SystemExit(f"native stale handle trap failed: rc={stale.returncode} stdout={stale.stdout!r} stderr={stale.stderr!r}")

freestanding = run(
    "build", str(SOURCE), "--target", "x86_64-linux", "--emit", "exe",
    "--function", "memory", "--argument", "3", "-o", "/tmp/judecca-native-memory-elf",
)
if freestanding.returncode == 0 or "E9001" not in freestanding.stderr:
    raise SystemExit(f"freestanding runtime rejection failed: rc={freestanding.returncode} stdout={freestanding.stdout!r} stderr={freestanding.stderr!r}")

print("PASS native in-process bytes/array runtime: bytes=42; array=17; context+memory=42; bounds/stale trap=E3101; freestanding runtime rejected")
