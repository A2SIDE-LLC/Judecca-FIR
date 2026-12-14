#!/usr/bin/env python3
"""CLI smoke for deterministic native poll metering."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_repeat.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


def assert_success(label, result, expected):
    if result.returncode != 0 or result.stdout.strip().splitlines() != [expected]:
        raise SystemExit(
            f"{label} failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


def assert_exhausted(label, result):
    if result.returncode == 0 or "E6001" not in result.stderr:
        raise SystemExit(
            f"{label} exhaustion failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


direct = run(
    "run", str(SOURCE), "--engine", "native", "--function", "acc",
    "--argument", "40", "--meter", "poll", "--poll", "8",
)
assert_success("direct native poll", direct, "43")

direct_exhausted = run(
    "run", str(SOURCE), "--engine", "native", "--function", "acc",
    "--argument", "40", "--meter", "poll", "--poll", "7",
)
assert_exhausted("direct native poll", direct_exhausted)

cache = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "acc", "--argument", "40", "--poll", "8",
)
assert_success("cached native poll", cache, "43")

cache_exhausted = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "acc", "--argument", "40", "--meter", "poll", "--poll", "7",
)
assert_exhausted("cached native poll", cache_exhausted)

dynamic = run(
    "run", str(ROOT / "examples" / "native_dynamic.jud"), "--engine", "native",
    "--jit", "auto", "--function", "step", "--argument", "4",
    "--meter", "poll", "--poll", "3",
)
assert_success("dynamic native poll", dynamic, "5")

dynamic_exhausted = run(
    "run", str(ROOT / "examples" / "native_dynamic.jud"), "--engine", "native",
    "--jit", "auto", "--function", "step", "--argument", "4",
    "--meter", "poll", "--poll", "2",
)
assert_exhausted("dynamic native poll", dynamic_exhausted)

main = run(
    "run", str(ROOT / "examples" / "native_main.jud"), "--engine", "native",
    "--jit", "auto", "--initial-state", "7", "--meter", "poll", "--poll", "5",
)
assert_success("cached native main poll", main, "16")

vm = run(
    "run", str(ROOT / "examples" / "native_main.jud"), "--engine", "vm",
    "--initial-state", "7", "--meter", "poll", "--poll", "4",
)
assert_success("VM poll", vm, "16")

vm_exhausted = run(
    "run", str(ROOT / "examples" / "native_main.jud"), "--engine", "vm",
    "--initial-state", "7", "--meter", "poll", "--poll", "3",
)
assert_exhausted("VM poll", vm_exhausted)

vm_trace = run(
    "run", str(ROOT / "examples" / "native_main.jud"), "--engine", "vm",
    "--meter", "poll", "--poll", "4", "--record", "/tmp/judecca-vm-poll.jtrace",
    "--record-level", "events",
)
if vm_trace.returncode == 0 or "E1001" not in vm_trace.stderr:
    raise SystemExit(
        f"VM poll trace rejection failed: rc={vm_trace.returncode} "
        f"stdout={vm_trace.stdout!r} stderr={vm_trace.stderr!r}"
    )

print("PASS native/VM poll: direct/cache success=43, dynamic=5, main=16, exhaustion=E6001; poll trace rejection explicit")
