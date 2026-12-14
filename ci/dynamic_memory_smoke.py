#!/usr/bin/env python3
"""CLI smoke for persistent logical memory in dynamic VM/native patch paths."""

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
BASE = ROOT / "examples" / "native_dynamic_memory.jud"
CANDIDATE = ROOT / "examples" / "dynamic_step_memory.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


for engine in ("vm", "native"):
    trace = Path(f"/tmp/judecca-cli-dynamic-memory-{engine}.jdtrace")
    trace.unlink(missing_ok=True)
    patch = run(
        "patch",
        str(BASE),
        "--engine",
        engine,
        "--slot",
        "step",
        "--candidate",
        str(CANDIDATE),
        "--argument",
        "3",
        "--initial-state",
        "7",
        "--record",
        str(trace),
    )
    if (
        patch.returncode != 0
        or "PATCH OK" not in patch.stdout
        or "revision=1" not in patch.stdout
        or "value=Some(1)" not in patch.stdout
        or "state=7 epoch=0" not in patch.stdout
    ):
        raise SystemExit(
            f"{engine} dynamic memory patch failed: rc={patch.returncode} "
            f"stdout={patch.stdout!r} stderr={patch.stderr!r}"
        )

    replay = run("replay", str(trace), "--mode", "dynamic")
    if (
        replay.returncode != 0
        or "DYNAMIC REPLAY OK" not in replay.stdout
        or "events=2" not in replay.stdout
        or "state=7 epoch=0" not in replay.stdout
    ):
        raise SystemExit(
            f"{engine} dynamic memory replay failed: rc={replay.returncode} "
            f"stdout={replay.stdout!r} stderr={replay.stderr!r}"
        )

    if not trace.read_text().startswith("JDTRACE 3\n"):
        raise SystemExit(f"{engine} dynamic memory trace did not use JDTRACE 3")

print("PASS CLI dynamic memory patch: VM/native persistent memory and JDTRACE 3 replay matched")
