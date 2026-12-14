#!/usr/bin/env python3
"""CLI smoke for dynamic source patch, native execution, and JDTRACE replay."""

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
BASE = ROOT / "examples" / "native_dynamic.jud"
CANDIDATE = ROOT / "examples" / "dynamic_step_v2.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


for engine in ("vm", "native"):
    trace = Path(f"/tmp/judecca-cli-dynamic-{engine}.jdtrace")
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
        "10",
        "--initial-state",
        "7",
        "--record",
        str(trace),
    )
    if (
        patch.returncode != 0
        or "PATCH OK" not in patch.stdout
        or "revision=1" not in patch.stdout
        or "value=Some(12)" not in patch.stdout
        or "state=7 epoch=0" not in patch.stdout
    ):
        raise SystemExit(
            f"{engine} dynamic patch failed: rc={patch.returncode} "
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
            f"{engine} dynamic replay failed: rc={replay.returncode} "
            f"stdout={replay.stdout!r} stderr={replay.stderr!r}"
        )

    if not trace.read_text().startswith("JDTRACE 2\n"):
        raise SystemExit(f"{engine} dynamic trace did not use JDTRACE 2")

print("PASS CLI dynamic patch: VM/native activation and scalar call recorded; both JDTRACE artifacts replayed")
