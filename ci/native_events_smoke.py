#!/usr/bin/env python3
"""CLI smoke for native events recording and semantic artifact replay."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_main.jud"
TRACE = Path("/tmp/judecca-native-main-events.jtrace")


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


record = run(
    "run", str(SOURCE), "--engine", "native", "--initial-state", "7",
    "--record", str(TRACE), "--record-level", "events",
)
if record.returncode != 0 or record.stdout.strip().splitlines() != ["16"]:
    raise SystemExit(
        f"native events record failed: rc={record.returncode} "
        f"stdout={record.stdout!r} stderr={record.stderr!r}"
    )

replay = run("replay", str(TRACE), "--mode", "artifact")
if replay.returncode != 0 or "REPLAY OK" not in replay.stdout or "output=[16]" not in replay.stdout:
    raise SystemExit(
        f"native events replay failed: rc={replay.returncode} "
        f"stdout={replay.stdout!r} stderr={replay.stderr!r}"
    )

full = run(
    "run", str(SOURCE), "--engine", "native", "--record", str(TRACE),
    "--record-level", "full",
)
if full.returncode == 0 or "E1001" not in full.stderr:
    raise SystemExit(
        f"native full rejection failed: rc={full.returncode} "
        f"stdout={full.stdout!r} stderr={full.stderr!r}"
    )

function = run(
    "run", "examples/native_output.jud", "--engine", "native", "--function", "emit",
    "--argument", "4", "--record", str(TRACE), "--record-level", "events",
)
if function.returncode != 0 or function.stdout.strip().splitlines() != ["4", "5"]:
    raise SystemExit(
        f"native function record failed: rc={function.returncode} "
        f"stdout={function.stdout!r} stderr={function.stderr!r}"
    )

function_replay = run("replay", str(TRACE), "--mode", "artifact")
if (
    function_replay.returncode != 0
    or "REPLAY OK" not in function_replay.stdout
    or "output=[4]" not in function_replay.stdout
    or "return=Some(5)" not in function_replay.stdout
):
    raise SystemExit(
        f"native function replay failed: rc={function_replay.returncode} "
        f"stdout={function_replay.stdout!r} stderr={function_replay.stderr!r}"
    )

print("PASS native events: main and word-function record/replay matched; full instruction trace rejected explicitly")
