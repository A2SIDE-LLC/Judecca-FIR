#!/usr/bin/env python3
"""CLI smoke for the explicit limited native dynamic-candidate path."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_dynamic.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


auto = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "step", "--argument", "4",
)
if auto.returncode != 0 or auto.stdout.strip() != "5":
    raise SystemExit(
        f"native dynamic auto failed: rc={auto.returncode} "
        f"stdout={auto.stdout!r} stderr={auto.stderr!r}"
    )

metered = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "step", "--argument", "4", "--fuel", "3",
)
if metered.returncode != 0 or metered.stdout.strip() != "5":
    raise SystemExit(
        f"native dynamic metered success failed: rc={metered.returncode} "
        f"stdout={metered.stdout!r} stderr={metered.stderr!r}"
    )

exhausted = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "step", "--argument", "4", "--fuel", "2",
)
if exhausted.returncode == 0 or "E6001" not in exhausted.stderr:
    raise SystemExit(
        f"native dynamic metered exhaustion failed: rc={exhausted.returncode} "
        f"stdout={exhausted.stdout!r} stderr={exhausted.stderr!r}"
    )

choose_high = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "choose", "--argument", "12",
)
if choose_high.returncode != 0 or choose_high.stdout.strip() != "13":
    raise SystemExit(
        f"native dynamic branch high failed: rc={choose_high.returncode} "
        f"stdout={choose_high.stdout!r} stderr={choose_high.stderr!r}"
    )

choose_low = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "choose", "--argument", "3",
)
if choose_low.returncode != 0 or choose_low.stdout.strip() != "2":
    raise SystemExit(
        f"native dynamic branch low failed: rc={choose_low.returncode} "
        f"stdout={choose_low.stdout!r} stderr={choose_low.stderr!r}"
    )

io = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "io_step", "--argument", "4",
)
if io.returncode != 0 or io.stdout.strip().splitlines() != ["4", "4"]:
    raise SystemExit(
        f"native dynamic IO fallback failed: rc={io.returncode} "
        f"stdout={io.stdout!r} stderr={io.stderr!r}"
    )

io_poll = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "io_step", "--argument", "4",
    "--meter", "poll", "--poll", "100",
)
if io_poll.returncode != 0 or io_poll.stdout.strip().splitlines() != ["4", "4"]:
    raise SystemExit(
        f"native dynamic IO poll fallback failed: rc={io_poll.returncode} "
        f"stdout={io_poll.stdout!r} stderr={io_poll.stderr!r}"
    )

state = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "state_step", "--argument", "4", "--initial-state", "7",
)
if state.returncode != 0 or state.stdout.strip() != "12":
    raise SystemExit(
        f"native dynamic state failed: rc={state.returncode} "
        f"stdout={state.stdout!r} stderr={state.stderr!r}"
    )

off = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "off",
    "--function", "step", "--argument", "4",
)
if off.returncode == 0 or "E9001" not in off.stderr:
    raise SystemExit(
        f"dynamic default/off rejection failed: rc={off.returncode} "
        f"stdout={off.stdout!r} stderr={off.stderr!r}"
    )

print("PASS native dynamic candidate: arithmetic=5; metered=5/E6001; branch=13/2; state=12; IO VM fallback=4,4; --jit off rejects E9001")
