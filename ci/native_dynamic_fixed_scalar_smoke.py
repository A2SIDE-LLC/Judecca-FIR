#!/usr/bin/env python3
"""CLI smoke for native typed dynamic scalar functions."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_dynamic_fixed_scalar.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


def expect(label, result, lines):
    if result.returncode != 0 or result.stdout.strip().splitlines() != lines:
        raise SystemExit(
            f"{label} failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


expect(
    "u16 dynamic auto wrap",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "step16", "--argument", "65535",
    ),
    ["0"],
)
expect(
    "u16 dynamic fuel",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "step16", "--argument", "65534", "--fuel", "1000",
    ),
    ["65535"],
)
expect(
    "u64 dynamic auto full-width",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "step64", "--argument", "18446744073709551614",
    ),
    ["18446744073709551615"],
)
expect(
    "u64 dynamic poll wrap",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "step64", "--argument", "18446744073709551615",
        "--meter", "poll", "--poll", "100",
    ),
    ["0"],
)
expect(
    "u16 dynamic state",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "state16", "--argument", "10", "--initial-state", "7",
    ),
    ["18"],
)
expect(
    "u16 dynamic snapshot",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "snapshot16", "--argument", "10", "--initial-state", "7",
    ),
    ["18"],
)
expect(
    "u16 dynamic state-selected variant",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "variant16", "--argument", "10", "--initial-state", "7",
    ),
    ["130"],
)
expect(
    "u32 dynamic compare true",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "threshold32", "--argument", "256",
    ),
    ["1"],
)
expect(
    "u32 dynamic compare false",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "threshold32", "--argument", "255",
    ),
    ["0"],
)
expect(
    "u16 dynamic IO VM fallback",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "io16", "--argument", "10",
    ),
    ["10", "10"],
)
expect(
    "u16 dynamic IO VM fallback poll",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "io16", "--argument", "10",
        "--meter", "poll", "--poll", "100",
    ),
    ["10", "10"],
)

off = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "off",
    "--function", "step64", "--argument", "1",
)
if off.returncode == 0 or "E9001" not in off.stderr:
    raise SystemExit(
        f"typed dynamic --jit off rejection failed: rc={off.returncode} "
        f"stdout={off.stdout!r} stderr={off.stderr!r}"
    )

trace = Path("/tmp/judecca-native-dynamic-fixed-scalar.jtrace")
trace.unlink(missing_ok=True)
record = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "step64", "--argument", "18446744073709551614",
    "--record", str(trace), "--record-level", "events",
)
expect("typed dynamic events record", record, ["18446744073709551615"])
replay = run("replay", str(trace), "--mode", "artifact")
if (
    replay.returncode != 0
    or "REPLAY OK" not in replay.stdout
    or "return=Some(18446744073709551615)" not in replay.stdout
):
    raise SystemExit(
        f"typed dynamic events replay failed: rc={replay.returncode} "
        f"stdout={replay.stdout!r} stderr={replay.stderr!r}"
    )

snapshot_trace = Path("/tmp/judecca-native-dynamic-fixed-scalar-snapshot.jtrace")
snapshot_trace.unlink(missing_ok=True)
snapshot_record = run(
    "run", str(SOURCE), "--engine", "native", "--jit", "auto",
    "--function", "snapshot16", "--argument", "10", "--initial-state", "7",
    "--record", str(snapshot_trace), "--record-level", "events",
)
expect("typed dynamic snapshot events record", snapshot_record, ["18"])
snapshot_replay = run("replay", str(snapshot_trace), "--mode", "artifact")
if (
    snapshot_replay.returncode != 0
    or "REPLAY OK" not in snapshot_replay.stdout
    or "state=36 epoch=1" not in snapshot_replay.stdout
    or "return=Some(18)" not in snapshot_replay.stdout
):
    raise SystemExit(
        f"typed dynamic snapshot replay failed: rc={snapshot_replay.returncode} "
        f"stdout={snapshot_replay.stdout!r} stderr={snapshot_replay.stderr!r}"
    )

print(
    "PASS native typed dynamic scalar: u16/u32/u64 auto, state/~3, compare, "
    "IO VM fallback, fuel, poll, --jit off rejection, and events artifact replay"
)
