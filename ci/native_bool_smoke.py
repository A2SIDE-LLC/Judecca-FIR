#!/usr/bin/env python3
"""CLI smoke for native scalar bool function ABI."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_bool.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


def expect(label, result, lines):
    if result.returncode != 0 or result.stdout.strip().splitlines() != lines:
        raise SystemExit(
            f"{label} failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


expect(
    "native bool invert true",
    run("run", str(SOURCE), "--engine", "native", "--function", "invert", "--argument", "1"),
    ["0"],
)
expect(
    "native bool invert false",
    run("run", str(SOURCE), "--engine", "native", "--function", "invert", "--argument", "0"),
    ["1"],
)
expect(
    "native bool branch",
    run("run", str(SOURCE), "--engine", "native", "--function", "choose", "--argument", "1"),
    ["42"],
)
expect(
    "cached native bool branch",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "choose", "--argument", "0",
    ),
    ["7"],
)
expect(
    "native bool poll",
    run(
        "run", str(SOURCE), "--engine", "native", "--function", "invert",
        "--argument", "1", "--meter", "poll", "--poll", "3",
    ),
    ["0"],
)

trace = Path("/tmp/judecca-native-bool.jtrace")
record = run(
    "run", str(SOURCE), "--engine", "native", "--function", "invert",
    "--argument", "1", "--record", str(trace), "--record-level", "events",
)
expect("native bool trace record", record, ["0"])
replay = run("replay", str(trace), "--mode", "artifact")
if (
    replay.returncode != 0
    or "REPLAY OK" not in replay.stdout
    or "return=Some(0)" not in replay.stdout
):
    raise SystemExit(
        f"native bool trace replay failed: rc={replay.returncode} "
        f"stdout={replay.stdout!r} stderr={replay.stderr!r}"
    )

invalid = run(
    "run", str(SOURCE), "--engine", "native", "--function", "invert", "--argument", "2",
)
if invalid.returncode == 0 or "E2002" not in invalid.stderr:
    raise SystemExit(
        f"native bool invariant failed: rc={invalid.returncode} "
        f"stdout={invalid.stdout!r} stderr={invalid.stderr!r}"
    )

vm = run("run", str(SOURCE), "--engine", "vm")
native = run("run", str(SOURCE), "--engine", "native")
expect("VM bool main", vm, ["42"])
expect("native bool main", native, ["42"])

with tempfile.TemporaryDirectory(prefix="judecca-native-bool-") as temp_dir:
    output_dir = Path(temp_dir)
    object_path = output_dir / "invert.o"
    invert_exe = output_dir / "invert"
    choose_exe = output_dir / "choose"

    object_build = run(
        "build", str(SOURCE), "--target", "x86_64-linux",
        "--emit", "object", "--function", "invert", "-o", str(object_path),
    )
    if object_build.returncode != 0 or not object_path.exists():
        raise SystemExit(
            f"freestanding bool object build failed: rc={object_build.returncode} "
            f"stdout={object_build.stdout!r} stderr={object_build.stderr!r}"
        )

    invert_build = run(
        "build", str(SOURCE), "--target", "x86_64-linux",
        "--emit", "exe", "--function", "invert", "--argument", "1",
        "-o", str(invert_exe),
    )
    if invert_build.returncode != 0:
        raise SystemExit(
            f"freestanding bool invert build failed: rc={invert_build.returncode} "
            f"stdout={invert_build.stdout!r} stderr={invert_build.stderr!r}"
        )
    invalid_build = run(
        "build", str(SOURCE), "--target", "x86_64-linux",
        "--emit", "exe", "--function", "invert", "--argument", "2",
        "-o", str(output_dir / "invalid"),
    )
    if invalid_build.returncode == 0 or "E1001" not in invalid_build.stderr:
        raise SystemExit(
            f"freestanding bool invariant failed: rc={invalid_build.returncode} "
            f"stdout={invalid_build.stdout!r} stderr={invalid_build.stderr!r}"
        )

    invert_run = subprocess.run(
        [str(invert_exe)], cwd=ROOT, text=True, capture_output=True,
    )
    if invert_run.returncode != 0:
        raise SystemExit(
            f"freestanding bool invert failed: rc={invert_run.returncode} "
            f"stdout={invert_run.stdout!r} stderr={invert_run.stderr!r}"
        )

    choose_build = run(
        "build", str(SOURCE), "--target", "x86_64-linux",
        "--emit", "exe", "--function", "choose", "--argument", "1",
        "-o", str(choose_exe),
    )
    if choose_build.returncode != 0:
        raise SystemExit(
            f"freestanding bool choose build failed: rc={choose_build.returncode} "
            f"stdout={choose_build.stdout!r} stderr={choose_build.stderr!r}"
        )
    choose_run = subprocess.run(
        [str(choose_exe)], cwd=ROOT, text=True, capture_output=True,
    )
    if choose_run.returncode != 42:
        raise SystemExit(
            f"freestanding bool choose failed: rc={choose_run.returncode} "
            f"stdout={choose_run.stdout!r} stderr={choose_run.stderr!r}"
        )

print("PASS native bool scalar ABI: in-process direct/cache/poll/trace, VM differential, and freestanding object/exe")
