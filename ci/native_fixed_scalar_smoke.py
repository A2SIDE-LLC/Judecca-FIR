#!/usr/bin/env python3
"""CLI smoke for native fixed-width scalar function ABI."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_fixed_scalar.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


def expect(label, result, lines):
    if result.returncode != 0 or result.stdout.strip().splitlines() != lines:
        raise SystemExit(
            f"{label} failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


for label, extra in (
    ("direct", ()),
    ("cached", ("--jit", "auto")),
    ("fuel", ("--fuel", "1000")),
    ("cached-fuel", ("--jit", "auto", "--fuel", "1000")),
):
    expect(
        f"u16 wrap {label}",
        run(
            "run", str(SOURCE), "--engine", "native", "--function", "my_u16_add",
            "--argument", "65535", *extra,
        ),
        ["0"],
    )
    expect(
        f"u32 multiply {label}",
        run(
            "run", str(SOURCE), "--engine", "native", "--function", "my_u32_mul",
            "--argument", "4294967294", *extra,
        ),
        ["4294967292"],
    )

expect(
    "u32 wide argument direct",
    run(
        "run", str(SOURCE), "--engine", "native", "--function", "u32_shift",
        "--argument", "256",
    ),
    ["1"],
)
expect(
    "u32 wide argument cached",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "u32_shift", "--argument", "256",
    ),
    ["1"],
)
expect(
    "u64 direct",
    run(
        "run", str(SOURCE), "--engine", "native", "--function", "u64_pass",
        "--argument", "81985529216486895",
    ),
    ["81985529216486895"],
)
expect(
    "u64 cached poll",
    run(
        "run", str(SOURCE), "--engine", "native", "--jit", "auto",
        "--function", "u64_pass", "--argument", "81985529216486895",
        "--meter", "poll", "--poll", "3",
    ),
    ["81985529216486895"],
)
expect(
    "bool result from wide input",
    run(
        "run", str(SOURCE), "--engine", "native", "--function", "my_u16_gt",
        "--argument", "256",
    ),
    ["1"],
)

invalid = run(
    "run", str(SOURCE), "--engine", "native", "--function", "my_u16_add",
    "--argument", "65536",
)
if invalid.returncode == 0 or "E2002" not in invalid.stderr:
    raise SystemExit(
        f"wide scalar range check failed: rc={invalid.returncode} "
        f"stdout={invalid.stdout!r} stderr={invalid.stderr!r}"
    )

trace = Path("/tmp/judecca-native-fixed-scalar.jtrace")
record = run(
    "run", str(SOURCE), "--engine", "native", "--function", "u64_pass",
    "--argument", "81985529216486895", "--record", str(trace),
    "--record-level", "events",
)
expect("wide scalar JTRACE 6 record", record, ["81985529216486895"])
replay = run("replay", str(trace), "--mode", "artifact")
if (
    replay.returncode != 0
    or "REPLAY OK" not in replay.stdout
    or "return=Some(81985529216486895)" not in replay.stdout
):
    raise SystemExit(
        f"wide scalar trace replay failed: rc={replay.returncode} "
        f"stdout={replay.stdout!r} stderr={replay.stderr!r}"
    )

with tempfile.TemporaryDirectory(prefix="judecca-native-fixed-scalar-session-") as temp_dir:
    output_dir = Path(temp_dir)
    bytecode = output_dir / "scalar.jbc"
    session = output_dir / "scalar.jstate"
    build = run(
        "build", str(SOURCE), "--emit", "bytecode", "-o", str(bytecode),
    )
    if build.returncode != 0 or not bytecode.exists():
        raise SystemExit(
            f"wide scalar bytecode build failed: rc={build.returncode} "
            f"stdout={build.stdout!r} stderr={build.stderr!r}"
        )
    init = run(
        "session", "init", str(session), "--program", str(bytecode), "--state", "7",
    )
    if init.returncode != 0:
        raise SystemExit(
            f"wide scalar session init failed: rc={init.returncode} "
            f"stdout={init.stdout!r} stderr={init.stderr!r}"
        )
    session_run = run(
        "run", str(SOURCE), "--engine", "native", "--function", "u64_pass",
        "--argument", "81985529216486895", "--session", str(session),
    )
    expect("wide scalar JSTATE 3 run", session_run, ["81985529216486895"])
    if not session.read_text().startswith("JSTATE 3\n"):
        raise SystemExit("wide scalar session did not write JSTATE 3")
    show = run("session", "show", str(session))
    if (
        show.returncode != 0
        or "last_function=u64_pass" not in show.stdout
        or "last_value_type=U64" not in show.stdout
        or "last_value=81985529216486895" not in show.stdout
    ):
        raise SystemExit(
            f"wide scalar session value failed: rc={show.returncode} "
            f"stdout={show.stdout!r} stderr={show.stderr!r}"
        )

with tempfile.TemporaryDirectory(prefix="judecca-native-fixed-scalar-") as temp_dir:
    output_dir = Path(temp_dir)
    exe = output_dir / "u32_shift"
    build = run(
        "build", str(SOURCE), "--target", "x86_64-linux", "--emit", "exe",
        "--function", "u32_shift", "--argument", "256", "-o", str(exe),
    )
    if build.returncode != 0 or not exe.exists():
        raise SystemExit(
            f"wide scalar freestanding build failed: rc={build.returncode} "
            f"stdout={build.stdout!r} stderr={build.stderr!r}"
        )
    executed = subprocess.run([str(exe)], cwd=ROOT, text=True, capture_output=True)
    if executed.returncode != 1:
        raise SystemExit(
            f"wide scalar freestanding execution failed: rc={executed.returncode} "
            f"stdout={executed.stdout!r} stderr={executed.stderr!r}"
        )

print("PASS native fixed-width scalar ABI: u16/u32/u64 direct/cache/fuel/poll and freestanding paths")
