#!/usr/bin/env python3
"""CLI smoke for static entries that inline the current dynamic callee image."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "native_static_dynamic_callee.jud"
CANDIDATE = ROOT / "examples" / "dynamic_step_v2.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


def require_ok(label, result):
    if result.returncode != 0:
        raise SystemExit(
            f"{label} failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


def last_value(label, result):
    require_ok(label, result)
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        raise SystemExit(f"{label} produced no value: stdout={result.stdout!r}")
    return lines[-1]


with tempfile.TemporaryDirectory(prefix="judecca-static-dynamic-callee-") as temp:
    temp_root = Path(temp)
    bytecode = temp_root / "static_dynamic_callee.jbc"
    build = run("build", str(SOURCE), "--emit", "bytecode", "-o", str(bytecode))
    require_ok("static dynamic callee build", build)

    for engine in ("vm", "native"):
        session = temp_root / f"{engine}.jstate"
        init = run(
            "session",
            "init",
            str(session),
            "--program",
            str(bytecode),
            "--state",
            "0",
        )
        require_ok(f"{engine} session init", init)

        if engine == "vm":
            base = run("run", str(bytecode), "--engine", "vm")
        else:
            base = run(
                "run",
                str(bytecode),
                "--engine",
                "native",
                "--jit",
                "auto",
                "--function",
                "outer",
                "--argument",
                "10",
            )
        if last_value(f"{engine} base run", base) != "11":
            raise SystemExit(f"{engine} base static callee returned the wrong value")

        trace = temp_root / f"{engine}.jdtrace"
        patch = run(
            "patch",
            str(bytecode),
            "--engine",
            engine,
            "--slot",
            "step",
            "--candidate",
            str(CANDIDATE),
            "--argument",
            "10",
            "--session",
            str(session),
            "--record",
            str(trace),
        )
        require_ok(f"{engine} session patch", patch)
        if "revision=1" not in patch.stdout or "value=Some(12)" not in patch.stdout:
            raise SystemExit(f"{engine} patch observation failed: stdout={patch.stdout!r}")

        replay = run("replay", str(trace), "--mode", "dynamic")
        require_ok(f"{engine} patch replay", replay)
        if "DYNAMIC REPLAY OK" not in replay.stdout:
            raise SystemExit(f"{engine} patch replay failed: stdout={replay.stdout!r}")

        if engine == "vm":
            resumed = run("run", str(bytecode), "--engine", "vm", "--session", str(session))
        else:
            resumed = run(
                "run",
                str(bytecode),
                "--engine",
                "native",
                "--jit",
                "auto",
                "--function",
                "outer",
                "--argument",
                "10",
                "--session",
                str(session),
            )
        if last_value(f"{engine} resumed auto run", resumed) != "12":
            raise SystemExit(f"{engine} resumed auto run did not use revision 1")

        if engine == "native":
            off = run(
                "run",
                str(bytecode),
                "--engine",
                "native",
                "--jit",
                "off",
                "--function",
                "outer",
                "--argument",
                "10",
                "--session",
                str(session),
            )
            if last_value("native resumed direct run", off) != "12":
                raise SystemExit("native direct static entry did not use revision 1")

print("PASS CLI static dynamic callee: VM/native restored the active slot, native auto and direct/off used the frozen image, and base revision returned 11")
