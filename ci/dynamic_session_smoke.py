#!/usr/bin/env python3
"""CLI smoke for persistent dynamic code versions and logical memory."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "run", "--quiet", "--"]
SOURCE = ROOT / "examples" / "dynamic_session.jud"
CANDIDATE = ROOT / "examples" / "dynamic_step_memory.jud"


def run(*args):
    return subprocess.run(CARGO + list(args), cwd=ROOT, text=True, capture_output=True)


def require_ok(label, result):
    if result.returncode != 0:
        raise SystemExit(
            f"{label} failed: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


with tempfile.TemporaryDirectory(prefix="judecca-dynamic-session-") as temp:
    temp_root = Path(temp)
    bytecode = temp_root / "dynamic_session.jbc"
    build = run("build", str(SOURCE), "--emit", "bytecode", "-o", str(bytecode))
    require_ok("dynamic session build", build)

    for engine in ("vm", "native"):
        session = temp_root / f"{engine}.jstate"
        trace = temp_root / f"{engine}.jdtrace"

        init = run(
            "session",
            "init",
            str(session),
            "--program",
            str(bytecode),
            "--state",
            "7",
        )
        require_ok(f"{engine} session init", init)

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
            "3",
            "--session",
            str(session),
            "--record",
            str(trace),
        )
        require_ok(f"{engine} session patch", patch)
        expected_patch = ("PATCH OK", "revision=1", "value=Some(1)", "state=7 epoch=0")
        if any(item not in patch.stdout for item in expected_patch):
            raise SystemExit(
                f"{engine} session patch observation failed: stdout={patch.stdout!r}"
            )
        if not trace.read_text().startswith("JDTRACE 3\n"):
            raise SystemExit(f"{engine} session patch did not emit JDTRACE 3")

        replay = run("replay", str(trace), "--mode", "dynamic")
        require_ok(f"{engine} session patch replay", replay)
        expected_replay = ("DYNAMIC REPLAY OK", "events=2", "state=7 epoch=0")
        if any(item not in replay.stdout for item in expected_replay):
            raise SystemExit(
                f"{engine} session patch replay observation failed: "
                f"stdout={replay.stdout!r}"
            )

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
                "--session",
                str(session),
            )
        require_ok(f"{engine} resumed run", resumed)
        if resumed.stdout.strip() != "1":
            raise SystemExit(
                f"{engine} resumed run returned the wrong value: "
                f"stdout={resumed.stdout!r}"
            )

        show = run("session", "show", str(session))
        require_ok(f"{engine} session show", show)
        expected_show = (
            "dynamic_versions=1",
            "dynamic_slot=step",
            "dynamic_revision=1",
            "memory_objects=2",
            "memory_elements=2",
        )
        if any(item not in show.stdout for item in expected_show):
            raise SystemExit(
                f"{engine} session restoration observation failed: "
                f"stdout={show.stdout!r}"
            )

        session_text = session.read_text()
        if not session_text.startswith("JSTATE 4\n"):
            raise SystemExit(f"{engine} session did not persist as JSTATE 4")
        if "dynamic_version=" not in session_text or "memory=" not in session_text:
            raise SystemExit(f"{engine} session omitted dynamic version or memory")


print("PASS CLI dynamic session: VM/native patch, JSTATE 4 version restore, memory restore, resume, and JDTRACE 3 replay")
