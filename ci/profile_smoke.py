#!/usr/bin/env python3
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    result = subprocess.run(
        ["cargo", "run", "--quiet", "--", *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"command failed ({result.returncode}): {' '.join(args)}"
            f"\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout


def main():
    with tempfile.TemporaryDirectory(prefix="judecca-profile-") as tmp:
        root = Path(tmp)
        source = root / "profile.jud"
        source.write_text("%u8; 1 2 + !;\n")
        reports = {}
        for profile in ("debug", "release"):
            report = root / f"{profile}.json"
            output = root / f"{profile}.jbc"
            stdout = run(
                "build",
                str(source),
                "--emit",
                "bytecode",
                "--profile",
                profile,
                "--opt-report",
                str(report),
                "-o",
                str(output),
            )
            if f"profile={profile}" not in stdout:
                raise SystemExit(f"build did not record profile={profile}: {stdout}")
            reports[profile] = json.loads(report.read_text())
        if reports["debug"]["constant_folds"] != 0:
            raise SystemExit("debug profile unexpectedly folded constants")
        if reports["release"]["constant_folds"] == 0:
            raise SystemExit("release profile did not run constant folding")

        statuses = {}
        for profile in ("debug", "release"):
            output = root / profile
            stdout = run(
                "build",
                "examples/native_call.jud",
                "--target",
                "x86_64-linux",
                "--emit",
                "exe",
                "--profile",
                profile,
                "--function",
                "after",
                "--argument",
                "41",
                "-o",
                str(output),
            )
            if f"profile={profile}" not in stdout:
                raise SystemExit(f"native build did not record profile={profile}: {stdout}")
            process = subprocess.run([str(output)], cwd=ROOT)
            statuses[profile] = process.returncode
        if statuses != {"debug": 43, "release": 43}:
            raise SystemExit(f"profile changed native meaning: {statuses}")

        report = root / "bench.json"
        run(
            "bench",
            "--manifest",
            "benchmarks/manifest.json",
            "--output",
            str(report),
        )
        rows = json.loads(report.read_text())["results"]
        profiles = {row["profile"] for row in rows}
        if profiles != {"debug", "release"}:
            raise SystemExit(f"benchmark profile fields missing: {profiles}")
    print("PASS profile: debug/release reports differ as intended, native results agree, and benchmark profiles are recorded")


if __name__ == "__main__":
    main()
