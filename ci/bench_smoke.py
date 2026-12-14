#!/usr/bin/env python3
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def validate(report: dict) -> None:
    rows = {row["id"]: row for row in report["results"]}
    expected = {"raw-vm", "native-main", "native-add-one"}
    if set(rows) != expected:
        raise SystemExit(f"unexpected benchmark ids: {sorted(rows)}")
    for row in rows.values():
        if len(row["elapsed_ns"]) != row["iterations"]:
            raise SystemExit(f"raw sample count mismatch: {row['id']}")
        if row["median_ns"] <= 0 or row["p95_ns"] < row["median_ns"]:
            raise SystemExit(f"invalid timing summary: {row['id']}")
        if row["observation"]["state"] < 0 or row["observation"]["state"] > 255:
            raise SystemExit(f"invalid state observation: {row['id']}")
    if rows["raw-vm"]["observation"]["output"] != [49]:
        raise SystemExit("raw VM observation changed")
    for name in ("native-main", "native-add-one"):
        if rows[name]["cache_misses"] != 1 or rows[name]["cache_hits"] < rows[name]["iterations"]:
            raise SystemExit(f"native warm cache evidence missing: {name}")
        identity = rows[name]["cache_identity"]
        required = {
            "language_version",
            "bytecode_version",
            "ir_version",
            "word_width",
            "runtime_abi_version",
            "backend_build_id",
            "cpu_features",
        }
        if set(identity) != required or identity["backend_build_id"] == 0:
            raise SystemExit(f"native cache identity evidence missing: {name}")
    if rows["native-add-one"]["observation"]["return_value"] != 42:
        raise SystemExit("native function observation changed")


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate the JUDECCA benchmark smoke report")
    parser.add_argument("--output", type=Path, help="preserve the raw benchmark report at this path")
    args = parser.parse_args()

    temporary = None
    if args.output is None:
        temporary = tempfile.TemporaryDirectory(prefix="judecca-bench-")
        output = Path(temporary.name) / "report.json"
    else:
        output = args.output if args.output.is_absolute() else ROOT / args.output
        output.parent.mkdir(parents=True, exist_ok=True)

    try:
        command = [
            "cargo",
            "run",
            "--quiet",
            "--",
            "bench",
            "--manifest",
            "benchmarks/manifest.json",
            "--output",
            str(output),
        ]
        result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
        if result.returncode != 0:
            raise SystemExit(
                f"bench failed ({result.returncode})\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        report = json.loads(output.read_text())
        validate(report)
    finally:
        if temporary is not None:
            temporary.cleanup()

    print(f"PASS bench: manifest parsing, VM/native execution, raw samples, median/p95, and observations; report={output}")


if __name__ == "__main__":
    main()
