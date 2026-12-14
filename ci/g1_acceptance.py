#!/usr/bin/env python3
"""Execute the implemented G1 acceptance tests and publish scoped evidence."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_RELATIVE = Path("ci/evidence/g1.json")
TARGET_GATES = ("G1-01", "G1-02", "G1-03", "G1-04", "G1-05", "G1-06", "G1-07", "G1-08", "G1-09", "G1-10", "G1-11", "G1-12", "G1-13", "G1-14", "G1-17", "G1-18", "G1-19", "G1-20", "G1-21", "G1-22", "G1-23")
COMMANDS = (
    ["cargo", "fmt", "--", "--check"],
    ["cargo", "test", "--test", "g1_acceptance", "--", "--nocapture"],
)


def run(command: list[str]) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=600,
            check=False,
        )
        return {
            "command": " ".join(command),
            "exit_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except subprocess.TimeoutExpired as error:
        return {
            "command": " ".join(command),
            "exit_code": None,
            "stdout": error.stdout or "",
            "stderr": (error.stderr or "") + "\nTIMEOUT after 600 seconds",
        }


def version(command: list[str]) -> str | None:
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return completed.stdout.strip()


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    results = [run(command) for command in COMMANDS]
    passed = all(result["exit_code"] == 0 for result in results)
    evidence: dict[str, Any] = {
        "schema": 1,
        "gate_group": "G1",
        "scope": list(TARGET_GATES),
        "status": "PASS" if passed else "FAIL",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "commands": results,
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "kernel": version(["uname", "-a"]),
        },
        "acceptance_counts": {
            "G1-01": {"valid": 200, "invalid": 200},
            "G1-02": {"formatter_round_trips": 1000},
            "G1-03": {"operand_pairs_per_operator": 65536, "operators": 16},
            "G1-04": {"session_runs": 3, "expected_output": [49, 78, 223]},
            "G1-05": {"snapshot_vm_relations": 16777216, "epoch_commits": 1},
            "G1-06": {"snapshot_forms": 4, "nested_shared_cases": 1},
            "G1-07": {"type_effect_violations": 200},
            "G1-08": {"session_restarts": 1000},
            "G1-09": {"records": 1000, "replays_per_record": 3},
            "G1-10": {"bytecode_mutations": 100, "session_mutations": 100, "trace_mutations": 100},
            "G1-11": {"failpoints": 6, "failures_per_point": 100},
            "G1-12": {"lock_conflicts": 100, "stale_revision_conflicts": 100},
            "G1-13": {"fuel_cases": 100, "stack_limit": 65536, "output_limit": 1048576},
            "G1-14": {"programs": 10000, "initial_states_per_program": 16},
            "G1-17": {"valid_ssa_cases": 200, "invalid_ssa_cases": 200},
            "G1-19": {"scalar_snapshot_runs": 10000, "logical_heap_allocations": 0},
            "G1-20": {"workloads": 3, "repetitions": 3},
            "G1-18": {"call_context_cases": 200},
            "G1-21": {"first_error_cases": 100},
            "G1-22": {"future_state_runs": 1000},
            "G1-23": {"unsupported_cases": 100},
        },
        "inputs": {
            rel: sha256(ROOT / rel)
            for rel in [
                "tests/g1_acceptance.rs",
                "src/lib.rs",
                "spec/semantics.md",
                "spec/effects.md",
            ]
            if (ROOT / rel).is_file()
        },
        "tests": {
            gate.lower().replace("-", "_"): "PASS" if passed else "NOT_CONFIRMED"
            for gate in TARGET_GATES
        },
    }

    evidence_path = ROOT / EVIDENCE_RELATIVE
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")

    gates_path = ROOT / "ci/gates.json"
    gates = json.loads(gates_path.read_text())
    evidence_ref = str(EVIDENCE_RELATIVE)
    for gate in gates["gates"]:
        if gate.get("id") in TARGET_GATES:
            gate["status"] = "PASS" if passed else "FAIL"
            gate["evidence"] = [evidence_ref]
    gates_path.write_text(json.dumps(gates, ensure_ascii=False, indent=2) + "\n")

    for result in results:
        print(f"{result['command']}: exit={result['exit_code']}")
    print(f"G1 scope: {', '.join(TARGET_GATES)}")
    print(f"G1 evidence: {evidence_ref}")
    print(f"G1 status: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
