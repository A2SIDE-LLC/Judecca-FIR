#!/usr/bin/env python3
"""Execute the implemented G6 embedding, budget, replay, and tooling scope."""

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
EVIDENCE_RELATIVE = Path("ci/evidence/g6.json")
IMPLEMENTED_GATES = ("G6-01", "G6-03", "G6-04", "G6-05", "G6-06")
DEFERRED_GATES = ("G6-02",)
COMMANDS = (
    ["cargo", "fmt", "--", "--check"],
    ["cargo", "test", "native_context_and_memory_preserve_both_abis"],
    ["cargo", "test", "native_memory_resource_trap_is_e6001"],
    ["cargo", "test", "native_memory_bounds_trap_is_e3101"],
    ["cargo", "test", "dynamic_trace_round_trip_replays_patch_conflict_live_and_fixed_calls"],
    ["python3", "ci/native_fuel_smoke.py"],
    ["python3", "ci/native_poll_smoke.py"],
    ["python3", "ci/native_events_smoke.py"],
    ["python3", "ci/dynamic_patch_smoke.py"],
    ["python3", "ci/dynamic_memory_smoke.py"],
    ["python3", "ci/dynamic_session_smoke.py"],
    ["python3", "ci/verify_json_smoke.py"],
    ["python3", "ci/g1_offline_smoke.py"],
    ["python3", "ci/external_projects_smoke.py"],
    ["cargo", "run", "--quiet", "--", "test"],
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
            timeout=900,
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
            "stderr": (error.stderr or "") + "\nTIMEOUT after 900 seconds",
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
        "gate_group": "G6",
        "scope": list(IMPLEMENTED_GATES),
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
        "acceptance_scope": {
            "G6-01": "three temporary projects outside the repository using only public crate APIs",
            "G6-03": "embedding/native context and memory ABI, lifetime and trap boundary checks",
            "G6-04": "fuel/poll/capability denial and resource termination with session preservation",
            "G6-05": "native events and dynamic VM semantic replay without reissuing external writes",
            "G6-06": "CLI test, verify JSON statuses, offline install, documented smoke commands",
        },
        "acceptance_counts": {
            "G6-01": {
                "external_projects": 3,
                "repository_boundary": "temporary directories outside repository root",
                "public_api_only": True,
            }
        },
        "deferred_gates": {
            "G6-02": {
                "status": "NOT_RUN",
                "reason": "The two-person external developer task has not yet been run with an isolated document bundle.",
            },
        },
        "inputs": {
            rel: sha256(ROOT / rel)
            for rel in [
                "src/lib.rs",
                "src/native_engine.rs",
                "src/native_runtime.rs",
                "README.md",
                "tests/README.md",
                "ci/verify_json_smoke.py",
                "ci/g1_offline_smoke.py",
                "ci/external_projects_smoke.py",
                "ci/native_events_smoke.py",
                "ci/native_fuel_smoke.py",
                "ci/native_poll_smoke.py",
                "ci/dynamic_patch_smoke.py",
                "ci/dynamic_memory_smoke.py",
                "ci/dynamic_session_smoke.py",
            ]
            if (ROOT / rel).is_file()
        },
    }

    evidence_path = ROOT / EVIDENCE_RELATIVE
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")

    gates_path = ROOT / "ci/gates.json"
    gates = json.loads(gates_path.read_text())
    evidence_ref = str(EVIDENCE_RELATIVE)
    for gate in gates["gates"]:
        if gate.get("id") in IMPLEMENTED_GATES:
            gate["status"] = "PASS" if passed else "FAIL"
            gate["evidence"] = [evidence_ref]
    gates_path.write_text(json.dumps(gates, ensure_ascii=False, indent=2) + "\n")

    for result in results:
        print(f"{result['command']}: exit={result['exit_code']}")
    print(f"G6 implemented scope: {', '.join(IMPLEMENTED_GATES)}")
    print("G6 deferred scope: G6-02")
    print(f"G6 evidence: {evidence_ref}")
    print(f"G6 implemented status: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
