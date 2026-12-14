#!/usr/bin/env python3
"""Execute the implemented G3 dynamic-state acceptance scope."""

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
EVIDENCE_RELATIVE = Path("ci/evidence/g3.json")
IMPLEMENTED_GATES = (
    "G3-01",
    "G3-02",
    "G3-03",
    "G3-04",
    "G3-05",
    "G3-06",
    "G3-07",
    "G3-08",
    "G3-09",
    "G3-10",
)
DEFERRED_GATES: tuple[str, ...] = ()
COMMANDS = (
    ["cargo", "fmt", "--", "--check"],
    ["cargo", "test", "--test", "g3_acceptance", "--", "--nocapture"],
    ["cargo", "test", "--test", "m3_dynamic", "--", "--nocapture"],
    ["cargo", "test", "dynamic_trace_round_trip_replays_patch_conflict_live_and_fixed_calls"],
    ["python3", "ci/native_state_smoke.py"],
    ["python3", "ci/native_snapshot_smoke.py"],
    ["python3", "ci/dynamic_patch_smoke.py"],
    ["python3", "ci/dynamic_memory_smoke.py"],
    ["python3", "ci/dynamic_session_smoke.py"],
    ["python3", "ci/native_dynamic_smoke.py"],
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
        "gate_group": "G3",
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
        "acceptance_counts": {
            "G3-01": {"generated_u8_state_cases": 1024, "variants": 4},
            "G3-02": {"valid_snapshot_cases": 250, "nested_shared_cases": 250},
            "G3-03": {"valid_candidates": 10000, "invalid_candidates": 10000},
            "G3-04": {"canonical_fragments": 16, "inputs_per_fragment": 1000, "vm_native_calls": 16000},
            "G3-05": {"version_lifetime_activations": 1000, "fixed_handle_calls": 1000},
            "G3-06": {
                "static_patch_rejections": 100,
                "snapshot_patch_cases": 100,
                "revision_conflicts": 100,
            },
            "G3-07": {
                "verified": 100,
                "counterexamples": 100,
                "unknown": 100,
                "unsupported": 100,
            },
            "G3-08": {"activation_and_live_events": 1000, "replay_comparisons": 1},
            "G3-09": {"candidate_budget_rejections": 1000},
            "G3-10": {"demos": ["J01", "J02", "J03", "J04", "J05", "J06"]},
        },
        "deferred_gates": {},
        "inputs": {
            rel: sha256(ROOT / rel)
            for rel in [
                "tests/g3_acceptance.rs",
                "tests/m3_dynamic.rs",
                "src/lib.rs",
                "src/native_engine.rs",
                "ci/native_state_smoke.py",
                "ci/native_snapshot_smoke.py",
                "ci/dynamic_patch_smoke.py",
                "ci/dynamic_memory_smoke.py",
                "ci/dynamic_session_smoke.py",
                "ci/native_dynamic_smoke.py",
            ]
            if (ROOT / rel).is_file()
        },
        "tests": {
            gate.lower().replace("-", "_"): "PASS" if passed else "NOT_CONFIRMED"
            for gate in IMPLEMENTED_GATES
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
    print(f"G3 implemented scope: {', '.join(IMPLEMENTED_GATES)}")
    print("G3 deferred scope: none")
    print(f"G3 evidence: {evidence_ref}")
    print(f"G3 implemented status: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
