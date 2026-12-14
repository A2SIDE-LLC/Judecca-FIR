#!/usr/bin/env python3
"""Execute the implemented G4 native backend acceptance scope."""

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
EVIDENCE_RELATIVE = Path("ci/evidence/g4.json")
IMPLEMENTED_GATES = (
    "G4-01",
    "G4-02",
    "G4-03",
    "G4-04",
    "G4-05",
    "G4-06",
    "G4-07",
    "G4-08",
)
DEFERRED_GATES: tuple[str, ...] = ()
COMMANDS = (
    ["cargo", "fmt", "--", "--check"],
    ["cargo", "test", "codegen_x86_64"],
    ["cargo", "test", "object_x86_64"],
    ["cargo", "test", "native_word_subset_differential"],
    ["cargo", "test", "native_bool_scalar_subset_differential"],
    ["cargo", "test", "native_wide_scalar_subset_differential"],
    [
        "cargo",
        "test",
        "--test",
        "g4_acceptance",
        "g4_04_native_differential_100k_programs_x16_states",
        "--",
        "--ignored",
        "--nocapture",
    ],
    ["cargo", "test", "native_fuel_matches_vm_exhaustion_boundary"],
    ["cargo", "test", "native_dynamic_runtime_activates_and_falls_back_to_active_vm_version"],
    ["python3", "ci/native_main_smoke.py"],
    ["python3", "ci/native_checked_smoke.py"],
    ["python3", "ci/native_memory_smoke.py"],
    ["python3", "ci/native_output_smoke.py"],
    ["python3", "ci/native_state_smoke.py"],
    ["python3", "ci/native_snapshot_smoke.py"],
    ["python3", "ci/native_fixed_width_smoke.py"],
    ["python3", "ci/native_fixed_arithmetic_smoke.py"],
    ["python3", "ci/native_bool_smoke.py"],
    ["python3", "ci/native_utf8_smoke.py"],
    ["python3", "ci/native_wide_array_smoke.py"],
    ["python3", "ci/native_fuel_smoke.py"],
    ["python3", "ci/native_poll_smoke.py"],
    ["python3", "ci/native_dynamic_smoke.py"],
    ["python3", "ci/bench_smoke.py"],
)


def run(command: list[str]) -> dict[str, Any]:
    try:
        environment = {**os.environ, "CARGO_TERM_COLOR": "never"}
        if "g4_04_native_differential_100k_programs_x16_states" in command:
            environment["JUDECCA_G4_COUNT"] = "100000"
        timeout = (
            3600
            if "g4_04_native_differential_100k_programs_x16_states" in command
            else 900
        )
        completed = subprocess.run(
            command,
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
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
        "gate_group": "G4",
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
            "G4-01": "x86-64 Machine IR encoder unit corpus and fixup tests",
            "G4-02": "System V argument/return/register and checked arithmetic ABI unit/CLI corpus",
            "G4-03": "ELF64 ET_REL, relocation, PIE/freestanding link and execution checks",
            "G4-04": "100,000 generated canonical programs x 16 initial states, VM/native value-context-memory differential",
            "G4-05": "native div/shift/epoch/error status and origin-preserving smoke",
            "G4-06": "native bytes/array bounds, stale generation, alias/lifetime negative checks",
            "G4-07": "same-version VM fallback for unsupported native runtime/dynamic candidates",
            "G4-08": "initial native benchmark and cache identity diagnostics; final P gates remain separate",
        },
        "acceptance_counts": {
            "G4-04": {
                "generated_programs": 100000,
                "initial_states_per_program": 16,
                "required_comparisons": 1600000,
                "canonical_digest_uniqueness": True,
            }
        },
        "deferred_gates": {},
        "inputs": {
            rel: sha256(ROOT / rel)
            for rel in [
                "src/codegen_x86_64.rs",
                "src/object_x86_64.rs",
                "src/native_engine.rs",
                "src/native_runtime.rs",
                "src/bench.rs",
                "benchmarks/manifest.json",
                "spec/abi.md",
                "spec/profiles.md",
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
    print(f"G4 implemented scope: {', '.join(IMPLEMENTED_GATES)}")
    print("G4 deferred scope: none")
    print(f"G4 evidence: {evidence_ref}")
    print(f"G4 implemented status: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
