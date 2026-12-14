#!/usr/bin/env python3
"""Execute the implemented G5 optimization/cache acceptance scope."""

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
EVIDENCE_RELATIVE = Path("ci/evidence/g5.json")
IMPLEMENTED_GATES = ("G5-01", "G5-02", "G5-03", "G5-04", "G5-05", "G5-06", "G5-07")
DEFERRED_GATES = ("G5-08",)
COMMANDS = (
    ["cargo", "fmt", "--", "--check"],
    ["cargo", "test", "optimizer"],
    ["cargo", "test", "cancels_exact_snapshot_state_correction_and_keeps_commit"],
    [
        "cargo",
        "test",
        "--test",
        "g5_acceptance",
        "g5_02_optimized_differential_100k_programs_x16_states_and_next_run",
        "--",
        "--ignored",
        "--nocapture",
    ],
    [
        "cargo",
        "test",
        "--test",
        "g5_acceptance",
        "g5_03_u8_state_composition_and_snapshot_exhaustive",
        "--",
        "--ignored",
        "--nocapture",
    ],
    ["cargo", "test", "native_cache"],
    ["cargo", "test", "native_prepared_artifact_warm_path_reuses_without_repreparation"],
    ["cargo", "test", "native_dynamic_scalar_falls_back_to_current_vm_version"],
    ["cargo", "test", "native_dynamic_static_helper_failure_falls_back_to_same_version"],
    ["cargo", "test", "native_dynamic_candidate_preserves_branch_and_context_semantics"],
    ["cargo", "test", "native_poll_profile_is_deterministic_and_separate_from_fuel"],
    ["cargo", "test", "native_engine::platform::cache_key_tests"],
    ["python3", "ci/profile_smoke.py"],
    ["python3", "ci/layout_seed_smoke.py"],
    ["python3", "ci/bench_smoke.py"],
    ["python3", "ci/native_poll_smoke.py"],
)


def run(command: list[str]) -> dict[str, Any]:
    try:
        environment = {**os.environ, "CARGO_TERM_COLOR": "never"}
        if "g5_02_optimized_differential_100k_programs_x16_states_and_next_run" in command:
            environment["JUDECCA_G5_COUNT"] = "100000"
        timeout = (
            3600
            if (
                "g5_02_optimized_differential_100k_programs_x16_states_and_next_run" in command
                or "g5_03_u8_state_composition_and_snapshot_exhaustive" in command
            )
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
        "gate_group": "G5",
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
            "G5-01": "optimizer preconditions, trap/effect preservation, and transformed IR validation unit corpus",
            "G5-02": "100,000 generated programs x 16 states, O0/release differential plus next-run state check",
            "G5-03": "all 256x256 word pairs across all 256 initial states for ~0..~3, exact snapshot cancellation, and four-op composition",
            "G5-04": "accepted candidate JIT/native failure uses the same active canonical VM version",
            "G5-05": "cache key identity, profile separation, and dynamic invalidation checks",
            "G5-06": "W^X reuse, quota, clear_dynamic retirement, and bounded native entry lifetime",
            "G5-07": "same-seed reproducibility, layout diversity smoke, and profile artifact identity",
        },
        "acceptance_counts": {
            "G5-02": {
                "generated_programs": 100000,
                "initial_states_per_program": 16,
                "first_run_comparisons": 1600000,
                "next_run_comparisons": 1600000,
                "canonical_digest_uniqueness": True,
            },
            "G5-03": {
                "state_variants": 4,
                "snapshot_correction_cases": 1,
                "composition_cases": 1,
                "word_pairs_per_initial_state": 65536,
                "initial_states": 256,
                "state_runs": 1536,
                "output_values": 100663296,
            },
        },
        "deferred_gates": {
            "G5-08": {
                "status": "NOT_RUN",
                "reason": "P01-P16 final performance gates require the locked two-machine manifest, Rust baselines, and full benchmark corpus; ci/performance_acceptance.py prepares current-host raw samples but does not PASS G5-08.",
            },
        },
        "inputs": {
            rel: sha256(ROOT / rel)
            for rel in [
                "src/optimizer.rs",
                "src/native_engine.rs",
                "ci/profile_smoke.py",
                "ci/layout_seed_smoke.py",
                "ci/bench_smoke.py",
                "ci/native_poll_smoke.py",
                "ci/performance_acceptance.py",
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
    print(f"G5 implemented scope: {', '.join(IMPLEMENTED_GATES)}")
    print("G5 deferred scope: G5-08")
    print(f"G5 evidence: {evidence_ref}")
    print(f"G5 implemented status: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
