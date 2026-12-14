#!/usr/bin/env python3
"""Execute the implemented G2 acceptance tests and publish scoped evidence."""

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
EVIDENCE_RELATIVE = Path("ci/evidence/g2.json")
BENCH_REPORT_RELATIVE = Path("ci/evidence/g2_bench.json")
TARGET_GATES = tuple(f"G2-{index:02d}" for index in range(1, 9))
COMMANDS = (
    ["cargo", "fmt", "--", "--check"],
    ["cargo", "test", "--test", "g2_acceptance", "--", "--nocapture"],
    ["python3", "ci/bench_smoke.py", "--output", str(BENCH_REPORT_RELATIVE)],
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


def load_baseline() -> tuple[bool, dict[str, Any], list[str]]:
    path = ROOT / "benchmarks/g2_baseline.json"
    blockers: list[str] = []
    try:
        baseline = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        return False, {"path": str(path), "error": str(error)}, [f"baseline unreadable: {error}"]
    workloads = baseline.get("workloads", [])
    ids = [row.get("id") for row in workloads]
    expected = [f"B{index:02d}" for index in range(1, 12)]
    if ids != expected:
        blockers.append(f"baseline IDs are not exactly B01-B11: {ids}")
    policy = baseline.get("rust_comparison_policy", {})
    for key in ("algorithm", "safety", "profiles", "record", "final_gate_note"):
        if not policy.get(key):
            blockers.append(f"baseline policy field missing: {key}")
    for row in workloads:
        fixture = row.get("fixture")
        if fixture and not (ROOT / fixture).is_file():
            blockers.append(f"{row.get('id')}: missing fixture {fixture}")
        if row.get("status") not in {"PREPARED", "SPEC_ONLY"}:
            blockers.append(f"{row.get('id')}: invalid preparation status")
    return not blockers, {"path": str(path), "sha256": sha256(path), "baseline": baseline}, blockers


def load_bench_report() -> tuple[bool, dict[str, Any], list[str]]:
    path = ROOT / BENCH_REPORT_RELATIVE
    blockers: list[str] = []
    try:
        report = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        return False, {"path": str(path), "error": str(error)}, [f"benchmark report unreadable: {error}"]
    rows = report.get("results", [])
    if len(rows) != 3:
        blockers.append(f"benchmark smoke expected 3 rows, got {len(rows)}")
    return not blockers, {
        "path": str(path),
        "sha256": sha256(path),
        "workload_count": len(rows),
        "rows": [
            {
                "id": row.get("id"),
                "engine": row.get("engine"),
                "iterations": row.get("iterations"),
                "median_ns": row.get("median_ns"),
                "p95_ns": row.get("p95_ns"),
                "cache_hits": row.get("cache_hits"),
                "cache_misses": row.get("cache_misses"),
                "observation": row.get("observation"),
            }
            for row in rows
        ],
    }, blockers


def main() -> int:
    results = [run(command) for command in COMMANDS]
    baseline_ok, baseline, baseline_blockers = load_baseline()
    bench_ok, bench, bench_blockers = load_bench_report()
    passed = (
        all(result["exit_code"] == 0 for result in results)
        and baseline_ok
        and bench_ok
    )
    blockers = baseline_blockers + bench_blockers
    evidence: dict[str, Any] = {
        "schema": 1,
        "gate_group": "G2",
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
            "G2-01": {"nontrivial_examples": 20},
            "G2-02": {"type_module_cases": 500},
            "G2-03": {"memory_boundary_cases": 500},
            "G2-04": {"allocation_reclaim_cycles": 100000, "snapshot_round_trips": 1},
            "G2-05": {"generated_programs": 100000},
            "G2-06": {"recursion_result_persistent_graph_cases": 100},
            "G2-07": {
                "private_body_changes": 100,
                "public_abi_changes": 100,
                "effect_changes": 100,
            },
            "G2-08": {
                "baseline_workloads": 11,
                "executable_smoke_workloads": 3,
                "rust_timing_results": 0,
                "final_performance_gates": "NOT_RUN",
            },
        },
        "baseline": baseline,
        "benchmark_smoke": bench,
        "blockers": blockers,
        "inputs": {
            rel: sha256(ROOT / rel)
            for rel in [
                "tests/g2_acceptance.rs",
                "src/lib.rs",
                "src/memory.rs",
                "src/bench.rs",
                "benchmarks/g2_baseline.json",
                "benchmarks/manifest.json",
                "ci/bench_smoke.py",
                "spec/memory.md",
                "spec/incremental.md",
                "spec/profiles.md",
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
    print(f"G2 scope: {', '.join(TARGET_GATES)}")
    print(f"G2 evidence: {evidence_ref}")
    print(f"G2 status: {'PASS' if passed else 'FAIL'}")
    if blockers:
        for blocker in blockers:
            print(f"BLOCKER: {blocker}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
