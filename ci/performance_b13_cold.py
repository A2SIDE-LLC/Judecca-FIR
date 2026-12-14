#!/usr/bin/env python3
"""Run the B13 cold dynamic candidate preparation corpus."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SUMMARY_RELATIVE = Path("ci/evidence/performance_b13_cold.json")
EXPECTED_SIZES = (8, 32, 48)
SAMPLES = 30


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(command: list[str]) -> str | None:
    try:
        result = subprocess.run(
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
    return result.stdout.strip()


def p95(values: list[int]) -> int:
    ordered = sorted(values)
    index = max(0, (len(ordered) * 95 + 99) // 100 - 1)
    return ordered[min(index, len(ordered) - 1)]


def main() -> int:
    command = [
        "cargo",
        "test",
        "--test",
        "g5_acceptance",
        "g5_05_cold_dynamic_candidate_profiles",
        "--",
        "--ignored",
        "--nocapture",
    ]
    started = time.perf_counter_ns()
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=1800,
            check=False,
        )
        timeout_error = None
    except subprocess.TimeoutExpired as error:
        result = None
        timeout_error = f"TIMEOUT after 1800 seconds: {error}"
    wall_time_ns = time.perf_counter_ns() - started
    stdout = "" if result is None else result.stdout
    stderr = (timeout_error or "") + ("" if result is None else result.stderr)
    rows: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        marker = "G5-05 DATA "
        if marker in line:
            rows.append(json.loads(line.split(marker, 1)[1]))

    blockers: list[str] = []
    if result is None or result.returncode != 0:
        blockers.append("B13 cold candidate acceptance test failed")
    if tuple(row.get("requested_nodes") for row in rows) != EXPECTED_SIZES:
        blockers.append(f"B13 requested-node coverage mismatch: {[row.get('requested_nodes') for row in rows]}")
    if len(rows) != len(EXPECTED_SIZES):
        blockers.append(f"B13 expected {len(EXPECTED_SIZES)} size rows, got {len(rows)}")
    for row in rows:
        for key in ("build_validate_ns", "activate_ns", "cold_publish_call_ns", "total_ns"):
            values = row.get(key)
            if row.get("samples") != SAMPLES or not isinstance(values, list) or len(values) != SAMPLES:
                blockers.append(f"B13 {row.get('requested_nodes')} missing {SAMPLES} {key} samples")
        if row.get("actual_nodes", 0) > 128:
            blockers.append(f"B13 actual node count exceeds P05 scope: {row.get('actual_nodes')}")

    summary_rows = []
    for row in rows:
        cold_p95_ns = p95(row["cold_publish_call_ns"]) if row.get("cold_publish_call_ns") else None
        total_p95_ns = p95(row["total_ns"]) if row.get("total_ns") else None
        summary_rows.append(
            {
                "requested_nodes": row.get("requested_nodes"),
                "actual_nodes": row.get("actual_nodes"),
                "samples": row.get("samples"),
                "cold_publish_call_p95_ns": cold_p95_ns,
                "cold_publish_call_p95_ms": None if cold_p95_ns is None else cold_p95_ns / 1_000_000,
                "total_p95_ns": total_p95_ns,
                "total_p95_ms": None if total_p95_ns is None else total_p95_ns / 1_000_000,
                "sample_arrays": row,
            }
        )

    summary_path = ROOT / SUMMARY_RELATIVE
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    evidence = {
        "schema": 1,
        "gate": "P05",
        "workload": "B13",
        "status": "PREPARED" if not blockers else "FAIL",
        "gate_status": "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "protocol": {
            "candidate_sizes_requested": list(EXPECTED_SIZES),
            "candidate_actual_node_limit": 128,
            "samples_per_size": SAMPLES,
            "timed_stages": ["code_build_and_validate", "activation_artifact_prepare", "first_native_compile_publish_call"],
            "solver_included": False,
        },
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "kernel": version(["uname", "-a"]),
        },
        "run": {
            "command": " ".join(command),
            "exit_code": None if result is None else result.returncode,
            "wall_time_ns": wall_time_ns,
            "stdout": stdout,
            "stderr": stderr,
        },
        "rows": summary_rows,
        "current_host_threshold_observed": all(
            row.get("cold_publish_call_p95_ms", 10**9) <= 50 for row in summary_rows
        ) and len(summary_rows) == len(EXPECTED_SIZES),
        "missing_final_gate_evidence": [
            "same-policy Rust cold compiler baseline",
            "second fixed compatibility host",
            "full 16/64/128-node corpus as specified after canonical-node mapping review",
            "end-to-end validator/solver split and publish accounting across release artifacts",
        ],
        "blockers": blockers,
        "inputs": {
            "tests/g5_acceptance.rs": sha256(ROOT / "tests/g5_acceptance.rs"),
            "src/native_engine.rs": sha256(ROOT / "src/native_engine.rs"),
            "ci/performance_b13_cold.py": sha256(ROOT / "ci/performance_b13_cold.py"),
        },
    }
    summary_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(f"B13 PREPARED: sizes={list(EXPECTED_SIZES)} samples={SAMPLES} evidence={SUMMARY_RELATIVE}; P05 remains NOT_RUN")
    for row in summary_rows:
        print(
            f"B13 size={row['actual_nodes']} nodes cold_publish_p95_ms={row['cold_publish_call_p95_ms']:.6f} "
            f"total_p95_ms={row['total_p95_ms']:.6f}"
        )
    for blocker in blockers:
        print(f"BLOCKER: {blocker}")
    return 0 if not blockers else 1


if __name__ == "__main__":
    raise SystemExit(main())
