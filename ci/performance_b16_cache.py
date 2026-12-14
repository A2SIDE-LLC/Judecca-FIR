#!/usr/bin/env python3
"""Run the B16 cache/guard-pressure and native-entry-lifetime corpus."""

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
SUMMARY_RELATIVE = Path("ci/evidence/performance_b16_cache.json")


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


def main() -> int:
    command = [
        "cargo",
        "test",
        "--test",
        "g5_acceptance",
        "g5_b16_cache_guard_pressure_profiles",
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

    stdout = "" if result is None else result.stdout
    marker = "B16 DATA "
    rows = [
        json.loads(line.split(marker, 1)[1])
        for line in stdout.splitlines()
        if marker in line
    ]
    blockers: list[str] = []
    if result is None or result.returncode != 0:
        blockers.append("B16 cache/guard acceptance test failed")
    if len(rows) != 1:
        blockers.append(f"B16 expected one data row, got {len(rows)}")

    row: dict[str, Any] = rows[0] if rows else {}
    expected = {
        "state_variants": 256,
        "hot_dynamic_entries": 1,
        "profile_entries": 3,
        "unique_dynamic_artifacts": 16,
        "tiny_entries": 0,
        "tiny_bypassed_inserts": 1,
        "cycle_replacements": 256,
        "cycle_final_entries": 1,
    }
    for key, value in expected.items():
        if row.get(key) != value:
            blockers.append(f"B16 {key} expected {value}, got {row.get(key)}")
    if row.get("entries_before_clear", 0) <= row.get("entries_after_clear", 0):
        blockers.append("B16 clear did not reduce dynamic cache entries")
    if row.get("dynamic_removed") != row.get("entries_before_clear", 0) - row.get("entries_after_clear", 0):
        blockers.append("B16 clear removal count does not match entry delta")
    if row.get("entries_after_clear") != 1:
        blockers.append("B16 static entry was not retained as the post-clear baseline")
    if row.get("code_bytes_after_clear") != row.get("static_code_bytes"):
        blockers.append("B16 code bytes did not return to the static baseline")
    if row.get("cycle_final_code_bytes") != row.get("static_code_bytes"):
        blockers.append("B16 repeated replacement did not return code bytes to baseline")
    if row.get("guard_model") != "canonical_artifact_and_profile_key_no_exact_state_specialization":
        blockers.append("B16 guard model metadata is inconsistent")
    for key in ("cycle_elapsed_ns", "unique_elapsed_ns"):
        if not isinstance(row.get(key), int) or row[key] <= 0:
            blockers.append(f"B16 {key} timing missing")

    evidence = {
        "schema": 1,
        "gate": "P09",
        "workload": "B16",
        "status": "PREPARED" if not blockers else "FAIL",
        "gate_status": "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "protocol": {
            "state_variants": 256,
            "profile_variants": ["unmetered", "fuel", "poll"],
            "unique_dynamic_artifacts": 16,
            "cycle_replacements": 256,
            "static_baseline_retained": True,
            "quota_probe_bytes": 1,
            "cache_probe_bytes": 1 << 20,
            "specialization_policy": "The current implementation has no exact-state specialization; one canonical entry is reused across state values. Profile bits remain separate cache keys.",
            "guard_policy": "No state guard is generated in this path, so guard-miss counters are not claimed as measured.",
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
            "wall_time_ns": time.perf_counter_ns() - started,
            "stdout": stdout,
            "stderr": (timeout_error or "") + ("" if result is None else result.stderr),
        },
        "observations": row,
        "missing_final_gate_evidence": [
            "same-policy Rust cache/dispatcher comparison",
            "second fixed compatibility host",
            "RSS and allocator-retention breakdown for the full P09/P13 corpus",
            "runtime guard-miss counters and a workload that exercises a state-specialized guard",
            "full 1.0 code-lifetime stress with pinned frame/fixed-handle combinations",
        ],
        "blockers": blockers,
        "inputs": {
            "tests/g5_acceptance.rs": sha256(ROOT / "tests/g5_acceptance.rs"),
            "src/native_engine.rs": sha256(ROOT / "src/native_engine.rs"),
            "ci/performance_b16_cache.py": sha256(ROOT / "ci/performance_b16_cache.py"),
            "benchmarks/performance_gate_manifest.json": sha256(ROOT / "benchmarks/performance_gate_manifest.json"),
        },
    }
    summary_path = ROOT / SUMMARY_RELATIVE
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(
        "B16 PREPARED: state/profile pressure, quota bypass, dynamic clear, and repeated entry reclamation; P09 remains NOT_RUN"
    )
    if row:
        print(
            f"B16 observations: state_variants={row.get('state_variants')} entries_before_clear={row.get('entries_before_clear')} "
            f"entries_after_clear={row.get('entries_after_clear')} cycle_replacements={row.get('cycle_replacements')}"
        )
    for blocker in blockers:
        print(f"BLOCKER: {blocker}")
    return 0 if not blockers else 1


if __name__ == "__main__":
    raise SystemExit(main())
