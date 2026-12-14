#!/usr/bin/env python3
"""Run the B14 dynamic patch-churn preparation corpus."""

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
SUMMARY_RELATIVE = Path("ci/evidence/performance_b14_churn.json")
EXPECTED_COUNTS = (1, 10, 100, 1_000)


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
        "g5_b14_dynamic_patch_churn_profiles",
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
    rows: list[dict[str, Any]] = []
    stdout = "" if result is None else result.stdout
    for line in stdout.splitlines():
        marker = "B14 DATA "
        if marker in line:
            rows.append(json.loads(line.split(marker, 1)[1]))
    blockers: list[str] = []
    if result is None or result.returncode != 0:
        blockers.append("B14 patch churn acceptance test failed")
    if tuple(row.get("activations") for row in rows) != EXPECTED_COUNTS:
        blockers.append(f"B14 activation coverage mismatch: {[row.get('activations') for row in rows]}")
    if len(rows) != len(EXPECTED_COUNTS):
        blockers.append(f"B14 expected {len(EXPECTED_COUNTS)} rows, got {len(rows)}")
    for row in rows:
        count = row.get("activations")
        for key in ("unique_digests", "final_revision", "cache_misses", "cache_hits"):
            if row.get(key) != (count if key != "cache_hits" else 0):
                blockers.append(f"B14 {count} {key} mismatch: {row.get(key)}")
        if not isinstance(row.get("elapsed_ns"), int) or row["elapsed_ns"] <= 0:
            blockers.append(f"B14 {count} elapsed timing missing")

    evidence = {
        "schema": 1,
        "gate": "P15",
        "workload": "B14",
        "status": "PREPARED" if not blockers else "FAIL",
        "gate_status": "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "protocol": {
            "activation_counts": list(EXPECTED_COUNTS),
            "new_canonical_candidate_each_activation": True,
            "same_result_contract": "word result 5 from x=4",
            "cache_entry_policy": "activation clears old artifact cache; each fresh candidate has one miss and no warm hit",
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
        "rows": rows,
        "missing_final_gate_evidence": [
            "same-policy Rust patch dispatcher comparison",
            "second fixed host",
            "full P15 JIT-off versus auto end-to-end comparison",
            "RSS and allocator retention breakdown for every churn batch",
        ],
        "blockers": blockers,
        "inputs": {
            "tests/g5_acceptance.rs": sha256(ROOT / "tests/g5_acceptance.rs"),
            "src/native_engine.rs": sha256(ROOT / "src/native_engine.rs"),
            "ci/performance_b14_churn.py": sha256(ROOT / "ci/performance_b14_churn.py"),
        },
    }
    summary_path = ROOT / SUMMARY_RELATIVE
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(f"B14 PREPARED: counts={list(EXPECTED_COUNTS)} evidence={SUMMARY_RELATIVE}; P15 remains NOT_RUN")
    for row in rows:
        print(f"B14 activations={row['activations']} elapsed_ms={row['elapsed_ns']/1_000_000:.3f} misses={row['cache_misses']}")
    for blocker in blockers:
        print(f"BLOCKER: {blocker}")
    return 0 if not blockers else 1


if __name__ == "__main__":
    raise SystemExit(main())
