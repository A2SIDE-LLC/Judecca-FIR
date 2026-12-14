#!/usr/bin/env python3
"""Run the B18 J01-J06 native release integration preparation corpus."""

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
SUMMARY_RELATIVE = Path("ci/evidence/performance_b18_integration.json")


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
        "b18_acceptance",
        "b18_j01_to_j06_native_release_integration",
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
    marker = "B18 DATA "
    rows = [
        json.loads(line.split(marker, 1)[1])
        for line in stdout.splitlines()
        if marker in line
    ]
    blockers: list[str] = []
    if result is None or result.returncode != 0:
        blockers.append("B18 J01-J06 integration test failed")
    if len(rows) != 1:
        blockers.append(f"B18 expected one data row, got {len(rows)}")

    row: dict[str, Any] = rows[0] if rows else {}
    expected = {
        "j01_outputs": [49, 78, 223],
        "j01_final_state": 138,
        "j01_final_epoch": 3,
        "j02_cases": 100,
        "j03_cases": 6400,
        "j04_first_difference": "second_live_state_read_vs_snapshot_capture",
        "j04_live": [65, 181, 2],
        "j04_snapshot": [36, 36, 1],
        "j05_versions": 16,
        "j05_inputs_per_version": 1000,
        "j05_rewrite_calls": 16000,
        "j06_contract_violations": 0,
    }
    for key, value in expected.items():
        if row.get(key) != value:
            blockers.append(f"B18 {key} expected {value}, got {row.get(key)}")
    if row.get("trace_events", 0) < 16016:
        blockers.append("B18 replay trace does not contain all activation and live-call events")
    if not isinstance(row.get("native_cache_hits"), int) or row["native_cache_hits"] <= 0:
        blockers.append("B18 native warm cache hit evidence is missing")
    if not isinstance(row.get("elapsed_ns"), int) or row["elapsed_ns"] <= 0:
        blockers.append("B18 elapsed timing is missing")

    evidence = {
        "schema": 1,
        "gate": "P15/P16",
        "workload": "B18",
        "status": "PREPARED" if not blockers else "FAIL",
        "gate_status": "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "protocol": {
            "j01": "three-session calls with raw state outputs 49/78/223",
            "j02": "stable snapshot correction across 4 states x 5 x 5 operands",
            "j03": "~3 across all 256 states x 5 x 5 operands plus inverse reconstruction",
            "j04": "live versus captured second state read with VM/native first-difference assertion",
            "j05": "16 generated typed candidates x 1,000 inputs, activation before next live call",
            "j06": "same word return/effect/memory contract and semantic trace replay",
            "native_release_path": "in-process x86-64 native cache with VM differential and dynamic trace replay",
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
            "same-policy Rust end-to-end baseline and second fixed host",
            "full CLI/executable B18 artifact corpus and native release performance ratios",
            "P15 JIT-off versus auto total-time comparison including all cold/churn cases",
            "P16 complete P01-P15 same-artifact conformance and resource accounting",
        ],
        "blockers": blockers,
        "inputs": {
            "tests/b18_acceptance.rs": sha256(ROOT / "tests/b18_acceptance.rs"),
            "tests/m3_dynamic.rs": sha256(ROOT / "tests/m3_dynamic.rs"),
            "src/native_engine.rs": sha256(ROOT / "src/native_engine.rs"),
            "ci/performance_b18_integration.py": sha256(ROOT / "ci/performance_b18_integration.py"),
        },
    }
    summary_path = ROOT / SUMMARY_RELATIVE
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(
        "B18 PREPARED: J01-J06 VM/native/rewrite/replay integration corpus; P15/P16 remain NOT_RUN"
    )
    if row:
        print(
            f"B18 observations: j02_cases={row.get('j02_cases')} j03_cases={row.get('j03_cases')} "
            f"rewrite_calls={row.get('j05_rewrite_calls')} trace_events={row.get('trace_events')}"
        )
    for blocker in blockers:
        print(f"BLOCKER: {blocker}")
    return 0 if not blockers else 1


if __name__ == "__main__":
    raise SystemExit(main())
