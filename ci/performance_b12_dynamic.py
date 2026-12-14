#!/usr/bin/env python3
"""Run the B12 warm live-dynamic million-call preparation workload."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RAW_RELATIVE = Path("ci/evidence/performance_b12_dynamic_raw.json")
SUMMARY_RELATIVE = Path("ci/evidence/performance_b12_dynamic.json")
ITERATIONS = 1_000_000
WARMUP = 5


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
    raw_path = ROOT / RAW_RELATIVE
    summary_path = ROOT / SUMMARY_RELATIVE
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema": 1,
        "warmup": WARMUP,
        "iterations": ITERATIONS,
        "benchmarks": [
            {
                "id": "B12-warm-live-dynamic",
                "source": "examples/native_dynamic.jud",
                "engine": "native",
                "function": "step",
                "arguments": [4],
                "initial_state": 0,
                "fuel": 1_000_000,
                "profile": "release",
            }
        ],
    }
    with tempfile.TemporaryDirectory(prefix="judecca-b12-") as directory:
        manifest_path = Path(directory) / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        command = [
            "cargo",
            "run",
            "--quiet",
            "--",
            "bench",
            "--manifest",
            str(manifest_path),
            "--output",
            str(raw_path),
        ]
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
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
        elapsed = time.perf_counter_ns() - started
        after = resource.getrusage(resource.RUSAGE_CHILDREN)

    child_cpu_ns = int(
        ((after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime))
        * 1_000_000_000
    )
    peak_rss_raw = max(0, int(after.ru_maxrss))
    peak_rss_bytes = peak_rss_raw * (1 if sys.platform == "darwin" else 1024)
    run: dict[str, Any] = {
        "command": " ".join(command),
        "exit_code": None if result is None else result.returncode,
        "stdout": "" if result is None else result.stdout,
        "stderr": (timeout_error or "") + ("" if result is None else result.stderr),
        "wall_time_ns": elapsed,
        "child_cpu_time_ns": child_cpu_ns,
        "child_peak_rss_bytes": peak_rss_bytes,
        "raw_report": str(RAW_RELATIVE),
    }
    blockers: list[str] = []
    report: dict[str, Any] | None = None
    row: dict[str, Any] | None = None
    if result is None or result.returncode != 0 or not raw_path.is_file():
        blockers.append("B12 benchmark command did not complete")
    else:
        report = json.loads(raw_path.read_text())
        rows = report.get("results", [])
        if len(rows) != 1:
            blockers.append(f"B12 report expected one row, got {len(rows)}")
        else:
            row = rows[0]
            if row.get("iterations") != ITERATIONS or len(row.get("elapsed_ns", [])) != ITERATIONS:
                blockers.append("B12 report does not retain exactly one million raw samples")
            if row.get("warmup") != WARMUP:
                blockers.append("B12 warmup count changed")
            if row.get("observation", {}).get("return_value") != 5:
                blockers.append("B12 dynamic result changed from 5")
            if row.get("observation", {}).get("state") != 0 or row.get("observation", {}).get("epoch") != 0:
                blockers.append("B12 pure dynamic call changed context")
            if row.get("cache_misses") != 1 or row.get("cache_hits", 0) < ITERATIONS:
                blockers.append("B12 warm cache evidence is incomplete")
        run["raw_report_sha256"] = sha256(raw_path)

    evidence = {
        "schema": 1,
        "gate": "P04",
        "workload": "B12",
        "status": "PREPARED" if not blockers else "FAIL",
        "gate_status": "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "protocol": {
            "warmup": WARMUP,
            "iterations": ITERATIONS,
            "required_dispatcher_comparison": "same-slot Rust dispatcher baseline",
            "required_zero_counters": ["revalidation", "recompile", "ir_hashing", "new_heap_allocation"],
        },
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "kernel": version(["uname", "-a"]),
        },
        "run": run,
        "result_summary": None
        if row is None
        else {
            key: row.get(key)
            for key in (
                "id",
                "engine",
                "profile",
                "warmup",
                "iterations",
                "compile_ns",
                "artifact_bytes",
                "cache_hits",
                "cache_misses",
                "cache_entries",
                "median_ns",
                "p95_ns",
                "observation",
            )
        },
        "missing_final_gate_evidence": [
            "same-policy Rust dispatcher timing and observations",
            "second fixed host",
            "allocation/revalidation/recompile/IR-hash counters for every warm call",
        ],
        "blockers": blockers,
        "inputs": {
            "src/bench.rs": sha256(ROOT / "src/bench.rs"),
            "examples/native_dynamic.jud": sha256(ROOT / "examples/native_dynamic.jud"),
            "ci/performance_b12_dynamic.py": sha256(ROOT / "ci/performance_b12_dynamic.py"),
        },
    }
    summary_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(
        f"B12 PREPARED: iterations={ITERATIONS} raw={RAW_RELATIVE} summary={SUMMARY_RELATIVE} "
        "P04 remains NOT_RUN"
    )
    for blocker in blockers:
        print(f"BLOCKER: {blocker}")
    return 0 if not blockers else 1


if __name__ == "__main__":
    raise SystemExit(main())
