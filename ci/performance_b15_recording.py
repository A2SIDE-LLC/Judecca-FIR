#!/usr/bin/env python3
"""Run the B15 VM/native recording-cost preparation corpus."""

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
SUMMARY_RELATIVE = Path("ci/evidence/performance_b15_recording.json")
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


def median(values: list[int]) -> int:
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


def p95(values: list[int]) -> int:
    ordered = sorted(values)
    index = max(0, (len(ordered) * 95 + 99) // 100 - 1)
    return ordered[min(index, len(ordered) - 1)]


def stats(values: list[int]) -> dict[str, Any]:
    return {
        "samples": len(values),
        "median_ns": median(values),
        "p95_ns": p95(values),
        "median_ms": median(values) / 1_000_000,
        "p95_ms": p95(values) / 1_000_000,
        "raw_ns": values,
    }


def main() -> int:
    command = [
        "cargo",
        "test",
        "--test",
        "g5_acceptance",
        "g5_b15_recording_profiles",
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
    marker = "B15 DATA "
    rows = [json.loads(line.split(marker, 1)[1]) for line in stdout.splitlines() if marker in line]
    blockers: list[str] = []
    if result is None or result.returncode != 0:
        blockers.append("B15 recording acceptance test failed")
    if len(rows) != 1:
        blockers.append(f"B15 expected one data row, got {len(rows)}")
    row = rows[0] if rows else {}
    required_arrays = [
        "vm_off_ns",
        "vm_events_ns",
        "vm_full_ns",
        "vm_events_bytes",
        "vm_full_bytes",
        "native_off_ns",
        "native_events_ns",
        "native_event_bytes",
        "native_event_counts",
    ]
    for key in required_arrays:
        if not isinstance(row.get(key), list) or len(row[key]) != SAMPLES:
            blockers.append(f"B15 {key} does not contain {SAMPLES} samples")
    if row.get("samples") != SAMPLES:
        blockers.append("B15 sample count field changed")

    result_stats = {}
    if not blockers:
        for key in ("vm_off_ns", "vm_events_ns", "vm_full_ns", "native_off_ns", "native_events_ns"):
            result_stats[key] = stats(row[key])
        for key in ("vm_events_bytes", "vm_full_bytes", "native_event_bytes", "native_event_counts"):
            result_stats[key] = {
                "samples": len(row[key]),
                "unique_values": sorted(set(row[key])),
                "raw": row[key],
            }
        vm_full_ratio = result_stats["vm_full_ns"]["p95_ns"] / result_stats["vm_off_ns"]["p95_ns"]
        native_events_ratio = result_stats["native_events_ns"]["p95_ns"] / result_stats["native_off_ns"]["p95_ns"]
    else:
        vm_full_ratio = None
        native_events_ratio = None

    evidence = {
        "schema": 1,
        "gate": "P10",
        "workload": "B15",
        "status": "PREPARED" if not blockers else "FAIL",
        "gate_status": "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "protocol": {
            "samples": SAMPLES,
            "vm_tracks": ["off", "events", "full"],
            "native_tracks": ["off", "events"],
            "timed_native_events_includes": ["begin_trace", "native_call", "take_trace", "trace_serialization"],
            "disk_flush_included": False,
            "thresholds": {"vm_full_p95_ratio_max": 4.0, "native_events_p95_ratio_max": 2.0},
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
        "tracks": result_stats,
        "current_host_observation": {
            "vm_full_p95_ratio": vm_full_ratio,
            "native_events_p95_ratio": native_events_ratio,
            "vm_threshold_observed": vm_full_ratio is not None and vm_full_ratio <= 4.0,
            "native_events_threshold_observed": native_events_ratio is not None and native_events_ratio <= 2.0,
        },
        "missing_final_gate_evidence": [
            "same-policy Rust recording implementation",
            "second fixed host",
            "disk write/flush cost and trace byte accounting across the full B15 corpus",
            "native full recording is explicitly unsupported in the current release",
        ],
        "blockers": blockers,
        "inputs": {
            "tests/g5_acceptance.rs": sha256(ROOT / "tests/g5_acceptance.rs"),
            "src/lib.rs": sha256(ROOT / "src/lib.rs"),
            "src/native_engine.rs": sha256(ROOT / "src/native_engine.rs"),
            "ci/performance_b15_recording.py": sha256(ROOT / "ci/performance_b15_recording.py"),
        },
    }
    summary_path = ROOT / SUMMARY_RELATIVE
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(f"B15 PREPARED: VM off/events/full + native off/events samples={SAMPLES}; P10 remains NOT_RUN")
    print(f"B15 observed ratios: vm_full_p95={vm_full_ratio} native_events_p95={native_events_ratio}")
    for blocker in blockers:
        print(f"BLOCKER: {blocker}")
    return 0 if not blockers else 1


if __name__ == "__main__":
    raise SystemExit(main())
