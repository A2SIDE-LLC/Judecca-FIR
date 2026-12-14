#!/usr/bin/env python3
"""Prepare and execute the available part of the P01-P16 performance protocol.

This command deliberately does not PASS G5-08.  It validates full coverage,
runs a real 30-sample current-host benchmark for the available smoke corpus,
and records the blockers that still prevent final performance acceptance.
"""

from __future__ import annotations

import argparse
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
MANIFEST_RELATIVE = Path("benchmarks/performance_gate_manifest.json")
EVIDENCE_RELATIVE = Path("ci/evidence/performance_baseline.json")
EXPECTED_WORKLOADS = tuple(f"B{index:02d}" for index in range(1, 19))
EXPECTED_GATES = tuple(f"P{index:02d}" for index in range(1, 17))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command_output(command: list[str], timeout: int = 30) -> str | None:
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip()


def cpu_model() -> str | None:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return platform.processor() or None
    for line in cpuinfo.read_text(errors="replace").splitlines():
        if line.lower().startswith(("model name", "hardware")) and ":" in line:
            return line.split(":", 1)[1].strip()
    return platform.processor() or None


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    workload_ids = [row.get("id") for row in manifest.get("workloads", [])]
    gate_ids = [row.get("id") for row in manifest.get("gates", [])]
    if workload_ids != list(EXPECTED_WORKLOADS):
        blockers.append(f"workload coverage is not exactly B01-B18: {workload_ids}")
    if gate_ids != list(EXPECTED_GATES):
        blockers.append(f"gate coverage is not exactly P01-P16: {gate_ids}")
    protocol = manifest.get("protocol", {})
    if protocol.get("warmup_iterations", 0) < 5:
        blockers.append("protocol warmup_iterations is below 5")
    if protocol.get("measurement_iterations", 0) < 30:
        blockers.append("protocol measurement_iterations is below 30")
    if not protocol.get("cross_order_repetitions"):
        blockers.append("protocol cross_order_repetitions is missing")
    for row in manifest.get("workloads", []):
        fixture = row.get("fixture")
        if fixture and not (ROOT / fixture).is_file():
            blockers.append(f"{row.get('id')}: missing fixture {fixture}")
    return blockers


def make_smoke_manifest(path: Path, iterations: int, warmup: int) -> None:
    source = json.loads((ROOT / "benchmarks/manifest.json").read_text())
    source["warmup"] = warmup
    source["iterations"] = iterations
    for row in source["benchmarks"]:
        row["warmup"] = warmup
        row["iterations"] = iterations
    path.write_text(json.dumps(source, ensure_ascii=False, indent=2) + "\n")


def run_smoke(iterations: int, warmup: int, output: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="judecca-performance-") as directory:
        manifest_path = Path(directory) / "manifest.json"
        make_smoke_manifest(manifest_path, iterations, warmup)
        command = [
            "cargo",
            "run",
            "--quiet",
            "--",
            "bench",
            "--manifest",
            str(manifest_path),
            "--output",
            str(output),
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
            error = None
        except subprocess.TimeoutExpired as exc:
            result = None
            error = f"TIMEOUT after 1800 seconds: {exc}"
        finished = time.perf_counter_ns()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        peak_rss_raw = max(0, int(after.ru_maxrss))
        # Linux reports ru_maxrss in KiB; macOS reports bytes.
        peak_rss_bytes = peak_rss_raw * (1 if sys.platform == "darwin" else 1024)
        row: dict[str, Any] = {
            "command": " ".join(command),
            "exit_code": None if result is None else result.returncode,
            "stdout": "" if result is None else result.stdout,
            "stderr": (error or "") + ("" if result is None else result.stderr),
            "wall_time_ns": finished - started,
            "child_cpu_time_ns": int(
                ((after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)) * 1_000_000_000
            ),
            "child_peak_rss_bytes": peak_rss_bytes,
            "child_peak_rss_source_unit": "bytes" if sys.platform == "darwin" else "KiB",
        }
        if result is not None and result.returncode == 0 and output.is_file():
            report = json.loads(output.read_text())
            rows = report.get("results", [])
            if len(rows) != 3:
                raise RuntimeError(f"smoke report expected 3 rows, got {len(rows)}")
            for bench in rows:
                if bench.get("warmup") != warmup or bench.get("iterations") != iterations:
                    raise RuntimeError(f"sample count mismatch for {bench.get('id')}")
                if len(bench.get("elapsed_ns", [])) != iterations:
                    raise RuntimeError(f"raw sample count mismatch for {bench.get('id')}")
                if bench.get("median_ns", 0) <= 0 or bench.get("p95_ns", 0) < bench.get("median_ns", 0):
                    raise RuntimeError(f"invalid timing summary for {bench.get('id')}")
            row["report_sha256"] = sha256(output)
            row["report"] = report
        return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--output", type=Path, default=EVIDENCE_RELATIVE)
    parser.add_argument("--strict", action="store_true", help="return failure because G5-08 is not yet PASS")
    args = parser.parse_args()
    if args.iterations < 30 or args.warmup < 5:
        raise SystemExit("performance protocol requires --warmup >= 5 and --iterations >= 30")

    manifest_path = ROOT / MANIFEST_RELATIVE
    manifest = json.loads(manifest_path.read_text())
    blockers = validate_manifest(manifest)
    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    raw_report = output.with_name("performance_bench_raw.json")
    smoke = run_smoke(args.iterations, args.warmup, raw_report)
    if smoke.get("exit_code") != 0:
        blockers.append("available current-host smoke benchmark did not complete")

    observed_environment = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_model": cpu_model(),
        "python": sys.version,
        "rustc": command_output(["rustc", "--version"]),
        "cargo": command_output(["cargo", "--version"]),
        "kernel": command_output(["uname", "-a"]),
        "cpu_features": command_output(["bash", "-lc", "lscpu | sed -n '/Flags:/p'"], timeout=10),
        "filesystem": command_output(["bash", "-lc", "stat -f -c %T ."], timeout=10),
    }
    evidence = {
        "schema": 1,
        "gate_group": "G5",
        "gate": "G5-08",
        "status": "PREPARED",
        "gate_status": "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": manifest["plan_revision"],
        "language_release": manifest["language_release"],
        "protocol": manifest["protocol"],
        "manifest": {
            "path": str(MANIFEST_RELATIVE),
            "sha256": sha256(manifest_path),
            "workload_count": len(manifest["workloads"]),
            "gate_count": len(manifest["gates"]),
        },
        "observed_environment": observed_environment,
        "available_current_host_run": smoke,
        "rust_baseline": manifest["rust_baseline"],
        "hardware_manifest": manifest["hardware_manifest"],
        "workload_status": {row["id"]: row["status"] for row in manifest["workloads"]},
        "gate_status": {row["id"]: row["status"] for row in manifest["gates"]},
        "blockers": blockers + [
            "second fixed compatibility host is not measured",
            "same-policy Rust raw timing corpus is not measured",
            "B05/B08 and B12-B18 final corpus is not complete",
            "recording, RSS, allocation, code-size, and fallback counters are not complete for every P gate",
        ],
        "inputs": {
            "benchmarks/performance_gate_manifest.json": sha256(manifest_path),
            "benchmarks/manifest.json": sha256(ROOT / "benchmarks/manifest.json"),
            "ci/performance_acceptance.py": sha256(ROOT / "ci/performance_acceptance.py"),
            "src/bench.rs": sha256(ROOT / "src/bench.rs"),
        },
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(f"PERFORMANCE PREPARED: P01-P16 inventory validated; current-host samples={args.iterations}; evidence={output}")
    print("G5-08 remains NOT_RUN: final two-machine/Rust/full-corpus evidence is required")
    if blockers:
        for blocker in blockers:
            print(f"BLOCKER: {blocker}")
    return 1 if args.strict else 0


if __name__ == "__main__":
    raise SystemExit(main())
