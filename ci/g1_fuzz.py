#!/usr/bin/env python3
"""Run the four G1-15 fuzz surfaces with an explicit duration budget."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import resource
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_SECONDS = 14_400
TARGETS = {
    "parser": "fuzz_parser_for_requested_budget",
    "bytecode": "fuzz_bytecode_for_requested_budget",
    "session": "fuzz_session_for_requested_budget",
    "trace": "fuzz_trace_for_requested_budget",
}
DONE_RE = re.compile(
    r"FUZZ_DONE target=(?P<target>[a-z]+) iterations=(?P<iterations>\d+) "
    r"seconds=(?P<seconds>[0-9.]+) final_seed=(?P<seed>[0-9a-f]+)"
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def child_cpu_seconds() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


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


def run_target(target: str, seconds: int) -> dict[str, Any]:
    started_at = datetime.now(timezone.utc)
    cpu_before = child_cpu_seconds()
    wall_before = time.monotonic()
    command = [
        "cargo",
        "test",
        "--test",
        "fuzz_acceptance",
        TARGETS[target],
        "--",
        "--ignored",
        "--nocapture",
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            env={
                **os.environ,
                "CARGO_TERM_COLOR": "never",
                "JUDECCA_FUZZ_SECONDS": str(seconds),
            },
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=seconds + 300,
            check=False,
        )
        timed_out = False
    except subprocess.TimeoutExpired as error:
        completed = None
        timed_out = True
        stdout = error.stdout or ""
        stderr = (error.stderr or "") + "\nTIMEOUT"
    else:
        stdout = completed.stdout
        stderr = completed.stderr

    wall_seconds = time.monotonic() - wall_before
    cpu_seconds = child_cpu_seconds() - cpu_before
    result: dict[str, Any] = {
        "target": target,
        "command": " ".join(command),
        "started_at_utc": started_at.isoformat(),
        "requested_wall_seconds": seconds,
        "wall_seconds": wall_seconds,
        "child_cpu_seconds": cpu_seconds,
        "exit_code": None if completed is None else completed.returncode,
        "timed_out": timed_out,
        "stdout": stdout,
        "stderr": stderr,
        "corpus": {
            str(path.relative_to(ROOT)): sha256(path)
            for path in sorted((ROOT / "tests/fuzz_corpus").rglob("*"))
            if path.is_file()
        },
    }
    match = DONE_RE.search(stdout)
    result["done"] = match.groupdict() if match else None
    result["cpu_budget_complete"] = cpu_seconds >= REQUIRED_SECONDS
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--seconds",
        type=int,
        default=REQUIRED_SECONDS,
        help="per-target wall budget; G1-15 requires 14400 seconds",
    )
    parser.add_argument(
        "--target",
        choices=tuple(TARGETS),
        action="append",
        help="run only this target; repeat for multiple targets",
    )
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error("--seconds must be positive")

    selected = args.target or list(TARGETS)
    results = [run_target(target, args.seconds) for target in selected]
    full_scope = len(selected) == len(TARGETS) and set(selected) == set(TARGETS)
    budget_complete = full_scope and args.seconds >= REQUIRED_SECONDS
    passed = all(
        result["exit_code"] == 0
        and not result["timed_out"]
        and result["done"] is not None
        and result["done"]["target"] == result["target"]
        and result["cpu_budget_complete"]
        for result in results
    )
    status = (
        "PASS"
        if budget_complete and passed
        else ("FAIL" if full_scope and args.seconds >= REQUIRED_SECONDS else "NOT_RUN")
    )
    evidence_name = "g1_15.json" if budget_complete else "g1_15_smoke.json"
    evidence: dict[str, Any] = {
        "schema": 1,
        "gate": "G1-15",
        "status": status,
        "required_cpu_seconds_per_target": REQUIRED_SECONDS,
        "requested_wall_seconds_per_target": args.seconds,
        "cpu_budget_is_measured_from_child_process": True,
        "scope": selected,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "kernel": version(["uname", "-a"]),
        },
        "seed_policy": {
            "fixed_per_target": True,
            "failure_marker": "FUZZ_FAILURE includes target, iteration, seed, and input",
            "corpus_root": "tests/fuzz_corpus",
            "failure_root": "tests/fuzz_corpus/failures",
        },
        "results": results,
        "raw_evidence": {
            "stdout_and_stderr_embedded": True,
            "minimum_failure_case_policy": "preserve FUZZ_FAILURE output and add a reduced input under tests/fuzz_corpus/failures/",
        },
    }
    evidence_path = ROOT / "ci/evidence" / evidence_name
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")

    if budget_complete:
        gates_path = ROOT / "ci/gates.json"
        gates = json.loads(gates_path.read_text())
        for gate in gates["gates"]:
            if gate.get("id") == "G1-15":
                gate["status"] = status
                gate["evidence"] = [str(evidence_path.relative_to(ROOT))]
        gates_path.write_text(json.dumps(gates, ensure_ascii=False, indent=2) + "\n")
    else:
        print("formal G1-15 gate unchanged: requested budget is below the required 4 CPU-hour-per-surface plan")
    print(f"G1-15 evidence: {evidence_path.relative_to(ROOT)}")
    print(f"G1-15 status: {status}")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
