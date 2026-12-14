#!/usr/bin/env python3
"""Execute the G0 acceptance harness and publish auditable evidence."""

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
EVIDENCE_RELATIVE = Path("ci/evidence/g0.json")
TARGET_GATES = ("G0-01", "G0-02", "G0-03", "G0-04")
COMMANDS = (
    ("cargo fmt -- --check", ["cargo", "fmt", "--", "--check"]),
    (
        "cargo test --test g0_acceptance -- --nocapture",
        ["cargo", "test", "--test", "g0_acceptance", "--", "--nocapture"],
    ),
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
            timeout=300,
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
            "stderr": (error.stderr or "") + "\nTIMEOUT after 300 seconds",
        }


def tool_version(command: list[str]) -> str | None:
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
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def main() -> int:
    results = [run(command) for _, command in COMMANDS]
    passed = all(result["exit_code"] == 0 for result in results)

    manifest = json.loads((ROOT / "benchmarks/manifest.json").read_text())
    source_files = [
        "tests/g0_acceptance.rs",
        "src/lib.rs",
        "spec/effects.md",
        "spec/semantics.md",
        "benchmarks/manifest.json",
    ]
    evidence: dict[str, Any] = {
        "schema": 1,
        "gate_group": "G0",
        "status": "PASS" if passed else "FAIL",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "commands": results,
        "environment": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": sys.version,
            "rustc": tool_version(["rustc", "--version"]),
            "cargo": tool_version(["cargo", "--version"]),
            "kernel": tool_version(["uname", "-a"]),
        },
        "inputs": {
            "manifest_schema": manifest.get("schema"),
            "manifest_warmup": manifest.get("warmup"),
            "manifest_iterations": manifest.get("iterations"),
            "file_sha256": {
                rel: sha256(ROOT / rel) for rel in source_files if (ROOT / rel).is_file()
            },
        },
        "tests": {
            "g0_01": "PASS" if passed else "NOT_CONFIRMED",
            "g0_02": "PASS" if passed else "NOT_CONFIRMED",
            "g0_03": "PASS" if passed else "NOT_CONFIRMED",
            "g0_04": "PASS" if passed else "NOT_CONFIRMED",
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
    print(f"G0 evidence: {evidence_ref}")
    print(f"G0 status: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
