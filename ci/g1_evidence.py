#!/usr/bin/env python3
"""Audit G1-24 evidence completeness without promoting incomplete evidence."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_GATES = [f"G0-{index:02d}" for index in range(1, 5)] + [
    f"G1-{index:02d}" for index in range(1, 25)
]
FUTURE_GATE_PREFIXES = tuple(f"G{index}-" for index in range(2, 9))
EVIDENCE_REPORTS = ["ci/evidence/g0.json", "ci/evidence/g1.json", "ci/evidence/g1_16.json"]


def run(command: list[str]) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=600,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        return {
            "command": " ".join(command),
            "exit_code": None,
            "stdout": error.stdout or "",
            "stderr": (error.stderr or "") + "\nTIMEOUT",
        }
    return {
        "command": " ".join(command),
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def main() -> int:
    gates_path = ROOT / "ci/gates.json"
    gates = read_json(gates_path)
    gate_rows = gates.get("gates", [])
    gate_ids = [row.get("id") for row in gate_rows]
    duplicate_ids = sorted({gate_id for gate_id in gate_ids if gate_ids.count(gate_id) > 1})
    missing_ids = sorted(set(REQUIRED_GATES) - set(gate_ids))
    future_ids = {
        gate_id
        for gate_id in gate_ids
        if isinstance(gate_id, str) and gate_id.startswith(FUTURE_GATE_PREFIXES)
    }
    unexpected_ids = sorted(set(gate_ids) - set(REQUIRED_GATES) - future_ids)

    evidence_checks: dict[str, Any] = {}
    evidence_blockers: list[str] = []
    for row in gate_rows:
        if row.get("status") != "PASS":
            continue
        gate_id = row["id"]
        references = row.get("evidence", [])
        if not references:
            evidence_blockers.append(f"{gate_id}: PASS has no evidence reference")
            continue
        for reference in references:
            path = ROOT / reference
            if not path.is_file():
                evidence_blockers.append(f"{gate_id}: missing evidence {reference}")
                continue
            try:
                report = read_json(path)
            except (OSError, json.JSONDecodeError) as error:
                evidence_blockers.append(f"{gate_id}: unreadable evidence {reference}: {error}")
                continue
            if report.get("status") != "PASS":
                evidence_blockers.append(f"{gate_id}: evidence {reference} is not PASS")
            evidence_checks.setdefault(reference, {})["status"] = report.get("status")

    report_blockers: list[str] = []
    for reference in EVIDENCE_REPORTS:
        path = ROOT / reference
        if not path.is_file():
            report_blockers.append(f"missing report {reference}")
            continue
        report = read_json(path)
        commands = report.get("commands", [])
        environment = report.get("environment", {})
        if not commands or any(command.get("exit_code") != 0 for command in commands):
            report_blockers.append(f"{reference}: command result is missing or nonzero")
        for key in ("rustc", "cargo"):
            if not environment.get(key):
                report_blockers.append(f"{reference}: missing toolchain field {key}")
        if not any(command.get("stdout") or command.get("stderr") for command in commands):
            report_blockers.append(f"{reference}: raw command output is absent")

    deliverables_path = ROOT / "ci/deliverables.json"
    deliverables = read_json(deliverables_path)
    deliverable_rows = deliverables.get("deliverables", [])
    deliverable_ids = [row.get("id") for row in deliverable_rows]
    deliverable_blockers: list[str] = []
    if sorted(deliverable_ids) != [f"D{index:02d}" for index in range(1, 15)]:
        deliverable_blockers.append("D01-D14 IDs are not exactly present once")
    for row in deliverable_rows:
        for artifact in row.get("artifacts", []):
            if not (ROOT / artifact).is_file():
                deliverable_blockers.append(f"{row.get('id')}: missing artifact {artifact}")

    try:
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        revision = None
    revision_info: dict[str, Any]
    revision_blockers: list[str] = []
    if revision is None or revision.returncode != 0:
        revision_info = {
            "vcs": "git",
            "commit": None,
            "source_tree_fallback": sha256(ROOT / "ci/gates.json"),
        }
        revision_blockers.append("workspace has no Git commit; commit traceability is unavailable")
    else:
        commit = revision.stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        revision_info = {
            "vcs": "git",
            "commit": commit,
            "worktree_clean": status.returncode == 0 and not status.stdout,
        }
        if status.returncode != 0 or status.stdout:
            revision_blockers.append("worktree is not clean")

    clean_ci = [
        run(["cargo", "fmt", "--", "--check"]),
        run(["cargo", "test", "--no-run", "--quiet"]),
    ]
    clean_ci_blockers = [
        f"{result['command']}: exit={result['exit_code']}"
        for result in clean_ci
        if result["exit_code"] != 0
    ]

    formal_not_pass = [
        row["id"]
        for row in gate_rows
        if row.get("id") in REQUIRED_GATES
        and row.get("id") != "G1-24"
        and row.get("status") != "PASS"
    ]
    blockers: list[str] = []
    if duplicate_ids:
        blockers.append(f"duplicate gate IDs: {duplicate_ids}")
    if missing_ids:
        blockers.append(f"missing gate IDs: {missing_ids}")
    if unexpected_ids:
        blockers.append(f"unexpected gate IDs: {unexpected_ids}")
    blockers.extend(evidence_blockers)
    blockers.extend(report_blockers)
    blockers.extend(deliverable_blockers)
    blockers.extend(revision_blockers)
    blockers.extend(clean_ci_blockers)
    if formal_not_pass:
        blockers.append(f"formal gates not PASS: {formal_not_pass}")
    passed = not blockers
    evidence: dict[str, Any] = {
        "schema": 1,
        "gate": "G1-24",
        "status": "PASS" if passed else "NOT_RUN",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "required_gate_ids": REQUIRED_GATES,
        "observed_gate_ids": gate_ids,
        "revision": revision_info,
        "deliverables_manifest": "ci/deliverables.json",
        "evidence_reports": EVIDENCE_REPORTS,
        "clean_ci": clean_ci,
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
        },
        "checks": {
            "duplicate_gate_ids": duplicate_ids,
            "missing_gate_ids": missing_ids,
            "unexpected_gate_ids": unexpected_ids,
            "evidence_checks": evidence_checks,
            "report_blockers": report_blockers,
            "deliverable_blockers": deliverable_blockers,
            "revision_blockers": revision_blockers,
            "formal_not_pass": formal_not_pass,
        },
        "blockers": blockers,
    }
    audit_path = ROOT / "ci/evidence/g1_24_audit.json"
    audit_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")

    if passed:
        final_path = ROOT / "ci/evidence/g1_24.json"
        final_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
        gates["gates"] = [
            {
                **row,
                "status": "PASS" if row.get("id") == "G1-24" else row["status"],
                "evidence": ["ci/evidence/g1_24.json"] if row.get("id") == "G1-24" else row.get("evidence", []),
            }
            for row in gate_rows
        ]
        gates_path.write_text(json.dumps(gates, ensure_ascii=False, indent=2) + "\n")
    else:
        print("G1-24 remains NOT_RUN; see ci/evidence/g1_24_audit.json")
        for blocker in blockers:
            print(f"BLOCKER: {blocker}")
    print(f"G1-24 status: {'PASS' if passed else 'NOT_RUN'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
