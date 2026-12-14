#!/usr/bin/env python3
"""Evaluate G5-08 and G7-04 from locked two-host performance evidence and update ci/gates.json.

Strict two-host policy:
  - G5-08 and G7-04 are marked PASS ONLY when BOTH locked hosts
    (`performance_reference` + `isa_compatibility`) have complete, valid
    `ci/evidence/performance_final_<host>.json` evidence AND all P01-P16 (and
    B3/B17 for G7-04) gates pass.
  - When only one host (e.g. NAS `performance_reference`) is present, both
    G5-08 and G7-04 remain `NOT_RUN` with reason:
    `Awaiting isa_compatibility host evidence`.
  - Dropping the second host's `performance_final_<host>.json` into
    `ci/evidence/` and re-running `python3 ci/evaluate_perf_gates.py --update-gates`
    automatically recalculates G5-08, G7-04, and `ci/gates.json`.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = ROOT / "ci/evidence"
GATES_PATH = ROOT / "ci/gates.json"
G7_PERF_PATH = EVIDENCE_DIR / "g7_perf.json"
SUMMARY_PATH = EVIDENCE_DIR / "perf_gates_summary.json"
REQUIRED_ROLES = ("performance_reference", "isa_compatibility")
EXPECTED_P_GATES = tuple(f"P{i:02d}" for i in range(1, 17))


def load_host_evidence() -> dict[str, dict[str, Any]]:
    by_role: dict[str, dict[str, Any]] = {}
    if not EVIDENCE_DIR.is_dir():
        return by_role
    for path in sorted(EVIDENCE_DIR.glob("performance_final_*.json")):
        if path.name.endswith("_raw.json"):
            continue
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError:
            continue
        role = data.get("role")
        if role in REQUIRED_ROLES:
            by_role[role] = {
                "path": str(path.relative_to(ROOT)),
                "host": data.get("host"),
                "host_status": data.get("host_status"),
                "hardware_complete": bool(data.get("hardware_manifest", {}).get("complete")),
                "protocol": data.get("protocol", {}),
                "gates": data.get("gates", {}),
            }
    return by_role


def check_protocol_valid(proto: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    if int(proto.get("warmup_iterations", 0)) < 5:
        issues.append("warmup_iterations < 5")
    if int(proto.get("measurement_iterations", 0)) < 30:
        issues.append("measurement_iterations < 30")
    if int(proto.get("cross_order_repetitions", 0)) < 30:
        issues.append("cross_order_repetitions < 30")
    if int(proto.get("minimum_kernel_wall_ms", 0)) < 100:
        issues.append("minimum_kernel_wall_ms < 100")
    if not proto.get("raw_samples_retained"):
        issues.append("raw_samples_retained is false")
    return issues


def evaluate() -> dict[str, Any]:
    hosts = load_host_evidence()
    missing_roles = [r for r in REQUIRED_ROLES if r not in hosts]

    per_host_summary: dict[str, Any] = {}
    all_hosts_pass = True
    for role, info in hosts.items():
        proto_issues = check_protocol_valid(info["protocol"])
        failed_gates = [
            pid for pid in EXPECTED_P_GATES if info["gates"].get(pid, {}).get("status") != "PASS"
        ]
        host_ok = info["hardware_complete"] and not proto_issues and not failed_gates
        if not host_ok:
            all_hosts_pass = False
        per_host_summary[role] = {
            "host": info["host"],
            "evidence": info["path"],
            "hardware_complete": info["hardware_complete"],
            "protocol_issues": proto_issues,
            "failed_or_unrun_gates": failed_gates,
            "pass_count": len(EXPECTED_P_GATES) - len(failed_gates),
            "total_gates": len(EXPECTED_P_GATES),
            "host_pass": host_ok,
        }

    # G5-08 decision
    if missing_roles:
        g5_08_status = "NOT_RUN"
        g5_08_reason = (
            "Awaiting isa_compatibility host evidence"
            if missing_roles == ["isa_compatibility"]
            else f"Missing locked host evidence: {', '.join(missing_roles)}"
        )
    elif all_hosts_pass:
        g5_08_status = "PASS"
        g5_08_reason = "Both locked hosts (performance_reference + isa_compatibility) passed all P01-P16 criteria"
    else:
        g5_08_status = "FAIL"
        g5_08_reason = "One or more P01-P16 criteria failed on the two locked hosts (see perf_gates_summary.json)"

    # G7-04 decision
    g7_perf = json.loads(G7_PERF_PATH.read_text()) if G7_PERF_PATH.is_file() else None
    if missing_roles or g7_perf is None:
        g7_04_status = "NOT_RUN"
        g7_04_reason = (
            "Awaiting isa_compatibility host evidence"
            if missing_roles == ["isa_compatibility"] and g7_perf is not None
            else f"Awaiting required evidence (missing_roles={missing_roles}, g7_perf_present={g7_perf is not None})"
        )
    else:
        s = g7_perf.get("summary", {})
        b3_ok = (
            bool(s.get("p05_cold_compile", {}).get("pass"))
            and bool(s.get("b3_compiled_native_vs_rust", {}).get("p01_pass"))
            and bool(s.get("b3_compiled_native_vs_rust", {}).get("p02_pass"))
            and bool(s.get("b3_compiled_native_vs_rust", {}).get("p04_pass"))
            and bool(s.get("b17_build_scaling", {}).get("p11_pass"))
            and bool(s.get("b17_build_scaling", {}).get("p12_pass"))
        )
        if g5_08_status == "PASS" and b3_ok:
            g7_04_status = "PASS"
            g7_04_reason = "Both locked hosts passed P01-P16 and B3 self-hosted compiler passed P01-P16 and B17"
        else:
            g7_04_status = "FAIL"
            g7_04_reason = f"Two-host or B3 criteria not met (G5-08={g5_08_status}, b3_ok={b3_ok})"

    evidence_files_g5 = [info["path"] for info in hosts.values()]
    evidence_files_g5.append("ci/evidence/perf_gates_summary.json")

    return {
        "schema": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "required_roles": list(REQUIRED_ROLES),
        "present_roles": list(hosts.keys()),
        "missing_roles": missing_roles,
        "hosts": per_host_summary,
        "G5-08": {
            "status": g5_08_status,
            "reason": g5_08_reason,
            "evidence": evidence_files_g5,
        },
        "G7-04": {
            "status": g7_04_status,
            "reason": g7_04_reason,
            "evidence": (["ci/evidence/g7_perf.json"] if g7_perf is not None else []) + evidence_files_g5,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--update-gates",
        action="store_true",
        help="Update G5-08 and G7-04 entries in ci/gates.json and ci/evidence/g7_perf.json",
    )
    args = parser.parse_args()

    summary = evaluate()
    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")

    if args.update_gates and GATES_PATH.is_file():
        gates_doc = json.loads(GATES_PATH.read_text())
        for entry in gates_doc.get("gates", []):
            gid = entry.get("id")
            if gid == "G5-08":
                entry["status"] = summary["G5-08"]["status"]
                entry["reason"] = summary["G5-08"]["reason"]
                for ev in summary["G5-08"]["evidence"]:
                    if ev not in entry["evidence"]:
                        entry["evidence"].append(ev)
            elif gid == "G7-04":
                entry["status"] = summary["G7-04"]["status"]
                entry["reason"] = summary["G7-04"]["reason"]
                entry["evidence"] = (
                    summary["G7-04"]["evidence"]
                    if summary["G7-04"]["status"] != "NOT_RUN"
                    else ["ci/evidence/g7_perf.json", "ci/evidence/perf_gates_summary.json"]
                )
        GATES_PATH.write_text(json.dumps(gates_doc, ensure_ascii=False, indent=2) + "\n")

        if G7_PERF_PATH.is_file():
            g7_perf = json.loads(G7_PERF_PATH.read_text())
            g7_perf["status"] = summary["G7-04"]["status"]
            G7_PERF_PATH.write_text(json.dumps(g7_perf, ensure_ascii=False, indent=2) + "\n")

    print(f"G5-08: {summary['G5-08']['status']} — {summary['G5-08']['reason']}")
    print(f"G7-04: {summary['G7-04']['status']} — {summary['G7-04']['reason']}")
    print(f"summary: {SUMMARY_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
