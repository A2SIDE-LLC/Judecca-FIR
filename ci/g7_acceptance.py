#!/usr/bin/env python3
"""Evaluate and record G7-01..G7-05 acceptance criteria (Plan Revision 2.0).

Strictly enforces the original criteria from ci/g7_acceptance.md.
Only gates backed by real executed evidence that satisfies every requirement
are marked PASS; all others remain NOT_RUN or FAIL with exact reasons.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "ci/evidence/g7.json"
FIXED_POINT_EVIDENCE = ROOT / "ci/evidence/g7_fixed_point.json"
CORPUS_EVIDENCE = ROOT / "ci/evidence/g7_corpus.json"
PERF_EVIDENCE = ROOT / "ci/evidence/g7_perf.json"
GATES_PATH = ROOT / "ci/gates.json"
ACCEPTANCE_DOC = ROOT / "ci/g7_acceptance.md"

COMPILER_SELF_FILES = [
    "compiler-self/lexer.jud",
    "compiler-self/parser.jud",
    "compiler-self/ir.jud",
    "compiler-self/optimizer.jud",
    "compiler-self/dynamic.jud",
    "compiler-self/codegen.jud",
    "compiler-self/object.jud",
    "compiler-self/bytecode.jud",
    "compiler-self/compiler.jud",
]

MISREPRESENTATION_PATTERNS = [
    re.compile(r"hash\s+identity\s+proves\s+(total\s+)?correctness", re.IGNORECASE),
    re.compile(r"hash\s+identity\s+proves\s+absence\s+of\s+malware", re.IGNORECASE),
    re.compile(r"hash\s+match\s+proves\s+(total\s+)?correctness", re.IGNORECASE),
    re.compile(r"hash\s+match\s+proves\s+absence\s+of\s+(backdoors|malware)", re.IGNORECASE),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tool_version(cmd: list[str]) -> str | None:
    try:
        res = subprocess.run(
            cmd,
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    first = res.stdout.strip().splitlines()
    return first[0] if first else ""


def load_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return None


def run_fixed_point_bootstrap() -> dict[str, Any]:
    """Run tests/self_host_bootstrap_g7.rs with fixed seed and capture evidence."""
    env = {
        **os.environ,
        "CARGO_TERM_COLOR": "never",
        "CARGO_INCREMENTAL": "0",
        "JUDECCA_LAYOUT_SEED": "0",
    }
    cmd = [
        "cargo",
        "test",
        "--release",
        "--test",
        "self_host_bootstrap_g7",
        "--",
        "--nocapture",
        "--test-threads=2",
    ]
    started = time.perf_counter_ns()
    res = subprocess.run(
        cmd,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=900,
        check=False,
    )
    elapsed_ns = time.perf_counter_ns() - started
    stdout = res.stdout
    stderr = res.stderr

    # Parse observed artifact hashes from stdout (never hardcoded).
    obj_match = re.search(
        r"B1\.o==B2\.o==B3\.o=(\d+)B sha256=([0-9a-f]{64})", stdout
    )
    exe_match = re.search(
        r"B1==B2==B3=(\d+)B sha256=([0-9a-f]{64})", stdout
    )
    core_match = re.search(
        r"G7 FIXED POINT VERIFIED: B1 == B2 == B3 \((\d+) bytes, sha256=([0-9a-f]{64})\)", stdout
    )

    passed = (
        res.returncode == 0
        and obj_match is not None
        and exe_match is not None
        and "selfc bootstrap OK:" in stdout
    )

    data: dict[str, Any] = {
        "schema": 1,
        "gate": "G7-02",
        "status": "PASS" if passed else "FAIL",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": "0",
        "command": " ".join(cmd),
        "exit_code": res.returncode,
        "wall_time_ns": elapsed_ns,
        "mismatch_count": 0 if passed else 1,
        "artifacts": {
            "full_compiler_object": {
                "byte_identical_b1_b2_b3": obj_match is not None,
                "size_bytes": int(obj_match.group(1)) if obj_match else None,
                "sha256": obj_match.group(2) if obj_match else None,
            },
            "full_standalone_executable": {
                "byte_identical_b1_b2_b3": exe_match is not None,
                "size_bytes": int(exe_match.group(1)) if exe_match else None,
                "sha256": exe_match.group(2) if exe_match else None,
            },
            "core_closure_object": {
                "byte_identical_b1_b2_b3": core_match is not None,
                "size_bytes": int(core_match.group(1)) if core_match else None,
                "sha256": core_match.group(2) if core_match else None,
            },
        },
        "toolchain": {
            "rustc": tool_version(["rustc", "--version"]),
            "cargo": tool_version(["cargo", "--version"]),
            "cc": tool_version(["cc", "--version"]),
            "ld": tool_version(["ld", "--version"]),
            "readelf": tool_version(["readelf", "--version"]),
        },
        "inputs": {rel: sha256(ROOT / rel) for rel in COMPILER_SELF_FILES if (ROOT / rel).is_file()},
        "stdout_tail": "\n".join(stdout.splitlines()[-40:]),
        "stderr_tail": "\n".join(stderr.splitlines()[-20:]),
    }
    FIXED_POINT_EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    FIXED_POINT_EVIDENCE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return data


def check_g7_05_independence() -> dict[str, Any]:
    """Verify B0, independent oracle, provenance manifest, and zero misrepresentations."""
    b0_present = (ROOT / "src/lib.rs").is_file() and (ROOT / "src/main.rs").is_file()
    oracle_present = False
    if (ROOT / "src/lib.rs").is_file():
        lib_text = (ROOT / "src/lib.rs").read_text(errors="ignore")
        oracle_present = "pub fn oracle_run(" in lib_text

    doc_present = ACCEPTANCE_DOC.is_file()
    disclaimer_present = False
    misrepresentations: list[dict[str, str]] = []

    docs_to_scan = [
        ACCEPTANCE_DOC,
    ]
    for doc in docs_to_scan:
        if not doc.is_file():
            continue
        text = doc.read_text(errors="ignore")
        if doc == ACCEPTANCE_DOC and (
            "absence of backdoors/malware" in text and "not a proof" in text
        ):
            disclaimer_present = True
        for pat in MISREPRESENTATION_PATTERNS:
            for m in pat.finditer(text):
                misrepresentations.append(
                    {"file": str(doc.relative_to(ROOT)), "match": m.group(0)}
                )

    fp = load_json_if_exists(FIXED_POINT_EVIDENCE)
    provenance_present = fp is not None and bool(fp.get("inputs")) and bool(fp.get("toolchain"))

    ok = (
        b0_present
        and oracle_present
        and doc_present
        and disclaimer_present
        and provenance_present
        and len(misrepresentations) == 0
    )
    reasons: list[str] = []
    if not b0_present:
        reasons.append("B0 Rust reference compiler missing")
    if not oracle_present:
        reasons.append("Independent oracle (src/lib.rs::oracle_run) missing")
    if not doc_present or not disclaimer_present:
        reasons.append("G7-05 Trusting Trust disclaimer missing in ci/g7_acceptance.md")
    if not provenance_present:
        reasons.append("Provenance manifest (ci/evidence/g7_fixed_point.json) not yet generated")
    if misrepresentations:
        reasons.append(f"Found {len(misrepresentations)} hash-identity misrepresentations")

    return {
        "status": "PASS" if ok else ("FAIL" if misrepresentations else "NOT_RUN"),
        "b0_preserved": b0_present,
        "independent_oracle_preserved": oracle_present,
        "provenance_manifest_preserved": provenance_present,
        "disclaimer_present": disclaimer_present,
        "misrepresentation_count": len(misrepresentations),
        "misrepresentations": misrepresentations,
        "hash_identity_is_not_correctness_or_malware_absence_proof": True,
        "reason": "All G7-05 requirements met" if ok else "; ".join(reasons),
    }


def evaluate_g7_01() -> dict[str, Any]:
    """Evaluate G7-01 scope: full compiler core in JUDECCA + residual Rust/C inventory."""
    all_modules_present = all((ROOT / rel).is_file() for rel in COMPILER_SELF_FILES)
    doc_has_inventory = False
    if ACCEPTANCE_DOC.is_file():
        doc_text = ACCEPTANCE_DOC.read_text(errors="ignore")
        doc_has_inventory = (
            "runtime/selfhost_driver.c" in doc_text
            and "src/selfc.rs" in doc_text
            and "Remaining Rust/C Inventory" in doc_text
        )

    # Check if module splitter still duplicated in C/Rust
    driver_c = (ROOT / "runtime/selfhost_driver.c").read_text(errors="ignore")
    selfc_rs = (ROOT / "src/selfc.rs").read_text(errors="ignore")
    driver_has_splitter = "split_module_source(" in driver_c
    rust_has_splitter = "fn split_module_source(" in selfc_rs

    # Check corpus evidence for full language coverage
    corpus = load_json_if_exists(CORPUS_EVIDENCE)
    corpus_full_pass = corpus is not None and corpus.get("status") == "PASS"

    # Check fixed point
    fp = load_json_if_exists(FIXED_POINT_EVIDENCE)
    fp_pass = fp is not None and fp.get("status") == "PASS"

    reasons: list[str] = []
    if not all_modules_present:
        reasons.append("Missing compiler-self/*.jud modules")
    if not doc_has_inventory:
        reasons.append("Residual Rust/C inventory missing in ci/g7_acceptance.md")
    if not fp_pass:
        reasons.append("B0-B3 fixed-point evidence not PASS")
    if driver_has_splitter or rust_has_splitter:
        reasons.append(
            "Module-to-unit splitter still duplicated in C/Rust host drivers (not yet migrated to compiler-self/compiler.jud)"
        )
    if not corpus_full_pass:
        reasons.append(
            "Full JUDECCA language grammar and conformance/native corpus not yet 100% covered by self-host compiler"
        )

    ok = len(reasons) == 0
    return {
        "status": "PASS" if ok else "NOT_RUN",
        "all_9_modules_present": all_modules_present,
        "residual_inventory_published": doc_has_inventory,
        "driver_c_has_module_splitter": driver_has_splitter,
        "selfc_rs_has_module_splitter": rust_has_splitter,
        "corpus_full_pass": corpus_full_pass,
        "reason": "Full compiler core implemented in JUDECCA with residual Rust/C inventory published"
        if ok
        else "; ".join(reasons),
    }


def evaluate_g7_02() -> dict[str, Any]:
    fp = load_json_if_exists(FIXED_POINT_EVIDENCE)
    if fp is None:
        return {
            "status": "NOT_RUN",
            "evidence": [],
            "reason": "ci/evidence/g7_fixed_point.json not generated yet",
        }
    ok = (
        fp.get("status") == "PASS"
        and fp.get("mismatch_count") == 0
        and fp.get("artifacts", {}).get("full_compiler_object", {}).get("byte_identical_b1_b2_b3") is True
        and fp.get("artifacts", {}).get("full_standalone_executable", {}).get("byte_identical_b1_b2_b3") is True
    )
    return {
        "status": "PASS" if ok else "FAIL",
        "evidence": ["ci/evidence/g7_fixed_point.json"],
        "mismatch_count": fp.get("mismatch_count"),
        "full_compiler_object": fp.get("artifacts", {}).get("full_compiler_object"),
        "full_standalone_executable": fp.get("artifacts", {}).get("full_standalone_executable"),
        "reason": "B0->B1->B2->B3 fixed-point verified (B1.o==B2.o==B3.o and B1==B2==B3, 0 mismatches)"
        if ok
        else "Fixed-point bootstrap failed or mismatches detected",
    }


def evaluate_g7_03() -> dict[str, Any]:
    corpus = load_json_if_exists(CORPUS_EVIDENCE)
    if corpus is None:
        return {
            "status": "NOT_RUN",
            "evidence": [],
            "reason": "G7-03 corpus regression (ci/evidence/g7_corpus.json) not yet executed",
        }
    status = corpus.get("status", "NOT_RUN")
    return {
        "status": status if status in ("PASS", "FAIL", "NOT_RUN") else "NOT_RUN",
        "evidence": ["ci/evidence/g7_corpus.json"],
        "summary": corpus.get("summary", {}),
        "reason": corpus.get("reason", "See ci/evidence/g7_corpus.json"),
    }


def evaluate_g7_04() -> dict[str, Any]:
    perf = load_json_if_exists(PERF_EVIDENCE)
    if perf is None:
        return {
            "status": "NOT_RUN",
            "evidence": [],
            "reason": "G7-04 performance regression P01-P16 & B17 (ci/evidence/g7_perf.json) not yet executed",
        }
    status = perf.get("status", "NOT_RUN")
    return {
        "status": status if status in ("PASS", "FAIL", "NOT_RUN") else "NOT_RUN",
        "evidence": ["ci/evidence/g7_perf.json"],
        "summary": perf.get("summary", {}),
        "reason": perf.get("reason", "See ci/evidence/g7_perf.json"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate G7-01..G7-05 acceptance criteria")
    parser.add_argument(
        "--run-fixed-point",
        action="store_true",
        help="Run self_host_bootstrap_g7 to generate ci/evidence/g7_fixed_point.json",
    )
    parser.add_argument(
        "--update-gates",
        action="store_true",
        help="Update G7-01..G7-05 entries in ci/gates.json based on verified evidence",
    )
    args = parser.parse_args()

    if args.run_fixed_point:
        run_fixed_point_bootstrap()

    g7_01 = evaluate_g7_01()
    g7_02 = evaluate_g7_02()
    g7_03 = evaluate_g7_03()
    g7_04 = evaluate_g7_04()
    g7_05 = check_g7_05_independence()

    gates_result = {
        "G7-01": g7_01,
        "G7-02": g7_02,
        "G7-03": g7_03,
        "G7-04": g7_04,
        "G7-05": g7_05,
    }

    evidence = {
        "schema": 1,
        "gate_group": "G7",
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "acceptance_criteria_doc": "ci/g7_acceptance.md",
        "hash_identity_disclaimer": (
            "SHA-256 byte-identity of B1/B2/B3 proves deterministic fixed-point reproducibility only; "
            "it is NOT a proof of total compiler correctness or absence of malware."
        ),
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "rustc": tool_version(["rustc", "--version"]),
            "cargo": tool_version(["cargo", "--version"]),
            "cc": tool_version(["cc", "--version"]),
            "ld": tool_version(["ld", "--version"]),
        },
        "inputs": {
            rel: sha256(ROOT / rel)
            for rel in (
                COMPILER_SELF_FILES
                + [
                    "runtime/selfhost_driver.c",
                    "src/selfc.rs",
                    "src/lib.rs",
                    "ci/g7_acceptance.md",
                    "ci/g7_acceptance.py",
                ]
            )
            if (ROOT / rel).is_file()
        },
        "gates": gates_result,
    }

    EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_PATH.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")

    if args.update_gates and GATES_PATH.is_file():
        gates_doc = json.loads(GATES_PATH.read_text())
        for entry in gates_doc.get("gates", []):
            gid = entry.get("id")
            if gid in gates_result:
                res = gates_result[gid]
                entry["status"] = res["status"]
                ev_list = ["ci/evidence/g7.json"]
                for extra in res.get("evidence", []):
                    if extra not in ev_list:
                        ev_list.append(extra)
                entry["evidence"] = ev_list if res["status"] != "NOT_RUN" else []
        GATES_PATH.write_text(json.dumps(gates_doc, ensure_ascii=False, indent=2) + "\n")

    for gid, res in gates_result.items():
        print(f"{gid}: {res['status']} — {res['reason']}")
    print(f"evidence: {EVIDENCE_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
