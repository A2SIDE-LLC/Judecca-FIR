#!/usr/bin/env python3
"""Install JUDECCA offline into a clean prefix and check ten examples."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "ci/evidence/g1_16.json"
EXAMPLES = (
    "raw.jud",
    "stable_sum.jud",
    "state_ops.jud",
    "bytes.jud",
    "array.jud",
    "utf8.jud",
    "fixed_width.jud",
    "result.jud",
    "record_schema.jud",
    "recursion.jud",
)


def command(argv: list[str], cwd: Path, env: dict[str, str]) -> dict[str, object]:
    result = subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=300,
        check=False,
    )
    return {
        "command": " ".join(argv),
        "cwd": str(cwd),
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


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
    records: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="judecca-g1-16-") as tmp:
        temporary = Path(tmp)
        install_root = temporary / "install"
        empty_workspace = temporary / "empty-workspace"
        empty_workspace.mkdir()
        env = {
            **os.environ,
            "CARGO_NET_OFFLINE": "true",
            "CARGO_TERM_COLOR": "never",
        }
        install = command(
            [
                "cargo",
                "install",
                "--offline",
                "--locked",
                "--path",
                str(ROOT),
                "--root",
                str(install_root),
                "--quiet",
            ],
            ROOT,
            env,
        )
        records.append(install)
        binary = install_root / "bin" / "judecca"
        if install["exit_code"] == 0 and binary.is_file():
            for example in EXAMPLES:
                records.append(
                    command(
                        [
                            str(binary),
                            "check",
                            str(ROOT / "examples" / example),
                        ],
                        empty_workspace,
                        env,
                    )
                )

    passed = bool(records) and all(record["exit_code"] == 0 for record in records)
    evidence = {
        "schema": 1,
        "gate": "G1-16",
        "status": "PASS" if passed else "FAIL",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "environment": {
            "platform": platform.platform(),
            "python": sys.version,
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "kernel": version(["uname", "-a"]),
        },
        "commands": records,
        "offline_install": records[0] if records else None,
        "examples": records[1:],
        "example_count": len(EXAMPLES),
        "empty_workspace": True,
        "network_mode": "CARGO_NET_OFFLINE=true",
    }
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")

    gates_path = ROOT / "ci/gates.json"
    gates = json.loads(gates_path.read_text())
    for gate in gates["gates"]:
        if gate.get("id") == "G1-16":
            gate["status"] = "PASS" if passed else "FAIL"
            gate["evidence"] = ["ci/evidence/g1_16.json"]
    gates_path.write_text(json.dumps(gates, ensure_ascii=False, indent=2) + "\n")

    print("G1-16 evidence: ci/evidence/g1_16.json")
    print(f"G1-16 status: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
