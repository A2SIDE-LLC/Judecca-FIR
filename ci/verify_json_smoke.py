#!/usr/bin/env python3
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_verify(path: str):
    return subprocess.run(
        ["cargo", "run", "--quiet", "--", "verify", path, "--json"],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )


def main() -> None:
    good = run_verify("examples/raw.jud")
    if good.returncode != 0:
        raise SystemExit(f"valid verify failed: {good.stderr}")
    report = json.loads(good.stdout)
    if report["status"] != "VERIFIED":
        raise SystemExit(f"unexpected valid status: {report}")
    required_scope = {"syntax", "types", "effects", "bytecode_structure", "ssa_shape"}
    if set(report["scope"]) != required_scope:
        raise SystemExit(f"scope mismatch: {report['scope']}")
    if report["semantic_contract"] != "NOT_CHECKED":
        raise SystemExit("verify overclaimed semantic contract proof")

    with tempfile.TemporaryDirectory(prefix="judecca-verify-") as tmp:
        bad = Path(tmp) / "bad.jud"
        bad.write_text("%u8; 1 +;")
        invalid = run_verify(str(bad))
        if invalid.returncode == 0:
            raise SystemExit("invalid source unexpectedly verified")
        invalid_report = json.loads(invalid.stdout)
        if invalid_report["status"] != "COUNTEREXAMPLE":
            raise SystemExit(f"unexpected invalid status: {invalid_report}")
        if invalid_report["error_code"] != "E2001":
            raise SystemExit(f"unexpected invalid error: {invalid_report}")

    print("PASS verify --json: VERIFIED scope, NOT_CHECKED semantic contract, and structural counterexample")


if __name__ == "__main__":
    main()
