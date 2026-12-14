#!/usr/bin/env python3
"""Verify exact semantic equivalence between JUDECCA (VM + native) and the
same-policy Rust baseline across all B01-B12 workloads in both release-poll
and release-fuel profiles.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
JUDECCA_BIN = ROOT / "target/release/judecca"
RUST_BASELINE_BIN = ROOT / "benchmarks/rust_baseline/target/release/judecca_rust_baseline"

WORKLOADS: list[dict[str, Any]] = [
    {"id": "B01", "source": "examples/raw.jud", "function": None, "arguments": [], "initial_state": 7},
    {"id": "B02", "source": "examples/native_choose.jud", "function": "choose", "arguments": [5], "initial_state": 0},
    {"id": "B03", "source": "examples/native_forward.jud", "function": "forward", "arguments": [41], "initial_state": 0},
    {"id": "B04", "source": "examples/array.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B05", "source": "examples/sort.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B06", "source": "examples/bytes.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B07", "source": "examples/utf8.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B08", "source": "examples/region_tree.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B09", "source": "examples/state_ops.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B10", "source": "examples/stable_sum.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B11", "source": "examples/session_bytes.jud", "function": None, "arguments": [], "initial_state": 0},
    {"id": "B12", "source": "examples/native_dynamic.jud", "function": "step", "arguments": [4], "initial_state": 0},
]


def run_judecca_bench_once(wl: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="judecca_verify_") as td:
        mpath = Path(td) / "manifest.json"
        opath = Path(td) / "out.json"
        entry: dict[str, Any] = {
            "id": wl["id"],
            "source": str(ROOT / wl["source"]),
            "engine": "native",
            "initial_state": wl["initial_state"],
            "fuel": 1_000_000,
            "profile": "release",
            "warmup": 1,
            "iterations": 1,
        }
        if wl["function"] is not None:
            entry["function"] = wl["function"]
            entry["arguments"] = wl["arguments"]
        mpath.write_text(json.dumps({"schema": 1, "warmup": 1, "iterations": 1, "benchmarks": [entry]}))
        r = subprocess.run(
            [str(JUDECCA_BIN), "bench", "--manifest", str(mpath), "--output", str(opath)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
            check=False,
        )
        if r.returncode != 0:
            raise RuntimeError(f"judecca bench failed for {wl['id']}: {r.stderr or r.stdout}")
        data = json.loads(opath.read_text())
        return data["results"][0]["observation"]


def run_rust_verify(wl: dict[str, Any], profile: str) -> dict[str, Any]:
    r = subprocess.run(
        [
            str(RUST_BASELINE_BIN),
            "verify",
            "--workload",
            wl["id"],
            "--profile",
            profile,
            "--initial-state",
            str(wl["initial_state"]),
        ],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"rust_baseline verify failed for {wl['id']} ({profile}): {r.stderr}")
    return json.loads(r.stdout)["observation"]


def main() -> int:
    if not JUDECCA_BIN.is_file():
        print(f"ERROR: {JUDECCA_BIN} not found", file=sys.stderr)
        return 1
    if not RUST_BASELINE_BIN.is_file():
        print(f"ERROR: {RUST_BASELINE_BIN} not found", file=sys.stderr)
        return 1

    mismatches = 0
    for wl in WORKLOADS:
        wid = wl["id"]
        jud_obs = run_judecca_bench_once(wl)
        for profile in ("release-poll", "release-fuel"):
            rust_obs = run_rust_verify(wl, profile)
            ok = (
                jud_obs["output"] == rust_obs["output"]
                and jud_obs["return_value"] == rust_obs["return_value"]
                and jud_obs["state"] == rust_obs["state"]
                and jud_obs["epoch"] == rust_obs["epoch"]
            )
            status = "MATCH" if ok else "MISMATCH"
            print(
                f"[{status}] {wid} ({profile}): output={rust_obs['output']} "
                f"ret={rust_obs['return_value']} state={rust_obs['state']} epoch={rust_obs['epoch']}"
            )
            if not ok:
                print(f"  JUDECCA: {jud_obs}", file=sys.stderr)
                print(f"  RUST   : {rust_obs}", file=sys.stderr)
                mismatches += 1

    if mismatches:
        print(f"FAIL: {mismatches} mismatches found", file=sys.stderr)
        return 1
    print(f"PASS: all {len(WORKLOADS)} workloads (B01-B12) matched JUDECCA in both release-poll and release-fuel")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
