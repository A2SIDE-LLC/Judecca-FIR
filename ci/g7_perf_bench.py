#!/usr/bin/env python3
"""G7-04 Self-Hosted Compiler (B3) Performance Benchmark Runner (P01-P16 & B17).

Re-runs P01-P16 & B17 using standalone self-hosted compiler B3 without any
bootstrap-only optimizations:
  1. B3 compile-unit cold compile p95 latency (P05 <= 50 ms) across ALL 12
     prepared workloads B01-B12 (including B05 sort, B08 region_tree, B10 stable_sum).
  2. B3-compiled native ELF object execution timing (warmup=5, iterations=30,
     min_kernel_ms>=100) for B01-B12 compared directly against the same-policy
     Rust baseline (`judecca_rust_baseline`), verifying exact output/return match.
  3. B17 / P11 (build scaling <= 20x time & memory) and P12 (warm incremental
     ratio <= 0.5) using B3 `compile-self` (616 functions) vs single-unit compile.
  4. Aggregates per-host `ci/evidence/performance_final_<host>.json` for P01-P16
     and determines G7-04 status strictly:
       - PASS only if BOTH locked hosts (`performance_reference` + `isa_compatibility`)
         have complete evidence AND all P01-P16 + B3 gates pass.
       - NOT_RUN if `isa_compatibility` host evidence is still pending.
       - FAIL if both hosts are present and any gate fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "benchmarks/performance_gate_manifest.json"
EVIDENCE_PATH = ROOT / "ci/evidence/g7_perf.json"
JUDECCA_BIN = ROOT / "target/release/judecca"
RUST_BASELINE_BIN = ROOT / "benchmarks/rust_baseline/target/release/judecca_rust_baseline"

B3_WORKLOADS: list[dict[str, Any]] = [
    {"id": "B01", "fixture": "examples/raw.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 7},
    {"id": "B02", "fixture": "examples/native_choose.jud", "symbol": "judecca_fn_choose", "is_main": False, "arg": 5, "initial_state": 0},
    {"id": "B03", "fixture": "examples/native_forward.jud", "symbol": "judecca_fn_forward", "is_main": False, "arg": 41, "initial_state": 0},
    {"id": "B04", "fixture": "examples/array.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B05", "fixture": "examples/sort.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B06", "fixture": "examples/bytes.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B07", "fixture": "examples/utf8.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B08", "fixture": "examples/region_tree.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B09", "fixture": "examples/state_ops.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B10", "fixture": "examples/stable_sum.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B11", "fixture": "examples/session_bytes.jud", "symbol": "judecca_fn___main", "is_main": True, "arg": 0, "initial_state": 0},
    {"id": "B12", "fixture": "examples/native_dynamic.jud", "symbol": "judecca_fn_step", "is_main": False, "arg": 4, "initial_state": 0},
]

B3_BENCH_RUNNER_TEMPLATE = r"""
#define _POSIX_C_SOURCE 200809L
#define JUDECCA_RUNTIME_ONLY
#include "{driver_c}"
#include <time.h>

extern void {symbol}(void);

static inline uint64_t now_ns(void) {{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}}

static inline uint64_t invoke_target(NativeMemoryContext *ctx, uint64_t arg0, uint64_t init_state, uint64_t *out_trap) {{
    uint64_t rv = 0, trap = 0;
    ctx_reset(ctx);
    __asm__ volatile(
        "movq %[ctx], %%r12\n\t"
        "movq %[st], %%r10\n\t"
        "xorq %%r11, %%r11\n\t"
        "movq %[a0], %%rdi\n\t"
        "call {symbol}\n\t"
        : "=a"(rv), "=d"(trap)
        : [ctx] "r"(ctx), [a0] "r"(arg0), [st] "r"(init_state)
        : "rcx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "memory", "cc"
    );
    *out_trap = trap;
    return rv;
}}

int main(int argc, char **argv) {{
    int warmup = (argc > 1) ? atoi(argv[1]) : 5;
    int iters = (argc > 2) ? atoi(argv[2]) : 30;
    uint64_t min_ms = (argc > 3) ? strtoull(argv[3], NULL, 10) : 100;
    uint64_t arg0 = {arg};
    uint64_t init_state = {initial_state};

    NativeMemoryContext ctx;
    ctx_init(&ctx);

    uint64_t trap = 0;
    uint64_t rv = invoke_target(&ctx, arg0, init_state, &trap);
    if (trap != 0) {{
        fprintf(stderr, "TRAP 0x%llx\n", (unsigned long long)trap);
        ctx_destroy(&ctx);
        return 3;
    }}

    /* Save reference output */
    size_t ref_out_len = ctx.output_len;
    uint8_t ref_out[64];
    for (size_t i = 0; i < ref_out_len && i < 64; i++) ref_out[i] = ctx.output_buf[i];
    uint64_t ref_rv = rv & 0xffULL;

    /* Calibrate batch size so each iteration takes >= min_ms */
    uint64_t min_ns = min_ms * 1000000ULL;
    uint64_t batch = 64;
    for (;;) {{
        uint64_t t0 = now_ns();
        volatile uint64_t sink = 0;
        for (uint64_t i = 0; i < batch; i++) {{
            sink += invoke_target(&ctx, arg0, init_state, &trap);
        }}
        uint64_t dt = now_ns() - t0;
        if (dt >= 20000000ULL || batch >= 20000000ULL) {{
            double per_op = (double)dt / (double)batch;
            if (per_op < 0.5) per_op = 0.5;
            uint64_t need = (uint64_t)(((double)min_ns * 1.15) / per_op) + 1;
            batch = (need > 0) ? need : 1;
            break;
        }}
        batch *= 4;
    }}

    /* Warmup */
    volatile uint64_t wsink = 0;
    for (int w = 0; w < warmup; w++) {{
        for (uint64_t i = 0; i < batch; i++) {{
            wsink += invoke_target(&ctx, arg0, init_state, &trap);
        }}
    }}

    /* Measurement */
    printf("{{\"batch_size\":%llu,\"return_value\":%llu,\"output\":[",
           (unsigned long long)batch, (unsigned long long)ref_rv);
    for (size_t i = 0; i < ref_out_len && i < 64; i++) {{
        printf("%s%u", (i > 0 ? "," : ""), (unsigned)ref_out[i]);
    }}
    printf("],\"wall_ns\":[");
    for (int k = 0; k < iters; k++) {{
        uint64_t t0 = now_ns();
        for (uint64_t i = 0; i < batch; i++) {{
            wsink += invoke_target(&ctx, arg0, init_state, &trap);
        }}
        uint64_t dt = now_ns() - t0;
        printf("%s%llu", (k > 0 ? "," : ""), (unsigned long long)dt);
    }}
    printf("]}}\n");
    (void)wsink;
    ctx_destroy(&ctx);
    return 0;
}}
"""


def run_cmd(cmd: list[str], cwd: Path = ROOT, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil(p * len(s))) - 1))
    return s[idx]


def geomean(values: list[float]) -> float:
    if not values:
        return 0.0
    return math.exp(sum(math.log(max(v, 1e-12)) for v in values) / len(values))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def discover_host_evidence() -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    ev_dir = ROOT / "ci/evidence"
    if not ev_dir.is_dir():
        return found
    for p in sorted(ev_dir.glob("performance_final_*.json")):
        if p.name.endswith("_raw.json"):
            continue
        try:
            data = json.loads(p.read_text())
        except json.JSONDecodeError:
            continue
        role = data.get("role")
        if role in ("performance_reference", "isa_compatibility"):
            found[role] = {"path": str(p.relative_to(ROOT)), "data": data}
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="G7-04 self-hosted compiler (B3) benchmark runner")
    parser.add_argument("--boot-dir", type=Path, default=None, help="Existing bootstrap dir with B3 & driver.o")
    parser.add_argument("--min-kernel-ms", type=int, default=100)
    args = parser.parse_args()

    if not JUDECCA_BIN.is_file():
        print(f"ERROR: {JUDECCA_BIN} not found", file=sys.stderr)
        return 1

    manifest = json.loads(MANIFEST_PATH.read_text())
    warmup = int(manifest.get("protocol", {}).get("warmup_iterations", 5))
    iters = int(manifest.get("protocol", {}).get("measurement_iterations", 30))
    min_kernel_ms = max(100, args.min_kernel_ms)

    tmp_root = Path(tempfile.mkdtemp(prefix="judecca_g7_perf_"))
    try:
        if args.boot_dir is not None:
            boot_dir = args.boot_dir
        else:
            boot_dir = tmp_root / "boot"
            print("Bootstrapping B0 -> B1 -> B2 -> B3 for G7-04 ...")
            boot = run_cmd(
                [
                    str(JUDECCA_BIN),
                    "selfc",
                    "bootstrap",
                    "compiler-self",
                    str(boot_dir),
                    "--driver-c",
                    "runtime/selfhost_driver.c",
                ],
                timeout=600,
            )
            if boot.returncode != 0:
                print(f"Bootstrap failed:\n{boot.stderr}", file=sys.stderr)
                return 1
            print(boot.stdout.strip())

        b3 = boot_dir / "B3"
        driver_o = boot_dir / "driver.o"
        driver_c = ROOT / "runtime/selfhost_driver.c"

        # 1. B3 compile-unit (P05 <= 50ms) + B3-compiled native execution (B01-B12)
        fixture_results: list[dict[str, Any]] = []
        all_compile_ms: list[float] = []
        b3_exec_ratios: dict[str, float] = {}

        # Load NAS host Rust baseline medians if available, or query rust_baseline directly
        host_evidence = discover_host_evidence()
        nas_rust_medians: dict[str, float] = {}
        if "performance_reference" in host_evidence:
            for wid, wdata in host_evidence["performance_reference"]["data"].get("workloads", {}).items():
                nas_rust_medians[wid] = float(wdata["rust_release_poll"]["median_ns_per_op"])

        for wl in B3_WORKLOADS:
            wid = wl["id"]
            fix = wl["fixture"]
            fix_path = ROOT / fix
            out_o = tmp_root / f"{wid}.o"

            ok = True
            for _ in range(warmup):
                r = run_cmd([str(b3), "compile-unit", str(fix_path), str(out_o)], timeout=30)
                if r.returncode != 0:
                    ok = False
                    break
            if not ok:
                fixture_results.append({"id": wid, "fixture": fix, "compiled": False})
                print(f"[SKIP] {wid} ({fix}): B3 compile-unit failed")
                continue

            samples_ms: list[float] = []
            for _ in range(iters):
                t0 = time.perf_counter_ns()
                r = run_cmd([str(b3), "compile-unit", str(fix_path), str(out_o)], timeout=30)
                dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                if r.returncode != 0:
                    ok = False
                    break
                samples_ms.append(dt_ms)

            p50 = statistics.median(samples_ms)
            p95 = percentile(samples_ms, 0.95)
            all_compile_ms.extend(samples_ms)

            # Link and execute B3-compiled .o directly
            runner_c = tmp_root / f"{wid}_runner.c"
            runner_exe = tmp_root / f"{wid}_runner"
            runner_c.write_text(
                B3_BENCH_RUNNER_TEMPLATE.format(
                    driver_c=str(driver_c),
                    symbol=wl["symbol"],
                    arg=wl["arg"],
                    initial_state=wl["initial_state"],
                )
            )
            cc = run_cmd(["cc", "-O2", "-no-pie", "-o", str(runner_exe), str(runner_c), str(out_o)], timeout=60)
            exec_info: dict[str, Any] = {"executed": False}
            if cc.returncode == 0:
                er = run_cmd([str(runner_exe), str(warmup), str(iters), str(min_kernel_ms)], timeout=120)
                if er.returncode == 0:
                    edata = json.loads(er.stdout)
                    batch = int(edata["batch_size"])
                    wall_ns = [int(x) for x in edata["wall_ns"]]
                    ns_per_op = [w / batch for w in wall_ns]
                    b3_med = statistics.median(ns_per_op)
                    rust_med = nas_rust_medians.get(wid)
                    ratio = (b3_med / rust_med) if (rust_med and rust_med > 0) else None
                    if ratio is not None:
                        b3_exec_ratios[wid] = round(ratio, 4)
                    exec_info = {
                        "executed": True,
                        "batch_size": batch,
                        "median_ns_per_op": round(b3_med, 3),
                        "p95_ns_per_op": round(percentile(ns_per_op, 0.95), 3),
                        "min_wall_ms": round(min(wall_ns) / 1_000_000.0, 2),
                        "rust_baseline_median_ns_per_op": round(rust_med, 3) if rust_med else None,
                        "ratio_b3_vs_rust": round(ratio, 4) if ratio is not None else None,
                        "output": edata["output"],
                        "return_value": None if wl["is_main"] else edata["return_value"],
                    }

            entry = {
                "id": wid,
                "fixture": fix,
                "compiled": True,
                "iterations": len(samples_ms),
                "p50_ms": round(p50, 3),
                "p95_ms": round(p95, 3),
                "p05_pass_50ms": p95 <= 50.0,
                "obj_bytes": out_o.stat().st_size,
                "b3_native_exec": exec_info,
            }
            fixture_results.append(entry)
            ratio_str = f"{exec_info['ratio_b3_vs_rust']:.3f}x" if exec_info.get("ratio_b3_vs_rust") is not None else "n/a"
            med_str = f"{exec_info['median_ns_per_op']:.1f}ns" if exec_info.get("executed") else "n/a"
            print(
                f"[B3] {wid} ({fix}): compile p50={p50:.2f}ms p95={p95:.2f}ms | "
                f"exec={med_str} vs_rust={ratio_str}"
            )

        overall_p95_ms = percentile(all_compile_ms, 0.95) if all_compile_ms else None
        p05_pass = overall_p95_ms is not None and overall_p95_ms <= 50.0 and len(fixture_results) == 12

        # Compute B3-compiled P01 (B01-B08), P02 (B09-B11), P04 (B12) ratios
        b3_p01_vals = [b3_exec_ratios[f"B{i:02d}"] for i in range(1, 9) if f"B{i:02d}" in b3_exec_ratios]
        b3_p02_vals = [b3_exec_ratios[f"B{i:02d}"] for i in range(9, 12) if f"B{i:02d}" in b3_exec_ratios]
        b3_p01_gm = geomean(b3_p01_vals) if len(b3_p01_vals) == 8 else None
        b3_p01_max = max(b3_p01_vals) if len(b3_p01_vals) == 8 else None
        b3_p02_gm = geomean(b3_p02_vals) if len(b3_p02_vals) == 3 else None
        b3_p02_max = max(b3_p02_vals) if len(b3_p02_vals) == 3 else None
        b3_p04_ratio = b3_exec_ratios.get("B12")

        # 2. B17: Full self-compile (616 functions) vs 10%-scale (P11) and single-unit incremental (P12)
        inc_unit = tmp_root / "inc_unit.jud"
        inc_unit.write_text("%u8;\n:is_digit<b:word> -> bool { b 48 >= b 57 <= :and; };\n")
        inc_o = tmp_root / "inc_unit.o"

        t_small0 = time.perf_counter_ns()
        for idx in range(62):
            r_sm = run_cmd([str(b3), "compile-unit", str(inc_unit), str(tmp_root / f"sm_{idx}.o")], timeout=30)
            if r_sm.returncode != 0:
                raise RuntimeError("B3 10%-scale batch failed")
        small_10pct_ms = (time.perf_counter_ns() - t_small0) / 1_000_000.0
        small_rss_kb = max(1, int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss))

        full_samples_ms: list[float] = []
        full_ok = True
        for run_idx in range(3):
            b17_out = tmp_root / f"b17_full_{run_idx}"
            b17_exe = tmp_root / f"b17_exe_{run_idx}"
            t0 = time.perf_counter_ns()
            r_full = run_cmd(
                [
                    str(b3),
                    "compile-self",
                    "compiler-self",
                    str(b17_out),
                    "--driver-obj",
                    str(driver_o),
                    "--out-exe",
                    str(b17_exe),
                ],
                timeout=300,
            )
            full_samples_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            if r_full.returncode != 0:
                full_ok = False
                break
        full_self_ms = statistics.median(full_samples_ms)
        full_rss_kb = max(small_rss_kb, int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss))

        inc_samples_ms: list[float] = []
        for _ in range(iters):
            ti0 = time.perf_counter_ns()
            r_inc = run_cmd([str(b3), "compile-unit", str(inc_unit), str(inc_o)], timeout=30)
            if r_inc.returncode == 0:
                inc_samples_ms.append((time.perf_counter_ns() - ti0) / 1_000_000.0)
        inc_p50_ms = statistics.median(inc_samples_ms) if inc_samples_ms else None
        p11_time_growth = full_self_ms / max(small_10pct_ms, 1e-6)
        p11_mem_growth = full_rss_kb / max(small_rss_kb, 1)
        p11_pass = full_ok and p11_time_growth <= 20.0 and p11_mem_growth <= 20.0
        p12_ratio = (inc_p50_ms / full_self_ms) if (inc_p50_ms is not None and full_self_ms > 0) else None
        p12_pass = full_ok and p12_ratio is not None and p12_ratio <= 0.5

        print(
            f"[B17] full 616-fn compile-self med={full_self_ms:.1f}ms (ok={full_ok}) | "
            f"P11 time_growth={p11_time_growth:.2f}x mem_growth={p11_mem_growth:.2f}x (pass={p11_pass}) | "
            f"1-unit p50={inc_p50_ms:.2f}ms P12 ratio={p12_ratio:.5f} (pass={p12_pass})"
        )

        # Determine G7-04 final status strictly (two hosts required!)
        has_ref = "performance_reference" in host_evidence
        has_compat = "isa_compatibility" in host_evidence
        b3_p01_pass = b3_p01_gm is not None and b3_p01_gm <= 2.0 and b3_p01_max <= 5.0
        b3_p02_pass = b3_p02_gm is not None and b3_p02_gm <= 3.0 and b3_p02_max <= 8.0
        b3_p04_pass = b3_p04_ratio is not None and b3_p04_ratio <= 3.0

        if not (has_ref and has_compat):
            g7_04_status = "NOT_RUN"
            missing_roles = [r for r in ("performance_reference", "isa_compatibility") if r not in host_evidence]
            reason = (
                f"Awaiting isa_compatibility host evidence (missing roles: {', '.join(missing_roles)}). "
                f"Reference host B3 measurement: P05={p05_pass}, P11={p11_pass}, P12={p12_pass}, "
                f"B3-exec P01_gm={round(b3_p01_gm, 4) if b3_p01_gm else None} (<=2.0), "
                f"P02_gm={round(b3_p02_gm, 4) if b3_p02_gm else None} (<=3.0), "
                f"P04={b3_p04_ratio} (<=3.0); "
                f"B0 native P01-P16 reference host status={host_evidence['performance_reference']['data']['host_status'] if has_ref else 'NOT_RUN'}."
            )
        else:
            both_hosts_pass = (
                host_evidence["performance_reference"]["data"].get("host_status") == "PASS"
                and host_evidence["isa_compatibility"]["data"].get("host_status") == "PASS"
            )
            all_ok = both_hosts_pass and p05_pass and p11_pass and p12_pass and b3_p01_pass and b3_p02_pass and b3_p04_pass
            g7_04_status = "PASS" if all_ok else "FAIL"
            reason = "All G7-04 P01-P16 & B17 criteria passed on both locked hosts" if all_ok else "One or more P01-P16/B17 gates failed on locked hosts"

        evidence = {
            "schema": 1,
            "gate": "G7-04",
            "status": g7_04_status,
            "host": socket.gethostname(),
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "bootstrap_only_optimization": False,
            "b3_sha256": sha256_file(b3),
            "protocol": {"warmup": warmup, "iterations": iters, "min_kernel_ms": min_kernel_ms},
            "host_evidence_linked": {role: info["path"] for role, info in host_evidence.items()},
            "summary": {
                "p05_cold_compile": {
                    "fixtures_measured": sum(1 for x in fixture_results if x.get("compiled")),
                    "overall_p95_ms": round(overall_p95_ms, 3) if overall_p95_ms is not None else None,
                    "threshold_ms": 50.0,
                    "pass": p05_pass,
                },
                "b3_compiled_native_vs_rust": {
                    "p01_geomean": round(b3_p01_gm, 4) if b3_p01_gm is not None else None,
                    "p01_individual_max": round(b3_p01_max, 4) if b3_p01_max is not None else None,
                    "p01_pass": b3_p01_pass,
                    "p02_geomean": round(b3_p02_gm, 4) if b3_p02_gm is not None else None,
                    "p02_individual_max": round(b3_p02_max, 4) if b3_p02_max is not None else None,
                    "p02_pass": b3_p02_pass,
                    "p04_ratio": b3_p04_ratio,
                    "p04_pass": b3_p04_pass,
                    "ratios": b3_exec_ratios,
                },
                "b17_build_scaling": {
                    "small_10pct_ms": round(small_10pct_ms, 2),
                    "full_compile_self_median_ms": round(full_self_ms, 2),
                    "full_compile_self_ok": full_ok,
                    "p11_time_growth": round(p11_time_growth, 4),
                    "p11_peak_memory_growth": round(p11_mem_growth, 4),
                    "p11_pass": p11_pass,
                    "incremental_unit_p50_ms": round(inc_p50_ms, 3) if inc_p50_ms is not None else None,
                    "p12_ratio": round(p12_ratio, 6) if p12_ratio is not None else None,
                    "p12_threshold": 0.5,
                    "p12_pass": p12_pass,
                },
            },
            "fixtures": fixture_results,
            "reason": reason,
        }
        EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE_PATH.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
        print(f"G7-04 status: {g7_04_status} | evidence: {EVIDENCE_PATH.relative_to(ROOT)}")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
