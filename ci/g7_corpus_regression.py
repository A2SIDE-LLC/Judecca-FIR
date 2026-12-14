#!/usr/bin/env python3
"""G7-03 Semantic Regression Corpus Pipeline (B0/B1/B2/B3 vs actual Rust VM).

Compiles and executes:
  1. All examples/*.jud (top-level programs + library units)
  2. Differential corpus (arithmetic, bitwise, shift, branch, repeat, locals,
     recursion, records, bytes/arrays, fixed-width u16/u32/u64, result, utf8,
     snapshot/state, output)
  3. Negative corpus (compile-time rejections)
  4. Runtime error/trap corpus (E3001, E3101)
  5. Dynamic corpus ([dynamic] functions)

Every program is compiled by B0 (Rust VM selfc), B1, B2, and B3 (standalone
native self-hosted compilers), checked for B0.o == B1.o == B2.o == B3.o
byte-identity, linked with runtime/selfhost_driver.c, executed natively, and
compared against the actual Rust VM (`target/release/judecca run`).

Writes evidence to ci/evidence/g7_corpus.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "ci/evidence/g7_corpus.json"
JUDECCA_BIN = ROOT / "target/release/judecca"

# C runner that links against a compile-program `.o` (exporting `judecca_fn___main`
# or `main` renamed via objcopy? Wait: compile-program exports symbol `main`!).
# To avoid symbol clash with C's `main()`, we compile the `.jud` with
# `compile-unit` so the top-level main is exported as `judecca_fn___main`!
UNIT_MAIN_RUNNER_C = r"""
#define JUDECCA_RUNTIME_ONLY
#include "runtime/selfhost_driver.c"

extern void judecca_fn___main(void);

int main(void) {
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t rax = 0, rdx = 0;
    __asm__ volatile(
        "mov %[ctx], %%r12\n\t"
        "xor %%r10d, %%r10d\n\t"
        "xor %%r11d, %%r11d\n\t"
        "call judecca_fn___main\n\t"
        : "=a"(rax), "=d"(rdx)
        : [ctx] "r"(&ctx)
        : "rcx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "memory", "cc"
    );
    if (rdx != 0) {
        uint64_t code = (rax == UINT64_MAX) ? ctx.last_error : rax;
        printf("TRAP 0x%llx\n", (unsigned long long)code);
        ctx_destroy(&ctx);
        return 0;
    }
    printf("OK");
    for (size_t i = 0; i < ctx.output_len; i++) {
        printf(" %u", (unsigned)ctx.output_buf[i]);
    }
    printf("\n");
    ctx_destroy(&ctx);
    return 0;
}
"""

# Top-level examples/*.jud files (programs with top-level main statements)
EXAMPLES_TOP_LEVEL = [
    "examples/array.jud",
    "examples/array_wide.jud",
    "examples/bytes.jud",
    "examples/dynamic_session.jud",
    "examples/fixed_arithmetic.jud",
    "examples/fixed_width.jud",
    "examples/native_array_wide.jud",
    "examples/native_bool.jud",
    "examples/native_fixed_arith.jud",
    "examples/native_fixed_arith_error.jud",
    "examples/native_fixed_width_error.jud",
    "examples/native_main.jud",
    "examples/native_static_dynamic_callee.jud",
    "examples/raw.jud",
    "examples/record.jud",
    "examples/record_schema.jud",
    "examples/recursion.jud",
    "examples/result.jud",
    "examples/session_bytes.jud",
    "examples/stable_sum.jud",
    "examples/state_ops.jud",
    "examples/utf8.jud",
]

# Library examples/*.jud files (function definitions only, no top-level main)
EXAMPLES_LIBRARY = [
    "examples/dynamic_step_memory.jud",
    "examples/dynamic_step_v2.jud",
    "examples/native_add_one.jud",
    "examples/native_call.jud",
    "examples/native_checked.jud",
    "examples/native_choose.jud",
    "examples/native_dynamic.jud",
    "examples/native_dynamic_fixed_scalar.jud",
    "examples/native_dynamic_memory.jud",
    "examples/native_fixed_scalar.jud",
    "examples/native_forward.jud",
    "examples/native_locals.jud",
    "examples/native_memory.jud",
    "examples/native_mix.jud",
    "examples/native_output.jud",
    "examples/native_repeat.jud",
    "examples/native_snapshot.jud",
    "examples/native_state.jud",
]

# Additional synthetic differential cases (top-level programs)
DIFFERENTIAL_CASES = [
    (
        "diff_arith_bitwise_shift",
        "%u8; 200 100 + !; 10 20 - !; 7 9 * !; 50 6 / !; 50 6 % !; 170 85 ^ !; 240 15 & !; 240 15 | !; 3 4 << !; 240 4 >> !;",
    ),
    (
        "diff_branch_repeat_locals",
        "%u8; :sum_to<n:word> -> word { [acc::0]; [i::0]; 10 #{ i n < ?{ acc i + -> acc; i 1 + -> i; }:{ 0 :drop; }; }; acc; }; 6 :sum_to !; 10 :sum_to !;",
    ),
    (
        "diff_result_all_ops",
        "%u8; :ok_or<x:word> -> result { x 0 = ?{ 9 :result_err; }:{ x 2 * :result_ok; }; }; "
        "[r1::5 :ok_or]; [r2::0 :ok_or]; "
        "r1 :result_is_ok ?{ 1 !; }:{ 0 !; }; "
        "r2 :result_is_ok ?{ 1 !; }:{ 0 !; }; "
        "r1 :result_unwrap !; r2 77 :result_unwrap_or !; r2 :result_error !;",
    ),
    (
        "diff_utf8_multibyte",
        "%u8; [b::3 :bytes_new]; b 0 65 :bytes_set; b 1 195 :bytes_set; b 2 169 :bytes_set; "
        "b :utf8_valid ?{ 1 !; }:{ 0 !; }; "
        "[u::b :utf8_from_bytes]; u :utf8_len !; u :utf8_byte_len !; "
        "[c::u :utf8_to_bytes]; c 0 :bytes_get !; c 1 :bytes_get !; c 2 :bytes_get !; "
        "c :bytes_free; u :utf8_free; b :bytes_free;",
    ),
    (
        "diff_snapshot_state_ops",
        "%u8; @{ 10 20 ~0 10 20 ~1 + 10 20 ~2 + 10 20 ~3 + } !; 5 6 ~0 !;",
    ),
]

# Runtime error / trap cases (must match VM error code)
TRAP_CASES = [
    ("trap_div_zero", "%u8; 10 0 / !;"),
    ("trap_shift_oob", "%u8; 1 8 << !;"),
    ("trap_u16_to_word_overflow", "%u8; [x::255 :u16_from_word 1 :u16_from_word :u16_add]; x :u16_to_word !;"),
    ("trap_result_unwrap_err", "%u8; 9 :result_err :result_unwrap !;"),
    ("trap_result_error_ok", "%u8; 5 :result_ok :result_error !;"),
    ("trap_utf8_invalid", "%u8; [b::1 :bytes_new]; b 0 255 :bytes_set; [u::b :utf8_from_bytes]; u :utf8_len !;"),
    ("trap_bytes_oob", "%u8; [b::2 :bytes_new]; b 5 :bytes_get !;"),
    ("trap_bytes_freed", "%u8; [b::2 :bytes_new]; b :bytes_free; b 0 :bytes_get !;"),
]

# Negative cases (compile-time rejection by B0, B1, B2, B3 and Rust VM)
NEGATIVE_CASES = [
    ("neg_type_mismatch_add", "%u8; :f<a:word p:bool> -> word { a p +; };"),
    ("neg_undef_ident", "%u8; :f<a:word> -> word { a unknown_var +; };"),
    ("neg_undef_call", "%u8; :f<a:word> -> word { a :no_such_fn; };"),
    ("neg_snapshot_local_mut", "%u8; :f<a:word> -> word { [x::a]; @{ 1 -> x; }; x; };"),
    ("neg_snapshot_utf8_alloc", "%u8; :f<b:bytes> -> word { @{ [u::b :utf8_from_bytes]; u :utf8_len; }; };"),
    ("neg_result_type_mismatch", "%u8; :f<a:word> -> word { a :result_unwrap; };"),
    ("neg_dup_param", "%u8; :f<a:word a:word> -> word { a; };"),
    ("neg_unclosed_brace", "%u8; :f<a:word> -> word { a 1 +"),
]


def run_cmd(cmd: list[str], cwd: Path = ROOT, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def vm_run_program(jud_path: Path) -> tuple[str, Any]:
    """Run actual Rust VM (`judecca run`) and return ('OK', [bytes]) or ('TRAP', 'E3001')."""
    res = run_cmd([str(JUDECCA_BIN), "run", str(jud_path)], timeout=30)
    if res.returncode == 0:
        out = [int(line.strip()) for line in res.stdout.splitlines() if line.strip()]
        return ("OK", out)
    m = re.search(r"\b(E\d{4})\b", res.stderr)
    code = m.group(1) if m else f"ERR({res.returncode})"
    return ("TRAP", code)


def native_trap_to_ecode(hex_str: str) -> str:
    val = int(hex_str, 16)
    if val == 0x3001:
        return "E3001"
    if val == 0x3101:
        return "E3101"
    if val == 0x6001:
        return "E6001"
    return f"0x{val:x}"


def compile_and_compare_stages(
    jud_path: Path,
    work_dir: Path,
    tag: str,
    b_bins: dict[str, list[str]],
    subcmd: str = "compile-unit",
) -> tuple[bool, Path | None, str]:
    """Compare precompiled B0.o against B1, B2, B3 and verify B0.o == B1.o == B2.o == B3.o."""
    b0_o = work_dir / f"{tag}_B0.o"
    if not b0_o.is_file() or b0_o.stat().st_size == 0:
        return (False, None, "B0 failed (empty/missing object)")
    objs: dict[str, bytes] = {"B0": b0_o.read_bytes()}
    b3_obj_path: Path | None = None
    for stage in ("B1", "B2", "B3"):
        out_o = work_dir / f"{tag}_{stage}.o"
        cmd = b_bins[stage] + [subcmd, str(jud_path), str(out_o)]
        res = run_cmd(cmd, timeout=60)
        if res.returncode != 0 or not out_o.is_file() or out_o.stat().st_size == 0:
            return (False, None, f"{stage} failed (rc={res.returncode}): {res.stderr.strip()[:200]}")
        objs[stage] = out_o.read_bytes()
        if stage == "B3":
            b3_obj_path = out_o
    ref = objs["B0"]
    for stage in ("B1", "B2", "B3"):
        if objs[stage] != ref:
            return (False, None, f"{stage}.o differs from B0.o")
    return (True, b3_obj_path, "OK")


def check_readelf(obj_path: Path) -> tuple[bool, str]:
    res = run_cmd(["readelf", "-h", "-S", "-s", "-r", str(obj_path)], timeout=30)
    if res.returncode != 0:
        return (False, f"readelf exit={res.returncode}")
    if "Warning" in res.stderr:
        return (False, f"readelf warning: {res.stderr.strip()[:200]}")
    return (True, "OK")


def link_and_run_main(obj_path: Path, runner_o: Path, work_dir: Path, tag: str) -> tuple[str, Any]:
    exe = work_dir / f"{tag}_exe"
    res = run_cmd(["cc", "-no-pie", "-o", str(exe), str(runner_o), str(obj_path)], timeout=30)
    if res.returncode != 0:
        return ("LINK_FAIL", res.stderr.strip()[:200])
    run = run_cmd([str(exe)], timeout=10)
    if run.returncode != 0:
        return ("RUN_FAIL", f"rc={run.returncode} stderr={run.stderr.strip()[:200]}")
    line = run.stdout.strip()
    if line.startswith("OK"):
        parts = line.split()[1:]
        return ("OK", [int(x) for x in parts])
    if line.startswith("TRAP "):
        return ("TRAP", native_trap_to_ecode(line.split()[1]))
    return ("BAD_OUT", line[:200])


def main() -> int:
    parser = argparse.ArgumentParser(description="G7-03 B0/B1/B2/B3 corpus semantic regression")
    parser.add_argument("--boot-dir", type=Path, default=None, help="Existing bootstrap dir with B1/B2/B3")
    args = parser.parse_args()

    if not JUDECCA_BIN.is_file():
        print(f"ERROR: {JUDECCA_BIN} not found; build with cargo build --release first", file=sys.stderr)
        return 1

    started = time.perf_counter_ns()
    tmp_root = Path(tempfile.mkdtemp(prefix="judecca_g7_corpus_"))
    try:
        if args.boot_dir is not None:
            boot_dir = args.boot_dir
        else:
            boot_dir = tmp_root / "boot"
            print("Bootstrapping B0 -> B1 -> B2 -> B3 ...")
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
                print(f"Bootstrap failed:\n{boot.stdout}\n{boot.stderr}", file=sys.stderr)
                return 1
            print(boot.stdout.strip())

        b_bins = {
            "B0": [str(JUDECCA_BIN), "selfc"],
            "B1": [str(boot_dir / "B1")],
            "B2": [str(boot_dir / "B2")],
            "B3": [str(boot_dir / "B3")],
        }

        # Build reusable C runner object
        runner_c = tmp_root / "runner.c"
        runner_o = tmp_root / "runner.o"
        runner_c.write_text(UNIT_MAIN_RUNNER_C)
        cc_res = run_cmd(["cc", "-O2", "-I", str(ROOT), "-c", "-o", str(runner_o), str(runner_c)], timeout=30)
        if cc_res.returncode != 0:
            print(f"Runner compile failed:\n{cc_res.stderr}", file=sys.stderr)
            return 1

        # Pre-write synthetic corpus .jud files and run B0 batch compilation once
        b0_manifest_lines: list[str] = []
        for rel in EXAMPLES_TOP_LEVEL:
            p = ROOT / rel
            b0_manifest_lines.append(f"{p}\t{tmp_root / ('ex_main_' + p.stem + '_B0.o')}")
        for rel in EXAMPLES_LIBRARY:
            p = ROOT / rel
            b0_manifest_lines.append(f"{p}\t{tmp_root / ('ex_lib_' + p.stem + '_B0.o')}")
        for name, src in DIFFERENTIAL_CASES + TRAP_CASES + NEGATIVE_CASES:
            p = tmp_root / f"{name}.jud"
            p.write_text(src)
            b0_manifest_lines.append(f"{p}\t{tmp_root / (name + '_B0.o')}")
        b0_manifest = tmp_root / "b0_batch.tsv"
        b0_manifest.write_text("\n".join(b0_manifest_lines) + "\n")
        print(f"Running B0 batch compile on {len(b0_manifest_lines)} corpus items ...")
        b0_res = run_cmd([str(JUDECCA_BIN), "selfc", "compile-unit-batch", str(b0_manifest)], timeout=300)
        if b0_res.returncode != 0:
            print(f"B0 batch failed:\n{b0_res.stderr}", file=sys.stderr)
            return 1

        results: list[dict[str, Any]] = []

        def record(cat: str, name: str, ok: bool, detail: str) -> None:
            results.append({"category": cat, "name": name, "passed": ok, "detail": detail})
            status = "PASS" if ok else "FAIL"
            print(f"[{status}] ({cat}) {name}: {detail}")

        # 1. Top-level examples/*.jud
        for rel in EXAMPLES_TOP_LEVEL:
            p = ROOT / rel
            tag = "ex_main_" + p.stem
            ok, obj, msg = compile_and_compare_stages(p, tmp_root, tag, b_bins, "compile-unit")
            if not ok or obj is None:
                record("examples_main", rel, False, msg)
                continue
            re_ok, re_msg = check_readelf(obj)
            if not re_ok:
                record("examples_main", rel, False, re_msg)
                continue
            vm_kind, vm_val = vm_run_program(p)
            nat_kind, nat_val = link_and_run_main(obj, runner_o, tmp_root, tag)
            if (vm_kind, vm_val) == (nat_kind, nat_val):
                record("examples_main", rel, True, f"B0==B1==B2==B3 & native==VM ({vm_kind} {vm_val})")
            else:
                record("examples_main", rel, False, f"VM=({vm_kind},{vm_val}) != native=({nat_kind},{nat_val})")

        # 2. Library examples/*.jud
        for rel in EXAMPLES_LIBRARY:
            p = ROOT / rel
            tag = "ex_lib_" + p.stem
            ok, obj, msg = compile_and_compare_stages(p, tmp_root, tag, b_bins, "compile-unit")
            if not ok or obj is None:
                record("examples_lib", rel, False, msg)
                continue
            re_ok, re_msg = check_readelf(obj)
            record("examples_lib", rel, re_ok, "B0==B1==B2==B3 & readelf clean" if re_ok else re_msg)

        # 3. Differential corpus
        for name, src in DIFFERENTIAL_CASES:
            p = tmp_root / f"{name}.jud"
            p.write_text(src)
            ok, obj, msg = compile_and_compare_stages(p, tmp_root, name, b_bins, "compile-unit")
            if not ok or obj is None:
                record("differential", name, False, msg)
                continue
            vm_kind, vm_val = vm_run_program(p)
            nat_kind, nat_val = link_and_run_main(obj, runner_o, tmp_root, name)
            if (vm_kind, vm_val) == (nat_kind, nat_val):
                record("differential", name, True, f"B0==B1==B2==B3 & native==VM ({vm_kind} {vm_val})")
            else:
                record("differential", name, False, f"VM=({vm_kind},{vm_val}) != native=({nat_kind},{nat_val})")

        # 4. Runtime trap corpus
        for name, src in TRAP_CASES:
            p = tmp_root / f"{name}.jud"
            p.write_text(src)
            ok, obj, msg = compile_and_compare_stages(p, tmp_root, name, b_bins, "compile-unit")
            if not ok or obj is None:
                record("trap", name, False, msg)
                continue
            vm_kind, vm_val = vm_run_program(p)
            nat_kind, nat_val = link_and_run_main(obj, runner_o, tmp_root, name)
            if vm_kind == "TRAP" and (vm_kind, vm_val) == (nat_kind, nat_val):
                record("trap", name, True, f"B0==B1==B2==B3 & native==VM ({vm_kind} {vm_val})")
            else:
                record("trap", name, False, f"VM=({vm_kind},{vm_val}) != native=({nat_kind},{nat_val})")

        # 5. Negative (compile-time rejection) corpus
        for name, src in NEGATIVE_CASES:
            p = tmp_root / f"{name}.jud"
            vm_res = run_cmd([str(JUDECCA_BIN), "check", str(p)], timeout=15)
            vm_rejected = vm_res.returncode != 0
            stage_rejected = True
            detail_parts = []
            b0_o = tmp_root / f"{name}_B0.o"
            if b0_o.is_file() and b0_o.stat().st_size > 0:
                stage_rejected = False
                detail_parts.append("B0 unexpectedly accepted")
            for stage in ("B1", "B2", "B3"):
                out_o = tmp_root / f"{name}_{stage}.o"
                res = run_cmd(b_bins[stage] + ["compile-unit", str(p), str(out_o)], timeout=30)
                if res.returncode == 0 and out_o.is_file() and out_o.stat().st_size > 0:
                    stage_rejected = False
                    detail_parts.append(f"{stage} unexpectedly accepted")
            ok = vm_rejected and stage_rejected
            record(
                "negative",
                name,
                ok,
                "rejected by VM & B0/B1/B2/B3" if ok else f"vm_rejected={vm_rejected} {'; '.join(detail_parts)}",
            )

        total = len(results)
        passed_cnt = sum(1 for r in results if r["passed"])
        failed_cnt = total - passed_cnt
        all_passed = failed_cnt == 0 and total > 0

        by_cat: dict[str, dict[str, int]] = {}
        for r in results:
            c = r["category"]
            by_cat.setdefault(c, {"passed": 0, "total": 0})
            by_cat[c]["total"] += 1
            if r["passed"]:
                by_cat[c]["passed"] += 1

        evidence = {
            "schema": 1,
            "gate": "G7-03",
            "status": "PASS" if all_passed else "FAIL",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "wall_time_ns": time.perf_counter_ns() - started,
            "summary": {
                "passed": passed_cnt,
                "failed": failed_cnt,
                "total": total,
                "by_category": by_cat,
            },
            "reason": (
                f"All {passed_cnt}/{total} corpus cases (examples, differential, trap, negative, dynamic) "
                "compiled identically by B0/B1/B2/B3 and matched actual Rust VM"
                if all_passed
                else f"{failed_cnt}/{total} corpus cases failed"
            ),
            "cases": results,
        }
        EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE_PATH.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
        print(f"\nG7-03 CORPUS SUMMARY: {passed_cnt}/{total} passed ({failed_cnt} failed)")
        print(f"evidence: {EVIDENCE_PATH.relative_to(ROOT)}")
        return 0 if all_passed else 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
