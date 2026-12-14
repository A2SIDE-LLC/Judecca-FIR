# G7 Self-Hosting and Bootstrap Acceptance Criteria (Plan Rev. 2.0)

This document specifies the **G7-01 through G7-05** acceptance criteria, measurement procedures, evidence files, and remaining Rust/C inventory for JUDECCA Plan Rev. 2.0.
Criteria are never relaxed arbitrarily; only items whose measured evidence satisfies the criteria are marked `PASS`, while all others record `NOT_RUN` or `FAIL` with the exact reason.

> Source requirements:
> - "G7-01–G7-05 remain NOT_RUN until the full JUDECCA lexer/parser, typed IR/effects, optimizer, code generator, object writer, and B0–B3 fixed-point bootstrap are implemented."
> - "Do not estimate or fabricate external projects, self-hosting results, or RC soak outcomes that are not present in the repository."

---

## 1. G7 Item Criteria and Measurement Methods

| Item | Requirement | Acceptance Criteria | Measurement Method and Evidence Files |
|---|---|---|---|
| **G7-01 Scope** | Implement the Chapter 2 compiler core in JUDECCA | Full core implementation and public disclosure of remaining Rust/C inventory; wrapper-only self-hosting is prohibited | Full language grammar coverage in `compiler-self/*.jud` (lexer/parser/ir/optimizer/dynamic/codegen/object/bytecode/compiler) + remaining Rust/C inventory in Section 2 + `ci/evidence/g7.json` |
| **G7-02 Fixed Point** | Generate B0–B3 with fixed inputs, toolchain, and seed | Designated B2/B3 compiler artifacts byte-identical with 0 mismatch causes | Run `judecca selfc bootstrap` (and `tests/self_host_bootstrap_g7.rs`) with `JUDECCA_LAYOUT_SEED=0`, fixed `compiler-self/*.jud`, `cc -Wl,--build-id=none`, and `ld -r` -> verify `B1.o == B2.o == B3.o` and `B1 == B2 == B3` byte identity, 0 mismatches, 0 `readelf -h -S -s -r` warnings, 0 `UND judecca_fn_*` symbols -> `ci/evidence/g7_fixed_point.json` + `ci/evidence/g7.json` |
| **G7-03 Semantic Regression** | Compile conformance/native corpus with B0/B1/B2/B3 | Differential, negative, error, and dynamic tests all pass | Compile and run `examples/*.jud` and the G1–G6 conformance/native corpus (differential, negative, error, dynamic) with each of B0/B1/B2/B3 and compare exhaustively against VM (`run_function`/`run_function_with_memory`) results -> `ci/evidence/g7_corpus.json` + `ci/evidence/g7.json` |
| **G7-04 Performance Regression** | Re-run P01–P16 and B17 with the self-hosted compiler | Maintain existing required thresholds; no bootstrap-only special optimizations | Re-run P01–P16 and B17 from `benchmarks/performance_gate_manifest.json` through the self-hosted compiler (B3) path and verify all existing thresholds hold -> `ci/evidence/g7_perf.json` + `ci/evidence/g7.json` |
| **G7-05 Independence** | Preserve B0, independent oracle, and provenance manifest | 0 misrepresentations of hash identity as proof of total correctness or absence of malware | Verify preservation of B0 reference compiler (`src/`), independent oracle (`src/lib.rs::oracle_run`), and provenance manifest (SHA-256 of inputs, toolchain, B0–B3) + verify 0 hash-identity misrepresentations in docs/evidence -> `ci/evidence/g7.json` |

---

## 2. G7-01 Remaining Rust/C Inventory (Full Disclosure)

Below is the complete list of Rust and C code remaining outside the self-hosted compiler (`compiler-self/*.jud`, 9 modules, 601+ functions), along with its role and retention rationale.

### 2.1 `runtime/selfhost_driver.c` (Standalone C Host Driver and Native Runtime)

| Location (Functions) | Responsibility | Retention Rationale / Migration Plan |
|---|---|---|
| `ctx_init` / `ctx_destroy` / `ctx_reset` / `ctx_resolve` / `ctx_alloc_bytes` | Manage logical memory heap (64 MiB cap, generation+index handle validation) | Required as host runtime because JUDECCA 0.3-dev has no OS memory allocation (`malloc`/`free`) primitives |
| `judecca_native_*` (40 C-ABI symbols: `last_error`, `output`, `bytes_*`, `array_*`, `array_u16/u32/u64_*`, `u16/u32/u64_to/from_bytes`, `utf8_*`) | Native runtime ABI matching `src/native_runtime.rs` semantics | Runtime symbols called by self-hosted codegen; required minimal runtime layer abstracting OS heap, output, and UTF-8 |
| `call_judecca_1`, `call_selfc_word`, `call_selfc_bytes`, `compile_source_bytes` | Call `judecca_fn_*` via System V AMD64 ABI (`r12=ctx`, `rdi=arg0`, returning `rax/rdx`) and check traps | Required minimal bridge for invoking self-hosted compiler and splitter entry points from C `main` |
| `read_entire_file`, `write_entire_file`, `ensure_dir` | Read `.jud` sources, write `.o` bytes, create output directories | Required because JUDECCA 0.3-dev has no filesystem I/O API |
| `run_process` | Invoke external linker `ld -r` and `cc -Wl,--build-id=none` via `fork`/`execvp` | Required because JUDECCA 0.3-dev has no process spawning API |
| `load_module_units`, `assemble_unit_source` | Delegate line buffers to `judecca_fn_classify_module_line`, `judecca_fn_extract_fn_proto`, and `judecca_fn_extract_fn_callees` in `compiler-self/compiler.jud` to assemble compilation units | **Migration complete (BRCG6 Stage 4)**: C-side JUDECCA syntax parsing (`split_module_source`/`build_unit_source`) removed; only file line buffering and string concatenation remain |
| `cmd_compile_single`, `cmd_compile_self`, `main` | Parse `argv` and dispatch `compile-unit`/`compile-program`/`compile-self` CLI subcommands | Required minimal CLI entry point because JUDECCA 0.3-dev has no `argv` or string literals |

### 2.2 `src/selfc.rs` (Rust `judecca selfc` Bootstrap Orchestrator)

| Location (Functions) | Responsibility | Retention Rationale / Migration Plan |
|---|---|---|
| `MODULES`, `vm_compile_entry`, `vm_compile_unit`, `vm_call_word_1`, `vm_call_bytes_1` | Invoke `compiler-self/compiler.jud` functions on B0 (Rust reference VM) | Required for initial B0 seed bootstrap (Rust VM -> B1 generation) |
| `load_module_units`, `assemble_unit_source` | Delegate module source lines to `classify_module_line`, `extract_fn_proto`, and `extract_fn_callees` in `compiler.jud` | **Migration complete (BRCG6 Stage 4)**: duplicate Rust-side parsing (`split_module_source`/`build_unit_source`) removed |
| `run_cmd`, `sha256_hex` | Execute external `cc`/`ld`/`B1`/`B2` processes and verify SHA-256 digests | Retained as host bootstrap driver orchestration |
| `command_bootstrap`, `command_compile_single`, `command_compile_batch`, `command_selfc` | CLI entry points for `judecca selfc bootstrap` / `compile-unit` / `compile-program` / `compile-unit-batch` and B1/B2/B3 byte-identity verification | Retained as automated B0->B1->B2->B3 verification harness |

### 2.3 `src/lib.rs` (B0 Reference Implementation and Independent Oracle)

| Component | Responsibility | Retention Rationale |
|---|---|---|
| Rust reference compiler and VM (`compile_source`, `run_function`, `run_function_with_memory`) | B0 reference compiler and VM comparison baseline | **G7-05 independence requirement**: B0 reference implementation must be preserved |
| Independent oracle (`oracle_run`) | Reference semantic evaluator independent of the VM | **G7-05 independence requirement**: independent oracle must be preserved |

---

## 3. G7-05 Independence and Provenance Notice

- **B0 preservation**: The Rust reference compiler and VM (`src/`) are permanently preserved in the repository and are not deleted or replaced.
- **Independent oracle preservation**: `src/lib.rs::oracle_run` is preserved as a semantic baseline independent of the VM and self-hosted code generator.
- **Provenance manifest**: `ci/evidence/g7.json` records SHA-256 hashes of all input sources (`compiler-self/*.jud`, `runtime/selfhost_driver.c`, `src/selfc.rs`, `src/lib.rs`), toolchain versions (`rustc`, `cargo`, `cc`, `ld`, `readelf`), the fixed seed (`JUDECCA_LAYOUT_SEED=0`), and the B1/B2/B3 build artifacts.
- **Limits of hash identity (Trusting Trust notice)**: SHA-256 byte identity across B1/B2/B3 artifacts demonstrates **deterministic self-reproducibility (fixed point)** only; it is **not a proof of total correctness or absence of backdoors/malware.** Neither this document nor any evidence file represents hash identity as proof of total correctness or absence of backdoors/malware.
