# G7 Self-Hosting and Bootstrap Acceptance Criteria (Plan Rev. 2.0)

This document formalizes the **G7-01 through G7-05** acceptance criteria, measurement procedures, evidence artifacts, and the complete Remaining Rust/C Inventory.
Criteria are never relaxed: only items whose measured evidence satisfies every requirement are marked `PASS`; all others record `NOT_RUN` or `FAIL` with the exact reason.

> Source requirements:
> - "G7-01–G7-05 remain NOT_RUN until the full JUDECCA lexer/parser, typed IR/effects, optimizer, code generator, object writer, and B0–B3 fixed-point bootstrap are implemented."
> - "Do not estimate or fabricate external projects, self-hosting outputs, or RC soak results not present in the repository."

---

## 1. G7 Gate Criteria & Verification Methods

| Gate | Scope | Acceptance Criteria | Measurement & Evidence |
|---|---|---|---|
| **G7-01 Scope** | Implement the core compiler in JUDECCA | Full core implementation and public Remaining Rust/C Inventory; wrapper-only self-hosting forbidden | Full syntax coverage in `compiler-self/*.jud` (`lexer`/`parser`/`ir`/`optimizer`/`dynamic`/`codegen`/`object`/`bytecode`/`compiler`) + Section 2 inventory + `ci/evidence/g7.json` |
| **G7-02 Fixed Point** | Generate B0-B3 with fixed inputs, toolchain, and seed | Byte-identical B2/B3 compiler artifacts with 0 mismatches | Fixed `JUDECCA_LAYOUT_SEED=0`, fixed `compiler-self/*.jud`, `cc -Wl,--build-id=none`, `ld -r` -> `B1.o == B2.o == B3.o` and `B1 == B2 == B3`, 0 mismatches, clean `readelf -h -S -s -r`, 0 `UND judecca_fn_*` -> `ci/evidence/g7_fixed_point.json` + `ci/evidence/g7.json` |
| **G7-03 Semantic Regression** | Compile conformance & native corpus with B0/B1/B2/B3 | All differential, negative, error, and dynamic tests pass | Compile and execute `examples/*.jud` and G1-G6 corpus across B0/B1/B2/B3 and compare against VM reference -> `ci/evidence/g7_corpus.json` + `ci/evidence/g7.json` |
| **G7-04 Performance Regression** | Re-run P01-P16 and B17 with the self-hosted compiler | Maintain all required thresholds; no bootstrap-only special-case optimizations | Re-run `benchmarks/performance_gate_manifest.json` P01-P16 & B17 through B3 -> `ci/evidence/g7_perf.json` + `ci/evidence/g7.json` |
| **G7-05 Independence** | Preserve B0, independent oracle, and provenance manifest | Zero misrepresentation of hash equality as proof of total correctness or absence of backdoors/malware | Verify preserved B0 reference (`bootstrap-rust` branch), independent oracle, provenance manifest (inputs/toolchain/B0-B3 SHA-256), and 0 false claims -> `ci/evidence/g7.json` |

---

## 2. G7-01 Remaining Rust/C Inventory (Full Disclosure)

Below is the complete list of host/runtime code outside `compiler-self/*.jud` and the reason each component exists.

### 2.1 `runtime/selfhost_driver.c` (Standalone C Host Driver & Native Runtime)

| Location | Role | Rationale |
|---|---|---|
| `ctx_init` / `ctx_destroy` / `ctx_reset` / `ctx_resolve` / `ctx_alloc_bytes` | Logical memory heap (64 MiB cap, generation+index handle checks) | Thin OS heap boundary (`malloc`/`free`) for generated native code |
| `judecca_native_*` (C-ABI runtime symbols) | Native runtime ABI (`last_error`, `output`, `bytes_*`, `array_*`, `utf8_*`) | Minimal host runtime abstraction called by self-hosted x86-64 codegen |
| `call_judecca_1`, `call_selfc_word`, `call_selfc_bytes`, `compile_source_bytes` | System V AMD64 ABI (`r12=ctx`, `rdi=arg0`) entry bridge and trap checks | Minimal C-to-JUDECCA invocation bridge |
| `read_entire_file`, `write_entire_file`, `ensure_dir` | File I/O for `.jud`/`.jds` inputs and `.o` outputs | OS filesystem syscall boundary |
| `run_process` | `fork`/`execvp` wrapper for `ld -r` and `cc -Wl,--build-id=none` | OS process execution boundary |
| `load_module_units`, `assemble_unit_source` | Delegates line classification and prototype/callee extraction to `compiler-self/compiler.jud` | Parsing migrated to pure `.jud`; only line buffering remains in C |
| `cmd_*`, `main` | CLI argument dispatch (`build`, `run`, `check`, `fmt`, `init`, `forge-*`, `firl-serve`, `selfc`) | Thin CLI entrypoint |

### 2.2 Historical Rust Stage-0 Bootstrap Seed (`bootstrap-rust` branch)

The original Rust stage-0 compiler, VM reference, and independent oracle (`oracle_run`) are archived intact on the `bootstrap-rust` branch for G7-05 provenance and reproducibility. The `main` branch contains **0 Rust files** and rebuilds itself exclusively via `judecca-selfhost`.

---

## 3. G7-05 Independence & Provenance Notice

- **B0 Preservation**: The Rust stage-0 reference compiler and VM are permanently preserved on the `bootstrap-rust` branch.
- **Independent Oracle**: `oracle_run` is preserved on `bootstrap-rust` as a semantic baseline independent from VM and self-hosted codegen.
- **Provenance Manifest**: `ci/evidence/g7.json` records all input sources, toolchain versions, fixed seed (`JUDECCA_LAYOUT_SEED=0`), and SHA-256 hashes of B1/B2/B3 outputs.
- **Limits of Hash Equality (Trusting Trust Notice)**: Byte-for-byte SHA-256 equality across B1/B2/B3 proves **deterministic self-reproducibility (fixed point)** only. It is **not a proof of total correctness or absence of backdoors/malware**. No document or evidence artifact in this repository claims otherwise.
