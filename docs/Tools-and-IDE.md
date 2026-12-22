# Tools, IDE & Self-Hosting (`v1.5.2`)

## Built-In Native Studio (`judeccaFIR gui`), Wizard & LSP 3.17 (`judeccaFIR lsp`)

`judeccaFIR 1.5.2` embeds a zero-browser Native Desktop Studio (`./judeccaFIR gui`), an interactive TTY wizard (`./judeccaFIR`), a zero-Rust LSP 3.17 server (`./judeccaFIR lsp`), `bindgen`, `firl-keygen`, `firl-trace-watermark` (128-bit Tardos collusion-resistant Z-score attribution), and **Judecca Variant Forge** (`variant-init`, `--variant`, `spawn-variant`, and derivative `migrate`) — plus `v1.5.1`–`v1.5.2` Poly-VM performance & selective shielding flags (`--fir-only`, `--fir-exclude`, `--vm-fast` / `FIR_VM_FAST=1` with `v1.5.2` shielded leaf-helper inlining & call-`#0` sealed key-schedule cache, `--wrap-every-op`) and `v1.5.2` `.jds` surface desugaring (`runtime/fir_surface_desugar.c`) with strict diagnostics (`file:line:col`, `E3001`, `E3002`) — inside a single `libc.so.6`-only binary.

## VS Code Extension (`editors/vscode-judecca/`)

The repository includes a ready-to-use VS Code extension supporting all 5 JUDECCA syntax tiers:
- TextMate syntax highlighting for `.jds`, `.jai`, `.jud`, and `.j9`
- Live diagnostics powered by `./judeccaFIR lsp` and `./judeccaFIR check <file> --json`
- Canonical formatting via `./judeccaFIR fmt <file> --write`
- Commands for transpiling between tiers and inspecting Ghost stealth files

### Structured JSON Diagnostics & Strict Semantic Checks (`v1.5.2`)
```bash
./judeccaFIR check app.jds --json
# {"ok":true,"path":"app.jds","functions":["mix","main"],"digest":"c5f3cb6341fb5abc"}
```
In `v1.5.2`, `check`, `build`, and `run` report:
- **Exact `file:line:col` syntax error locations** (replacing the generic `1:1: surface normalization failed` error).
- **Strict call-site arity checks (`E3001`)**: catches argument count mismatches (e.g., `add(1)` for `fn add(a, b)`) in both `check` and `build`.
- **Strict lexical-scope undefined variable checks (`E3002`)**: catches undefined identifiers (e.g., `nope`) in `check` before C codegen.

## Web Studio (`tools/fir-studio/studio.py`)

A lightweight local web playground for writing code, live-transpiling across all 5 tiers, and running snippets in the browser:

```bash
python3 tools/fir-studio/studio.py
```

## 100% Rust-Free Self-Hosting (`compiler-self/`), `--forge-seed` & Variant Forge (`v1.5.2`)

As of `v1.5.2`, the `main` branch contains **0 Rust files** and the compiler core uses **0 LLVM**. The entire compiler is written in **20 pure `.jud` modules (865 compiled functions)** that rebuild themselves into a byte-identical standalone binary (`libc.so.6` only):

| Forensic Check | Verified Result (`v1.5.2`) |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` only |
| `nm -C` Rust symbols | **0** (`865` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts | **0** |
| Official self-rebuild fixed point (`B1 == B2`) | `sha256(B1) == sha256(B2)` = `7d9c9f601aa740a3cba10706db2c610c33e006ef903ebb6abebc18e406231087` (100% bit-identical public release) |
| Forged / Variant fixed point (`--forge-seed` / `--variant`) | `sha256(B1) == sha256(B2)` for your seed / `.jvar` blueprint (structurally unique private binary) |
| `rustc`/`cargo` trap test (`exit 99`) | **0 invocations** |

### Rebuilding the Compiler, Spawning a Variant & Running the Test Suite (Zero Rust)

```bash
make download-seed   # fetches v1.5.2 judeccaFIR standalone binary
make selfhost        # rebuilds ./judeccaFIR from compiler-self/*.jud (official B1 == B2)
make test            # runs tests/run_tests.sh with 0 calls to rustc/cargo

# Variant Forge: private .jvar blueprint -> Mode A compiler or Mode B derivative language
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang

# v1.5.1–v1.5.2 selective virtualization & VM performance controls (works on stock and Variant compilers)
./my_compiler build app.jds --fir --fir-only check_license,verify_key -o app_selective
./my_compiler build app.jds --fir --fir-exclude render_frame -o app_fast_render
./my_compiler build app.jds --fir --vm-fast -o app_vm_fast   # v1.5.2: includes shielded leaf-helper inlining & call-#0 sealed key-schedule cache
./my_compiler build app.jds --fir --wrap-every-op -o app_wrap_all

# Or lightweight --forge-seed procedural synthesis (do NOT publish ./my_judeccaFIR)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.5.2 (forge=<8-hex>, synth=W4H128, ...)
```

> **Security Note:** Treat `./my_judeccaFIR`, `./my_compiler`, and your Mode B derivative compiler as **private build tools** (never publish them or your `.jvar` blueprint, as they embed your structural constants). See [Judecca Variant Forge](Variant-Forge.md) for Mode A + Mode B private compiler/VM/language spawning (4 VM dispatch topologies `T0`–`T3`, 4..8-step `wrap_chain` with `v1.5.1` boundary-wrapped hot ALU default ON & `--wrap-every-op` opt-in, 3 hash families `H0`–`H2` + 2..8 `mix_chain` rounds, 4 bytecode framings, custom wire/container magics & `0` `Judecca`/`FIR` strings, plus `--vm-fast` & `--fir-only`/`--fir-exclude` with honest speed-vs-security trade-offs) and [Personal Forge (`FIRF1`) & `--forge-seed`](Personal-Forge.md) for `--forge-seed` synthesis and `.j9` compiler domain binding.

> **Bootstrap Provenance:** The original Rust stage-0 compiler, independent semantic oracle (`oracle_run`), and 151 Cargo unit tests are preserved intact on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch.

## License

Judecca FIR is released under the **MIT License** — completely free for personal, open-source, and commercial use.
