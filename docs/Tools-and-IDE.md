# Tools, IDE & Self-Hosting (`v1.4.16`)

## Built-In Native Studio (`judeccaFIR gui`), Wizard & LSP 3.17 (`judeccaFIR lsp`)

`judeccaFIR 1.4.16` embeds a zero-browser Native Desktop Studio (`./judeccaFIR gui`), an interactive TTY wizard (`./judeccaFIR`), a zero-Rust LSP 3.17 server (`./judeccaFIR lsp`), `bindgen`, `firl-keygen`, and `firl-trace-watermark` (with `v1.4.16` 128-bit Tardos collusion-resistant Z-score attribution) inside a single `libc.so.6`-only binary.

## VS Code Extension (`editors/vscode-judecca/`)

The repository includes a ready-to-use VS Code extension supporting all 5 JUDECCA syntax tiers:
- TextMate syntax highlighting for `.jds`, `.jai`, `.jud`, and `.j9`
- Live diagnostics powered by `./judeccaFIR lsp` and `./judeccaFIR check <file> --json`
- Canonical formatting via `./judeccaFIR fmt <file> --write`
- Commands for transpiling between tiers and inspecting Ghost stealth files

### Structured JSON Diagnostics
```bash
./judeccaFIR check app.jds --json
# {"ok":true,"path":"app.jds","functions":["mix","main"],"digest":"c5f3cb6341fb5abc"}
```

## Web Studio (`tools/fir-studio/studio.py`)

A lightweight local web playground for writing code, live-transpiling across all 5 tiers, and running snippets in the browser:

```bash
python3 tools/fir-studio/studio.py
```

## 100% Rust-Free Self-Hosting (`compiler-self/`) & Private Compiler Forging (`--forge-seed`)

As of `v1.4.16`, the `main` branch contains **0 Rust files** and the compiler core uses **0 LLVM**. The entire compiler is written in **20 pure `.jud` modules (865 compiled functions)** that rebuild themselves into a byte-identical standalone binary (`libc.so.6` only):

| Forensic Check | Verified Result (`v1.4.16`) |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` only |
| `nm -C` Rust symbols | **0** (`865` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts | **0** |
| Official self-rebuild fixed point (`B1 == B2`) | `sha256(B1) == sha256(B2)` (100% bit-identical public release) |
| Forged compiler fixed point (`--forge-seed`) | `sha256(B1) == sha256(B2)` for your seed (structurally unique private binary) |
| `rustc`/`cargo` trap test (`exit 99`) | **0 invocations** |

### Rebuilding the Compiler, Forging a Private Compiler & Running the Test Suite (Zero Rust)

```bash
make download-seed   # fetches v1.4.16 judeccaFIR standalone binary
make selfhost        # rebuilds ./judeccaFIR from compiler-self/*.jud (official B1 == B2)
make test            # runs tests/run_tests.sh with 0 calls to rustc/cargo

# Forge your own structurally unique private compiler (do NOT publish ./my_judeccaFIR)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.4.16 (forge=<8-hex>, synth=W4H128, ...)
```

> **Security Note:** Treat `./my_judeccaFIR` as a **private build tool** (never publish it, as it embeds your structural forge constants). See [Personal Forge (`FIRF1`) & `--forge-seed`](Personal-Forge.md) for `v1.4.15`–`v1.4.16` procedural pipeline synthesis (4-stage invertible `WRAP`/`UNWRAP` stack wrappers, `_fv_owh128` 128-bit Custom-IV SHA-256 custom IVs & masked round constants, seed-varied super-opcode masks & operand layouts), stream/MBA/seal/anti-debug/WASM variations, and `.j9` compiler domain binding.

> **Bootstrap Provenance:** The original Rust stage-0 compiler, independent semantic oracle (`oracle_run`), and 151 Cargo unit tests are preserved intact on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch.

## License

Judecca FIR is released under the **MIT License** — completely free for personal, open-source, and commercial use.
