# Tools, IDE & Self-Hosting (`v1.4.11`)

## Built-In Native Studio (`judeccaFIR gui`), Wizard & LSP 3.17 (`judeccaFIR lsp`)

`judeccaFIR 1.4.11` embeds a zero-browser Native Desktop Studio (`./judeccaFIR gui`), an interactive TTY wizard (`./judeccaFIR`), a zero-Rust LSP 3.17 server (`./judeccaFIR lsp`), `bindgen`, `firl-keygen`, and `firl-trace-watermark` inside a single `libc.so.6`-only binary.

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

## 100% Rust-Free Self-Hosting (`compiler-self/`)

As of `v1.4.11`, the `main` branch contains **0 Rust files** and the compiler core uses **0 LLVM**. The entire compiler is written in **20 pure `.jud` modules (865 compiled functions)** that rebuild themselves into a byte-identical standalone binary (`libc.so.6` only):

| Forensic Check | Verified Result (`v1.4.11`) |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` only |
| `nm -C` Rust symbols | **0** (`865` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts | **0** |
| Self-rebuild fixed point (`B1 == B2`) | `sha256(B1) == sha256(B2)` (bit-identical) |
| `rustc`/`cargo` trap test (`exit 99`) | **0 invocations** |

### Rebuilding the Compiler & Running the Test Suite (Zero Rust)

```bash
make download-seed   # fetches v1.4.11 judeccaFIR standalone binary
make selfhost        # rebuilds ./judeccaFIR from compiler-self/*.jud
make test            # runs tests/run_tests.sh with 0 calls to rustc/cargo
```

> **Bootstrap Provenance:** The original Rust stage-0 compiler, independent semantic oracle (`oracle_run`), and 151 Cargo unit tests are preserved intact on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch.

## License

Judecca FIR is released under the **MIT License** — completely free for personal, open-source, and commercial use.
