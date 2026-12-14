# Tools, IDE & Self-Hosting (`v1.0.0`)

## VS Code Extension (`editors/vscode-judecca/`)

The repository includes a ready-to-use VS Code extension supporting all 5 JUDECCA syntax tiers:
- TextMate syntax highlighting for `.jds`, `.jai`, `.jud`, and `.j9`
- Live diagnostics powered by `./judecca-selfhost check <file> --json`
- Canonical formatting via `./judecca-selfhost fmt <file> --write`
- Commands for transpiling between tiers and inspecting Ghost stealth files

### Structured JSON Diagnostics
```bash
./judecca-selfhost check app.jds --json
# {"ok":true,"path":"app.jds","functions":["mix","main"],"digest":"c5f3cb6341fb5abc"}
```

## Web Studio (`tools/fir-studio/studio.py`)

A lightweight local web playground for writing code, live-transpiling across all 5 tiers, and running snippets in the browser:

```bash
python3 tools/fir-studio/studio.py
```

## 100% Rust-Free Self-Hosting (`compiler-self/`)

As of `v1.0.0`, the `main` branch contains **0 Rust files**. The entire compiler is written in **16 pure `.jud` modules (825 compiled functions)** that rebuild themselves into a byte-identical standalone binary (`1.9 MB`, `libc.so.6` only):

| Forensic Check | Verified Result (`v1.0.0`) |
|---|---|
| `ldd judecca-selfhost` | `libc.so.6` only |
| `nm -C` Rust symbols | **0** (`825` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts | **0** |
| Self-rebuild fixed point (`a -> b`) | `sha256(a) == sha256(b)` (bit-identical) |
| `rustc`/`cargo` trap test (`exit 99`) | **0 invocations** |

### Rebuilding the Compiler & Running the 8-Test Suite (Zero Rust)

```bash
make download-seed   # fetches v1.0.0 judecca-selfhost (1.9 MB)
make selfhost        # rebuilds ./judecca-selfhost from compiler-self/*.jud
make test            # runs tests/run_tests.sh (all 8 E2E tests in ~12s)
```

> **Bootstrap Provenance:** The original Rust stage-0 compiler, independent semantic oracle (`oracle_run`), and 151 Cargo unit tests are preserved intact on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch.

## License

Judecca FIR is released under the **MIT License** — completely free for personal, open-source, and commercial use.
