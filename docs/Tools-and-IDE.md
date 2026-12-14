# Tools, IDE & Self-Hosting

## VS Code Extension (`editors/vscode-judecca/`)

The repository includes a ready-to-use VS Code extension supporting all 5 JUDECCA syntax tiers:
- TextMate syntax highlighting for `.jds`, `.jai`, `.jud`, and `.j9`
- Live diagnostics powered by `judecca check <file> --json`
- Commands for transpiling between tiers and inspecting Ghost stealth files

### Structured JSON Diagnostics
```bash
judecca check examples/galaga.jds --json
```

## Web Studio (`tools/fir-studio/studio.py`)

A lightweight local web playground for writing code, live-transpiling across all 5 tiers, and running snippets in the browser:

```bash
python3 tools/fir-studio/studio.py
```

## Self-Hosting Compiler (`compiler-self/`)

Judecca FIR includes its own self-hosted compiler written in `.jud` (`compiler-self/*.jud`), capable of compiling 600+ functions to a byte-identical fixed point (`B1 == B2 == B3`).

### Running the Test Suite

```bash
cargo test --lib fir_forge -- --test-threads=2
cargo test --lib fir_stdlib -- --test-threads=2
cargo test --test fir_shield --test fir_stdlib_f64 --test surface_triple -- --test-threads=2
```

## License

Judecca FIR is released under the **MIT License** — completely free for personal, open-source, and commercial use.
