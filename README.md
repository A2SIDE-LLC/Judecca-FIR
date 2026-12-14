<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/judecca-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/judecca-logo-light.svg" />
    <img alt="Judecca FIR" src="assets/judecca-logo-dark.svg" width="380" />
  </picture>
</p>

## Documentation

- **[Getting Started](docs/Getting-Started.md)** — Prerequisites, build, 60-second quickstart, CLI reference
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost stealth, `word u64;`
- **[Personal Forge (`FIRF1`)](docs/Personal-Forge.md)** — Per-builder 256-bit seed, dual-layer `.j9` sealing, `--forge-state`
- **[FIR2 Shield & Server Lease (`FIRL:`)](docs/FIR2-Shield-and-Server-Lease.md)** — Speck128 VM, Linux/Windows `.exe`, 2-of-2 server leases
- **[Stdlib: `f64`, FS, Sockets & GUI](docs/Stdlib-f64-and-GUI.md)** — Pure `.jds` 60 FPS GUI (`examples/galaga.jds`), `f64` AOT, FS & TCP
- **[Tools, IDE & Self-Hosting](docs/Tools-and-IDE.md)** — VS Code extension, JSON diagnostics, Web Studio, bootstrap


# Judecca FIR

**Judecca FIR** is an open-source **5-Tier Multi-Syntax Language, Compiler & Obfuscated Binary Builder** — a single deterministic IR and toolchain supporting five distinct surface syntaxes with lossless bi-directional transpilation, cross-syntax module imports, standalone `FIR2` protected executables, and per-builder **Personal Forge (`FIRF1`)** customization.

## 5-Tier Surface Syntaxes

| Tier | Extension | Style | Purpose |
|---|---|---|---|
| **1. Heaven** | `.jds` | Rust-like (`fn`, `let`, `struct`/`impl`, `enum`, `match`, `for`/`while`) | Everyday developer ergonomics |
| **2. AI-Only** | `.jai` | Lisp S-expression (`(fn ...)`, `(let ...)`, `(call ...)`) | Structured AST editing for AI agents |
| **3. Purgatory** | `.jud` | Forth-style postfix stack (`a b +`, `:fn`, `?{}:{}`) | Compact low-level core syntax |
| **4. Inferno** | `.j9` | 2D Boustrophedon Rune Maze (`→◈❖...↓`) | Esoteric 2D visual syntax |
| **5. Ghost** | `.j9` (`j9-stealth`) | Zero-Width Unicode invisible encoding | Invisible executable source |

## Key Features
- **14 Built-in Value Types**: `word`, `bool`, `u16`, `u32`, `u64`, `bytes`, `utf8`, `array`, `array_u16`, `array_u32`, `array_u64`, `result`, `record`, `void`
- **Lossless 5×5 Transpiler**: `judecca transpile <file> --to jds|jai|jud|j9|j9-stealth`
- **Cross-Syntax Module Imports**: `.jds`, `.jai`, `.jud`, `.j9`, and Ghost files can import and call each other seamlessly
- **IDE Diagnostics & Extension**: `judecca check <file> --json` + bundled VS Code extension (`editors/vscode-judecca`)
- **Web Playground**: `tools/fir-studio/studio.py` for live 5-Tier editing, transpiling, and VM execution

## Quick Start

```bash
cargo build --release
./target/release/judecca --version
./target/release/judecca check examples/record.jud --json
./target/release/judecca transpile examples/record.jud --to jds
./target/release/judecca transpile examples/record.jud --to jai
./target/release/judecca transpile examples/record.jud --to j9
```

## FIR Shield v2 (`FIR2`) — Standalone Obfuscated Executables

Build standalone stripped **Linux ELF64** or **Windows PE64 `.exe`** binaries wrapped in **FIR Shield v2 (`FIR2`)**:
- **Speck128/128-CTR** per-function encryption with **Speck128 CBC-MAC64** authentication tags
- **4-share algebraic key reconstruction** (`(S0 + S1) ^ (S2 * odd) ^ S3`)
- **46-handler stateful MBA VM** with 2× homophone opcodes, masked `locals[]`/`stk[]` frames, shuffled function IDs, and argument-dependent decoy functions
- **On-demand per-function decryption & immediate RAM wipe** on call/return
- **`FIRL:` Time-Bound Server Lease Tokens** (`fir-keygen`, `fir-lease`, `--fir-key`) for runtime execution gating

```bash
# Linux ELF64
./target/release/judecca build app.jds --fir --function main --print-result -o app

# Windows PE64 .exe cross-compilation (requires x86_64-w64-mingw32-gcc)
./target/release/judecca build app.jds --fir --windows --function main --print-result -o app.exe

# Optional: FIRL server lease gating
./target/release/judecca fir-keygen -o lease.key
./target/release/judecca build app.jds --fir --fir-key lease.key --function main --print-result -o app_leased
./target/release/judecca fir-lease --fir-key lease.key --ttl 3600
```

## Personal Forge (`FIRF1`) — Per-Builder Compiler Personalization

Every build of Judecca FIR bakes a unique compile-time 256-bit `FIR_FORGE_SEED` into the compiler binary (customizable via `JUDECCA_FIR_FORGE_KEY` or `.fir_forge.key`), personalizing:
- **Keyed Dual-Layer Ghost `.j9` (`forge-seal`)**: conceals real source inside a decoy `.j9` file using Speck128-CTR + Speck128-MAC64 encoded in Unicode Variation Selectors
- **Forge-Keyed State/Epoch Dialect (`--forge-state`)**: personalizes state/epoch encoding for your build
- **Per-Builder `FIR2` ISA & Key Derivation**: derives unique VM ISA tables and key shares per compiler build

```bash
# Inspect your compiler's baked Personal Forge fingerprint
./target/release/judecca forge-info

# Generate a new 256-bit Personal Forge key
./target/release/judecca forge-keygen -o .fir_forge.key

# Seal a source file into a dual-layer Ghost .j9 with a decoy file
./target/release/judecca forge-seal secret.jds --decoy decoy.j9 -o sealed.j9

# Transpile with Forge-Keyed State/Epoch dialect
./target/release/judecca transpile app.jds --to j9 --forge-state
```

## License

Licensed under the [MIT License](LICENSE).

## Pure JUDECCA GUI Example (0 lines of C)

`examples/galaga.jds` is a complete playable 60 FPS Galaga arcade game written 100% in JUDECCA `.jds` (compiled into a ~43 KB Speck128-protected native executable with shuffled GUI hostcalls):

```bash
cargo run --release -- build examples/galaga.jds --fir --with-stdlib --function main -o galaga
./galaga
```

---

<p align="center">
  <img src="assets/a2side.png" alt="A2SIDE LLC" width="140" />
</p>
