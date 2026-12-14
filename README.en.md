<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/judecca-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/judecca-logo-light.svg" />
    <img alt="Judecca FIR" src="assets/judecca-logo-dark.svg" width="380" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.0.0"><img alt="Release v1.0.0" src="https://img.shields.io/badge/release-v1.0.0-C41A28?style=flat-square" /></a>
  <img alt="Rust 0%" src="https://img.shields.io/badge/rust-0%25-1E2430?style=flat-square" />
  <img alt="Self-Hosted 825 fn" src="https://img.shields.io/badge/self--host-825%20fn-1E2430?style=flat-square" />
  <img alt="Targets ELF64 & PE64" src="https://img.shields.io/badge/targets-ELF64%20%C2%B7%20PE64-1E2430?style=flat-square" />
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-1E2430?style=flat-square" /></a>
</p>

<p align="center"><a href="README.md">日本語</a> · <strong>English</strong> · <a href="README.ko.md">한국어</a></p>

<p align="center">
  <strong>A zero-Rust, self-hosting 5-tier programming language where every build forges a unique compiler — copied source silently runs decoys, and generic unpackers break.</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.0.0">v1.0.0 Standalone Binary</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">FIR2 Shield</a> ·
  <a href="LICENSE">MIT License</a>
</p>


<div align="center">

| **0.67 ms** | **18.2 KB** | **1.9 MB · 0% Rust** | **0 Lines of C · 40 KB** |
| :---: | :---: | :---: | :---: |
| FIR2 Median Runtime (faster than `cc -O2`) | Speck128 + 46-handler VM ELF64 | `libc.so.6`-only Standalone Self-Host | Pure `.jds` 60 FPS Galaga |

</div>

---

<details>
<summary><strong>Table of Contents</strong></summary>

- [What is Judecca FIR?](#what-is-judecca-fir)
- [What does "Judecca" mean? Why `IX` and `.j9`?](#what-does-judecca-mean-why-ix-and-j9)
- [What does "FIR" mean?](#what-does-fir-mean)
- [Why did we build it?](#why-did-we-build-it)
- [Pure JUDECCA GUI Demo (0 Lines of C, ~40 KB)](#pure-judecca-gui-demo-0-lines-of-c-40-kb-binary)
- [One IR, Five Syntax Tiers](#one-ir-five-interchangeable-syntax-tiers)
- [How the Compiler Works (0% Rust Pipeline)](#how-the-compiler-works-0-rust-pipeline)
- [Try It Yourself — Reproducible Proofs](#try-it-yourself--reproducible-proofs-no-rust-required)
- [Measured Benchmarks](#measured-benchmarks-gcd48-18--100-50-run-median)
- [FAQ — The Questions Everyone Asks](#faq--the-questions-everyone-asks)
- [Documentation & License](#documentation)

</details>

---

## What is Judecca FIR?

**Judecca FIR** is a standalone, self-hosting systems programming language (`v1.0.0`, **0% Rust on `main`**, **no LLVM**) built around a simple inversion of how compilers normally work:

> **Effortless and C-fast for the author — silently deceptive to copy-pasters, and structurally hostile to generic reverse-engineering tools.**

Most toolchains force you to pick one side of a painful trade-off:

| Approach | Developer Experience | Runtime Speed | Binary Size | Against Copy-Paste / Generic Unpackers |
|---|---|---|---|---|
| **Ordinary Compiler** (C / Rust / Go) | Great | Fast | Small | Anyone can copy source or disassemble directly |
| **Third-Party Packer / Obfuscator** | Painful | Slow | Bloated | One generic unpacker breaks every user's binary |
| **Judecca FIR (`v1.0.0`)** | **Rust-like `.jds` or AI `.jai`** | **`0.67 ms`** | **`18.2 KB`** | **Per-builder 256-bit Forge ISA + silent decoy `.j9` + Speck128 `FIR2`** |

---

## What does "Judecca" mean? Why `IX` and `.j9`?

In Dante Alighieri's *Inferno*:
- The **8th circle** of Hell is **Malebolge** — the namesake of **Malbolge**, the legendary esoteric language deliberately designed to be nearly impossible to program.
- Directly beneath it lies the **9th and deepest circle of Hell: *Judecca*** — frozen solid in ice, reserved for betrayal.

That is why:
- Our emblem carries the Roman numeral **`IX`** (the 9th circle).
- Our sealed, forge-bound source files use the extension **`.j9`**.
- Unlike Malbolge — which punishes *everyone*, including its own author — **Judecca punishes only unauthorized copying and tampering**, while letting the real author write clean, readable code at full native speed.

---

## What does "FIR" mean?

> [!IMPORTANT]
> Officially: **Forge-Isolated Release**. Unofficially: **F\*ck Illegal Reversers**.

Every word in the official name maps directly to a concrete layer in the compiler:

1. **F — Forge (`FIRF1`, Personal Forge)**
   - Every compiler instance carries a unique **256-bit cryptographic seed**.
   - When you seal source code with `forge-seal`, your real logic is encrypted with **Speck128-CTR + 64-bit MAC** inside invisible Unicode Variation Selectors (`U+FE00..U+FE0F`), while a completely valid, runnable **decoy program** sits in plain sight on the surface.
   - **Your compiler** verifies the MAC and silently executes the real code (`77`). **Anyone else's compiler** fails MAC verification silently — no crash, no warning — and politely executes the decoy (`13`).
2. **I — Isolated (`FIR2` Shield + `FIRL:` Server Lease)**
   - With `--fir`, every function is individually encrypted with **Speck128/128-CTR**, decrypted on demand, and immediately wiped from the stack after return, guarded by a **46-handler stateful MBA VM** and **24 SplitMix64-shuffled stdlib hostcalls** unique to your builder.
   - With `--fir-lease`, execution requires a live 2-of-2 cryptographic lease from `firl-serve`; offline or expired runs fail closed with exit code `5`.
   - Because no two builders share the same opcode/hostcall permutation, a generic unpacker written for one user's binary breaks on everyone else's.
3. **R — Release (MIT Open Source, 0% Rust Self-Hosted)**
   - Fully open source under the **MIT License**. Anyone can inspect every line of the **16 pure `.jud` compiler modules (825 functions)**, run the 8-test verification suite, and rebuild the compiler itself bit-for-bit without `rustc` or `cargo`.

---

## Why did we build it?

Judecca FIR grew out of three stubborn engineering questions:

1. **Can "copied code produces different results for anyone else" actually work in a real language?**
   Fiction and esolang lore often imagine a language where copying someone's code verbatim refuses to reproduce their program. We wanted to make that real — *without* turning programming into torture for the author.
2. **Can a compiler be genuinely self-hosted with 0% dependency on its bootstrap language?**
   We started with a Rust stage-0 seed (`bootstrap-rust`), rewrote the entire compiler — 5-tier frontend, lexer, parser, IR, optimizer, x86-64 codegen, ELF64 emitter, Windows PE32+ `.exe` emitter, Speck128 `FIR2` shield, `FIRF1` Personal Forge, stdlib table builder, and JSON IDE diagnostics — into **16 pure `.jud` modules (825 functions)**, verified byte-identical self-rebuilds (`sha256(a) == sha256(b)`), and graduated `main` to **0 Rust files**.
3. **Can one language serve humans, AI agents, and stealth distribution simultaneously?**
   Humans like clean Rust/C-style syntax (`.jds`). AI agents excel at unambiguous S-expressions (`.jai`). Compilers love compact postfix IR (`.jud`). Sealed distribution wants dual-layer `.j9` and invisible `Ghost`. Instead of fighting over one syntax, JUDECCA gives you **all five over one canonical IR**.

---

## Pure JUDECCA GUI Demo (0 Lines of C, ~40 KB Binary)

`examples/galaga.jds` is a complete 60 FPS Galaga arcade game written **100% in JUDECCA `.jds`** and compiled by `judecca-selfhost` (0% Rust) into a standalone **~40 KB** native ELF64 executable with SplitMix64-shuffled GUI hostcalls:

<p align="center">
  <img src="assets/galaga-demo.gif" alt="Pure JUDECCA Galaga Demo" width="300" />
</p>

```bash
make download-seed   # fetches v1.0.0 judecca-selfhost (1.9 MB, 0% Rust)
make galaga
./galaga
```

---

## One IR, Five Interchangeable Syntax Tiers

Every tier normalizes losslessly to the exact same canonical `.jud` IR, and files written in different tiers can freely import and call each other:

| Tier | Nickname | Best For | Example (`gcd`) |
|---|---|---|---|
| **Tier 1 (`.jds`)** | *Heaven* | Everyday human development | `fn gcd(a: word, b: word) -> word { if b > 0 { return gcd(b, a % b); } else { return a; } }` |
| **Tier 2 (`.jai`)** | *Purgatory* | Deterministic LLM / AI generation | `(judecca-ai 1 (word u8) (fn gcd ((a word) (b word)) word (if (> b 0) (call gcd b (% a b)) a)))` |
| **Tier 3 (`.jud`)** | *Core* | Compiler internals & stack IR | `%u8; :gcd<a:word b:word> -> word { b 0 > ?{ b a b % :gcd }:{ a }; };` |
| **Tier 4 (`.j9`)** | *Inferno* | 2D serpentine runic maze | `./judecca-selfhost transpile gcd.jds j9 gcd.j9` |
| **Tier 5 (`Ghost`)** | *Limbo* | Invisible Unicode steganography | `./judecca-selfhost transpile gcd.jds ghost gcd_ghost.j9` *(or keyed dual-layer via `forge-seal`)* |

---

## How the Compiler Works (0% Rust Pipeline)

```mermaid
flowchart LR
  IN["5-Tier Source<br/>.jds / .jai / .jud / .j9 / Ghost"] --> F["1. Personal Forge<br/>fir_forge_self.jud<br/>Speck128-CTR + MAC64"]
  F -->|"Owner Seed"| S["2. 5-Tier Frontend & IR<br/>fir_surface_5tier.jud<br/>619 Core Functions"]
  F -->|"Other Seed"| D["Silent Decoy Execution<br/>(Zero Errors)"]
  S --> B1["Linux ELF64<br/>object.jud"]
  S --> B2["Windows PE32+ .exe<br/>fir_pe_self.jud"]
  S --> B3["FIR2 Shield + FIRL<br/>fir_shield_self.jud"]
  S --> B4["Stdlib 24 Hostcalls<br/>f64 · FS · TCP · GUI"]
```

---

## Try It Yourself — Reproducible Proofs (No Rust Required)

### 1. Download the `v1.0.0` Standalone Compiler (1.9 MB, `libc.so.6` only)
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
make download-seed
./judecca-selfhost --version   # -> judecca-selfhost 1.0.0
```

### 2. Prove Personal Forge Isolation (Same File, Different Builders)
```bash
printf '%%u8;\n:main<> -> word { 77; };\n' > /tmp/real.jud
printf '%%u8;\n:main<> -> word { 13; };\n' > /tmp/decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

./judecca-selfhost forge-seal   /tmp/real.jud /tmp/decoy.jud "$SEED_A" /tmp/secret.j9
./judecca-selfhost forge-unseal /tmp/secret.j9 "$SEED_A" /tmp/out_a.jud   # -> 77 (authentic owner)
./judecca-selfhost forge-unseal /tmp/secret.j9 "$SEED_B" /tmp/out_b.jud   # -> 13 (silent decoy)
```

### 3. Emit Protected Linux ELF64, Windows PE64 `.exe`, and 2-of-2 `FIRL:` Lease
```bash
# Speck128-protected Linux ELF64 (~15 KB)
./judecca-selfhost build app.jds --fir -o app_fir

# Cross-compile Windows PE32+ (.exe) directly on Linux (~1.5 KB)
./judecca-selfhost build app.jds --fir --target windows-x86_64 -o app.exe

# 2-of-2 Server Lease: runs when server is up, exits with code 5 when offline
./judecca-selfhost firl-serve --bind 127.0.0.1:9443 --key-hex "$SEED_A" &
./judecca-selfhost build app.jds --fir --fir-lease 127.0.0.1:9443 --fir-key-hex "$SEED_A" -o app_leased
```

### 4. Rebuild the Compiler Itself & Run All 8 Zero-Rust Tests
```bash
make selfhost   # rebuilds ./judecca-selfhost from compiler-self/*.jud (sha256(a) == sha256(b))
make test       # runs all 8 end-to-end tests in ~12 seconds with 0 calls to rustc/cargo
```

---

## Measured Benchmarks (`gcd(48, 18) + 100`, 50-run median)

| Target | Binary Size | Median Execution Time | Notes |
|---|---:|---:|---|
| **`Judecca FIR2` (`--fir` + Personal Forge)** | **`18.2 KB`** | **`0.670 ms`** | Speck128 + 46-handler VM + Forge ISA |
| **C (`cc -O2`)** | `15.6 KB` | `0.757 ms` | Unprotected baseline |
| **JUDECCA CLI (`run` + dual `.j9` unseal)** | — | `1.193 ms` | `+0.018 ms` (18 µs) unseal overhead |
| **Python 3** | — | `20.256 ms` | Baseline |

---

## FAQ — The Questions Everyone Asks

### Q. Is `judecca-selfhost` really 0% Rust?
**Yes.** Forensic inspection of the `v1.0.0` `judecca-selfhost` binary (`1.9 MB`):

| Check | Result |
|---|---|
| `ldd judecca-selfhost` | `libc.so.6` only |
| `nm -C` Rust symbols (`std::`, `core::`, `alloc::`, `panicking`) | **0** (`825` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts (`rustc`, `library/std`, `cargo`, `.rs:`) | **0** |
| Self-rebuild fixed point (`a -> b`) | `sha256(a) == sha256(b)` (byte-identical) |
| Trap test (`rustc` & `cargo` replaced with `exit 99` stubs) | **0 invocations — all builds pass** |

The only external host dependency is the system C linker (`cc` + `libc`) for the thin OS-boundary driver (`runtime/*.c`), just like Go/Zig/Rust rely on a system linker for OS bindings. The historical Rust stage-0 seed is archived on [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) for provenance.

### Q. Does it use LLVM?
**No.** `compiler-self/codegen.jud`, `object.jud`, and `fir_pe_self.jud` emit x86-64 machine code, ELF64 relocatable objects, and Windows PE32+ `.exe` containers directly.

### Q. Can I build real programs with it, or is it just a toy?
You already have `f64` math, filesystem I/O, TCP sockets, 60 FPS SDL2/X11 GUI (`examples/galaga.jds`), Linux ELF64 & Windows PE64 `.exe` cross-compilation, IDE JSON diagnostics (`check --json`), and a code formatter (`fmt`) — all inside one 1.9 MB binary.

### Q. Why doesn't GitHub's language bar say "Judecca" yet?
GitHub Linguist only counts extensions registered in its official dictionary (which requires 200+ unique public repositories using `.jud`/`.jds`). Until then, Linguist skips the 1.1 MB of `.jud` compiler code and counts only the thin `runtime/*.c` and shell test files.

---

## Documentation

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — Full multi-page wiki with sidebar navigation
- **[Getting Started](docs/Getting-Started.md)** — Prerequisites, build, 60-second quickstart, CLI reference
- **[Tutorials: Zero to Game](docs/Tutorials-Zero-to-Game.md)** — 4 copy-paste beginner tutorials (calculator -> 25-line 60 FPS GUI app)
- **[JDS Language Reference](docs/JDS-Language-Reference.md)** — Complete `.jds` syntax, types, loops, structs, operators & reserved keywords
- **[Troubleshooting & FAQ](docs/Troubleshooting-and-FAQ.md)** — Instant fixes for common errors (`E1001`, `E2001`, exit `5`)
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost stealth, `word u64;`
- **[Personal Forge (`FIRF1`)](docs/Personal-Forge.md)** — Per-builder 256-bit seed, dual-layer `.j9` sealing, `--forge-state`
- **[FIR2 Shield & Server Lease (`FIRL:`)](docs/FIR2-Shield-and-Server-Lease.md)** — Speck128 VM, Linux/Windows `.exe`, 2-of-2 server leases
- **[Stdlib: `f64`, FS, Sockets & GUI](docs/Stdlib-f64-and-GUI.md)** — Pure `.jds` 60 FPS GUI (`examples/galaga.jds`), `f64` AOT, FS & TCP
- **[Tools, IDE & Self-Hosting](docs/Tools-and-IDE.md)** — VS Code extension, JSON diagnostics, Web Studio, bootstrap

---

## License

Released under the [MIT License](LICENSE).

---

<p align="center">
  <img src="[https://count.getloli.com/@judecca%20FIR?theme=original-new&padding=13&offset=0&align=top&scale=1.5&pixelated=1&darkmode=auto](link;https://count.getloli.com/@judecca%20FIR?theme=original-new&padding=13&offset=0&align=top&scale=1.5&pixelated=1&darkmode=auto) " alt="Visitors" />
</p>

<p align="center">
  <sub>Developed by</sub><br />
  <a href="https://a2side.com">
    <img src="assets/a2side.png" alt="A2SIDE LLC" width="140" />
  </a>
</p>
