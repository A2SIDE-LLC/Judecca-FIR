<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/judecca-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/judecca-logo-light.svg" />
    <img alt="Judecca FIR" src="assets/judecca-logo-dark.svg" width="380" />
  </picture>
</p>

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

---

## Wait — What Is *Judecca FIR*?

**Judecca FIR** is a self-hosting systems programming language (`v1.0.0`, **0% Rust on `main`**) built around one unconventional idea:

> **What if a programming language were effortless for its author, fast as C, and deeply hostile to unauthorized copying and generic reverse engineering?**

In almost every language today, you are forced into a bad trade-off:
- Write clean, readable code -> anyone can copy-paste, clone, or statically inspect it in seconds.
- Wrap your binary in a third-party obfuscator or packer -> bloated output, sluggish runtime, fragile toolchains, and generic unpackers strip it anyway.

**Judecca FIR flips the compiler itself:**
- **For you (the author):** Write clean Rust-like `.jds` (or AI-friendly `.jai`), compile directly to native x86-64 ELF64 or Windows PE32+ `.exe` with **0.67 ms** median runtime (`18.2 KB`), and even build a **40 KB 60 FPS Galaga arcade game with 0 lines of C**.
- **For copy-pasters & casual cloners:** If someone copies your sealed `secret.j9` file and runs it on *their* compiler, **it does not throw an error — it politely runs a completely different decoy program** (`13` instead of `77`).
- **For reverse engineers:** Every compiler build derives its own 256-bit Personal Forge seed (`FIRF1`), shuffling VM handlers, hostcall tables, and Speck128-encrypted function payloads (`FIR2`), with optional 2-of-2 server leases (`FIRL:`).

---

## What Does the Name Mean?

| Word | Origin & Meaning |
|---|---|
| **JUDECCA** (`IX`, `.j9`) | In Dante's *Inferno*, the **8th circle** of Hell is *Malebolge* — the namesake of *Malbolge*, the infamous esoteric language engineered to be nearly impossible to write. Directly beneath it lies the **9th and deepest circle: *Judecca*** — frozen solid, reserved for betrayal. That is why our emblem carries **`IX`** and our sealed source files end in **`.j9`**. |
| **FIR** (*Forge-Isolated Release*) | The open-source MIT edition of JUDECCA. **Forge-Isolated** means every builder instance is cryptographically isolated by its own 256-bit seed (`FIRF1`) and Speck128 runtime shield (`FIR2`), rather than sharing one universal binary format that a single generic unpacker can crack. |

---

## Why Did We Build It?

It started with a simple question inspired by stories of "impossible" languages whose copied code produces different results for anyone other than the original author:

1. **Could that actually work in a real, practical language?** — Not as a joke esolang that takes two years to print `"Hello"`, but as a genuinely fast, pleasant language you can write real apps and games in.
2. **Can a compiler truly graduate to 100% self-hosting?** — Judecca FIR `v1.0.0` is **16 pure `.jud` modules (825 compiled functions)** that compile themselves bit-for-bit (`sha256(a) == sha256(b)`) into a **1.9 MB `libc.so.6`-only binary** with **0 Rust symbols, 0 Rust strings, and 0 calls to `rustc`/`cargo`**.
3. **Can one IR speak 5 completely different syntaxes?** — Human-friendly `.jds`, AI-unambiguous `.jai`, canonical stack `.jud`, 2D runic maze `.j9`, and invisible Unicode `Ghost` — all losslessly convertible and mutually importable.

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

Write in whichever tier fits the job — human engineering, LLM code generation, low-level compiler work, or sealed distribution. All 5 tiers normalize losslessly to the same canonical `.jud` IR:

| Tier | Nickname | Syntax Style | Example (`gcd`) |
|---|---|---|---|
| **Tier 1 (`.jds`)** | *Heaven* | Rust-like human syntax | `fn gcd(a: word, b: word) -> word { if b > 0 { return gcd(b, a % b); } else { return a; } }` |
| **Tier 2 (`.jai`)** | *Purgatory* | Unambiguous AI S-expr | `(judecca-ai 1 (word u8) (fn gcd ((a word) (b word)) word (if (> b 0) (call gcd b (% a b)) a)))` |
| **Tier 3 (`.jud`)** | *Core* | Postfix stack IR | `%u8; :gcd<a:word b:word> -> word { b 0 > ?{ b a b % :gcd }:{ a }; };` |
| **Tier 4 (`.j9`)** | *Inferno* | 2D serpentine runic maze | `./judecca-selfhost transpile gcd.jds j9 gcd.j9` |
| **Tier 5 (`Ghost`)** | *Limbo* | Invisible Unicode stego | `./judecca-selfhost transpile gcd.jds ghost gcd_ghost.j9` *(or keyed dual-layer via `forge-seal`)* |

---

## How the Compiler Works (0% Rust Pipeline)

```text
[5-Tier Input]   .jds / .jai / .jud / .j9 / Ghost
       │
       ▼  1. Personal Forge (fir_forge_self.jud)
          Verifies hidden Variation Selector layer (Speck128-CTR + MAC64).
          Owner seed -> unseals real code | Wrong seed -> silently runs visible decoy.
       │
       ▼  2. 5-Tier Frontend & Core IR (fir_surface_5tier.jud -> lexer -> parser -> ir -> optimizer)
          Normalizes all 5 syntaxes into canonical .jud IR and optimizes (619 core functions).
       │
       ▼  3. Direct x86-64 Codegen & Protection (codegen.jud, object.jud, fir_pe_self.jud, fir_shield_self.jud)
          ├─ Native Linux ELF64 (.o / executable) — no LLVM
          ├─ Cross-compiled Windows PE32+ (.exe) directly from Linux
          ├─ FIR2 Shield (--fir): Speck128 per-function encryption + 46-handler VM + 2-of-2 FIRL: lease
          └─ Stdlib (--with-stdlib): 24 SplitMix64-shuffled hostcalls (f64, FS, TCP, 60 FPS SDL2/X11 GUI)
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

## Zero-Rust Self-Hosting & Bootstrap Provenance

- **`main` branch (0% Rust):** Contains 16 pure `.jud` compiler modules (825 compiled functions) plus a thin C OS-boundary runtime (`runtime/*.c`). Verified with `ldd` (`libc.so.6` only), `nm` (`0` Rust symbols), `strings` (`0` Rust strings), and fixed-point self-rebuild (`sha256(a) == sha256(b)`).
- **`bootstrap-rust` branch:** Preserves the original Rust stage-0 bootstrap seed, independent semantic oracle (`oracle_run`), and 151 Cargo unit tests intact for full reproducibility and provenance.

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
  <sub>Developed by</sub><br />
  <a href="https://a2side.com">
    <img src="assets/a2side.png" alt="A2SIDE LLC" width="140" />
  </a>
</p>
