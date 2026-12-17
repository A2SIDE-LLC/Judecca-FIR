<p align="center">
  <img src="https://count.getloli.com/@judecca%20FIR?theme=original-new&padding=13&offset=0&align=top&scale=1.5&pixelated=1&darkmode=auto" alt="Visitors" />
</p>

<br />

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/judecca-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/judecca-logo-light.svg" />
    <img alt="Judecca FIR" src="assets/judecca-logo-dark.svg" width="380" />
  </picture>
</p>

<br />

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.4.2"><img alt="Release v1.4.2" src="https://img.shields.io/badge/release-v1.4.2-C41A28?style=flat-square" /></a>
  <img alt="Rust 0%" src="https://img.shields.io/badge/rust-0%25-1E2430?style=flat-square" />
  <img alt="Self-Hosted 865 fn" src="https://img.shields.io/badge/self--host-865%20fn-1E2430?style=flat-square" />
  <img alt="Targets ELF64 & PE64" src="https://img.shields.io/badge/targets-ELF64%20%C2%B7%20PE64%20%C2%B7%20ARM64%20%C2%B7%20Mach--O%20%C2%B7%20WASM-1E2430?style=flat-square" />
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-1E2430?style=flat-square" /></a>
</p>

<br />

<p align="center"><a href="README.md">日本語</a> · <strong>English</strong> · <a href="README.ko.md">한국어</a></p>

<p align="center">
  <strong>A zero-Rust, self-hosting 5-tier programming language where every build forges a unique compiler — copied source silently runs decoys, and generic unpackers break.</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.4.2">v1.4.2 Standalone Binary</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-en">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">FIR2 Shield</a> ·
  <a href="LICENSE">MIT License</a>
</p>


<div align="center">

| **0.67 ms** | **18.2 KB** | **865 fn · 0% Rust** | **0 Lines of C · 40 KB** |
| :---: | :---: | :---: | :---: |
| FIR2 Median Runtime (faster than `cc -O2`) | Speck128 + 46-handler VM ELF64 | `libc.so.6`-only Standalone Self-Host | Pure `.jds` 60 FPS Galaga |

</div>

<br />

---

<details>
<summary><strong>Table of Contents</strong></summary>

- [What is Judecca FIR?](#what-is-judecca-fir)
- [What does "Judecca" mean? Why `IX` and `.j9`?](#what-does-judecca-mean-why-ix-and-j9)
- [What does "FIR" mean?](#what-does-fir-mean)
- [Why did we build it?](#why-did-we-build-it)
- [Pure JUDECCA GUI Demo (0 Lines of C, ~40 KB)](#pure-judecca-gui-demo-0-lines-of-c-40-kb-binary)
- [Built-In Native Compiler Studio (`judeccaFIR gui`)](#built-in-native-compiler-studio-judeccafir-gui)
- [Interactive Beginner TUI Wizard (`judeccaFIR` / `judeccaFIR wizard`)](#interactive-beginner-tui-wizard-judeccafir--judeccafir-wizard)
- [Production Graphics Stack (Vulkan 3D / OpenGL 3D Parity / WASM 2D)](#production-graphics-stack-vulkan-3d--opengl-3d-parity--wasm-2d)
- [Security Hardening (`v1.4.0`–`v1.4.2`)](#security-hardening-v140v141)
- [One IR, Five Syntax Tiers](#one-ir-five-interchangeable-syntax-tiers)
- [How the Compiler Works (0% Rust Pipeline)](#how-the-compiler-works-0-rust-pipeline)
- [Try It Yourself — Reproducible Proofs](#try-it-yourself--reproducible-proofs-no-rust-required)
- [Measured Benchmarks](#measured-benchmarks-gcd48-18--100-50-run-median)
- [FAQ — The Questions Everyone Asks](#faq--the-questions-everyone-asks)
- [Documentation & License](#documentation)

</details>

---

## What is Judecca FIR?

**Judecca FIR** is a standalone, self-hosting systems programming language (`v1.4.2`, **0% Rust on `main`**, **no LLVM**) built around a simple inversion of how compilers normally work:

> **Effortless and C-fast for the author — silently deceptive to copy-pasters, and structurally hostile to generic reverse-engineering tools.**

Most toolchains force you to pick one side of a painful trade-off:

| Approach | Developer Experience | Runtime Speed | Binary Size | Against Copy-Paste / Generic Unpackers |
|---|---|---|---|---|
| **Ordinary Compiler** (C / Rust / Go) | Great | Fast | Small | Anyone can copy source or disassemble directly |
| **Third-Party Packer / Obfuscator** | Painful | Slow | Bloated | One generic unpacker breaks every user's binary |
| **Judecca FIR (`v1.4.2`)** | **Rust-like `.jds` or AI `.jai`** | **`0.67 ms`** | **`18.2 KB`** | **Per-builder 256-bit Forge ISA + silent decoy `.j9` + Speck128 `FIR2`** |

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
   - Fully open source under the **MIT License**. Anyone can inspect every line of the **20 pure `.jud` compiler modules (865 functions)**, run the verification test suite, and rebuild the compiler itself bit-for-bit without `rustc` or `cargo`.

---

## Why did we build it?

Judecca FIR grew out of three stubborn engineering questions:

1. **Can "copied code produces different results for anyone else" actually work in a real language?**
   Fiction and esolang lore often imagine a language where copying someone's code verbatim refuses to reproduce their program. We wanted to make that real — *without* turning programming into torture for the author.
2. **Can a compiler be genuinely self-hosted with 0% dependency on its bootstrap language?**
   We started with a Rust stage-0 seed (`bootstrap-rust`), rewrote the entire compiler — 5-tier frontend, lexer, parser, IR, optimizer, x86-64 codegen, ELF64 emitter, Windows PE32+ `.exe` emitter, Speck128 `FIR2` shield, `FIRF1` Personal Forge, stdlib table builder, and JSON IDE diagnostics — into **20 pure `.jud` modules (865 functions)**, verified byte-identical self-rebuilds (`sha256(B1) == sha256(B2)`), and graduated `main` to **0 Rust files**.
3. **Can one language serve humans, AI agents, and stealth distribution simultaneously?**
   Humans like clean Rust/C-style syntax (`.jds`). AI agents excel at unambiguous S-expressions (`.jai`). Compilers love compact postfix IR (`.jud`). Sealed distribution wants dual-layer `.j9` and invisible `Ghost`. Instead of fighting over one syntax, JUDECCA gives you **all five over one canonical IR**.

---

## Pure JUDECCA GUI Demo (0 Lines of C, ~40 KB Binary)

`examples/galaga.jds` is a complete 60 FPS Galaga arcade game written **100% in JUDECCA `.jds`** and compiled by `judeccaFIR` (0% Rust) into a standalone **~40 KB** native ELF64 executable with SplitMix64-shuffled GUI hostcalls:

<p align="center">
  <img src="assets/galaga-demo.gif" alt="Pure JUDECCA Galaga Demo" width="300" />
</p>

```bash
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.2/judeccaFIR-v1.4.2-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.4.2-linux-x86_64.tar.gz
make galaga
./galaga
```

---

## Built-In Native Compiler Studio (`judeccaFIR gui`)

Launch a full desktop IDE directly from the standalone `judeccaFIR` binary — **zero browser** and **zero static GUI linkage** (`ldd judeccaFIR` remains `libc.so.6` only; X11 and Cairo/PangoCairo load at runtime via `dlopen` with an automatic bitmap fallback).

| Tab | Capabilities |
|---|---|
| **Workspace** | Editable code editor (`Ctrl+S` save, `Ctrl+B` build, `Ctrl+R` run), 5-target cross-compile (`linux-x86_64`, `windows-x86_64`, `aarch64-linux`, `aarch64-macos`, `wasm32`), and granular security toggles |
| **Templates** | Starter projects for `.jds`, `.jjs`, and protected builds |
| **Live 2FA Approvals** | Local GUI-only approval/denial queue for protected executions |
| **OTP Auth & QR** | Offline TOTP provisioning QR code and live 6-digit verifier |

- **Responsive tiling WM layout**: works cleanly under Hyprland, Sway, and i3, and accepts `--size WxH`.
- **Headless fallback**: run `./judeccaFIR gui --web` when no local X11/XWayland display is available.

See the [Native Studio & Interactive Wizard Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard) for full details.

---

## Interactive Beginner TUI Wizard (`judeccaFIR` / `judeccaFIR wizard`)

Running `./judeccaFIR` with no arguments on an interactive TTY opens a guided terminal wizard (also accessible via `./judeccaFIR wizard`):

- **Instant language switch**: press `L` to toggle between **KO / EN / JA**.
- **Script-safe non-TTY behavior**: when stdout/stdin is piped or redirected, `./judeccaFIR` prints standard `Usage:` text instead of launching the TUI.
- **Standard CLI help**: `--help`, `-h`, and `help` print full command and flag usage cleanly.

---

## Production Graphics Stack (Vulkan 3D / OpenGL 3D Parity / WASM 2D)

Pure `.jds` programs drive **Vulkan 3D (`vk3d_*`)** and **OpenGL 3D (`gl3d_*`)** with full feature parity and **zero static graphics linkage** (`dlopen` at runtime), plus expanded **WASM Canvas 2D** primitives:

- **3D Engine Parity (`vk3d_*` & `gl3d_*`)**: dynamic swapchain resize, PNG/JPEG (`dlopen`) + built-in PPM/BMP/TGA textures, Wavefront `.obj` meshes, 4 lights, fog, Blinn-Phong specular & alpha blending, `look_at` / `fov` / `sky` / `grid` / `wireframe` / `cull`, `sphere` / `plane` / `cylinder` / `line` primitives, and 2D HUD text & sprites.
- **WASM 2D (`--target wasm32`)**: `web_circle`, `web_line`, `web_tri`, and `web_alpha` alongside existing Canvas 2D hostcalls.

<details>
<summary><strong>Quick run: <code>examples/vk3d_showcase.jds</code> &amp; <code>examples/gl3d_showcase.jds</code> (bash &amp; fish)</strong></summary>

```bash
# bash — Vulkan 3D showcase
./judeccaFIR build examples/vk3d_showcase.jds --with-stdlib --function main -o vk3d_showcase
./vk3d_showcase
# Optional headless/Lavapipe frame dump:
JUDECCA_VK_DUMP_PPM=/tmp/vk3d_showcase.ppm ./vk3d_showcase

# bash — OpenGL 3D showcase
./judeccaFIR build examples/gl3d_showcase.jds --with-stdlib --function main -o gl3d_showcase
./gl3d_showcase
```

```fish
# fish — Vulkan 3D showcase
./judeccaFIR build examples/vk3d_showcase.jds --with-stdlib --function main -o vk3d_showcase
./vk3d_showcase
# Optional headless/Lavapipe frame dump:
env JUDECCA_VK_DUMP_PPM=/tmp/vk3d_showcase.ppm ./vk3d_showcase

# fish — OpenGL 3D showcase
./judeccaFIR build examples/gl3d_showcase.jds --with-stdlib --function main -o gl3d_showcase
./gl3d_showcase
```

</details>

See the [Dynamic FFI, OpenGL 3D & Vulkan Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan) and [WebAssembly & `.jjs` Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS).

---

## Security Hardening (`v1.4.0`–`v1.4.2`)

- **Local GUI-only 2FA approvals**: approvals happen strictly via local Native Studio button clicks; HTTP `/approve` and `/deny` endpoints are disabled (`403`).
- **Request & CSRF guards**: strict `Host` / `Origin` allowlist, `Sec-Fetch-Site` rejection, and CSRF protection on local Studio endpoints.
- **PIN masking & env-only secrets**: masked PIN input and secret passing via `JUDECCA_2FA_PIN` and `JUDECCA_FORGE_SEED` environment variables (never on child process `argv`).
- **Safe temp files & descriptor isolation**: `O_NOFOLLOW` inside private `0700` `mkdtemp` directories, `SOCK_CLOEXEC` / `FD_CLOEXEC`, and process-group timeouts for child builds.
- **`v1.4.2` runtime & verification fixes**: OpenGL PNG 5-arg ABI fix, LP64 JPEG guard, and constant-time `/poll` ID comparison.

---

## One IR, Five Interchangeable Syntax Tiers

Every tier normalizes losslessly to the exact same canonical `.jud` IR, and files written in different tiers can freely import and call each other:

| Tier | Nickname | Best For | Example (`gcd`) |
|---|---|---|---|
| **Tier 1 (`.jds`)** | *Heaven* | Everyday human development | `fn gcd(a: word, b: word) -> word { if b > 0 { return gcd(b, a % b); } else { return a; } }` |
| **Tier 2 (`.jai`)** | *Purgatory* | Deterministic LLM / AI generation | `(judecca-ai 1 (word u8) (fn gcd ((a word) (b word)) word (if (> b 0) (call gcd b (% a b)) a)))` |
| **Tier 3 (`.jud`)** | *Core* | Compiler internals & stack IR | `%u8; :gcd<a:word b:word> -> word { b 0 > ?{ b a b % :gcd }:{ a }; };` |
| **Tier 4 (`.j9`)** | *Inferno* | 2D serpentine runic maze | `./judeccaFIR transpile gcd.jds j9 gcd.j9` |
| **Tier 5 (`Ghost`)** | *Limbo* | Invisible Unicode steganography | `./judeccaFIR transpile gcd.jds ghost gcd_ghost.j9` *(or keyed dual-layer via `forge-seal`)* |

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

### 1. Download the `v1.4.2` Standalone Compiler (`libc.so.6` only)
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.2/judeccaFIR-v1.4.2-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.4.2-linux-x86_64.tar.gz
./judeccaFIR --version   # -> judeccaFIR 1.4.2
```

### 2. Prove Personal Forge Isolation (Same File, Different Builders)
```bash
printf '%%u8;\n:main<> -> word { 77; };\n' > /tmp/real.jud
printf '%%u8;\n:main<> -> word { 13; };\n' > /tmp/decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

./judeccaFIR forge-seal   /tmp/real.jud /tmp/decoy.jud "$SEED_A" /tmp/secret.j9
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_A" /tmp/out_a.jud   # -> 77 (authentic owner)
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_B" /tmp/out_b.jud   # -> 13 (silent decoy)
```

### 3. Emit Protected Linux ELF64, Windows PE64 `.exe`, and 2-of-2 `FIRL:` Lease
```bash
# Speck128-protected Linux ELF64 (~15 KB)
./judeccaFIR build app.jds --fir -o app_fir

# Cross-compile Windows PE32+ (.exe) directly on Linux (~1.5 KB)
./judeccaFIR build app.jds --fir --target windows-x86_64 -o app.exe

# 2-of-2 Server Lease: runs when server is up, exits with code 5 when offline
./judeccaFIR firl-serve --bind 127.0.0.1:9443 --key-hex "$SEED_A" &
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 --fir-key-hex "$SEED_A" -o app_leased
```

### 4. Rebuild the Compiler Itself & Run Zero-Rust Tests
```bash
make selfhost   # rebuilds ./judeccaFIR from compiler-self/*.jud (B1 == B2)
sha256sum ./judeccaFIR
# -> 31f3e6845e454bd3f3615d696973e9acd08f27b8d67b89932e952e2eb25e3c29
make test       # runs the end-to-end test suite with 0 calls to rustc/cargo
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

### Q. Is `judeccaFIR` really 0% Rust?
**Yes.** Forensic inspection of the `v1.4.2` `judeccaFIR` standalone binary:

| Check | Result |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` only |
| `nm -C` Rust symbols (`std::`, `core::`, `alloc::`, `panicking`) | **0** (`865` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts (`rustc`, `library/std`, `cargo`, `.rs:`) | **0** |
| Self-rebuild fixed point (`B1 == B2`) | `sha256(B1) == sha256(B2)` = `31f3e6845e454bd3f3615d696973e9acd08f27b8d67b89932e952e2eb25e3c29` |
| Trap test (`rustc` & `cargo` replaced with `exit 99` stubs) | **0 invocations — all builds pass** |

The only external host dependency is the system C linker (`cc` + `libc`) for the thin OS-boundary driver (`runtime/*.c`), just like Go/Zig/Rust rely on a system linker for OS bindings. The historical Rust stage-0 seed is archived on [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) for provenance.

### Q. Does it use LLVM?
**No.** `compiler-self/codegen.jud`, `object.jud`, and `fir_pe_self.jud` emit x86-64 machine code, ELF64 relocatable objects, and Windows PE32+ `.exe` containers directly.

### Q. Can I build real programs with it, or is it just a toy?
You already have `f64` math, filesystem I/O, TCP/HTTPS, 60 FPS SDL2/X11 GUI (`examples/galaga.jds`), Vulkan 3D & OpenGL 3D parity (`vk3d_*` / `gl3d_*`), 5-target cross-compilation (Linux/Windows x86-64, ARM64 Linux/macOS, WebAssembly 1.0), a built-in Native Compiler Studio (`judeccaFIR gui`), LSP/JSON diagnostics (`check --json`), and a code formatter (`fmt`) — all inside one standalone `libc.so.6`-only binary.

### Q. Why doesn't GitHub's language bar say "Judecca" yet?
GitHub Linguist only counts extensions registered in its official dictionary (which requires 200+ unique public repositories using `.jud`/`.jds`). Until then, Linguist skips the 1.1 MB of `.jud` compiler code and counts only the thin `runtime/*.c` and shell test files.

---

## Documentation

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — Full multi-page wiki with sidebar navigation ([English Home](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-en) · [Native Studio & Wizard](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard) · [FFI, OpenGL 3D & Vulkan](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan) · [WebAssembly & `.jjs`](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS))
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
