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
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.4.6"><img alt="Release v1.4.6" src="https://img.shields.io/badge/release-v1.4.6-C41A28?style=flat-square" /></a>
  <img alt="Rust 0%" src="https://img.shields.io/badge/rust-0%25-1E2430?style=flat-square" />
  <img alt="Self-Hosted 865 fn" src="https://img.shields.io/badge/self--host-865%20fn-1E2430?style=flat-square" />
  <img alt="Targets ELF64 & PE64" src="https://img.shields.io/badge/targets-ELF64%20%C2%B7%20PE64%20%C2%B7%20ARM64%20%C2%B7%20Mach--O%20%C2%B7%20WASM-1E2430?style=flat-square" />
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-1E2430?style=flat-square" /></a>
</p>

<br />

<p align="center"><a href="README.md">日本語</a> · <strong>English</strong> · <a href="README.ko.md">한국어</a></p>

<p align="center">
  <strong>A zero-Rust, self-hosting 5-tier programming language with 256-bit <code>--seed</code> customization — copied <code>.j9</code> source silently runs decoys, and <code>--shield=max</code> raises static analysis cost via a polymorphic stack-VM.</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.4.6">v1.4.6 Standalone Binary</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-en">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">FIR2 Shield</a> ·
  <a href="LICENSE">MIT License</a>
</p>


<div align="center">

| **0.67 ms** | **18.2 KB** | **865 fn · 0% Rust** | **Pure `.jds` · 40 KB** |
| :---: | :---: | :---: | :---: |
| FIR2 Median Runtime (`--fir`, no VM) | FIR2 Whole-Blob ELF64 (no VM) | `libc.so.6`-only Standalone Self-Host | 60 FPS Galaga (no hand-written C) |

</div>

<br />

---

<details>
<summary><strong>Table of Contents</strong></summary>

- [What is Judecca FIR?](#what-is-judecca-fir)
- [What does "Judecca" mean? Why `IX` and `.j9`?](#what-does-judecca-mean-why-ix-and-j9)
- [What does "FIR" mean?](#what-does-fir-mean)
- [Why did we build it?](#why-did-we-build-it)
- [Pure JUDECCA GUI Demo (No Hand-Written C, ~40 KB)](#pure-judecca-gui-demo-no-hand-written-c-40-kb-binary)
- [Built-In Native Compiler Studio (`judeccaFIR gui`)](#built-in-native-compiler-studio-judeccafir-gui)
- [Interactive Beginner TUI Wizard (`judeccaFIR` / `judeccaFIR wizard`)](#interactive-beginner-tui-wizard-judeccafir--judeccafir-wizard)
- [Production Graphics Stack (Vulkan 3D / OpenGL 3D Parity / WASM 2D)](#production-graphics-stack-vulkan-3d--opengl-3d-parity--wasm-2d)
- [Security Hardening (`v1.4.0`–`v1.4.6`)](#security-hardening-v140v146)
- [One IR, Five Syntax Tiers](#one-ir-five-interchangeable-syntax-tiers)
- [How the Compiler Works (0% Rust Pipeline)](#how-the-compiler-works-0-rust-pipeline)
- [Try It Yourself — Reproducible Proofs](#try-it-yourself--reproducible-proofs-no-rust-required)
- [Measured Benchmarks](#measured-benchmarks-gcd48-18--100-50-run-median)
- [FAQ — The Questions Everyone Asks](#faq--the-questions-everyone-asks)
- [Documentation & License](#documentation)

</details>

---

## What is Judecca FIR?

**Judecca FIR** is a standalone, self-hosting systems programming language (`v1.4.6`, **0% Rust and 0 LLVM in the compiler core**) built around seed-isolated builds and tiered syntax. *(Note: native Linux `--fir` and `--with-stdlib` builds lower code to temporary C files (`0600`) and compile/link them with the system `cc`, such as GCC or Clang.)*

> **Clean and fast for the author — sealed `.j9` source silently compiles a decoy without the right seed, and `--shield=max` raises static/automated reversing cost.**

Most toolchains force you to pick one side of a painful trade-off:

| Approach | Developer Experience | Runtime Speed | Binary Size | Against Copy-Paste / Static Analysis |
|---|---|---|---|---|
| **Ordinary Compiler** (C / Rust / Go) | Great | Fast | Small | Anyone can copy source or disassemble directly |
| **Third-Party Packer / Obfuscator** | Painful | Slow | Bloated | One fixed stub or pattern applies to every user's binary |
| **Judecca FIR (`v1.4.6`)** | **Rust-like `.jds` or AI `.jai`** | **`0.67 ms`** (`--fir`) | **`18.2 KB`** (`--fir`) | **Per-seed 256-bit variation + silent decoy `.j9` + FIR2 (`--fir`, no VM); optional 46-handler VM (`--with-stdlib --shield=max`, ~21× overhead on tight loops)** |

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
   - The published release binary is **identical for all users** so anyone can verify its reproducible SHA-256 digest. Uniqueness comes from each user's **256-bit `--seed`** (which varies sealed files, encrypted bytecode/MBA encodings, and opcode permutations) or from rebuilding the compiler locally from source.
   - When you seal source code with `forge-seal` (using a **keyed HMAC-SHA256** nonce as of `v1.4.3`, replacing FNV-1a), your real logic is encrypted with **Speck128-CTR + 64-bit MAC** inside invisible Unicode Variation Selectors (`U+FE00..U+FE0F`), while a completely valid, runnable **decoy program** sits in plain sight on the surface.
   - **With your seed**, `build` and `run` automatically unseal `.j9`, verify the MAC, and silently execute the real code (`77`). **Without the seed or with a wrong seed**, MAC verification fails silently — no crash, no warning — and the compiler builds and runs the decoy (`13`).
2. **I — Isolated (`FIR2` Shield + `FIRL:` Server Lease)**
   - With `--fir`, the payload is wrapped in an encrypted **whole-blob `FIR2` container** (decoded and wiped after execution; **not** yet per-function decryption).
   - With `--with-stdlib --shield=max` (C path **only** — **not** standalone `--fir`), eligible functions are lowered into a per-build randomized **46-handler polymorphic stack-VM** (permuted opcodes + XOR-stream-masked bytecode via `fir_poly_vm_build_map`) with **MBA (Mixed Boolean-Arithmetic)** and `volatile` split-constant encoding so raw constants do not appear as plain immediates in `.text`/`.rodata`. Expect roughly **~21× runtime overhead** on tight arithmetic loops (measured in independent `v1.4.3` testing).
   - With `--fir-lease`, execution requests a live lease from `firl-serve`; offline or expired runs fail closed with exit code `5`. Note that the current protocol targets loopback/TLS-proxy deployment and protects against casual offline reuse; a future redesign (user-bound auth + non-static key shares) is planned for stronger online-only guarantees.
   - **Threat-model caveat:** Any self-contained offline binary executes in user space, so determined attackers with dynamic analysis or memory dumping can still inspect runtime behavior. In addition, **offline `--fir` and `--shield=max` binaries can also be statically unpacked/devirtualized without execution**, because decryption keys/masks reside inside the binary and the compiler's permutation algorithm is open-source. `--shield=max` raises casual static and automated reversing cost rather than providing mathematically unbreakable DRM, and adds roughly **~21× runtime overhead** on tight arithmetic loops (measured in independent `v1.4.3` testing).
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

## Pure JUDECCA GUI Demo (No Hand-Written C, ~40 KB Binary)

`examples/galaga.jds` is a complete 60 FPS Galaga arcade game written **100% in JUDECCA `.jds`** (no hand-written C) and compiled by `judeccaFIR` (0% Rust) into a standalone **~40 KB** native ELF64 executable with SplitMix64-shuffled GUI hostcalls (under the hood, `--fir` / `--with-stdlib` lowers to temporary C compiled by system `cc`):

<p align="center">
  <img src="assets/galaga-demo.gif" alt="Pure JUDECCA Galaga Demo" width="300" />
</p>

```bash
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.6/judeccaFIR-v1.4.6-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.4.6-linux-x86_64.tar.gz
make galaga
./galaga
```

---

## Built-In Native Compiler Studio (`judeccaFIR gui`)

Launch a full desktop IDE directly from the standalone `judeccaFIR` binary — **zero browser** and **zero static GUI linkage** (`ldd judeccaFIR` remains `libc.so.6` only; X11 and Cairo/PangoCairo load at runtime via `dlopen` with an automatic bitmap fallback).

| Tab | Capabilities |
|---|---|
| **Workspace** | Editable code editor (`Ctrl+S` save, `Ctrl+B` build, `Ctrl+R` run), target selection (`linux-x86_64` and `wasm32` runtime-verified; `windows-x86_64`, `aarch64-linux`, `aarch64-macos` experimental/stub container emitters), and granular security toggles |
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

## Security Hardening (`v1.4.0`–`v1.4.6`)

- **Local GUI-only 2FA approvals**: approvals happen strictly via local Native Studio button clicks; HTTP `/approve` and `/deny` endpoints are disabled (`403`).
- **Request & CSRF guards**: strict `Host` / `Origin` allowlist, `Sec-Fetch-Site` rejection, and CSRF protection on local Studio endpoints.
- **PIN masking & env-only secrets**: masked PIN input and secret passing via `JUDECCA_2FA_PIN` and `JUDECCA_FORGE_SEED` environment variables (never on child process `argv`).
- **Safe temp files & descriptor isolation**: `O_NOFOLLOW` inside restricted `0700` `mkdtemp` directories, `0600` temporary C files for `--fir` / `--with-stdlib`, `SOCK_CLOEXEC` / `FD_CLOEXEC`, and process-group timeouts for child builds.
- **`v1.4.2` runtime & verification fixes**: OpenGL PNG 5-arg ABI fix, LP64 JPEG guard, and constant-time `/poll` ID comparison.
- **`v1.4.3` cryptography, `.j9` & release hygiene**: keyed **HMAC-SHA256** nonces in `forge-seal` (replacing FNV-1a), automatic `.j9` unsealing in `build`/`run` (silently compiling the decoy when the seed is missing or wrong), `-fno-ident -Wl,--build-id=none` on `--fir` `cc` invocations, and relative filenames in `SHA256SUMS.txt` so `sha256sum -c` works directly.
- **`v1.4.4` lease, server & target hardening**: `firl-web-serve` `/lease` proofs now require keyed **HMAC-SHA256** with a server secret (`FIRL_PROOF_SECRET` / `--proof-secret` / ephemeral CSPRNG), rejecting unauthenticated proofs; `firl-serve` uses a non-blocking concurrent `poll()` loop with idle timeouts (mitigating idle-connection DoS); non-Linux native `--fir` cross-targets (`windows-x86_64`, `aarch64-linux`, `aarch64-macos`) are rejected by default unless `--allow-experimental-stub` is explicitly passed; 2FA OTP key file initialization (`forge-2fa-init`) enforces a minimum PIN length of **8 characters**; `styx` registry blocks same-version overwrites (`HTTP 409 Conflict`) and hardens against slowloris idle stalls; rate limiting ignores spoofed `X-Forwarded-For` / `CF-Connecting-IP` headers unless proxy trust is explicitly enabled on loopback.
- **`v1.4.5` loader, legacy-lease, `styx` & 2FA hardening**: `--web-out` `loader.js` now removes legacy `proofMix` and fetches signed proofs (or proxied leases) from `/api/lease-proof` (override via `window.__JUDECCA_LEASE_PROOF_URL__`, `credentials: 'include'`) — keep `FIRL_PROOF_SECRET` strictly on the authenticated backend, never embedded in browser JS; removed `--allow-legacy-lease` from `firl-serve` (unauthenticated legacy leases are disallowed; passing the flag exits with code `2`); `styx` registry adds append-only `<name>.versions` tracking to stop version ping-pong overwrites (`0.1.0 → 0.1.1 → 0.1.0` returns `HTTP 409 Conflict`) and raises max concurrent workers to 64 with a per-IP cap of 4 (`HTTP 429`); `forge-2fa-init` rejects repeated/sequential PINs and requires either ≥12 characters or ≥2 character classes (min 8), logging a warning when unlocking legacy `<8`-char OTP key files; both native `judeccaFIR gui` and `fir_gui_server` 2FA approval bridges are now default-closed, requiring `X-Request-Token` (`JUDECCA_2FA_REQ_TOKEN` or a startup-generated 32-hex random token) on `POST /request` and a per-request 128-bit `poll_secret` on `GET /poll` (opt-out via `--allow-open-requests`).
- **`v1.4.6` `styx`, lease-proxy & 2FA PIN hardening**: `styx` `pkg_versions_contains` now streams `.versions` line-by-line with no 4 MiB cap and fails closed (`HTTP 500`) on read errors, preventing large-history overwrite bypasses; `lease_proxy_example.py` is emitted whenever `--fir-lease` is configured (including `--fir-shield` builds), defaults to `127.0.0.1:19460`, refuses to start without both `FIRL_PROOF_SECRET` and `SESSION_TOKEN`, and verifies Bearer/cookie auth in constant time (`401` otherwise; do not serve it from a public webroot); `forge-2fa-init` additionally rejects common predictable patterns (`password*`, `qwerty*`, `abcd1234`, `123456*`, etc.).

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
  S --> B2["Windows PE32+ .exe<br/>fir_pe_self.jud (experimental)"]
  S --> B3["FIR2 Shield + FIRL<br/>fir_shield_self.jud"]
  S --> B4["Stdlib 24 Hostcalls<br/>f64 · FS · TCP · GUI"]
```

---

## Try It Yourself — Reproducible Proofs (No Rust Required)

### 1. Download the `v1.4.6` Standalone Compiler (`libc.so.6` only)
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.6/judeccaFIR-v1.4.6-linux-x86_64.tar.gz
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.6/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf judeccaFIR-v1.4.6-linux-x86_64.tar.gz
./judeccaFIR --version   # -> judeccaFIR 1.4.6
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

### 3. Emit Protected Linux ELF64, Experimental PE64 `.exe`, and `FIRL:` Lease
```bash
# Encrypted whole-blob FIR2 Linux ELF64 (~15 KB)
./judeccaFIR build app.jds --fir -o app_fir

# With 46-handler polymorphic stack-VM + MBA + volatile split constants (C path only; ~21× overhead on tight loops)
./judeccaFIR build app.jds --with-stdlib --shield=max --seed "$SEED_A" -o app_max

# Emit Windows PE32+ (.exe) container on Linux (experimental/stub; requires --allow-experimental-stub)
./judeccaFIR build app.jds --fir --target windows-x86_64 --allow-experimental-stub -o app.exe

# Server Lease (loopback/TLS-proxy deployment): runs when server is up, exits with code 5 when offline
./judeccaFIR firl-serve --bind 127.0.0.1:9443 --key-hex "$SEED_A" &
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 --fir-key-hex "$SEED_A" -o app_leased
```

### 4. Rebuild the Compiler Itself & Run Zero-Rust Tests
```bash
make selfhost   # rebuilds ./judeccaFIR from compiler-self/*.jud (B1 == B2)
sha256sum ./judeccaFIR
# -> 1188366f0b4e0016f01fe47a05d7b48db0678a7f25e6a9a50a59c1925c367eab
make test       # runs the end-to-end test suite with 0 calls to rustc/cargo
```

---

## Measured Benchmarks (`gcd(48, 18) + 100`, 50-run median)

| Target | Binary Size | Median Execution Time | Notes |
|---|---:|---:|---|
| **`Judecca FIR2` (`--fir` + Personal Forge)** | **`18.2 KB`** | **`0.670 ms`** | FIR2 (whole-blob x86-64 container, no VM) |
| **C (`cc -O2`)** | `15.6 KB` | `0.757 ms` | Unprotected baseline |
| **JUDECCA CLI (`run` + dual `.j9` unseal)** | — | `1.193 ms` | `+0.018 ms` (18 µs) unseal overhead |
| **Python 3** | — | `20.256 ms` | Baseline |

> **Note:** The `--fir` benchmark row measures the whole-blob x86-64 `FIR2` container **without** the VM. The 46-handler polymorphic stack-VM runs **only** on the `--with-stdlib --shield=max` C path, **not** `--fir`, and adds roughly **~21× runtime overhead** on tight arithmetic loops (measured in independent `v1.4.3` testing).

---

## FAQ — The Questions Everyone Asks

### Q. Is `judeccaFIR` really 0% Rust?
**Yes.** Forensic inspection of the `v1.4.6` `judeccaFIR` standalone binary (identical for all users for reproducible verification):

| Check | Result |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` only |
| `nm -C` Rust symbols (`std::`, `core::`, `alloc::`, `panicking`) | **0** (`865` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts (`rustc`, `library/std`, `cargo`, `.rs:`) | **0** |
| Self-rebuild fixed point (`B1 == B2`) | `sha256(B1) == sha256(B2)` = `1188366f0b4e0016f01fe47a05d7b48db0678a7f25e6a9a50a59c1925c367eab` |
| Trap test (`rustc` & `cargo` replaced with `exit 99` stubs) | **0 invocations — all builds pass** |

The external host dependency is the system C compiler/linker (`cc`, e.g., GCC or Clang, + `libc`): native Linux `--fir` and `--with-stdlib` builds lower code to temporary C files (`0600`) and compile/link them with `cc` (invoked with `-fno-ident -Wl,--build-id=none` for `--fir`), while self-hosting links the thin OS-boundary driver (`runtime/*.c`). The historical Rust stage-0 seed is archived on [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) for provenance.

### Q. Does it use LLVM?
**No.** The self-hosting compiler core uses 0 Rust and 0 LLVM. `compiler-self/codegen.jud` and `object.jud` emit x86-64 machine code and ELF64 relocatable objects directly, and `--target wasm32` emits WebAssembly 1.0 directly. Native Linux `--fir` and `--with-stdlib` builds lower to temporary C (`0600`) compiled via your system `cc` (which may be GCC or Clang).

### Q. Can I build real programs with it, or is it just a toy?
You already have `f64` math, filesystem I/O, TCP/HTTPS, 60 FPS SDL2/X11 GUI (`examples/galaga.jds`), Vulkan 3D & OpenGL 3D parity (`vk3d_*` / `gl3d_*`), runtime-verified Linux x86-64 and WebAssembly 1.0 targets (plus experimental/stub container emitters for Windows x86-64 PE64, Linux ARM64 ELF64, and macOS ARM64 Mach-O), a built-in Native Compiler Studio (`judeccaFIR gui`), LSP/JSON diagnostics (`check --json`), and a code formatter (`fmt`) — all inside one standalone `libc.so.6`-only binary.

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
