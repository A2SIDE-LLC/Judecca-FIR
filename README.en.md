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
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.6.0"><img alt="Release v1.6.0" src="https://img.shields.io/badge/release-v1.6.0-C41A28?style=flat-square" /></a>
  <img alt="Rust 0%" src="https://img.shields.io/badge/rust-0%25-1E2430?style=flat-square" />
  <img alt="Self-Hosted 865 fn" src="https://img.shields.io/badge/self--host-865%20fn-1E2430?style=flat-square" />
  <img alt="Targets ELF64 & PE64" src="https://img.shields.io/badge/targets-ELF64%20%C2%B7%20PE64%20%C2%B7%20ARM64%20%C2%B7%20Mach--O%20%C2%B7%20WASM-1E2430?style=flat-square" />
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-1E2430?style=flat-square" /></a>
</p>

<br />

<p align="center"><a href="README.md">日本語</a> · <strong>English</strong> · <a href="README.ko.md">한국어</a></p>

<p align="center">
  <strong>A zero-Rust, self-hosting 5-tier programming language with Judecca Variant Forge (<code>.jvar</code> private compiler/VM/language spawning), 256-bit <code>--seed</code> &amp; <code>--forge-seed</code> compiler forging, and a 3-tier honest security architecture — offline Hardened Poly-VM v4 + MBA v2, Watermarked Ephemeral Streaming V5 (<code>FBN5</code> Poly-VM PIC / <code>FWM5</code> X25519 WASM — <code>K_bin</code> and <code>session_key</code> never sent in plaintext), and native/WASM server-side <code>--fir-enclave</code> RPC.</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.6.0">v1.6.0 Standalone Binary</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-en">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Variant-Forge.md">Variant Forge (<code>.jvar</code>)</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">3-Tier Security &amp; Streaming V5</a> ·
  <a href="LICENSE">MIT License</a>
</p>


<div align="center">

| **5.7× (`~4.2×` faster)** | **0 B Keys / 233 B Decoy** | **865 fn · 0% Rust** | **Pure `.jds` · 40 KB** |
| :---: | :---: | :---: | :---: |
| Tier 1 64-slot Poly-VM v4 + MBA v2 (restored fast stream decryption `~4–6×`) | Tier 2 Watermarked Streaming V5 (`FBN5` Poly-VM / `FWM5` X25519) &amp; Tier 3 `0 B` secret logic | `libc.so.6`-only Standalone Self-Host | 60 FPS Galaga (no hand-written C; 7/7 fn in VM) |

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
- [Security Hardening & Language Releases (`v1.4.0`–`v1.6.0`)](#security-hardening--language-releases-v140v160)
- [One IR, Five Syntax Tiers](#one-ir-five-interchangeable-syntax-tiers)
- [How the Compiler Works (0% Rust Pipeline)](#how-the-compiler-works-0-rust-pipeline)
- [Try It Yourself — Reproducible Proofs](#try-it-yourself--reproducible-proofs-no-rust-required)
- [Measured Benchmarks](#measured-benchmarks)
- [FAQ — The Questions Everyone Asks](#faq--the-questions-everyone-asks)
- [Documentation & License](#documentation)

</details>

---

## What is Judecca FIR?

**Judecca FIR** is a standalone, self-hosting systems programming language (`v1.6.0`, **0% Rust and 0 LLVM in the compiler core**) built around a complete `.jds` surface language (first-class signed `i64` & zero-`libm` IEEE-754 `f64` alongside unsigned `word u64`/`u8`, `struct`/`impl` SROA, `enum`/`match`, stack arrays `N <= 64` + automatic large bounds-checked buffers up to `65,536` & built-in `bytes_*_u16`, multi-file relative `import` & >65KB chunked surface support, true short-circuit `&&`/`||`, `assert`, type-aware `print`, strict `E3001`/`E3002` & `file:line:col` diagnostics), **Judecca Variant Forge (`.jvar`)**, built-in **RFC 8032 Ed25519 release signing** (`sig-keygen`/`sig-sign`/`sig-verify`), hardened **`styx` package manager**, real runnable cross-targets (**Windows x86-64 PE32+ `.exe`** & **Linux AArch64 ELF64**), boundary hardening tools (**`security-audit`**, **`--enclave-probe-limit`**, **`--anti-step`**), selective function virtualization (`--fir-only` / `--fir-exclude`), seed-isolated builds, structurally unique per-user compiler forging (`--forge-seed`), tiered syntax, and three explicit, honest security tiers. *(Note: native Linux `--fir` and `--with-stdlib` builds lower code to temporary C files (`0600`) and compile/link them with the system `cc`, such as GCC or Clang; real `windows-x86_64` and `aarch64-linux` cross-builds invoke `x86_64-w64-mingw32-gcc` / `aarch64-linux-gnu-gcc` when installed.)*

> **Clean and fast for the author — write expressive `.jds` (`v1.6.0` first-class signed `i64` & zero-`libm` IEEE-754 `f64`, large fixed arrays up to `65,536` without `--with-stdlib`, multi-file relative `import` & >65KB surface support, `struct`/`impl` via zero-overhead SROA, `enum`/`match`, built-in `bytes_*_u16`, true short-circuit `&&`/`||`, `assert(cond)`, type-aware `print`, and strict `file:line:col` + `E3001`/`E3002` diagnostics), sign releases with built-in zero-dependency Ed25519 (`sig-keygen`/`sig-sign`/`sig-verify`), cross-compile real Windows `.exe` & Linux ARM64 binaries, eliminate the open-source "free blueprint" weakness with Variant Forge (Mode A drop-in `.jds` compiler/VM variants & Mode B full derivative language spawning), keep hot loops and helper-heavy workloads fast (`v1.5.1` boundary-wrapped homomorphic hot ALU, arithmetic super-opcodes, selective `--fir-only`/`--fir-exclude`, plus `v1.5.2` `--vm-fast` shielded leaf-helper inlining & call-`#0` sealed key-schedule cache), harden boundaries (`security-audit` / `--strict-secret-entropy`, `--enclave-probe-limit`, opt-in `--anti-step`), and choose the exact security tier your threat model needs: Tier 1 offline Poly-VM v4 + MBA v2 + one-way constant comparison, Tier 2 Watermarked Ephemeral Streaming V5 (`FBN5` Poly-VM PIC / `FWM5` X25519 WASM, 128-bit Tardos collusion-resistant fingerprinting & `firl-trace-watermark`) & `FIR3`, or Tier 3 native/WASM server-side `--fir-enclave` RPC.**

Most toolchains force you to pick one side of a painful trade-off:

| Approach | Developer Experience | Runtime Overhead / Size | Against Copy-Paste / Static Analysis / Unauthorized Execution |
|---|---|---|---|
| **Ordinary Compiler** (C / Rust / Go) | Great | Native baseline | Anyone can copy source or disassemble directly |
| **Third-Party Packer / Obfuscator** | Painful | Slow & bloated | One fixed stub or pattern applies to every user's binary |
| **Judecca FIR (`v1.6.0`)** | **Complete Rust-like `.jds` (`i64`, zero-`libm` `f64`, `struct`/`impl` SROA, `enum`/`match`, arrays up to `65,536`, multi-file `import`, >65KB surface, `bytes_*_u16`, strict `E3001`/`E3002`), AI `.jai`, or your own spawned `.jvar` dialect** | **Boundary-wrapped homomorphic hot ALU (eliminates ~2.5× Variant loop penalty), arithmetic super-opcodes (`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) + branchless fast path, opt-in `--vm-fast` pre-decoded direct-threaded VM with `v1.5.2` shielded leaf-helper inlining & call-`#0` sealed key-schedule cache, and selective `--fir-only`/`--fir-exclude` (raw native C speed for hot loops + full Poly-VM for secret functions); `233 B` WASM decoy** | **Variant Forge (`.jvar` Mode A + Mode B: 4 VM topologies `T0`–`T3`, 4..8-step synthesized encoding algebra `wrap_chain`, 3 one-way hash families + 2..8 custom mix rounds, 4 bytecode framings, custom wire/container magics & `0` `Judecca`/`FIR` strings, raising open-source to closed-source blind-reversing parity) + `--forge-seed` + per-seed `.j9` decoy + `v1.6.0` Ed25519 release signing, `security-audit`, `--enclave-probe-limit` & opt-in `--anti-step` + 3 honest tiers: Tier 1 offline Poly-VM v4 + MBA v2 (`--fir`, optional `--wrap-every-op`, `--anti-step`), Tier 2 zero-key `FIR3` / Watermarked Streaming V5 (`FBN5`/`FWM5`, X25519 + 128-bit Tardos collusion-resistant watermarking), Tier 3 native & WASM `--fir-enclave` (`0 B` secret logic in client)** |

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

1. **F — Forge (`FIRF1`, Personal Forge, `--forge-seed` & Variant Forge)**
   - **Reproducible public release**: The official published release binary (built without `--forge-seed` or `--variant`) remains **100% bit-identical (`B1 == B2`)** for all users so anyone can verify its public SHA-256 digest.
   - **Judecca Variant Forge (`.jvar` Mode A + Mode B, introduced in `v1.5.0`, accelerated in `v1.5.1`–`v1.6.0`)**: Eliminates the open-source "free blueprint" weakness by letting each user generate a private `0600` declarative `.jvar` blueprint (`variant-init`, zero shell execution, zero C-code injection) and spawn their own structurally unique compiler/VM/language derivative — raising open-source up to **closed-source blind-reversing parity** while still verifying `B1 == B2` fixed-point reproducibility for your `.jvar`:
     - **Mode A (Drop-in `.jds` Security Variant)**: `judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar` keeps existing `.jds`/`.jjs` source 100% compatible while baking in one of **4 VM dispatch topologies** (`T0` computed-goto, `T1` obfuscated affine switch state-machine, `T2` 2-stage split-table threaded dispatch, `T3` TOS-register-cached hybrid VM — all preserving super-opcodes, VM-internal encoded self-recursion, and cold `_fv_guard_*`), a **4..8-step synthesized encoding algebra** (`wrap_chain` over `rotl`, `rotr`, `add`, `xor`, `odd-mul`, `xorshift`, `bswap`, `half-feistel` with automatic mathematical inversion — kept on bytecode constants, entry/return ABI, compare operands, and cross-call boundaries in `v1.5.1` while hot stack/local ALU stays in homomorphic affine `E(v)` to eliminate the ~2.5× Variant loop penalty, with `--wrap-every-op` restoring per-ALU wrapping on demand), **3 cryptographic one-way hash families + 2..8 custom `.jvar` mix rounds** (`H0` 64-round Custom-IV SHA-256, `H1` 12-round Custom-IV BLAKE2s-256, `H2` 20-round Custom-IV ChaCha/ARX Davies-Meyer — 128-bit digests with zero standard crypto constants), **4 bytecode framing modes (`bc_framing` `0..3`)**, and **custom wire/container magics + header field permutation (`hdr_perm` `0..5`)** replacing `FBN5`/`FWM5`/`FIR3`/`.j9` domain with **`0` `Judecca`/`FIR` strings** in variant output binaries.
     - **Mode B (Full Derivative Language / Dialect Spawn)**: `judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang` spawns a standalone `B1 == B2` self-hosted derivative compiler (`libc.so.6` only) + detached self-rebuildable source tree (`./nova-lang/src/`) + starter sample (`hello.nv`) + comment/string-aware migrator (`./nova-lang/nova migrate app.jds -o app.nv [--reverse]`). Lexer-stage keyword mapping (`strict_dialect = 1` default rejects stock `.jds`, optional `--compat-jds`) preserves native, Poly-VM, WASM, Tier 2 Tardos streaming, Tier 3 enclave, OpenGL/Vulkan, LSP, TUI, and Native Studio GUI inside the derivative language.
     - *Honest security boundary:* Variant Forge removes the attacker's public-source blueprint advantage, raising reversing effort to closed-source blind-reversing parity; however, local-RAM dynamic analysis on an attacker's CPU and tiny-domain (8-bit, e.g., `u8 == 173`) brute-force remain physical/cryptographic limits — pair with **Tier 2 Tardos collusion watermarking** and **Tier 3 `--fir-enclave`** when your threat model demands leak attribution or zero secret code in client RAM. See [Judecca Variant Forge](docs/Variant-Forge.md).
   - **Structurally unique private compiler (`v1.4.12`–`v1.6.0` `--forge-seed` procedural pipeline synthesis)**: Run `judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]` to bake a compile-time structural profile directly into your own `my_judeccaFIR` binary (while still verifying `B1 == B2` fixed-point reproducibility for your seed!). Procedural pipeline synthesis compiles **4-stage invertible stack wrappers** (`WRAP`/`UNWRAP` composed from 6 bijective primitives: `rotl`, `xor`, `add`, self-inverse `x^=(x>>S)`, `bswap64`, and odd-`mul` with exact inverse), **custom IVs & masked round constants for `_fv_owh128` 128-bit Custom-IV SHA-256 one-way constant comparisons** (zero standard SHA-256 signatures), and **seed-varied super-opcode masks & operand layouts** — alongside bytecode stream decryption (`F0`–`F3`), MBA algebraic identities (`F0`–`F3`), `g_fir_ok_seal` formulas + raw-syscall anti-debug permutations (`P0`–`P5`), WASM constant splitting (`F0`–`F2`), and **baked-in compiler domain binding** for `.j9` / `forge-bind` (a `.j9` sealed by `my_judeccaFIR` only unlocks on `my_judeccaFIR` even if both `.j9` AND `--seed` leak; pass `--standard-domain` to opt out). `--version` prints a non-secret public Forge Fingerprint (`judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)`). Treat `my_judeccaFIR` and any `--variant` binary as **private build tools** (do not publish them, since they embed your structural constants).
   - When you seal source code with `forge-seal` (using a **keyed HMAC-SHA256** nonce as of `v1.4.3`, replacing FNV-1a), your real logic is encrypted with **Speck128-CTR + 64-bit MAC** inside invisible Unicode Variation Selectors (`U+FE00..U+FE0F`), while a completely valid, runnable **decoy program** sits in plain sight on the surface.
   - **With your seed (and matching forged compiler when domain-bound)**, `build` and `run` automatically unseal `.j9`, verify the MAC, and silently execute the real code (`77`). **Without the seed or with a wrong seed/compiler**, MAC verification fails silently — no crash, no warning — and the compiler builds and runs the decoy (`13`).
2. **I — Isolated (3 Honest Security Tiers)**
   - **Tier 1 — Offline Hardened (`--fir` / `--fir --shield=max` / `--with-stdlib --fir` + `v1.5.1` `--fir-only` / `--fir-exclude` / `--vm-fast` / `--wrap-every-op`)**: Uses **Hardened Polymorphic VM v4 + MBA v2** (upgraded in `v1.4.11`, recursive fast path in `v1.4.13`, VM-internal encoded self-recursion in `v1.4.14`, procedural synthesis + super-opcode fusion in `v1.4.15`, true one-way 128-bit Custom-IV SHA-256 constant comparison in `v1.4.16`, and **`v1.5.1` performance & selective shielding**): per-function `HMAC-SHA256(seed, src_hash || fn_id)` independent keys (no global `_fv_m` / `vm_seed`), 64-slot computed-goto runners with **super-opcode fusion** (including `v1.5.1` always-ON arithmetic super-opcodes `MUL_IMM`, `ADD_IMM_S`, `MOD_IMM` + verified branchless binary fast path with zero security loss, alongside `loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`), **loop-aware encrypted `.rodata` stream decryption** (fast `~4–6×` cached keystream for loop functions; on-the-fly decryption for `!has_loop` straight-line/recursive functions without per-call 264 B `_kp` rebuild/scrub or unused `_lrem` stack frame), **true one-way 128-bit Custom-IV SHA-256 constant comparison (`_fv_owh128`, `v1.4.16`)**, **VM-internal encoded self-recursion** up to depth `64` (`_fr_pc`/`_fr_loc`/`_fr_lp`), **raw inline x86-64 syscalls**, **boundary-wrapped homomorphic hot ALU** (`v1.5.1` default ON: keeps Variant Forge's 4..8-stage `wrap_chain` on bytecode constants, entry/return ABI, compare operands, and cross-call boundaries while keeping hot stack/local ALU in homomorphic affine `E(v) = (v * A + B) mod 2^64` with zero plaintext in `_st[]`/`_loc[]`, eliminating the ~2.5× Variant loop penalty; pass `--wrap-every-op` for opt-in per-ALU wrapping), **ephemeral pre-decoded direct-threaded VM** (`--vm-fast` / `FIR_VM_FAST=1`, decoding loop/recursive bytecode once on top-level entry into a stack-local table with encrypted `E(c)` immediates and masked handler dispatch, wiped with `memzero` on return while preserving `_fv_owh128` and cold `_fv_guard_*`; upgraded in `v1.5.2` with **shielded leaf-helper inlining** fusing small pure shielded helpers into shielded callers inside encrypted Poly-VM bytecode and a **call-`#0` sealed key-schedule cache**, dramatically accelerating helper-heavy workloads like fixed-point Mandelbrot under full `--fir --vm-fast` without excluding functions or weakening protection), **selective function virtualization** (`--fir-only <fn1,fn2,...>` & `--fir-exclude <fn1,fn2,...>`, running hot compute/render loops at raw native C speed while keeping selected secret/license/anti-cheat functions in full Poly-VM + Variant Forge, with strict typo rejection and non-empty shield enforcement), offset-bound non-linear immediates + `_ret_ok` sentinel guard, `g_fir_ok_seal` + out-of-line cold guard (`_fv_guard_*`), dual MBA aliases, and `FPVM_STR` / `FPVM_HOSTCALL` (`galaga.jds` 7/7 functions). *Honest threat model:* high-entropy 64-bit constant comparisons resist algebraic and SMT inversion even from decompiled C (`2^64` search), while tiny 8-bit inputs such as `u8 == 173` remain brute-forceable over 256 values by information theory, `--vm-fast` places an ephemeral pre-decoded frame on the stack during function execution (constants remain `E(c)`, handler pointers are masked and wiped on exit), functions excluded via `--fir-only`/`--fir-exclude` run as standard native code, and offline self-contained binaries remain fundamentally reversible with sufficient time/compute — use `--fir-enclave` when secret logic must never enter client RAM.
   - **Tier 2 — External-Key & Watermarked Ephemeral Streaming V5 (`--fir --external-key`, `--fir --fir-lease`, WASM `--fir-shield`)**: **Zero decryption key bytes inside the client binary or browser files — static `K_bin` never leaves the server, and in Streaming V5 (`v1.4.11`, upgraded to 128-bit Tardos collusion-resistant fingerprinting in `v1.4.16`) every customer stream carries a live collusion-resistant forensic fingerprint (`firl-trace-watermark`).**
     - Native `--external-key` uses **`FIR3` AEAD** (SHA-256 CTR + Encrypt-then-MAC `HMAC-SHA256`) and outputs/expects the derived per-binary `FIR_EXEC_KEY` = `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)`. As of `v1.4.11`, **`--key-out <path>` (`0600`) is required by default** (refusing to print secrets to `stderr` unless `--print-key-unsafe` is explicitly passed).
     - Native `--fir-lease` + `firl-serve` V5 emits a server-hosted signed `.firbin` bundle (`FBN5`) whose streamed payload is a freestanding PIC **Poly-VM v4** binary (no longer plaintext x86-64; carrying `_fv_owh128` one-way constant comparison and super-opcode fusion), executed by a raw inline-syscall runner (`mmap`/`mprotect`/`munmap` + anti-debug) over ephemeral X25519 (`op=0x03`, `F4` framing; legacy static key lease `op=0x01` disabled unless `--allow-static-key-lease`). In **`v1.4.16`**, `firl-serve` embeds **128 binary Tardos collusion-resistant fingerprint sites** inside encrypted Poly-VM bytecode via indistinguishable dual-opcode variants (`ADD`/`ADD_B`, `XOR`/`XOR_B`, `SUB`/`SUB_B`) alongside live `wm_bc_mask` re-masking: even if two colluding customers (Alice + Bob) diff their copies and wipe/scramble every differing byte while preserving execution, the ~64 identical positions survive intact and `firl-trace-watermark` attributes both colluders via integer Z-score (`Z >= +3.80σ`, zero `libm`, zero false accusations across innocent users). Tokens in `--user-tokens-file` remain revocable and `bin_id`-bound (`<user>:<token>@<bin_id>`, explicit `@*`, or `--allow-unbound-tokens`); use `firl-keygen` for X25519 server keypairs.
     - WASM `--target wasm32 --fir-shield` ships a **233 B decoy-only `app.wasm`** (zero user functions or code in `app.wasm`) and emits a server-hosted signed `.firwasm` bundle (`FWM5`, no static `payload.enc` in public webroot) with split/obfuscated WASM constants. `loader.js` + `firl-web-serve` perform **ephemeral X25519 key exchange** (`session_key` is NEVER sent in the HTTP `/lease` JSON response, so saved HAR/proxy logs cannot decrypt offline; `Cache-Control: no-store`), and in **`v1.4.16`** `firl-web-serve` embeds **128 live Tardos secret-pair fingerprint sites** into the `.wasm` in server RAM so `firl-trace-watermark` attributes single leaks and 2-user collusion leaks alike via integer Z-score (`Z >= +3.80σ`, zero `libm`, zero false accusations across innocent users).
     - *Honest caveat:* local RAM execution can still be dumped by a determined authorized user with custom kernel/`ptrace`/browser tooling; 128-bit Tardos watermarking provides collusion-resistant leak attribution (`firl-trace-watermark` pinpoints single leakers and 2-user colluders for immediate revocation) and Poly-VM v4 raises reversing cost after a dump. When secret logic must **never** enter client RAM, use Tier 3 (`--fir-enclave`, native or WASM).
   - **Tier 3 — Server-Side Remote Enclave (Native `--fir-enclave` X25519 RPC & WASM `--target wasm32 --fir-enclave` `POST /rpc`)**: Compiles pure secret functions into a `0600` `HMAC-SHA256`-signed `.firsrv` v3 bytecode bundle (`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`; auto-generated keys require `--key-out <path>` (`0600`) by default unless `--print-key-unsafe` is passed; legacy v1 removed; unsigned v2 rejected unless `--allow-unsigned-enclave`) hosted on `firl-serve` / `firl-web-serve` (using `"JUDECCA-WEB-RPC-V3\0"` distinct from `/lease`'s `"JUDECCA-WEB-LEASE-V3\0"`) inside a zero-syscall, 1M-instruction fuel-limited sandbox with **per-token / per-`user_id` RPC rate limits + rapid enumeration anomaly alerts** (in addition to IP limits). Only `FIR_ENCLAVE_FLAG_PUBLIC` entrypoints (`main` or client-called boundaries by default; customize at build time via `--enclave-export <fn1,fn2>` and optionally narrow further on the server via `--allow-fn <id>`, which intersects with public exports and never widens private functions) are externally callable. The client binary contains **0 bytes of the secret functions** — only X25519-authenticated (or session-HMAC-authenticated for web) RPC stubs. Even an authorized user running `gdb` on the client cannot dump the secret logic, and revoking `FIR_USER_TOKEN` stops execution immediately. *Honest caveat:* even inside an enclave, functions with a tiny input domain (e.g., a single `u8` argument) can still be enumerated by an authorized caller via black-box queries — design enclave interfaces around wide inputs/context and rate limits.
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
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/judeccaFIR-v1.6.0-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.6.0-linux-x86_64.tar.gz
make galaga
./galaga
```

---

## Built-In Native Compiler Studio (`judeccaFIR gui`)

Launch a full desktop IDE directly from the standalone `judeccaFIR` binary — **zero browser** and **zero static GUI linkage** (`ldd judeccaFIR` remains `libc.so.6` only; X11 and Cairo/PangoCairo load at runtime via `dlopen` with an automatic bitmap fallback).

| Tab | Capabilities |
|---|---|
| **Workspace** | Editable code editor (`Ctrl+S` save, `Ctrl+B` build, `Ctrl+R` run), target selection (`linux-x86_64`, `wasm32`, plus real `windows-x86_64` & `aarch64-linux` cross-compiles when MinGW/AArch64 GCC is installed; `aarch64-macos` experimental/stub container emitter), and granular security toggles |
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

## Security Hardening & Language Releases (`v1.4.0`–`v1.6.0`)

- **Local GUI-only 2FA approvals**: approvals happen strictly via local Native Studio button clicks; HTTP `/approve` and `/deny` endpoints are disabled (`403`).
- **Request & CSRF guards**: strict `Host` / `Origin` allowlist, `Sec-Fetch-Site` rejection, and CSRF protection on local Studio endpoints.
- **PIN masking & env-only secrets**: masked PIN input and secret passing via `JUDECCA_2FA_PIN` and `JUDECCA_FORGE_SEED` environment variables (never on child process `argv`).
- **Safe temp files & descriptor isolation**: `O_NOFOLLOW` inside restricted `0700` `mkdtemp` directories, `0600` temporary C files for `--fir` / `--with-stdlib`, `SOCK_CLOEXEC` / `FD_CLOEXEC`, and process-group timeouts for child builds.
- **`v1.4.2` runtime & verification fixes**: OpenGL PNG 5-arg ABI fix, LP64 JPEG guard, and constant-time `/poll` ID comparison.
- **`v1.4.3` cryptography, `.j9` & release hygiene**: keyed **HMAC-SHA256** nonces in `forge-seal` (replacing FNV-1a), automatic `.j9` unsealing in `build`/`run` (silently compiling the decoy when the seed is missing or wrong), `-fno-ident -Wl,--build-id=none` on `--fir` `cc` invocations, and relative filenames in `SHA256SUMS.txt` so `sha256sum -c` works directly.
- **`v1.4.4` lease, server & target hardening**: `firl-web-serve` `/lease` proofs now require keyed **HMAC-SHA256** with a server secret (`FIRL_PROOF_SECRET` / `--proof-secret` / ephemeral CSPRNG), rejecting unauthenticated proofs; `firl-serve` uses a non-blocking concurrent `poll()` loop with idle timeouts (mitigating idle-connection DoS); non-Linux native `--fir` cross-targets (`windows-x86_64`, `aarch64-linux`, `aarch64-macos`) are rejected by default unless `--allow-experimental-stub` is explicitly passed; 2FA OTP key file initialization (`forge-2fa-init`) enforces a minimum PIN length of **8 characters**; `styx` registry blocks same-version overwrites (`HTTP 409 Conflict`) and hardens against slowloris idle stalls; rate limiting ignores spoofed `X-Forwarded-For` / `CF-Connecting-IP` headers unless proxy trust is explicitly enabled on loopback.
- **`v1.4.5` loader, legacy-lease, `styx` & 2FA hardening**: `--web-out` `loader.js` now removes legacy `proofMix` and fetches signed proofs (or proxied leases) from `/api/lease-proof` (override via `window.__JUDECCA_LEASE_PROOF_URL__`, `credentials: 'include'`) — keep `FIRL_PROOF_SECRET` strictly on the authenticated backend, never embedded in browser JS; removed `--allow-legacy-lease` from `firl-serve` (unauthenticated legacy leases are disallowed; passing the flag exits with code `2`); `styx` registry adds append-only `<name>.versions` tracking to stop version ping-pong overwrites (`0.1.0 → 0.1.1 → 0.1.0` returns `HTTP 409 Conflict`) and raises max concurrent workers to 64 with a per-IP cap of 4 (`HTTP 429`); `forge-2fa-init` rejects repeated/sequential PINs and requires either ≥12 characters or ≥2 character classes (min 8), logging a warning when unlocking legacy `<8`-char OTP key files; both native `judeccaFIR gui` and `fir_gui_server` 2FA approval bridges are now default-closed, requiring `X-Request-Token` (`JUDECCA_2FA_REQ_TOKEN` or a startup-generated 32-hex random token) on `POST /request` and a per-request 128-bit `poll_secret` on `GET /poll` (opt-out via `--allow-open-requests`).
- **`v1.4.6` `styx`, lease-proxy & 2FA PIN hardening**: `styx` `pkg_versions_contains` now streams `.versions` line-by-line with no 4 MiB cap and fails closed (`HTTP 500`) on read errors, preventing large-history overwrite bypasses; `lease_proxy_example.py` is emitted whenever `--fir-lease` is configured (including `--fir-shield` builds), defaults to `127.0.0.1:19460`, refuses to start without both `FIRL_PROOF_SECRET` and `SESSION_TOKEN`, and verifies Bearer/cookie auth in constant time (`401` otherwise; do not serve it from a public webroot); `forge-2fa-init` additionally rejects common predictable patterns (`password*`, `qwerty*`, `abcd1234`, `123456*`, etc.).
- **`v1.4.7` 3-Tier Security Architecture Redesign (Tier 1 Poly-VM + MBA v2, Tier 2 Zero-Key `FIR3` / X25519 Lease V3 / WASM `JWE3`, Tier 3 `--fir-enclave` RPC)**:
  - **Tier 1 (Offline Hardened)**: Replaces legacy self-keyed `FIR2` plain-x86 wrapper for offline Linux builds with **Hardened Polymorphic VM + MBA v2** — per-function `HMAC-SHA256(seed, src_hash || fn_id)` independent keys (no global `_fv_m`/`vm_seed`), 64-slot computed-goto runners (`~4.2×` faster than `v1.4.3`: `5.7×` vs `24×` on 20M mod-LCG loop), dual MBA aliases, affine stack encoding, `FPVM_STR` & `FPVM_HOSTCALL` (`galaga.jds` 7/7 functions), and silent anti-debug taint corruption.
  - **Tier 2 (Zero Embedded Keys)**: Native `--fir --external-key` (`FIR3` AEAD: SHA-256 CTR + Encrypt-then-MAC `HMAC-SHA256`, `FIR_EXEC_KEY` at runtime); native `--fir-lease` + `firl-serve` V3 with pure-C11 ephemeral **X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) + AEAD** over TCP, revocable per-user `FIR_USER_TOKEN` (`--user-tokens-file`), per-binary keys `K_bin = HMAC-SHA256(master_key, "JUDECCA-BIN-KEY-V3\0" || bin_id)`, and new `firl-keygen` subcommand (no static `AK`/`MK`, no plaintext `CHALLENGE`/`LEASE`, no `FIR_LEASE` replay); WASM `--target wasm32 --fir-shield` ships a **233 B decoy-only `app.wasm`** (0 user functions/code) + encrypted `payload.enc` (`JWE3` AEAD) served via `firl-web-serve` V3 behind `/api/lease-proof` (random `/dev/urandom` `forge_id` when `--seed` is omitted).
  - **Tier 3 (Server-Side Remote Enclave)**: `--fir-enclave` compiles pure secret functions into a `0600` `.firsrv` bytecode bundle hosted on `firl-serve` / `firl-web-serve` (`POST /rpc`) inside a zero-syscall, 1M-instruction fuel-limited sandbox — **0 bytes of secret logic** exist in the client binary, and revoking `FIR_USER_TOKEN` halts execution immediately.
- **`v1.4.8` Per-`bin_id` ACL, Key Domain Separation, Enclave Export Allowlist, `while` Bound Fix, Proxy & 2FA Hardening**:
  - **Per-`bin_id` Token ACL Binding**: `firl-serve` requires tokens bound to specific `bin_id`(s) (`<user>:<token>@<bin_id>`, explicit `@*` wildcard, or `--allow-unbound-tokens`), preventing a token issued for app A from leasing or invoking app B.
  - **External-Key Domain Separation**: `--fir --external-key` derives `K_bin` using `"JUDECCA-EXT-KEY-V3\0"`, cryptographically distinct from `--fir-lease`'s `"JUDECCA-BIN-KEY-V3\0"`.
  - **Enclave Function Export Allowlist**: `.firsrv` v2 records `FIR_ENCLAVE_FLAG_PUBLIC`; by default only top-level entrypoints (`main` or client-called boundaries) are externally callable (`--enclave-export <fn1,fn2>` to customize, `--allow-fn <id>` narrowing server-side allowlist intersecting with public exports). *Honest caveat:* functions with a tiny input domain (e.g., a single `u8` argument) can still be enumerated by an authorized caller via black-box queries even inside an enclave — design enclave interfaces around wide inputs/context and rate limits.
  - **Fixed `.jds` `while` Loop 255-Iteration Cap**: `word u64` `.jds` `while` loops without `max <N>` now lower with a `1,000,000,000` bound + early `:break;`, so enclave, VM, and native loops run accurately past 255 iterations (and hit the 1M-step fuel limit cleanly on runaway loops instead of silently returning iteration 255).
  - **`lease_proxy_example.py` Hardening**: `Origin` header is now mandatory (`403` when missing or mismatched), and sessions require explicit per-user `bin_id` binding (`SESSION_TOKENS` or `SESSION_TOKEN` + `ALLOWED_BIN_IDS`).
  - **2FA PIN Leetspeak & Keyboard Denylist + `JUDECCA_2FA_STRICT_PIN=1`**: `forge-2fa-init` normalizes leetspeak substitutions (`@`/`4`→`a`, `3`→`e`, `1`/`!`→`i`/`l`, `0`→`o`, `$`/`5`→`s`, `7`→`t`) and rejects expanded keyboard walks and common passwords; setting `JUDECCA_2FA_STRICT_PIN=1` fails closed when unlocking legacy `<8`-char OTP key files (otherwise keeps the existing non-blocking `stderr` warning for backward compatibility).
- **`v1.4.9` Derived External Key, Signed `.firsrv` v3, Universal `while` Bound, Separate Web Proof Domains & 2FA Strength Estimator**:
  - **Derived Per-Binary `FIR_EXEC_KEY`**: `--fir --external-key` now prints and expects the derived per-binary `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)` (never the master key itself), preventing cross-mode key derivation even if an operator reuses a master key.
  - **Signed `.firsrv` v3 & Legacy v1 Removal**: Legacy `.firsrv` v1 bundles are unconditionally rejected; `.firsrv` v3 bundles are authenticated with `HMAC-SHA256` (`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`, auto-generated or derived from `--fir-key-hex`), and unsigned `.firsrv` v2 bundles are rejected by default unless `--allow-unsigned-enclave` is passed.
  - **Accurate `--allow-fn` Semantics**: Documented and enforced `--allow-fn <id>` as a narrowing server-side allowlist (intersection with `FIR_ENCLAVE_FLAG_PUBLIC` public exports — never widens private functions).
  - **Fixed `word u8` `while` Loop 255-Iteration Cap**: All `.jds` `while` loops without `max <N>` (both `word u8` and `word u64`) now lower with a `1,000,000,000` bound + early `:break;`.
  - **Separate `/lease` vs `/rpc` Proof Domains & Threaded `lease_proxy_example.py`**: `firl-web-serve` `POST /rpc` now uses `"JUDECCA-WEB-RPC-V3\0"` (distinct from `/lease`'s `"JUDECCA-WEB-LEASE-V3\0"`), and `lease_proxy_example.py` uses `ThreadingHTTPServer` with per-IP concurrency caps.
  - **Strength-Based 2FA PIN Estimator, Unicode Normalization & Default-Strict Unlock**: `forge-2fa-init` rejects leading/trailing whitespace padding (` `, `\t`, `\r`, `\n`, `\v`, `\f`, `U+00A0`, `U+3000`) and control characters, normalizes fullwidth ASCII, Latin-1 accents, and combining diacritics (`U+0300..U+036F`), detects horizontal/vertical/diagonal/shifted keyboard walks and `Word+Year` / `Word+digits` patterns, and enforces an effective entropy floor (`≥ 40` bits). Unlocking legacy `<8`-char OTP key files is now rejected **by default** unless `JUDECCA_2FA_ALLOW_LEGACY_PIN=1` is set.
- **`v1.4.10` Poly-VM v3, Ephemeral Server Streaming V4 (`FBN4`/`FWM4`), WASM `--fir-enclave`, `--key-out`, Proxy Deadlines & Full 2FA PIN Hardening**:
  - **Poly-VM v3 (K1 Offline Hardening)**: Eliminated the writable `_db` plaintext stack buffer via on-the-fly `.rodata` byte decryption, added offset-bound non-linear immediates + `_ret_ok` sentinel guard (blocking automated trace/oracle probing and linear difference leaks), and introduced a non-zero intact seal `g_fir_ok_seal` + inline per-function `TracerPid` check (blocking 1-write flag zeroing). *Honest caveat:* offline self-contained binaries still execute locally without external secrets, so determined analysts with custom dynamic/symbolic tooling can eventually reverse them.
  - **Ephemeral Server Streaming V4 (K2 & K4 — `K_bin` Never Leaves the Server)**: Native `--fir-lease` now emits a server-hosted signed `.firbin` bundle (`FBN4`) and streams ephemerally X25519-re-encrypted payloads (`op=0x03`, `F4` framing) per execution (static key lease `op=0x01` is disabled by default unless `--allow-static-key-lease` is passed). Web WASM `--target wasm32 --fir-shield` emits a server-hosted signed `.firwasm` bundle (`FWM4`, no static `payload.enc` in public webroot) and `firl-web-serve` `POST /lease` returns a fresh random one-time `session_key` + re-encrypted payload per request (`Cache-Control: no-store`; static `K_bin` is never transmitted). *Honest caveat:* any code executed locally in user or browser RAM (even ephemerally streamed) can still be captured by an authorized user hooking `mmap` or `WebAssembly.instantiate`; use `--fir-enclave` (native or WASM) when secret logic must never enter client RAM.
  - **WASM Tier 3 Enclave (`--target wasm32 --fir-enclave`)**: Ships a decoy `app.wasm` + RPC `loader.js` executing pure secret functions on `firl-web-serve` `POST /rpc`, leaving **0 bytes of secret logic in the browser**.
  - **`--key-out <path>` (`0600`)**: Writes `FIR_EXEC_KEY` / `FIRL_ENCLAVE_KEY_HEX` directly to a `0600` file instead of printing secrets to `stderr` or CI logs.
  - **`lease_proxy_example.py` Hardening**: Enforces a strict `3.0 s` total-request wall-clock deadline (defeating distributed slow-drip exhaustion), `MAX_PER_IP = 4`, and per-token `:lease` / `:rpc` scope separation.
  - **2FA PIN Hardening & Full Unlock Policy**: Rejects invisible Unicode format characters (`Cf` category: `U+00AD`, `U+034F`, `U+061C`, `U+115F`/`U+1160`/`U+180E`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+206F`, `U+3164`, `U+FE00..U+FE0F`, `U+FEFF`, `U+FFA0`, `U+E0100..U+E01EF`), strips internal spaces/emojis/separators to catch obfuscated weak patterns, detects calendar dates, Dvorak / alternating-row keyboard walks, brand/device stems, and sequential Hangul syllables (while accepting genuine non-sequential Korean passphrases), and enforces the **full strength policy** on OTP key file unlock (`JUDECCA_2FA_ALLOW_LEGACY_PIN=1` to bypass).
- **`v1.4.11` Poly-VM v4, Watermarked Streaming V5 (`FBN5` Poly-VM PIC / `FWM5` X25519 WASM), Forensic Leak Tracing (`firl-trace-watermark`), Enclave Account Rate Limits, Default-Safe `--key-out` & 2FA PIN v3**:
  - **Tier 1 Poly-VM v4**: Adds raw inline x86-64 syscalls (immune to `LD_PRELOAD` libc hooks on `syscall`/`getenv`/`prctl`/`setrlimit`), homomorphic affine stack encoding `E(v) = (v * A + B) mod 2^64` (constants never materialized in plaintext during `PUSH_U64`/`EQ`/`ADD`/`SUB`), and fast encrypted `.rodata` stream decryption restoring speed from `15×` down to `~4–6×`.
  - **Tier 2 Native Streaming V5 (`FBN5` `.firbin`)**: Streamed payload is now a freestanding PIC **Poly-VM v4** binary (no longer plaintext x86-64), executed by a raw inline-syscall runner (`mmap`/`mprotect`/`munmap` + anti-debug), while `firl-serve` stamps a **per-customer live watermark** (`wm_bc_mask` bytecode re-masking + split-constant shares) into every customer's stream.
  - **Web WASM V5 (`FWM5` `.firwasm`)**: `loader.js` + `firl-web-serve` perform **ephemeral X25519 key exchange** (`session_key` is NEVER sent in the HTTP `/lease` JSON response — saved HAR/proxy logs cannot decrypt offline), WASM constants are split/obfuscated, and `firl-web-serve` stamps a **per-user live 10-byte SLEB128 split-constant watermark** into the `.wasm` in server RAM.
  - **Forensic Leak Tracing (`firl-trace-watermark`)**: Extracts the embedded customer watermark from a leaked native RAM dump or leaked `.wasm` and pinpoints the exact leaking customer token or `user_id` for immediate revocation. *Honest caveat:* local RAM execution can still be dumped by a determined authorized user with custom kernel/`ptrace`/browser tooling (watermarking provides leak attribution and Poly-VM v4 raises reversing cost after a dump; use `--fir-enclave` when secret logic must never enter client RAM).
  - **Tier 3 Enclave Per-Account Rate Limiting**: `firl-serve` and `firl-web-serve` enforce per-token / per-`user_id` RPC rate limits + rapid enumeration anomaly alerts (in addition to IP limits).
  - **Default-Safe `--key-out <path>` (`0600`)**: `--external-key` and auto-generated `--fir-enclave` keys now **require `--key-out <path>` by default** (refusing to print secrets to `stderr` unless `--print-key-unsafe` is explicitly passed).
  - **2FA PIN v3**: Adds Cyrillic/Greek confusable-to-ASCII normalization, expanded date variants (English month names, Korean/CJK dates, 2-digit years, `2kYY`), Korean Dubeolsik Jamo keyboard walks, and reversed+leet detection, while achieving `0 / 10,000` false rejections on random strong 8-char PINs and `0 / 30` on natural Korean passphrases.
- **`v1.4.12` Structurally Unique Per-User Compiler (`--forge-seed`)**:
  - **Reproducible official release & per-seed fixed point**: Official release binaries built without `--forge-seed` remain 100% bit-identical (`B1 == B2`) for public SHA-256 verification. Forging your own private compiler via `judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]` bakes a compile-time structural profile directly into `my_judeccaFIR` while **still verifying `B1 == B2` fixed-point reproducibility for your seed**.
  - **Compile-time structural families baked into `my_judeccaFIR`**:
    - **4 bijective VM stack encoding families** (`F0` pure affine, `F1` bit-rotated affine, `F2` XOR-sandwich affine, `F3` byte-swapped XOR affine)
    - **4 bytecode stream decryption formulas** (`F0`–`F3`) with compiler-unique multipliers and rotations
    - **4 MBA algebraic identity families** (`F0`–`F3`)
    - **4 `g_fir_ok_seal` derivation formulas** (`F0`–`F3`) + **6 raw-syscall anti-debug check permutations** (`P0`–`P5`)
    - **3 WASM constant-splitting families** (`F0` XOR, `F1` ADD/SUB, `F2` mixed XOR+ADD)
  - **Baked-in compiler domain binding (`.j9` & `forge-bind`)**: A `.j9` sealed by `my_judeccaFIR` only unlocks on `my_judeccaFIR` — even if both `.j9` AND `--seed` leak, the official `judeccaFIR` binary or another forged compiler silently executes the decoy (pass `--standard-domain` to opt out for portable `.j9` files).
  - **Non-secret Forge Fingerprint & default-safe `--key-out`**: `./my_judeccaFIR --version` displays the public structural fingerprint `judeccaFIR 1.4.12 (forge=<8-hex>, enc=F<n>, ks=F<n>, mba=F<n>, guard=P<n>)`. Using `--forge-seed auto` requires `--key-out <path>` (`0600`) by default (`--print-key-unsafe` opt-in).
  - **Honest security & operational guidance**: Treat your forged compiler binary (`my_judeccaFIR`) as a **private build tool** (do not publish it, since it embeds your structural forge constants). Forging a structurally unique compiler breaks public-source-derived tooling and increases single-binary reversing cost, while **not** making a local offline binary mathematically unbreakable against dedicated black-box dynamic analysis — use **Tier 2 V5** (Poly-VM + live customer watermarking) and **Tier 3** (`--fir-enclave`) according to your threat model.
- **`v1.4.13` Recursive Poly-VM v4 Performance Fix**:
  - **Out-of-line cold guard (`_fv_guard_*`)**: Moved per-function raw-syscall `TracerPid` + `FNV-1a-64` bytecode integrity verification into an out-of-line cold guard (`_fv_guard_*`) invoked unconditionally on call `#0` and sampled every `4,096` calls thereafter (permanently poisoning `g_fir_ok_seal` on detection).
  - **Loop-aware keystream evaluation**: Straight-line and recursive functions (`!has_loop`) now decrypt on the fly without per-call 264 B `_kp` rebuild/scrub or unused `_lrem` stack frame overhead.
  - **Eliminated recursive syscall bottleneck**: `fib(34)` under `--fir --shield=max` now finishes in milliseconds instead of minutes, with zero regression on loop throughput and full call-`#0` + periodic anti-debug/integrity protection.
- **`v1.4.14` VM-Internal Encoded Self-Recursion**:
  - **Internal homomorphically encoded call frame stack (`_fr_pc`, `_fr_loc`, `_fr_lp`)**: Self-recursive Poly-VM v4 functions execute up to depth `64` directly inside the VM, eliminating C-ABI call/re-entry overhead, per-call key reconstruction, and plaintext argument/return decoding across recursive boundaries (keeping recursive arguments and intermediate return values in homomorphic `E(v)` form end-to-end).
  - **In-VM guard sampling & frame scrubbing**: Invokes `_fv_guard_*` periodically every `16,384` internal calls (poisoning both `g_fir_ok_seal` and active `_A`/`_B` on detection) and scrubs internal call frames on exit.
  - **Seamless C-stack fallback**: Recursion depth `>= 64` transparently falls back to the C call stack without changing function semantics.
- **`v1.4.15` Procedural Compiler Synthesis, 6-Round Non-Linear Bijective Constant Comparison & Super-Opcode Fusion**:
  - **Procedural Pipeline Synthesis (`--forge-seed`)**: Replaces the fixed 4-way `F0..F3` switch with compile-time synthesis of **4-stage invertible stack wrappers** (`WRAP`/`UNWRAP` from 6 bijective primitives: `rotl`, `xor`, `add`, self-inverse `x^=(x>>S)`, `bswap64`, and odd-`mul` with exact inverse), **6-round non-linear bijections**, and **seed-varied super-opcode masks & operand layouts** — defeating fixed-template scripts derived from public source.
  - **6-Round Non-Linear Bijective Constant Comparison (`FPVM_BIJ_EQ`/`NE`)**: Transforms `x == CONST` / `x != CONST` into `P_site(x) == P_site(CONST)` using a guaranteed collision-free 64-bit bijection with per-site salt (active on both official and forged builds, Tier 1 and Tier 2 PIC) so neither `CONST` nor `E(CONST)` ever appears in bytecode or CPU registers.
  - **Super-Opcode Fusion**: Fuses hot patterns (`loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`) inside the 64-slot randomized ISA (both Tier 1 and Tier 2 PIC), cutting VM dispatch overhead on loops and recursion while varying operand layouts per `--forge-seed`.
  - **Honest security boundary**: Defeats public-source generic tools and linear/differential constant tracing, raising single-binary reversing to dedicated SMT/symbolic effort, while offline binaries remain fundamentally reversible with sufficient time/compute — use `--fir-enclave` when secret logic must never enter client RAM.
- **`v1.4.16` Cryptographic One-Way Constant Comparison (`_fv_owh128`) & 128-Bit Tardos Collusion-Resistant Watermarking**:
  - **True One-Way 128-Bit Custom-IV SHA-256 Constant Comparison (`_fv_owh128`)**: Replaces the step-by-step invertible 6-round bijection (`v1.4.15`) with a **64-round Davies-Meyer Custom-IV SHA-256 one-way hash** (128-bit digest, per-site salt, masked round constants & `--forge-seed`-synthesized custom IVs — zero standard SHA-256 signatures; forged `--version` tag upgraded to `synth=W4H128`). High-entropy 64-bit constants cannot be inverted algebraically or via SMT solvers even from decompiled C (`2^64` brute-force required, `2^-128` collision probability), with **`0%` slowdown** on loop/recursion benchmarks. *(Honest caveat: tiny 8-bit inputs such as `u8 == 173` remain brute-forceable over 256 values by information theory.)*
  - **128-Bit Tardos Collusion-Resistant Fingerprinting (`FBN5` Native & `FWM5` Web) + Z-Score Accuser (`firl-trace-watermark`)**: Embeds **128 binary Tardos fingerprint sites** inside Native `FBN5` encrypted Poly-VM bytecode (indistinguishable dual-opcode variants `ADD`/`ADD_B`, `XOR`/`XOR_B`, `SUB`/`SUB_B`) and Web `FWM5` WASM (128 live secret-pair sites). Even when two colluding customers (Alice + Bob) diff their copies and wipe/scramble every differing byte while preserving execution, the ~64 identical positions survive intact and `firl-trace-watermark` attributes both colluders via integer Z-score (`Z >= +3.80σ`, zero `libm`, zero false accusations across innocent users).
- **`v1.5.0` Judecca Variant Forge (`.jvar` Mode A Security Variants & Mode B Derivative Language Spawning)**:
  - **Private Declarative Blueprint (`.jvar`, mode `0600`)**: `judeccaFIR variant-init my_secret.jvar [--name ...] [--ext ...] [--dialect auto|none] [--topology 0..3|auto] [--hash 0..2|auto] [--bc-framing 0..3|auto] [--wrap-steps 4..8] [--mix-rounds 2..8]` creates a declarative zero-shell, zero-C-injection blueprint that drives structural compiler/VM/language synthesis while keeping `B1 == B2` fixed-point reproducibility for your `.jvar`.
  - **Mode A — Drop-in `.jds` Security Variant (`selfc build-standalone ./my_compiler --variant my_secret.jvar`)**: Keeps existing `.jds`/`.jjs` source 100% compatible while transforming the compiler and output binaries across **4 VM dispatch topologies** (`T0` computed-goto, `T1` obfuscated affine switch state-machine, `T2` 2-stage split-table threaded dispatch, `T3` TOS-register-cached hybrid VM — all preserving super-opcodes, VM-internal encoded self-recursion, and out-of-line cold `_fv_guard_*`), **4..8-step synthesized encoding algebra** (`wrap_chain` over `rotl`, `rotr`, `add`, `xor`, `odd-mul`, `xorshift`, `bswap`, `half-feistel` with automatic mathematical inversion), **3 cryptographic one-way hash families + 2..8 custom `.jvar` mix rounds (`mix_chain`)** (`H0` 64-round Custom-IV SHA-256, `H1` 12-round Custom-IV BLAKE2s-256, `H2` 20-round Custom-IV ChaCha/ARX Davies-Meyer — 128-bit digests with zero standard crypto constants), **4 bytecode framing modes (`bc_framing` `0..3`)**, and **custom wire/container magics + header field permutation (`hdr_perm` `0..5`)** replacing `FBN5`/`FWM5`/`FIR3`/`.j9` domain with **`0` `Judecca`/`FIR` strings** in variant output binaries.
  - **Mode B — Full Derivative Language / Dialect Spawn (`spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang`)**: Spawns a standalone `B1 == B2` self-hosted derivative compiler (`libc.so.6` only) + detached self-rebuildable source tree (`./nova-lang/src/`) + starter sample (`hello.nv`) + comment/string-aware migrator (`./nova-lang/nova migrate app.jds -o app.nv [--reverse]`). Lexer-stage keyword mapping (`strict_dialect = 1` default rejects stock `.jds`, optional `--compat-jds`) preserves native, Poly-VM, WASM, Tier 2 Tardos streaming, Tier 3 enclave, OpenGL/Vulkan, LSP, TUI, and Native Studio GUI inside the spawned language.
  - **Honest security positioning**: Variant Forge eliminates the open-source "free blueprint" weakness and raises reversing effort up to **closed-source blind-reversing parity**; local-RAM dynamic analysis on an attacker's own CPU and tiny-domain (8-bit) brute-force still remain physical/cryptographic limits, which is why **Tier 2 128-bit Tardos collusion watermarking** and **Tier 3 `--fir-enclave`** remain essential for high-value secrets. See [Judecca Variant Forge](docs/Variant-Forge.md).
- **`v1.5.1` Poly-VM & Variant Performance Engine + Selective Function Virtualization**:
  - **Boundary-Wrapped Homomorphic Hot ALU (default ON) + `--wrap-every-op` (opt-in paranoia)**: Keeps Variant Forge's 4..8-stage `wrap_chain` on bytecode constants, entry/return ABI, compare operands, and cross-call boundaries while hot stack/local ALU stays in homomorphic affine `E(v) = A*v + B` (**zero plaintext in `_st[]`/`_loc[]`**), eliminating the ~2.5× Variant loop penalty. Pass `--wrap-every-op` to restore per-ALU wrapping whenever maximum inner-loop wrapping is preferred over throughput.
  - **Ephemeral Pre-Decoded Direct-Threaded VM (`--vm-fast` / `FIR_VM_FAST=1`)**: Decodes loop/recursive function bytecode once on top-level entry into a stack-local table with encrypted `E(c)` immediates and masked handler dispatch, wiped with `memzero` on return, while preserving `_fv_owh128` one-way constant comparisons and cold direct-syscall `_fv_guard_*`. *(Honest trade-off: while constants remain encrypted `E(c)` and handler pointers remain XOR-masked and coupled to `g_fir_ok_seal`, Tier 1 `--vm-fast` retains that sealed pre-decoded table in process RAM across calls (Tier 2 PIC wipes its stack-local frame on return).)*
  - **Arithmetic Super-Opcode Fusion (`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) & Verified Branchless Binary Fast Path (always ON)**: Fuses hot immediate arithmetic sequences inside the randomized ISA and accelerates binary operations on a verified branchless path, cutting arithmetic loop dispatch count with **zero security loss**.
  - **Selective Function Virtualization (`--fir-only <fn1,fn2,...>` & `--fir-exclude <fn1,fn2,...>`)**: Runs hot compute/render loops at raw native C speed while wrapping only selected secret/license/anti-cheat functions in full Poly-VM + Variant Forge inside the same binary — with **strict typo rejection** (errors if any listed function does not exist) and **non-empty shield enforcement** (prevents accidentally building an unshielded binary). *(Honest trade-off: excluded functions compile to ordinary native machine code, so keep all sensitive logic inside the shielded set or Tier 3 `--fir-enclave`.)*
- **`v1.5.2` `.jds` Surface Language Completeness, Strict Semantic Diagnostics & `--vm-fast` Shielded Leaf-Helper Inlining**:
  - **`.jds` Surface Language Completeness (`runtime/fir_surface_desugar.c`)**:
    - **`struct` & `impl` methods**: Zero-overhead SROA (Scalar Replacement of Aggregates) supporting `self`, field access/mutation, and trailing commas across `word u64` & `word u8`, native, `--fir`, `--vm-fast`, and Variant Forge.
    - **`enum` (`S::B` & `S.B`) & `match`**: Full expression and statement forms with `_` wildcard, `|` multi-patterns, trailing commas, and single-evaluation scrutinees.
    - **Fixed-size arrays & built-in dynamic byte buffers**: Stack scalar-expanded fixed arrays (`let mut a = [0; 8];`, `let a: [word; 4] = [1, 2, 3, 4];`, `a[i]`, `a[i] = v`, `a.len()`, up to `N <= 64`, bounds-safe) plus built-in dynamic buffers `bytes_new_u16` / `bytes_get_u16` / `bytes_set_u16` / `bytes_len_u16` that work even without `--with-stdlib`.
    - **True short-circuit `&&` / `||`, `assert(cond)` & type-aware `print(...)`**: Right-hand operands of `&&`/`||` are never evaluated when short-circuited; `assert(cond)` prints the failing line to `stderr` and exits non-zero when false (native & `--fir`); `print("hello")` prints actual text (`hello`) while `print(n)` prints integer values.
    - **Honest integer semantics**: `word u64` uses unsigned 64-bit wraparound arithmetic (`word u8` uses unsigned 8-bit wraparound) with safe div-by-zero / mod-by-zero returning `0` (`7 / 0 == 0`).
  - **Strict Semantic Diagnostics (`check` + `build` + `run`)**:
    - **Exact `file:line:col` syntax error locations** (replacing generic `1:1: surface normalization failed`).
    - **Strict call-site arity checks (`E3001`)**: catches argument count mismatches (e.g., `add(1)` for `fn add(a, b)`) in both `check` and `build`.
    - **Strict lexical-scope undefined variable checks (`E3002`)**: catches undefined identifiers (e.g., `nope`) in `check` before C codegen.
  - **`--vm-fast` Shielded Leaf-Helper Inlining & Sealed Key-Schedule Cache**: Automatically fuses small pure shielded helper functions into shielded callers inside encrypted Poly-VM bytecode and caches sealed per-function affine keys on call `#0`, dramatically accelerating helper-heavy workloads (such as fixed-point Mandelbrot) under full `--fir --vm-fast` without excluding functions or weakening protection.
- **`v1.6.0` `.jds` Language Power-Up (`i64`/`f64`, Large Arrays, Multi-File `import` & >65KB Surface), Built-In Ed25519 Signing, `styx` Hardening, Real Windows/ARM64 Cross-Targets & Boundary Hardening Tools**:
  - **`.jds` Language Power-Up**:
    - **First-class signed `i64` & IEEE-754 `f64` (zero `libm`)**: Supports signed `i64` (`let x: i64 = -42;`, signed `< <= > >= / % >>`, `print(x)` prints `-42`, safe div/mod-by-zero returning `0` & UB-free `INT64_MIN` handling) and IEEE-754 `f64` (`let pi: f64 = 3.14;`, `+ - * / == != < <= > >=`, unary `-`, `f64()` / `i64()` / `u64()` casts, `print(pi)` prints `3.14`, **zero `libm` dependency**), while preserving 100% backward compatibility with unsigned `word u64` / `u8`.
    - **Large fixed arrays (`N > 64`, up to `65,536`)**: `[0; 1024]` and `[0.0; 4096]` automatically lower to standalone bounds-checked buffers without requiring `--with-stdlib`, while `N <= 64` retains zero-heap scalar SROA.
    - **Multi-file `import "rel/path.jds";` & >65KB surface support**: Relative module imports with path-traversal and cycle rejection plus diamond deduplication, paired with chunked surface normalization lifting the previous 65,534-byte single-file surface limit.
  - **Operations, Built-In Ed25519 Release Signing, `styx` Hardening & Real Cross-Targets**:
    - **Built-in RFC 8032 Ed25519 signing (`sig-keygen`, `sig-sign`, `sig-verify`)**: Zero-dependency release and artifact signing (`libc.so.6` ONLY); release tarballs and `SHA256SUMS.txt` ship with `.sig` files verifiable via `judeccaFIR sig-verify`.
    - **`styx` Hardening (H8 + multi-IP fairness)**: Adds `--pin-pubkey`, `--pin-sha256`, `--require-pinned-key` (`STYX_REQUIRE_PINNED=1`), Ed25519 registry signature verification, `~/.styx/trusted_keys` TOFU mismatch fail-closed (`E5032`), plus a 128-client cap, `/24`-subnet cap, and slow-header eviction in `styx serve`.
    - **Real runnable cross-targets (`--target windows-x86_64` & `--target aarch64-linux`)**: Automatically compiles real runnable Windows x86-64 PE32+ `.exe` binaries via `x86_64-w64-mingw32-gcc` (or `FIR_CC_WINDOWS`, including `--fir --shield=max` with Win32 `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` + `FNV-1a` integrity) and real Linux AArch64 ELF64 binaries via `aarch64-linux-gnu-gcc` (or `FIR_CC_AARCH64`), failing closed with installation guidance if the cross-compiler is absent (`--allow-experimental-stub` preserved for stub containers; `aarch64-macos` remains experimental/stub).
  - **Boundary Hardening Tools**:
    - **`judeccaFIR security-audit <file.jds> [--json]` & `--strict-secret-entropy`**: Static low-entropy secret detector (`W4001` / `E4001`) flagging `<= 16-bit` secret equality comparisons in Tier 1 offline builds and recommending `>= 64-bit` secrets or Tier 3 `--fir-enclave`.
    - **Tier 3 Enclave adaptive probe lockout (`--enclave-probe-limit N`, default `32`/60s)**: Detects unique-argument enumeration sweeps (e.g., 8-bit `0..255` oracle scraping) and applies progressive temporary lockout (`ERR_PROBE_LOCKOUT` / HTTP `429`) without penalizing normal repeated calls.
    - **Opt-in timing-anomaly anti-step guard (`--anti-step` / `FIR_ANTI_STEP=1`)**: Monotonic clock check inside cold `_fv_guard_*` (direct Linux syscall `228` / Win32 `QPC`) detecting single-stepping or heavy emulation slowdowns (`> 250 ms`) and silently poisoning `g_fir_ok_seal`.
    - **Honest security boundary**: `--anti-step`, `security-audit`, and `--enclave-probe-limit` harden against dynamic stepping, low-entropy mistakes, and oracle scraping, while never claiming to break local-RAM physics or tiny-domain offline brute-force math.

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
  S --> B2["Real Cross-Targets (v1.6.0)<br/>Win64 PE32+ (.exe) · AArch64 ELF64"]
  S --> B3["3-Tier Shield & Variant Forge (v1.6.0)<br/>Poly-VM v4 (T0–T3 · Selective · --vm-fast · --anti-step) · Stream V5 · Enclave"]
  S --> B4["Stdlib 24 Hostcalls<br/>f64 · FS · TCP · GUI"]
```

---

## Try It Yourself — Reproducible Proofs (No Rust Required)

### 1. Download & Verify the `v1.6.0` Standalone Compiler (`libc.so.6` only)
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/judeccaFIR-v1.6.0-linux-x86_64.tar.gz
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt.sig
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf judeccaFIR-v1.6.0-linux-x86_64.tar.gz
./judeccaFIR --version   # -> judeccaFIR 1.6.0
# Optional: verify Ed25519 release signature with the published public key
./judeccaFIR sig-verify SHA256SUMS.txt SHA256SUMS.txt.sig <release-pubkey-hex>
```

### 2. Spawn a Private Variant (`.jvar` Mode A / Mode B), Forge (`--forge-seed`) & Prove Personal Forge Isolation
```bash
# Variant Forge: initialize a private 0600 declarative .jvar blueprint (zero shell / zero C injection)
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4

# Mode A: drop-in .jds security variant compiler (do NOT publish ./my_compiler)
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar

# Mode B: spawn a full standalone B1 == B2 derivative language & source tree (e.g. nova / .nv)
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang
./nova-lang/nova migrate examples/galaga.jds -o ./nova-lang/galaga.nv

# Or use lightweight --forge-seed procedural synthesis (do NOT publish ./my_judeccaFIR)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)

printf '%%u8;\n:main<> -> word { 77; };\n' > /tmp/real.jud
printf '%%u8;\n:main<> -> word { 13; };\n' > /tmp/decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

./judeccaFIR forge-seal   /tmp/real.jud /tmp/decoy.jud "$SEED_A" /tmp/secret.j9
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_A" /tmp/out_a.jud   # -> 77 (authentic owner)
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_B" /tmp/out_b.jud   # -> 13 (silent decoy)
```

### 3. Build Across the 3 Security Tiers (Offline Poly-VM v4, Zero-Key `FIR3` / Streaming V5, Native & WASM Enclave)
```bash
# Tier 1 — Offline Hardened (Hardened Polymorphic VM v4 + MBA v2, raw inline syscalls, affine stack)
./judeccaFIR build app.jds --fir --seed "$SEED_A" -o app_tier1
./judeccaFIR build app.jds --fir --shield=max --seed "$SEED_A" -o app_tier1_max
./judeccaFIR build examples/galaga.jds --with-stdlib --fir -o galaga_tier1

# Tier 1 (v1.5.1–v1.6.0) — Selective virtualization, --vm-fast, --wrap-every-op, --anti-step & security-audit
./judeccaFIR security-audit app.jds [--json]
./judeccaFIR build app.jds --fir --strict-secret-entropy --anti-step -o app_hardened
./judeccaFIR build app.jds --fir --fir-only check_license,verify_key -o app_selective
./judeccaFIR build app.jds --fir --fir-exclude render_frame,physics_step -o app_fast_render
./judeccaFIR build app.jds --fir --vm-fast -o app_vm_fast
./my_compiler build app.jds --fir --wrap-every-op -o app_wrap_all

# Tier 2A — External-Key FIR3 AEAD (0 key bytes in binary; --key-out required by default)
./judeccaFIR build app.jds --fir --external-key --key-out app_ext.key -o app_ext
FIR_EXEC_KEY="$(cat app_ext.key)" ./app_ext

# Tier 2B — Watermarked Streaming V5 (FBN5 Poly-VM v4 PIC .firbin; 128-bit Tardos collusion-resistant fingerprint)
./judeccaFIR firl-keygen   # generate X25519 server keypair (see ./judeccaFIR --help for server flags)
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 -o app_leased
FIR_USER_TOKEN="<user-token>" ./app_leased

# Tier 2C — WASM Shield V5 (233 B decoy app.wasm + FWM5 X25519 .firwasm + 128-bit Tardos fingerprint)
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-shield --web-out dist_web

# Forensic Leak Attribution (single-leaker or 2-user collusion Z-score Z >= +3.80σ)
./judeccaFIR firl-trace-watermark --dump leaked.bin --key-hex "$KEY" --user-tokens-file tokens.txt

# Tier 3 — Server-Side Remote Enclave (0 bytes of secret logic in native binary or browser)
./judeccaFIR build app.jds --fir-enclave --key-out enclave.key -o app_enclave
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-enclave --web-out dist_enclave

# Real runnable Windows PE32+ (.exe) & Linux AArch64 ELF64 cross-compiles (v1.6.0)
./judeccaFIR build app.jds --fir --shield=max --target windows-x86_64 -o app.exe   # uses x86_64-w64-mingw32-gcc / FIR_CC_WINDOWS
./judeccaFIR build app.jds --fir --target aarch64-linux -o app_arm64              # uses aarch64-linux-gnu-gcc / FIR_CC_AARCH64
# Optional stub container fallback when no cross-compiler is installed:
./judeccaFIR build app.jds --fir --target windows-x86_64 --allow-experimental-stub -o app_stub.exe
```

### 4. Rebuild the Compiler Itself & Run Zero-Rust Tests
```bash
make selfhost   # rebuilds ./judeccaFIR from compiler-self/*.jud (B1 == B2)
sha256sum ./judeccaFIR
# -> 308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7
make test       # runs the end-to-end test suite with 0 calls to rustc/cargo
```

---

## Measured Benchmarks

### Tier 1 Hardened Poly-VM + MBA v2 (`20M` mod-LCG tight loop, `v1.4.7` vs `v1.4.3`)

| VM Engine | Overhead vs Native | Speedup vs `v1.4.3` | Notes |
|---|---:|---:|---|
| **`v1.4.7` Tier 1 Hardened Poly-VM + MBA v2** (`--fir` / `--shield=max`) | **`5.7×`** | **`~4.2×` faster** | 64-slot computed-goto runners, per-fn `HMAC-SHA256` keys, dual MBA aliases, affine stack, `FPVM_STR` / `FPVM_HOSTCALL` (`galaga.jds` 7/7 fn) |
| `v1.4.3` 46-Handler Polymorphic Stack-VM (`--with-stdlib --shield=max`) | `24×` | `1.0×` (baseline) | Legacy single-runner switch loop |

### Historical Startup & Unseal Baselines (`gcd(48, 18) + 100`, 50-run median)

| Target | Binary Size | Median Execution Time | Notes |
|---|---:|---:|---|
| **Legacy `FIR2` (`v1.4.3`–`v1.4.6` `--fir`, no VM)** | `18.2 KB` | `0.670 ms` | Historical whole-blob x86-64 container (replaced by Tier 1 Poly-VM + MBA v2 for offline Linux `--fir` in `v1.4.7`) |
| **C (`cc -O2`)** | `15.6 KB` | `0.757 ms` | Unprotected baseline |
| **JUDECCA CLI (`run` + dual `.j9` unseal)** | — | `1.193 ms` | `+0.018 ms` (18 µs) unseal overhead |
| **Python 3** | — | `20.256 ms` | Baseline |

> **Note:** In `v1.4.7`, offline Linux `--fir` builds no longer use the legacy self-keyed `FIR2` plain-x86 wrapper; they compile into the Tier 1 64-slot computed-goto Hardened Polymorphic VM + MBA v2 (`5.7×` vs `24×` in `v1.4.3` on the 20M mod-LCG loop). In `v1.4.13`, moving per-function raw-syscall `TracerPid` + `FNV-1a-64` integrity verification into an out-of-line cold guard (`_fv_guard_*`, call `#0` + every `4,096` calls) and adding loop-aware on-the-fly keystream evaluation (`!has_loop`) eliminates the recursive syscall bottleneck (`fib(34)` under `--fir --shield=max` finishes in milliseconds instead of minutes) with zero regression on loop throughput. In `v1.4.14`, VM-internal encoded self-recursion executes self-recursive Poly-VM v4 functions up to depth `64` directly inside the VM via homomorphically encoded frames (`_fr_pc`, `_fr_loc`, `_fr_lp`), eliminating C-ABI call/re-entry overhead, per-call key reconstruction, and plaintext argument/return decoding across recursive boundaries (keeping recursive arguments and intermediate returns in `E(v)` end-to-end, sampling `_fv_guard_*` every `16,384` internal calls to poison both `g_fir_ok_seal` and active `_A`/`_B`, scrubbing frames on exit, and falling back seamlessly to the C call stack at depth `>= 64`). In `v1.4.15`, **super-opcode fusion** (`loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`) inside the 64-slot randomized ISA (both Tier 1 and Tier 2 PIC) further reduces VM dispatch overhead on loops and recursion alongside **6-round non-linear bijective constant comparison (`FPVM_BIJ_EQ`/`NE`)** and **`--forge-seed` procedural pipeline synthesis**. In `v1.4.16`, **`_fv_owh128`** replaces the invertible 6-round bijection with a **64-round Davies-Meyer Custom-IV SHA-256 one-way hash** (128-bit digest, per-site salt, masked round constants & `--forge-seed`-synthesized custom IVs) with **`0%` slowdown** on loop/recursion benchmarks, and Streaming V5 adds **128-bit Tardos collusion-resistant watermarking** (`FBN5` & `FWM5`). In **`v1.5.0`**, **Judecca Variant Forge (`.jvar`)** generalizes the VM across **4 dispatch topologies (`T0`–`T3`)**, **4..8-step synthesized encoding algebra (`wrap_chain`)**, **3 one-way hash families (`H0` SHA-256 / `H1` BLAKE2s-256 / `H2` ChaCha/ARX) + 2..8 custom mix rounds (`mix_chain`)**, and **4 bytecode framings + custom wire magics** — preserving super-opcodes, VM-internal encoded self-recursion, and out-of-line cold `_fv_guard_*` across every topology. In **`v1.5.1`**, **boundary-wrapped homomorphic hot ALU** (default ON) keeps Variant Forge's 4..8-stage `wrap_chain` on constants, ABI, compares, and cross-call boundaries while keeping hot stack/local ALU in homomorphic affine `E(v)` (eliminating the ~2.5× Variant loop penalty; `--wrap-every-op` restores per-ALU wrapping), **arithmetic super-opcode fusion (`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) + verified branchless binary fast path** (always ON) cuts loop dispatch count with zero security loss, **`--vm-fast` / `FIR_VM_FAST=1`** adds an opt-in ephemeral pre-decoded direct-threaded VM (stack-local table with encrypted `E(c)` immediates, masked handler dispatch, `memzero` wipe on return; honest trade-off: an ephemeral pre-decoded frame lives on the stack during execution), and **`--fir-only` / `--fir-exclude`** enable selective function virtualization (raw native C speed for hot loops + full Poly-VM/Variant protection for secret functions, with strict typo rejection and non-empty shield enforcement). In **`v1.5.2`**, `--vm-fast` further adds **shielded leaf-helper inlining** (automatically fusing small pure shielded helper functions into shielded callers inside encrypted Poly-VM bytecode) and a **call-`#0` sealed key-schedule cache**, dramatically accelerating helper-heavy workloads (like fixed-point Mandelbrot) under full `--fir --vm-fast` without excluding functions or weakening protection. For zero embedded key bytes or zero client-side secret code, use Tier 2 (`--external-key` / `--fir-lease` / WASM `--fir-shield`) or Tier 3 (`--fir-enclave`).

---

## FAQ — The Questions Everyone Asks

### Q. Is `judeccaFIR` really 0% Rust?
**Yes.** Forensic inspection of the official `v1.6.0` `judeccaFIR` standalone binary (built without `--forge-seed` or `--variant` — 100% bit-identical for all users for public reproducible verification; `--forge-seed` and `--variant` builds also verify `B1 == B2` for their seed/blueprint):

| Check | Result |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` only |
| `nm -C` Rust symbols (`std::`, `core::`, `alloc::`, `panicking`) | **0** (`865` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts (`rustc`, `library/std`, `cargo`, `.rs:`) | **0** |
| Self-rebuild fixed point (`B1 == B2`) | `sha256(B1) == sha256(B2)` = `308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7` |
| Trap test (`rustc` & `cargo` replaced with `exit 99` stubs) | **0 invocations — all builds pass** |

The external host dependency is the system C compiler/linker (`cc`, e.g., GCC or Clang, + `libc`): native Linux `--fir` and `--with-stdlib` builds lower code to temporary C files (`0600`) and compile/link them with `cc` (invoked with `-fno-ident -Wl,--build-id=none` for `--fir`), while self-hosting links the thin OS-boundary driver (`runtime/*.c`). The historical Rust stage-0 seed is archived on [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) for provenance.

### Q. Doesn't being open source give reverse engineers a "free blueprint"?
With stock builds, yes — anyone can inspect the public compiler source. **Judecca Variant Forge (`.jvar`, `v1.5.0`+, accelerated in `v1.5.1`–`v1.6.0`)** solves that structural open-source asymmetry by letting each user spawn their own private compiler/VM/language derivative with private VM dispatch topology (`T0`–`T3`), 4..8-step synthesized encoding algebra (boundary-wrapped on constants/ABI/compares/calls by default in `v1.5.1` to eliminate the ~2.5× Variant loop penalty, with `--wrap-every-op` for opt-in per-ALU wrapping), custom hash family (`H0`–`H2`) + 2..8 mix rounds, custom bytecode framing & wire/container magics (`0` `Judecca`/`FIR` strings in output binaries), and optional dialect keywords — raising open-source up to **closed-source blind-reversing parity**. Honest caveat: local-RAM dynamic analysis on an attacker's own CPU and tiny-domain (8-bit) brute-force remain physical/cryptographic limits (`v1.6.0`'s `security-audit`, `--anti-step`, and `--enclave-probe-limit` harden against low-entropy mistakes, dynamic stepping, and oracle scraping without claiming to break those fundamental limits), which is why **Tier 2 128-bit Tardos collusion watermarking** and **Tier 3 `--fir-enclave`** remain available for high-value secrets. See [Judecca Variant Forge](docs/Variant-Forge.md).

### Q. Does it use LLVM?
**No.** The self-hosting compiler core uses 0 Rust and 0 LLVM. `compiler-self/codegen.jud` and `object.jud` emit x86-64 machine code and ELF64 relocatable objects directly, and `--target wasm32` emits WebAssembly 1.0 directly. Native Linux `--fir` and `--with-stdlib` builds lower to temporary C (`0600`) compiled via your system `cc` (which may be GCC or Clang).

### Q. Can I build real programs with it, or is it just a toy?
You already have first-class signed `i64` & zero-`libm` IEEE-754 `f64`, large fixed arrays up to `65,536`, multi-file `import` & >65KB surface support, filesystem I/O, TCP/HTTPS, 60 FPS SDL2/X11 GUI (`examples/galaga.jds`), Vulkan 3D & OpenGL 3D parity (`vk3d_*` / `gl3d_*`), runtime-verified Linux x86-64 and WebAssembly 1.0 targets plus real runnable Windows x86-64 PE32+ `.exe` & Linux AArch64 ELF64 cross-compilation (`x86_64-w64-mingw32-gcc` / `aarch64-linux-gnu-gcc`, with experimental/stub fallback for `aarch64-macos`), built-in RFC 8032 Ed25519 signing (`sig-keygen`/`sig-sign`/`sig-verify`), a built-in Native Compiler Studio (`judeccaFIR gui`), LSP/JSON diagnostics (`check --json`), `security-audit`, and a code formatter (`fmt`) — all inside one standalone `libc.so.6`-only binary.

### Q. Why doesn't GitHub's language bar say "Judecca" yet?
GitHub Linguist only counts extensions registered in its official dictionary (which requires 200+ unique public repositories using `.jud`/`.jds`). Until then, Linguist skips the 1.1 MB of `.jud` compiler code and counts only the thin `runtime/*.c` and shell test files.

---

## Documentation

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — Full multi-page wiki with sidebar navigation ([English Home](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-en) · [Variant Forge](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Variant-Forge) · [Native Studio & Wizard](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard) · [FFI, OpenGL 3D & Vulkan](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan) · [WebAssembly & `.jjs`](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS))
- **[Getting Started](docs/Getting-Started.md)** — Prerequisites, build, 60-second quickstart, CLI reference
- **[Judecca Variant Forge (`.jvar` Mode A & Mode B)](docs/Variant-Forge.md)** — Private `.jvar` blueprints, 4 VM dispatch topologies (`T0`–`T3`), 4..8-step encoding algebra, 3 one-way hash families + mix rounds, custom wire magics (`0` `Judecca`/`FIR` strings), full derivative language spawning & migrator
- **[Tutorials: Zero to Game](docs/Tutorials-Zero-to-Game.md)** — 4 copy-paste beginner tutorials (calculator -> 25-line 60 FPS GUI app)
- **[JDS Language Reference](docs/JDS-Language-Reference.md)** — Complete `.jds` syntax, types, loops, structs, operators & reserved keywords
- **[Troubleshooting & FAQ](docs/Troubleshooting-and-FAQ.md)** — Instant fixes for common errors (`E1001`, `E2001`, `E3001`, `E3002`, `W4001`/`E4001`, `E5032`, exit `5`)
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost stealth, `word u64;`
- **[Personal Forge (`FIRF1`) & `--forge-seed`](docs/Personal-Forge.md)** — Structurally unique private compiler forging (`--forge-seed`), per-builder 256-bit seed, dual-layer `.j9` sealing & domain binding, `--forge-state`
- **[3-Tier Security, Streaming V5 & Remote Enclave](docs/FIR2-Shield-and-Server-Lease.md)** — Tier 1 Poly-VM v4 + MBA v2, Tier 2 `FIR3` / Watermarked Streaming V5 (`FBN5`/`FWM5`, `firl-trace-watermark`), Tier 3 native & WASM `--fir-enclave` RPC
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
