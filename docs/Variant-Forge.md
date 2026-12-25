# Judecca Variant Forge (`v1.6.0` — `.jvar` Mode A & Mode B)

**Judecca Variant Forge** eliminates the classic open-source **"free blueprint"** weakness. Instead of shipping binaries built with a single publicly documented VM loop, hash routine, container magic, and syntax, Judecca FIR (`v1.5.0`+, accelerated in `v1.5.1`–`v1.6.0`) lets every user author a private declarative **`.jvar` blueprint** (`0600`) and spawn either:

- **Mode A — Drop-in `.jds` Security Variant (`selfc build-standalone ... --variant`)**: Keeps existing `.jds`/`.jjs` source 100% compatible while structurally transforming the compiler, VM dispatch topology, encoding algebra, one-way hash family, bytecode framing, and wire/container magics (`0` `Judecca`/`FIR` strings in output binaries).
- **Mode B — Full Derivative Language / Dialect Spawn (`spawn-variant`)**: Generates a standalone `B1 == B2` self-hosted derivative compiler (`libc.so.6` only) with its own custom language name, extension, lexer-stage dialect keywords, detached self-rebuildable source tree, starter sample, and comment/string-aware migrator.

> **Honest Security Positioning:** Variant Forge raises open-source builds up to **closed-source blind-reversing parity** by removing the attacker's public-source blueprint advantage. However, **local-RAM dynamic analysis on an attacker's own CPU** and **tiny-domain (8-bit, e.g., `u8 == 173`) brute-force** remain fundamental physical and cryptographic limits — pair Variant Forge with **Tier 2 128-bit Tardos collusion-resistant watermarking** for leak attribution and **Tier 3 `--fir-enclave`** when secret logic must never enter client RAM.

---

## 1. Private Blueprint (`.jvar`, Mode `0600`)

A `.jvar` file is a **declarative, zero-shell, zero-C-injection DSL** created with `0600` permissions. The compiler parses `.jvar` parameters into compile-time structural selectors and constants without ever invoking a shell or pasting untrusted C code.

```bash
./judeccaFIR variant-init my_secret.jvar \
  [--name <lang>] \
  [--ext <.ext>] \
  [--dialect auto|none] \
  [--topology 0..3|auto] \
  [--hash 0..2|auto] \
  [--bc-framing 0..3|auto] \
  [--wrap-steps 4..8] \
  [--mix-rounds 2..8]
```

### `variant-init` Parameters

| Flag | Values | Purpose |
|---|---|---|
| `--name` | e.g. `nova` | Derivative compiler & language name (Mode B) |
| `--ext` | e.g. `.nv` | Derivative source file extension (Mode B) |
| `--dialect` | `auto` \| `none` | Generate a private lexer-stage keyword mapping (`auto`) or keep stock `.jds` keywords (`none`) |
| `--topology` | `0..3` \| `auto` | Select one of the **4 VM dispatch topologies** (`T0`–`T3`) |
| `--hash` | `0..2` \| `auto` | Select one of the **3 cryptographic one-way hash families** (`H0`–`H2`) |
| `--bc-framing` | `0..3` \| `auto` | Select one of the **4 bytecode framing modes** (`0..3`) |
| `--wrap-steps` | `4..8` | Depth of the synthesized invertible encoding chain (`wrap_chain`) |
| `--mix-rounds` | `2..8` | Number of custom `.jvar` mixing rounds (`mix_chain`) layered onto the one-way hash |

> **Operational Hygiene:** Keep `my_secret.jvar` (`0600`) offline or in restricted CI secrets — never commit it to public repositories and never publish your forged variant compiler binary. Like the official `v1.6.0` release binary (`B1 == B2` SHA-256 `308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7`), every variant compiler verifies **`B1 == B2` fixed-point reproducibility** deterministically for your `.jvar`.

---

## 2. Mode A — Drop-in `.jds` Security Variant

Compile a private compiler directly from your `.jvar` blueprint while keeping all existing `.jds` and `.jjs` source files 100% compatible:

```bash
# 1) Create a private 0600 blueprint
./judeccaFIR variant-init my_secret.jvar \
  --topology auto --hash auto --bc-framing auto \
  --wrap-steps 6 --mix-rounds 4

# 2) Build your private drop-in security variant compiler (verifies B1 == B2 for your .jvar)
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar

# 3) Compile existing .jds / .jjs projects unchanged — zero Judecca/FIR strings in output
./my_compiler build app.jds --fir -o app_protected
./my_compiler build examples/web_demo.jjs --target wasm32 --fir-shield --web-out dist_web
```

### Structural Transformations Baked Into Mode A & Mode B Compilers

| Subsystem | Variant Forge Synthesis (`v1.6.0`) |
|---|---|
| **4 VM Dispatch Topologies (`--topology 0..3`)** | - **`T0`**: Computed-goto threaded dispatch<br>- **`T1`**: Obfuscated affine `switch` state-machine<br>- **`T2`**: 2-stage split-table threaded dispatch<br>- **`T3`**: TOS-register-cached hybrid VM<br>*All 4 topologies preserve super-opcodes (including `v1.5.1` `MUL_IMM`, `ADD_IMM_S`, `MOD_IMM` & verified branchless binary fast path), VM-internal encoded self-recursion, and out-of-line cold `_fv_guard_*`.* |
| **4..8-Step Synthesized Encoding Algebra (`wrap_chain`) + `v1.5.1` Boundary-Wrapped Hot ALU** | Composes 4 to 8 bijective stages from **`rotl`**, **`rotr`**, **`add`**, **`xor`**, **`odd-mul`**, **`xorshift`**, **`bswap`**, and **`half-feistel`** with **automatic mathematical inversion** (`WRAP`/`UNWRAP`). In **`v1.5.1`** (default ON), `wrap_chain` stays on **bytecode constants, entry/return ABI, compare operands, and cross-call boundaries** while hot stack/local ALU stays in homomorphic affine `E(v) = A*v + B` (**zero plaintext in `_st[]`/`_loc[]`**), eliminating the ~2.5× Variant loop penalty. Pass **`--wrap-every-op`** to restore per-ALU wrapping when explicitly desired. |
| **3 One-Way Hash Families + 2..8 Custom Mix Rounds (`mix_chain`)** | - **`H0`**: 64-round Custom-IV SHA-256 (128-bit digest)<br>- **`H1`**: 12-round Custom-IV BLAKE2s-256 (128-bit digest)<br>- **`H2`**: 20-round Custom-IV ChaCha/ARX Davies-Meyer (128-bit digest)<br>Layered with **2..8 custom `.jvar` mix rounds (`mix_chain`)** and **zero standard crypto constants** (no standard SHA-256, BLAKE2s, or ChaCha IVs or magic strings). |
| **4 Bytecode Framing Modes (`bc_framing` `0..3`)** | Varies encrypted bytecode framing structure so parsers written against stock Judecca fail immediately. |
| **Custom Wire/Container Magics & Header Permutation (`hdr_perm` `0..5`)** | Replaces public `FBN5` / `FWM5` / `FIR3` / `.j9` domain identifiers with private `.jvar`-derived wire/container magics and permuted header field layouts (`hdr_perm` `0..5`), leaving **`0` `Judecca`/`FIR` strings** in variant output binaries. |

---

## 3. Mode B — Full Derivative Language / Dialect Spawn

Spawn a completely independent, self-hosted derivative language and compiler from the same `.jvar` blueprint:

```bash
# Spawn a standalone B1 == B2 derivative language (example: "nova", extension ".nv")
./judeccaFIR spawn-variant \
  --variant my_secret.jvar \
  --name nova \
  --ext .nv \
  --dialect auto \
  --out-dir ./nova-lang
```

### Generated Layout (`./nova-lang/`)

| Output Path | Contents |
|---|---|
| `./nova-lang/nova` | Standalone **`B1 == B2` self-hosted derivative compiler** (`libc.so.6` ONLY, 0% Rust, 0 LLVM in core) |
| `./nova-lang/src/` | **Detached self-rebuildable source tree** so your derivative toolchain can evolve and rebuild itself independently |
| `./nova-lang/hello.nv` | Ready-to-run starter sample written in your spawned dialect |
| `./nova-lang/nova migrate` | Built-in **comment- and string-aware bidirectional migrator** |

### Migrating Existing Code & Dialect Strictness

```bash
# Migrate .jds source into your derivative dialect (preserves comments & string literals)
./nova-lang/nova migrate app.jds -o app.nv

# Reverse-migrate back to stock .jds whenever needed
./nova-lang/nova migrate app.nv -o app_roundtrip.jds --reverse

# Build & run in your spawned derivative language
./nova-lang/nova run ./nova-lang/hello.nv --function main --print-result
./nova-lang/nova build app.nv --fir -o app_nova_protected

# Optional: accept stock .jds syntax alongside your private dialect
./nova-lang/nova build legacy.jds --compat-jds --fir -o legacy_protected
```

- **Lexer-stage keyword mapping (`strict_dialect = 1` default)**: By default, the spawned compiler rejects stock `.jds` keywords so accidental mixing is caught immediately; pass `--compat-jds` when you explicitly want to accept stock `.jds` files.
- **Full toolchain & `.jds` surface parity (`v1.6.0`)**: Because dialect rewriting operates cleanly at the lexer stage before lowering into canonical IR, **every backend, developer tool, and `v1.6.0` surface language feature (`runtime/fir_surface_desugar.c`: first-class signed `i64` & zero-`libm` IEEE-754 `f64`, zero-overhead SROA `struct`/`impl`, `enum`/`match`, stack arrays `N <= 64` + automatic large bounds-checked buffers up to `65,536`, built-in `bytes_*_u16`, multi-file relative `import` & >65KB chunked surface normalization, true short-circuit `&&`/`||`, `assert(cond)`, type-aware `print`, and strict `file:line:col` / `E3001` / `E3002` diagnostics) works natively in your derivative language** — native ELF64, real Windows PE32+ `.exe` & Linux AArch64 ELF64 cross-targets, Poly-VM (`T0`–`T3`) + opt-in `--anti-step`, `security-audit`, built-in Ed25519 (`sig-keygen`/`sig-sign`/`sig-verify`), WebAssembly (`wasm32`), Tier 2 128-bit Tardos streaming (`FBN5`/`FWM5` with your custom magics), Tier 3 remote enclave (`--fir-enclave` + `--enclave-probe-limit`), OpenGL 3D & Vulkan 3D, LSP 3.17 (`nova lsp`), interactive TUI wizard (`nova`), and Native Studio GUI (`nova gui`).

---

## 4. `v1.5.1`–`v1.6.0` Performance Controls, Selective Virtualization & Boundary Hardening

All Variant Forge compilers (Mode A and Mode B) as well as stock `judeccaFIR 1.6.0` support these performance, selective shielding, and boundary-hardening controls — each documented with its exact speed-vs-security trade-off:

| Feature / Flag | Default | Mechanism | Honest Speed vs. Security Trade-Off |
|---|---|---|---|
| **Boundary-Wrapped Homomorphic Hot ALU** + **`--wrap-every-op`** | Boundary-wrapped **ON** (`--wrap-every-op` opt-in) | Keeps 4..8-stage `wrap_chain` on bytecode constants, entry/return ABI, compare operands, and cross-call boundaries while hot stack/local ALU stays in homomorphic affine `E(v) = A*v + B` (**zero plaintext in `_st[]`/`_loc[]`**). | Eliminates the ~2.5× Variant loop penalty without ever exposing plaintext values in `_st[]`/`_loc[]`. Hot inner-loop ALU uses homomorphic affine `E(v)` instead of full per-op `wrap_chain`; pass `--wrap-every-op` when you explicitly prefer per-ALU wrapping over loop speed. |
| **Arithmetic Super-Opcode Fusion (`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) & Verified Branchless Binary Fast Path** | **Always ON** | Fuses immediate arithmetic sequences inside the randomized ISA and executes binary ops on a verified branchless path. | Cuts arithmetic loop dispatch count with **zero security loss**. |
| **Ephemeral Pre-Decoded Direct-Threaded VM (`--vm-fast` / `FIR_VM_FAST=1`) + `v1.5.2` Shielded Leaf-Helper Inlining & Sealed Key-Schedule Cache** | Opt-in (`OFF` by default) | Decodes loop/recursive bytecode once on call `#0` into a sealed per-function table (`_fc.dt[]`, atomic double-checked init, coupled to `g_fir_ok_seal`) with encrypted/masked immediates and XOR-masked handler dispatch (Tier 2 PIC keeps a stack-local table wiped on return), while preserving `_fv_owh128` and cold direct-syscall `_fv_guard_*`. In **`v1.5.2`**, also fuses small pure shielded helper functions into shielded callers inside encrypted Poly-VM bytecode. | Dramatically accelerates loop/recursion and helper-heavy workloads (such as fixed-point Mandelbrot) under full `--fir --vm-fast` **without excluding helper functions or weakening protection**. **Trade-off**: while constants remain encrypted `E(c)`, inlined helpers stay inside encrypted Poly-VM bytecode, and handler pointers remain XOR-masked and coupled to `g_fir_ok_seal`, Tier 1 `--vm-fast` retains that sealed pre-decoded table in process RAM across calls (Tier 2 PIC wipes its stack-local frame on return). Leave off for strict per-fetch decoding, or use Tier 3 `--fir-enclave` when secret logic must never enter client RAM. |
| **Selective Function Virtualization (`--fir-only <fn1,fn2,...>` & `--fir-exclude <fn1,fn2,...>`)** | All functions shielded by default | Compiles hot compute/render loops at raw native C speed while wrapping only selected secret/license/anti-cheat functions in full Poly-VM + Variant Forge inside the same binary. Includes **strict typo rejection** (errors if any listed function does not exist) and **non-empty shield enforcement**. | Gives 1× native speed on non-secret hot loops with full Variant protection on secret functions. **Trade-off**: excluded functions compile to ordinary native machine code — only exclude non-secret hot loops and keep all secret/license/anti-cheat logic inside the shielded set. |
| **Boundary Hardening (`security-audit` / `--strict-secret-entropy` & `--anti-step` / `FIR_ANTI_STEP=1`, `v1.6.0`)** | Opt-in (`security-audit` standalone; `--anti-step` / `--strict-secret-entropy` opt-in) | Static low-entropy secret detector (`W4001`/`E4001`) flags `<= 16-bit` secret comparisons in Tier 1 offline builds; `--anti-step` adds a monotonic clock check inside cold `_fv_guard_*` (direct Linux syscall `228` / Win32 `QPC`) that silently poisons `g_fir_ok_seal` on `> 250 ms` single-stepping or heavy emulation slowdowns. | Catches low-entropy mistakes early and disrupts interactive stepping / slow emulators with negligible cold-path overhead. **Honest limit**: hardens against stepping and low-entropy mistakes without breaking local-RAM physics or tiny-domain offline brute-force math (and heavily overloaded CPUs or VMs may trigger timing anomalies if `--anti-step` is enabled). |

```bash
# Default v1.6.0 Variant build (boundary-wrapped hot ALU + arithmetic super-opcodes ON)
./my_compiler build app.jds --fir -o app_fast_variant

# v1.6.0 Boundary hardening: low-entropy audit + opt-in --anti-step monotonic clock guard
./my_compiler security-audit app.jds --json
./my_compiler build app.jds --fir --strict-secret-entropy --anti-step -o app_hardened

# Opt-in paranoia: restore per-ALU 4..8-stage wrap_chain on every arithmetic op
./my_compiler build app.jds --fir --wrap-every-op -o app_wrap_every_op

# Opt-in --vm-fast (or FIR_VM_FAST=1): ephemeral pre-decoded direct-threaded VM + v1.5.2 shielded leaf-helper inlining & call-#0 sealed key-schedule cache
./my_compiler build app.jds --fir --vm-fast -o app_vm_fast

# Selective virtualization: full Poly-VM + Variant Forge on secret functions, raw native C speed on hot loops
./my_compiler build app.jds --fir --fir-only check_license,verify_key -o app_selective
./my_compiler build app.jds --fir --fir-exclude render_frame,physics_step -o app_fast_render
```

---

## 5. Honest Threat Model Comparison

Judecca FIR never claims that offline code running on an attacker's CPU is mathematically unbreakable. Use the comparison below to combine the right layers for your threat model:

| Protection Layer | What It Changes / Defeats | Honest Residual Limit |
|---|---|---|
| **Stock Open-Source Judecca (`v1.6.0`)** | Reproducible public release (`B1 == B2` SHA-256 `308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7`); Poly-VM v4 + MBA v2 + `_fv_owh128` 128-bit one-way constant comparison + arithmetic & control super-opcodes + verified branchless binary fast path + raw syscalls + optional `--vm-fast` (with `v1.5.2` shielded leaf-helper inlining & call-`#0` sealed key-schedule cache) / `--fir-only` / `--fir-exclude` / `--anti-step` + `security-audit`. Defeats casual disassembly and algebraic/SMT inversion of high-entropy 64-bit constants. | **Public "free blueprint"**: attackers can read the public VM loop, wire magics (`FBN5`/`FWM5`/`FIR3`), and hash structure to write generic tools. Local-RAM dynamic analysis and tiny 8-bit domain brute-force remain possible (and `--vm-fast` / excluded functions carry their documented trade-offs). |
| **`--forge-seed` Procedural Synthesis** | Bakes per-seed 4-stage `WRAP`/`UNWRAP` stack wrappers, custom IVs & masked round constants for `_fv_owh128` (`synth=W4H128`), seed-varied super-opcode layouts, stream/MBA/seal/anti-debug/WASM variations, and `.j9` compiler domain binding. Defeats public-source fixed-template scripts. | VM dispatch topology, hash family (SHA-256), and public container magics stay within a single structural skeleton. Local-RAM dynamic analysis and 8-bit brute-force remain possible. |
| **Variant Forge (`.jvar` Mode A & Mode B, `v1.5.0`–`v1.6.0`)** | **Eliminates the open-source "free blueprint" weakness**: private VM dispatch topology (`T0`–`T3`), 4..8-step synthesized encoding algebra (`wrap_chain`, boundary-wrapped by default in `v1.5.1` to eliminate the ~2.5× Variant loop penalty with `--wrap-every-op` opt-in), 3 one-way hash families (`H0`–`H2`) + 2..8 custom mix rounds (`mix_chain`) with zero standard crypto constants, 4 bytecode framings, custom wire/container magics + `hdr_perm` `0..5` (`0` `Judecca`/`FIR` strings in output binaries), and optional Mode B private language dialect. **Raises open-source up to closed-source blind-reversing parity.** | **Physical & cryptographic limits remain**: an attacker controlling the local CPU/OS can still perform black-box/local-RAM dynamic analysis with sufficient time/compute, and tiny-domain (8-bit, e.g. `u8 == 173`) comparisons remain brute-forceable over 256 values by information theory (`security-audit` & `--anti-step` harden against low-entropy mistakes and dynamic stepping without breaking these fundamental limits). |
| **Tier 2 — Watermarked Streaming V5 (`--fir-lease` / WASM `--fir-shield`)** | **Zero decryption key bytes in client files** (`K_bin` never leaves the server; ephemeral X25519; revocable per-`bin_id` `FIR_USER_TOKEN`). **128-bit Tardos collusion-resistant watermarking** (`firl-trace-watermark`, `Z >= +3.80σ`, zero `libm`, zero false accusations) attributes single leaks and 2-user collusion leaks for immediate revocation. Compatible with `.jvar` custom magics. | Authorized users with custom kernel/`ptrace`/browser hooks can still dump code that executes in local RAM — Tier 2 provides forensic leak attribution + immediate revocation + Poly-VM reversing friction. |
| **Tier 3 — Server-Side Remote Enclave (`--fir-enclave`)** | **`0` bytes of secret functions** ever enter client binary or browser RAM; pure secret logic executes inside a zero-syscall, 1M-instruction fuel-limited server sandbox (`0600` signed `.firsrv` v3) with `FIR_ENCLAVE_FLAG_PUBLIC` allowlists, per-account RPC rate limits + enumeration anomaly alerts, and **`v1.6.0` adaptive probe lockout (`--enclave-probe-limit N`, default `32`/60s, `ERR_PROBE_LOCKOUT` / HTTP `429`)**. | Adaptive probe lockout hardens against unique-argument oracle scraping, but tiny input domains (e.g., a single `u8` argument) remain mathematically small — design enclave APIs around wide inputs/context and rate limits. |

---

## See Also

- [Personal Forge (`FIRF1`) & `--forge-seed`](Personal-Forge.md) — Lightweight `--forge-seed` synthesis and dual-layer `.j9` sealing
- [3-Tier Security, Streaming V5 & Remote Enclave](FIR2-Shield-and-Server-Lease.md) — Full Tier 1 / Tier 2 / Tier 3 architecture & Tardos leak attribution
- [Getting Started](Getting-Started.md) — Download `v1.6.0`, quickstart & full CLI reference
- [Tools, IDE & Self-Hosting](Tools-and-IDE.md) — `B1 == B2` self-rebuilds, Native Studio & LSP 3.17
- [Troubleshooting & FAQ](Troubleshooting-and-FAQ.md) — Common errors and tier selection guide
