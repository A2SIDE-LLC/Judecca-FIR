# Judecca Variant Forge (`v1.5.0` — `.jvar` Mode A & Mode B)

**Judecca Variant Forge** eliminates the classic open-source **"free blueprint"** weakness. Instead of shipping binaries built with a single publicly documented VM loop, hash routine, container magic, and syntax, `v1.5.0` lets every user author a private declarative **`.jvar` blueprint** (`0600`) and spawn either:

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

> **Operational Hygiene:** Keep `my_secret.jvar` (`0600`) offline or in restricted CI secrets — never commit it to public repositories and never publish your forged variant compiler binary. Like the official `v1.5.0` release binary (`B1 == B2` SHA-256 `c35c0fbaf83ce9fd88e8733b333e41ca1c3ec94ca48cae8f25d941d3798bddad`), every variant compiler verifies **`B1 == B2` fixed-point reproducibility** deterministically for your `.jvar`.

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

| Subsystem | Variant Forge Synthesis (`v1.5.0`) |
|---|---|
| **4 VM Dispatch Topologies (`--topology 0..3`)** | - **`T0`**: Computed-goto threaded dispatch<br>- **`T1`**: Obfuscated affine `switch` state-machine<br>- **`T2`**: 2-stage split-table threaded dispatch<br>- **`T3`**: TOS-register-cached hybrid VM<br>*All 4 topologies preserve super-opcodes, VM-internal encoded self-recursion, and out-of-line cold `_fv_guard_*`.* |
| **4..8-Step Synthesized Encoding Algebra (`wrap_chain`)** | Composes 4 to 8 bijective stages from **`rotl`**, **`rotr`**, **`add`**, **`xor`**, **`odd-mul`**, **`xorshift`**, **`bswap`**, and **`half-feistel`** with **automatic mathematical inversion** (`WRAP`/`UNWRAP`). |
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
- **Full toolchain parity**: Because dialect rewriting operates cleanly at the lexer stage before lowering into canonical IR, **every backend and developer tool works natively in your derivative language** — native ELF64, Poly-VM (`T0`–`T3`), WebAssembly (`wasm32`), Tier 2 128-bit Tardos streaming (`FBN5`/`FWM5` with your custom magics), Tier 3 remote enclave (`--fir-enclave`), OpenGL 3D & Vulkan 3D, LSP 3.17 (`nova lsp`), interactive TUI wizard (`nova`), and Native Studio GUI (`nova gui`).

---

## 4. Honest Threat Model Comparison

Judecca FIR never claims that offline code running on an attacker's CPU is mathematically unbreakable. Use the comparison below to combine the right layers for your threat model:

| Protection Layer | What It Changes / Defeats | Honest Residual Limit |
|---|---|---|
| **Stock Open-Source Judecca (`v1.5.0`)** | Reproducible public release (`B1 == B2` SHA-256 `c35c0fbaf83ce9fd88e8733b333e41ca1c3ec94ca48cae8f25d941d3798bddad`); Poly-VM v4 + MBA v2 + `_fv_owh128` 128-bit one-way constant comparison + super-opcodes + raw syscalls. Defeats casual disassembly and algebraic/SMT inversion of high-entropy 64-bit constants. | **Public "free blueprint"**: attackers can read the public VM loop, wire magics (`FBN5`/`FWM5`/`FIR3`), and hash structure to write generic tools. Local-RAM dynamic analysis and tiny 8-bit domain brute-force remain possible. |
| **`--forge-seed` Procedural Synthesis** | Bakes per-seed 4-stage `WRAP`/`UNWRAP` stack wrappers, custom IVs & masked round constants for `_fv_owh128` (`synth=W4H128`), seed-varied super-opcode layouts, stream/MBA/seal/anti-debug/WASM variations, and `.j9` compiler domain binding. Defeats public-source fixed-template scripts. | VM dispatch topology, hash family (SHA-256), and public container magics stay within a single structural skeleton. Local-RAM dynamic analysis and 8-bit brute-force remain possible. |
| **`v1.5.0` Variant Forge (`.jvar` Mode A & Mode B)** | **Eliminates the open-source "free blueprint" weakness**: private VM dispatch topology (`T0`–`T3`), 4..8-step synthesized encoding algebra (`wrap_chain`), 3 one-way hash families (`H0`–`H2`) + 2..8 custom mix rounds (`mix_chain`) with zero standard crypto constants, 4 bytecode framings, custom wire/container magics + `hdr_perm` `0..5` (`0` `Judecca`/`FIR` strings in output binaries), and optional Mode B private language dialect. **Raises open-source up to closed-source blind-reversing parity.** | **Physical & cryptographic limits remain**: an attacker controlling the local CPU/OS can still perform black-box/local-RAM dynamic analysis with sufficient time/compute, and tiny-domain (8-bit, e.g. `u8 == 173`) comparisons remain brute-forceable over 256 values by information theory. |
| **Tier 2 — Watermarked Streaming V5 (`--fir-lease` / WASM `--fir-shield`)** | **Zero decryption key bytes in client files** (`K_bin` never leaves the server; ephemeral X25519; revocable per-`bin_id` `FIR_USER_TOKEN`). **128-bit Tardos collusion-resistant watermarking** (`firl-trace-watermark`, `Z >= +3.80σ`, zero `libm`, zero false accusations) attributes single leaks and 2-user collusion leaks for immediate revocation. Compatible with `.jvar` custom magics. | Authorized users with custom kernel/`ptrace`/browser hooks can still dump code that executes in local RAM — Tier 2 provides forensic leak attribution + immediate revocation + Poly-VM reversing friction. |
| **Tier 3 — Server-Side Remote Enclave (`--fir-enclave`)** | **`0` bytes of secret functions** ever enter client binary or browser RAM; pure secret logic executes inside a zero-syscall, 1M-instruction fuel-limited server sandbox (`0600` signed `.firsrv` v3) with `FIR_ENCLAVE_FLAG_PUBLIC` allowlists and per-account RPC rate limits + enumeration anomaly alerts. | Functions with tiny input domains (e.g., a single `u8` argument) can still be queried black-box by an authorized caller — design enclave APIs around wide inputs/context and rate limits. |

---

## See Also

- [Personal Forge (`FIRF1`) & `--forge-seed`](Personal-Forge.md) — Lightweight `--forge-seed` synthesis and dual-layer `.j9` sealing
- [3-Tier Security, Streaming V5 & Remote Enclave](FIR2-Shield-and-Server-Lease.md) — Full Tier 1 / Tier 2 / Tier 3 architecture & Tardos leak attribution
- [Getting Started](Getting-Started.md) — Download `v1.5.0`, quickstart & full CLI reference
- [Tools, IDE & Self-Hosting](Tools-and-IDE.md) — `B1 == B2` self-rebuilds, Native Studio & LSP 3.17
- [Troubleshooting & FAQ](Troubleshooting-and-FAQ.md) — Common errors and tier selection guide
