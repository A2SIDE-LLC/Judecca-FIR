# Personal Forge (`FIRF1`), `--forge-seed` & Variant Forge (`v1.6.0`)

**Personal Forge** binds your sealed `.j9` source files and `--with-stdlib` hostcall layouts to a **256-bit cryptographic seed** (`64` hex characters) — `--forge-seed` (`v1.4.12`+) lets you forge a **structurally unique private compiler** (`my_judeccaFIR`) using **procedural compile-time synthesis**, and **Judecca Variant Forge (`.jvar`, `v1.5.0`+, accelerated in `v1.5.1`–`v1.6.0`)** goes further to eliminate the open-source "free blueprint" weakness by spawning full private compiler/VM/language variants (see [Judecca Variant Forge](Variant-Forge.md)) with **0% Rust** required.

## Reproducible Official Release vs. `--forge-seed` & `--variant` Private Compilers (`v1.6.0`)

1. **Official release binaries (built without `--forge-seed` or `--variant`)** remain **100% bit-identical (`B1 == B2`, SHA-256 `308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7`)** across all users so anyone can independently verify the public release SHA-256 digest and its RFC 8032 Ed25519 `.sig` signature (`judeccaFIR sig-verify`).
2. **Forging your own private compiler (`--forge-seed`)** bakes a compile-time structural profile directly into `./my_judeccaFIR` — and **still verifies `B1 == B2` fixed-point reproducibility for your seed** (for full VM dispatch topology, hash family, bytecode framing, wire magic, and dialect customization, use **`--variant my_secret.jvar`** or **`spawn-variant`** in [Judecca Variant Forge](Variant-Forge.md)):

```bash
# Auto-generate a 256-bit forge seed (requires --key-out <path> with 0600 permissions by default;
# pass --print-key-unsafe only if you intentionally want the seed printed to stderr)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed

# Or rebuild deterministically from an existing 64-hex seed (verifies B1 == B2 for your seed)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed "$(cat my_forge.seed)"

# Check the non-secret public Forge Fingerprint
./my_judeccaFIR --version
# -> judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)

# Or upgrade to Variant Forge (.jvar) for private VM topology, hash family, custom magics & Mode B language spawning
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar
```

### What `--forge-seed` Synthesizes Into `my_judeccaFIR` (`v1.6.0`)

| Layer | Compile-Time Procedural Synthesis & Structural Variation |
|---|---|
| **VM Stack Wrappers (`WRAP`/`UNWRAP`)** | **Procedural 4-stage invertible stack wrapper synthesis** (`v1.4.15`+, replacing the fixed 4-way `F0..F3` switch): composes 4 invertible stages from **6 bijective primitives** (`rotl`, `xor`, `add`, self-inverse `x^=(x>>S)`, `bswap64`, and odd-`mul` with exact inverse) |
| **One-Way 128-Bit Custom-IV SHA-256 (`_fv_owh128`)** | **`v1.4.16`** replaces `v1.4.15`'s invertible 6-round bijection with a **64-round Davies-Meyer Custom-IV SHA-256 one-way hash** (128-bit digest, per-site salt, masked round constants & `--forge-seed`-synthesized custom IVs — zero standard SHA-256 signatures; `--version` tag `synth=W4H128`). High-entropy 64-bit constants cannot be inverted algebraically or via SMT solvers even from decompiled C (`2^64` brute-force required, `2^-128` collision probability, `0%` slowdown on loops/recursion) |
| **Super-Opcode Masks & Operand Layouts** | Seed-varied super-opcode masks and operand layouts for fused hot patterns (`loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`) inside the 64-slot randomized ISA (Tier 1 and Tier 2 PIC) |
| **Bytecode Stream Decryption** | **4 formulas (`F0`–`F3`)** with compiler-unique multipliers and rotations |
| **MBA Algebraic Identities** | **4 algebraic identity families (`F0`–`F3`)** |
| **Anti-Debug & Integrity Seal** | **4 `g_fir_ok_seal` derivation formulas (`F0`–`F3`)** + **6 raw-syscall anti-debug check permutations (`P0`–`P5`)** |
| **WASM Constant Splitting** | **3 families**: `F0` XOR, `F1` ADD/SUB, `F2` mixed XOR+ADD |
| **`.j9` & `forge-bind` Domain Binding** | Baked-in compiler domain: a `.j9` sealed by `my_judeccaFIR` only unlocks on `my_judeccaFIR` — even if both `.j9` AND `--seed` leak, official `judeccaFIR` or another forged compiler silently executes the decoy (`--standard-domain` opts out for portable `.j9` files) |

> **Honest Security & Operational Guidance:**
> - Treat your forged compiler binary (`my_judeccaFIR` or a `--variant` compiler) as a **private build tool** — **do not publish or distribute it**, because it embeds your structural constants. Keep `my_forge.seed` / `my_secret.jvar` (`0600`) in your secure build environment to deterministically re-forge identical compilers in CI or across a team.
> - Procedural pipeline synthesis + `_fv_owh128` defeat fixed-template scripts derived from public source and algebraic/SMT inversion of high-entropy 64-bit constants (`2^64` brute-force required), and **Variant Forge (`.jvar`, `v1.5.0`+, with `v1.5.1` boundary-wrapped hot ALU eliminating the ~2.5× Variant loop penalty)** eliminates the open-source "free blueprint" weakness to reach closed-source blind-reversing parity. Still, local-RAM dynamic analysis on an attacker's CPU and tiny 8-bit inputs (such as `u8 == 173`) remain physical/cryptographic limits. Combine with **Tier 2 V5** (Poly-VM + 128-bit Tardos collusion-resistant watermarking) and **Tier 3** (`--fir-enclave`) when secret logic must never enter client RAM.

## How `FIRF1` Works in `judeccaFIR 1.6.0`

Using **Speck128/128-CTR** + **keyed HMAC-SHA256** nonces (since `v1.4.3`, replacing FNV-1a) + **SplitMix64** (implemented in pure JUDECCA inside `compiler-self/fir_forge_self.jud`):
1. **Dual-Layer `.j9` Sealing (`forge-seal` / `forge-unseal`)**: Encrypts your real source inside invisible Unicode Variation Selectors (`U+FE00..U+FE0F`) authenticated by a 64-bit MAC, while leaving a valid runnable decoy on the surface. `build` and `run` automatically unseal `.j9` inputs (silently compiling the decoy when the seed — or forged compiler domain — is missing or wrong). Pass `--standard-domain` when sealing with a forged compiler if you want the `.j9` to remain portable to the official `judeccaFIR` binary.
2. **Per-Seed VM, MBA & Hostcall Customization (`--seed`)**: Drives per-function `HMAC-SHA256(seed, src_hash || fn_id)` keys in Tier 1 Hardened Poly-VM v4 + MBA v2, permutes stdlib hostcalls (`FPVM_HOSTCALL`), and sets the WASM `forge_id` (when `--seed` is omitted in WASM `--fir-shield` builds, `v1.4.7` generates a random `/dev/urandom` `forge_id`).
3. **Zero Unseal Runtime Overhead**: Unsealing adds ~18 µs at compile/load time and **0%** at runtime.

## Generating a 256-bit Team / Personal Forge Seed

```bash
# Generate a random 256-bit (64-hex) seed and keep it private (e.g. .fir_forge.key)
openssl rand -hex 32 > .fir_forge.key
SEED="$(cat .fir_forge.key)"
```

## Dual-Layer `.j9` Sealing (Silent Decoy Fallback)

```bash
printf '%%u8;
:main<> -> word { 77; };
' > real.jud
printf '%%u8;
:main<> -> word { 13; };
' > decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

# Seal real.jud invisibly inside decoy.jud for SEED_A
./judeccaFIR forge-seal real.jud decoy.jud "$SEED_A" secret.j9

# Owner seed (SEED_A) -> unseals real source (77)
./judeccaFIR forge-unseal secret.j9 "$SEED_A" out_a.jud

# Any other seed (SEED_B) -> MAC fails silently and returns decoy (13)
./judeccaFIR forge-unseal secret.j9 "$SEED_B" out_b.jud
```

## Rebuilding Your Standalone Compiler (Zero Rust)

```bash
# Official reproducible build (B1 == B2, matches published release SHA-256 308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7)
make selfhost

# Private structurally unique compiler build (B1 == B2 for your --forge-seed)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed

# Full Variant Forge private compiler (Mode A) or derivative language spawn (Mode B)
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang
```

> **Legacy Stage-0 Note:** If you ever use the archived Rust stage-0 compiler on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch, it also supports `JUDECCA_FIR_FORGE_KEY` at compile time.
