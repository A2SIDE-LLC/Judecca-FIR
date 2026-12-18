# Personal Forge (`FIRF1`)

**Personal Forge** binds your sealed `.j9` source files and `--with-stdlib` hostcall layouts to a **256-bit cryptographic seed** (`64` hex characters) — with **0% Rust** required.

## How `FIRF1` Works in `judeccaFIR 1.4.10`

Using **Speck128/128-CTR** + **keyed HMAC-SHA256** nonces (since `v1.4.3`, replacing FNV-1a) + **SplitMix64** (implemented in pure JUDECCA inside `compiler-self/fir_forge_self.jud`):
1. **Dual-Layer `.j9` Sealing (`forge-seal` / `forge-unseal`)**: Encrypts your real source inside invisible Unicode Variation Selectors (`U+FE00..U+FE0F`) authenticated by a 64-bit MAC, while leaving a valid runnable decoy on the surface. `build` and `run` automatically unseal `.j9` inputs (silently compiling the decoy when the seed is missing or wrong).
2. **Per-Seed VM, MBA & Hostcall Customization (`--seed`)**: Drives per-function `HMAC-SHA256(seed, src_hash || fn_id)` keys in Tier 1 Hardened Poly-VM v3 + MBA v2, permutes stdlib hostcalls (`FPVM_HOSTCALL`), and sets the WASM `forge_id` (when `--seed` is omitted in WASM `--fir-shield` builds, `v1.4.7` generates a random `/dev/urandom` `forge_id`).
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
make selfhost
```

> **Legacy Stage-0 Note:** If you ever use the archived Rust stage-0 compiler on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch, it also supports `JUDECCA_FIR_FORGE_KEY` at compile time.
