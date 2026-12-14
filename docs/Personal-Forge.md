# Personal Forge (`FIRF1`)

**Personal Forge** makes every compiled `judecca` binary cryptographically unique to the user or team who built it — defeating copy-paste source theft and generic unpacker scripts.

## How It Works

When you run `cargo build`, `build.rs` reads a 256-bit forge seed from:
1. Environment variable `JUDECCA_FIR_FORGE_KEY` (64 hex characters)
2. Local file `.fir_forge.key` in the repository root (gitignored)
3. Automatic OS CSPRNG (`/dev/urandom`) if neither is provided (creating a unique ephemeral builder)

Using **Speck128/128** + **SplitMix64**, `build.rs` bakes three builder-specific identities directly into your `judecca` binary:
- **`FIR_FORGE_ID`** (`FIRF-XXXXXXXX`) — unique builder fingerprint
- **`FIR_FORGE_STATE_BIAS` & `FIR_FORGE_EPOCH_BIAS`** — unique initial context for `--forge-state`
- **`FIR_FORGE_ISA_SEED`** — mixed into `FIR2` VM opcode shuffling and `fir_stdlib` hostcall tables

## Reproducible Team / CI Builders

To share the exact same builder across teammates or CI servers:

```bash
# 1. Generate a team forge key once (keep it secret!)
./target/release/judecca forge-keygen -o .fir_forge.key

# 2. Rebuild (or pass via env var in CI)
JUDECCA_FIR_FORGE_KEY=$(cat .fir_forge.key) cargo build --release
./target/release/judecca forge-info
```

## Dual-Layer Keyed Ghost `.j9` (`forge-seal`)

Seal your **real source** invisibly inside a **runnable decoy source** using **Speck128/128-CTR + Speck128 CBC-MAC64** encoded in Unicode Variation Selectors (`U+FE00..U+FE0F`, framed by `U+2060`):

```bash
./target/release/judecca forge-seal real.jds --decoy decoy.jds -o secret.j9
```

| Who Runs `secret.j9` | What Happens |
|---|---|
| **Your Builder (matching `FIR_FORGE_SEED`)** | MAC64 authenticates -> decrypts and executes `real.jds` |
| **Someone Else's Builder (different seed)** | MAC64 fails silently -> strips hidden layer and executes `decoy.jds` with **zero errors** |
| **Hand-typed copy of visible text** | Variation Selectors are lost -> executes `decoy.jds` |
| **Portable mode (`JUDECCA_PORTABLE=1`)** | Bypasses forge unsealing -> executes visible `decoy.jds` |

## Forge-Keyed State Semantics (`--forge-state`)

For `.jud` programs using JUDECCA's state-dependent operator (`~`), running with `--forge-state` initializes `(state, epoch)` from your builder's baked bias:

```bash
# Same exact source code: %u8; 10 5 ~ !;
./builder-A run state.jud --forge-state   # e.g. 41
./builder-B run state.jud --forge-state   # e.g. 204
./builder-A run state.jud                 # standard portable mode: 15
```

## Overhead

Benchmarked on `--release` (50 iterations, median):
- Dual-layer `.j9` unsealing overhead: **`+0.018 ms` (18 µs)** once at source load
- Compiled binary runtime overhead: **`0%`** (all personalization is baked at compile time)
