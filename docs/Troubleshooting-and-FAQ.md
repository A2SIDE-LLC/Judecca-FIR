# Troubleshooting & FAQ

## Common Compiler Errors

### `E1001: 0.1 word literal must be in 0..255`
- **Cause:** Default word width is 8-bit (`%u8;`), so numbers like `480` or `0xC41A28` exceed 255.
- **Fix:** Add **`word u64;`** on line 1 of your `.jds` file (or `%u64;` in `.jud`).

### `E1001: expected expression (current token: Step / Word / Repeat)`
- **Cause:** You used a reserved keyword as a variable or parameter name (e.g. `step`).
- **Fix:** Rename the variable (e.g. `step` -> `vel` or `stride`). See the keyword list in [JDS Language Reference](JDS-Language-Reference.md).

### `E2001: branch stack types differ`
- **Cause:** An `if` block returned or left a value on the stack without a matching `else` branch.
- **Fix:** Always pair `if { ... } else { ... }` when mutating or returning inside branches.

### `E3001` — Call-site argument count (arity) mismatch (`v1.5.2`)
- **Cause:** A function call passed the wrong number of arguments (for example, calling `add(1)` when `fn add(a: word, b: word)` expects 2 arguments). Caught strictly in both `check` and `build`.
- **Fix:** Match the declared parameter count at the reported `file:line:col` call site.

### `E3002` — Undefined variable in lexical scope (`v1.5.2`)
- **Cause:** An identifier (for example, `nope`) was referenced without a prior `let`, parameter, `const`, or `enum` declaration in lexical scope. Caught strictly in `check` before C codegen.
- **Fix:** Declare the variable in the enclosing scope or fix the typo at the reported `file:line:col`.

### Exact `file:line:col` syntax errors & `assert(cond)` failures (`v1.5.2`)
- **Syntax errors:** `v1.5.2` reports exact `file:line:col` source locations across `check`, `build`, and `run` instead of the old generic `1:1: surface normalization failed`.
- **Runtime `assert(cond)`:** When `cond` evaluates to `0` (false), `assert(cond)` prints the failing line to `stderr` and exits with a non-zero status in both native and `--fir` builds.

### Fixed-size array exceeds `N <= 64` or needs dynamic length
- **Cause:** Stack scalar-expanded fixed arrays (`let mut a = [0; N];` / `let a: [word; N] = [...];`) support up to **`N <= 64`** elements (bounds-safe).
- **Fix:** For larger or runtime-sized buffers, use the built-in **`bytes_new_u16` / `bytes_get_u16` / `bytes_set_u16` / `bytes_len_u16`** buffer intrinsics (available in `v1.5.2` even without `--with-stdlib`).

### Why does `7 / 0` return `0` or `0 - 1` wrap around?
- **Semantics:** In `.jds`, `word u64;` is **unsigned 64-bit wraparound arithmetic** (`word u8;` is unsigned 8-bit wraparound) and division/modulo by `0` safely returns `0` (`7 / 0 == 0`) instead of trapping. Check denominators explicitly if you need custom error handling.

### Tier 2 (`--external-key` / `--fir-lease`) or Tier 3 (`--fir-enclave`) binary fails to start or exits with code `5`
- **Cause:**
  - For Tier 2 `--external-key` (`FIR3` AEAD), `FIR_EXEC_KEY` is missing or wrong — pass the derived per-binary `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)` saved via `--key-out <path>` (`0600`, required by default as of `v1.4.11` unless `--print-key-unsafe` is passed; never pass the raw master key; zero key bytes are stored in the binary).
  - For Tier 2 `--fir-lease` (`firl-serve` V5 X25519 + HKDF-SHA256 + AEAD streaming watermarked Poly-VM v4 PIC `FBN5`) or Tier 3 `--fir-enclave`, the server is unreachable, `FIR_USER_TOKEN` is missing/revoked in `--user-tokens-file`, the token hit per-account RPC rate limiting, or the token is not bound to the target `bin_id` (`<user>:<token>@<bin_id>` or `@*` required as of `v1.4.8`, unless `--allow-unbound-tokens` is passed). For Tier 3 `.firsrv` v3 enclaves, also ensure the server has the matching `HMAC-SHA256` signing key (`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`; legacy v1 is rejected and unsigned v2 requires `--allow-unsigned-enclave`) and the invoked function is exported (`FIR_ENCLAVE_FLAG_PUBLIC` / `--enclave-export`, optionally narrowed by `--allow-fn`).
- **Fix:** Provide the matching `FIR_EXEC_KEY` (for `--external-key`), or verify `firl-serve` V5 is running and pass an active `FIR_USER_TOKEN` listed in `--user-tokens-file`:
  ```bash
  FIR_EXEC_KEY="<64-hex-key>" ./your_ext_app
  FIR_USER_TOKEN="<active-user-token>" ./your_leased_app
  ```

### GUI window doesn't open on Linux
- **Cause:** `libSDL2-2.0.so.0` is not installed.
- **Fix:** Install SDL2 (`sudo pacman -S sdl2` on Arch, `sudo apt install libsdl2-2.0-0` on Debian/Ubuntu), or test headlessly with `FIR_GUI_HEADLESS_PPM=/tmp/out.ppm ./your_app`.

### Windows `.exe` cross-compile fails on Linux
- **Cause:** `x86_64-w64-mingw32-gcc` is not installed.
- **Fix:** Install MinGW-w64 (`sudo pacman -S mingw-w64-gcc` on Arch, `sudo apt install gcc-mingw-w64-x86-64` on Debian/Ubuntu).

---

## Frequently Asked Questions

### Do end-users need Rust installed to run my compiled app?
**No.** Executables built with `judeccaFIR build --fir` are standalone native binaries with zero Rust runtime dependency.

### Why did my teammate get a different result from my `.j9` file?
Because **Personal Forge (`FIRF1`)** seals `.j9` payloads to a specific 256-bit seed — and as of `v1.4.12`, `.j9` files sealed by a `--forge-seed` private compiler (`my_judeccaFIR`) are also domain-bound to that forged compiler (even with the right `--seed`, the official `judeccaFIR` or a differently forged compiler silently executes the decoy). To share the same unseal/build identity across a team or CI, store one 64-hex seed in `.fir_forge.key` (and re-forge the same private compiler from your shared `--forge-seed`), or pass `--standard-domain` when sealing if the `.j9` should unlock on official `judeccaFIR`.

### Should I publish my `--forge-seed` or `--variant` (`.jvar`) compiler?
**No.** Official release binaries (built without `--forge-seed` or `--variant`) remain 100% bit-identical (`B1 == B2`, SHA-256 `7d9c9f601aa740a3cba10706db2c610c33e006ef903ebb6abebc18e406231087`) for public verification. A private compiler built with `--variant my_secret.jvar` (Mode A), `spawn-variant` (Mode B), or `--forge-seed` embeds your private structural profile (VM dispatch topology `T0`–`T3`, 4..8-step encoding algebra `wrap_chain`, hash family `H0`–`H2` + 2..8 `mix_chain` rounds, bytecode framing, custom wire/container magics & `hdr_perm` `0..5`, and `.j9` domain binding). Treat your `.jvar` file (`0600`) and generated compiler as **private build tools** inside your own machine or private CI. Remember the honest boundary: Variant Forge removes the open-source "free blueprint" weakness to achieve **closed-source blind-reversing parity**, while local-RAM dynamic analysis on an attacker's CPU and tiny 8-bit inputs (such as `u8 == 173`) remain physical/cryptographic limits — choose Tier 2 V5 (128-bit Tardos watermarking) or Tier 3 (`--fir-enclave`) when your threat model requires leak attribution or zero secret code in client RAM. See [Judecca Variant Forge](Variant-Forge.md).

### Why did `--fir-only` or `--fir-exclude` reject my build?
In `v1.5.1`, **selective function virtualization** enforces two safety rules:
1. **Strict typo rejection**: Every function name passed to `--fir-only <fn1,fn2,...>` or `--fir-exclude <fn1,fn2,...>` must exist in the compiled program — a misspelled name fails the build instead of silently shielding the wrong set.
2. **Non-empty shield enforcement**: At least one function must remain shielded under `--fir`, preventing an accidental `--fir-exclude` list from silently producing an unshielded native binary.

### When should I use `--vm-fast`, `--wrap-every-op`, or `--fir-only`/`--fir-exclude`?
- **Default (`v1.5.1`+)**: Boundary-wrapped homomorphic hot ALU (eliminates the ~2.5× Variant loop penalty while keeping `wrap_chain` on constants, ABI, compares, and cross-call boundaries and zero plaintext in `_st[]`/`_loc[]`) plus always-ON arithmetic super-opcode fusion (`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) & verified branchless binary fast path (zero security loss).
- **`--wrap-every-op`**: Opt-in paranoia restoring full 4..8-stage `wrap_chain` wrapping on every hot ALU op when inner-loop wrapping matters more than loop speed.
- **`--vm-fast` / `FIR_VM_FAST=1`**: Opt-in pre-decoded direct-threaded VM for faster loop/recursive dispatch (call-`#0` atomic sealed `_fc.dt[]` cache coupled to `g_fir_ok_seal`, encrypted/masked immediates, XOR-masked handler dispatch, preserving `_fv_owh128` and cold `_fv_guard_*`; Tier 2 PIC wipes its stack-local table on return). In **`v1.5.2`**, `--vm-fast` also enables **shielded leaf-helper inlining** (automatically fusing small pure shielded helper functions into shielded callers inside encrypted Poly-VM bytecode), dramatically accelerating helper-heavy workloads like fixed-point Mandelbrot (`19.2s -> 2.00s` on Ryzen 9 3900X) under full `--fir --vm-fast` without excluding functions. *Honest trade-off:* Tier 1 `--vm-fast` keeps its masked/sealed pre-decoded table in process RAM across calls; omit `--vm-fast` for strict per-call ephemeral execution.
- **`--fir-only` / `--fir-exclude`**: Best for games, graphics, DSP, or compute workloads where hot render/math loops need raw native C speed while only secret/license/anti-cheat functions need full Poly-VM + Variant Forge protection. *Honest trade-off:* excluded functions compile as ordinary native machine code.

### Why did my Mode B derivative compiler reject a `.jds` file?
Because Mode B (`spawn-variant --dialect auto`) enables **`strict_dialect = 1` by default**, rejecting stock `.jds` keywords to prevent accidental dialect mixing. Either convert the file cleanly with the built-in comment/string-aware migrator (`./nova-lang/nova migrate app.jds -o app.nv`) or pass `--compat-jds` when building stock `.jds` files directly.

### Which security tier should I choose in `v1.5.2`?
- **Tier 1 (`--fir` / `--fir --shield=max` / `--with-stdlib --fir` + `v1.5.1`–`v1.5.2` `--fir-only`/`--fir-exclude`, `--vm-fast` with leaf-helper inlining & sealed key-schedule cache, `--wrap-every-op` + recommended Variant Forge `--variant` / Mode B or `--forge-seed` private compiler)**: Offline Hardened Poly-VM v4 + MBA v2 (raw inline x86-64 syscalls immune to `LD_PRELOAD` hooks, homomorphic affine stack `E(v) = (v * A + B) mod 2^64`, true one-way 128-bit constant comparison `_fv_owh128` — generalized in Variant Forge to 3 selectable families `H0` SHA-256 / `H1` BLAKE2s-256 / `H2` ChaCha/ARX + 2..8 custom `.jvar` mix rounds with zero standard crypto constants — arithmetic & control super-opcode fusion + verified branchless binary fast path, loop-aware encrypted `.rodata` stream decryption, VM-internal encoded self-recursion up to depth `64`, out-of-line cold `_fv_guard_*`, and across `.jvar` builds: 4 VM dispatch topologies `T0`–`T3`, 4..8-step `wrap_chain` boundary-wrapped by default in `v1.5.1` with `--wrap-every-op` opt-in, 4 bytecode framings, custom wire/container magics + `hdr_perm` `0..5`, and `0` `Judecca`/`FIR` strings in output binaries). **Variant Forge eliminates the open-source "free blueprint" weakness (reaching closed-source blind-reversing parity)**; honest limit: local-RAM dynamic analysis on an attacker's CPU and tiny 8-bit inputs (such as `u8 == 173`) remain physical/cryptographic limits.
- **Tier 2 (`--external-key`, `--fir-lease`, WASM `--fir-shield`)**: Zero decryption key bytes inside client binaries or browser files; Watermarked Ephemeral Streaming V5 (`FBN5` Poly-VM v4 PIC `.firbin` + raw inline-syscall runner + 128-bit Tardos dual-opcode collusion-resistant fingerprint; `FWM5` `.firwasm` ephemeral X25519 where `session_key` is never sent in JSON + 128 live Tardos secret-pair fingerprint sites; custom `.jvar` wire/container magics supported when built with Variant Forge; single-leaker & 2-user collusion forensic attribution via `firl-trace-watermark` integer Z-score `Z >= +3.80σ`, zero `libm`, zero false accusations across innocent users), default-required `--key-out <path>` (`0600`, `--print-key-unsafe` opt-in), derived per-binary `--external-key` `FIR_EXEC_KEY` (`K_ext`, `"JUDECCA-EXT-KEY-V3\0"`), separate `/lease` vs `/rpc` web proof domains, and revocable per-`bin_id` `FIR_USER_TOKEN` ACLs. *Honest caveat:* local RAM execution can still be dumped by a determined authorized user with custom kernel/`ptrace`/browser tooling (128-bit Tardos watermarking attributes single leakers and 2-user colluders, and Poly-VM v4 + Variant Forge raise reversing cost after a dump; use `--fir-enclave` when secret logic must never enter client RAM).
- **Tier 3 (native `--fir-enclave` & WASM `--target wasm32 --fir-enclave` / `POST /rpc`)**: **0 bytes of secret functions** in the client binary or browser; secret logic runs inside a zero-syscall, 1M-instruction fuel-limited server `HMAC-SHA256`-signed `.firsrv` v3 sandbox with a `FIR_ENCLAVE_FLAG_PUBLIC` export allowlist (optionally narrowed by `--allow-fn`) and **per-token / per-`user_id` RPC rate limits + rapid enumeration anomaly alerts**, blocking even authorized-client `gdb` dumps or browser hooks. *(Honest caveat: functions with a tiny input domain such as a single `u8` argument can still be enumerated by an authorized caller via black-box queries — design enclave APIs around wide inputs/context and rate limits.)*

### Does Judecca FIR have any external Rust crate dependencies?
**Zero.** On `main` (`v1.5.2`), there are **0 Rust files** and **0 external crates**. Download the standalone `judeccaFIR` binary (`make download-seed`) and rebuild offline with `make selfhost` using only your system C compiler/linker (`cc`).

### Is Judecca FIR truly free for commercial use?
**Yes.** Judecca FIR is licensed under the **MIT License**.
