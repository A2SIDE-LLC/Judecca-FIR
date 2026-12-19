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

### Should I publish my `--forge-seed` compiler (`my_judeccaFIR`)?
**No.** Official release binaries (built without `--forge-seed`) remain 100% bit-identical (`B1 == B2`) for public verification. A compiler forged with `judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]` embeds your private compile-time procedural synthesis profile (`v1.4.15`–`v1.4.16` 4-stage invertible `WRAP`/`UNWRAP` stack wrappers from 6 bijective primitives, custom IVs & masked round constants for `_fv_owh128` 128-bit Custom-IV SHA-256 one-way constant comparisons — `--version` tag `synth=W4H128` — seed-varied super-opcode masks & operand layouts, stream/MBA/seal `F0`–`F3`, anti-debug `P0`–`P5`, WASM `F0`–`F2`, and `.j9` domain binding). Treat `my_judeccaFIR` as a **private build tool** inside your own machine or private CI. Note also that `_fv_owh128` prevents algebraic and SMT inversion of high-entropy 64-bit constants even from decompiled C (`2^64` brute-force required; tiny 8-bit inputs such as `u8 == 173` remain brute-forceable over 256 values by information theory), while offline binaries remain fundamentally reversible with sufficient time/compute — choose Tier 2 V5 or Tier 3 (`--fir-enclave`) when secret logic must never enter client RAM.

### Which security tier should I choose in `v1.4.16`?
- **Tier 1 (`--fir` / `--fir --shield=max` / `--with-stdlib --fir` + optional `--forge-seed` private compiler)**: Offline Hardened Poly-VM v4 + MBA v2 (raw inline x86-64 syscalls immune to `LD_PRELOAD` hooks, homomorphic affine stack `E(v) = (v * A + B) mod 2^64`, `v1.4.16` true one-way 128-bit Custom-IV SHA-256 constant comparison `_fv_owh128` replacing `v1.4.15`'s invertible 6-round bijection with a 64-round Davies-Meyer Custom-IV SHA-256 hash — 128-bit digest, per-site salt, masked round constants & `--forge-seed`-synthesized custom IVs with zero standard SHA-256 signatures and `0%` slowdown on loops/recursion, `v1.4.15` super-opcode fusion for `loc = loc + 1` / `loc +/- CONST` / `if loc <= CONST` / `while loc_a < loc_b`, loop-aware encrypted `.rodata` stream decryption — `~4–6×` cached keystream for loops and on-the-fly decryption for `!has_loop` straight-line/recursive functions, VM-internal encoded self-recursion up to depth `64` via homomorphically encoded frames `_fr_pc`/`_fr_loc`/`_fr_lp` keeping recursive arguments and intermediate returns in `E(v)` end-to-end with in-VM `_fv_guard_*` every `16,384` internal calls poisoning `g_fir_ok_seal` and active `_A`/`_B`, frame scrubbing on exit, and C-stack fallback at depth `>= 64`, offset-bound immediates + `_ret_ok`, `g_fir_ok_seal` + out-of-line cold guard `_fv_guard_*` running `TracerPid` + `FNV-1a-64` integrity verification on call `#0` and every `4,096` calls; combined with `--forge-seed` for procedural synthesis of 4-stage invertible stack wrappers, `_fv_owh128` custom IVs & masked round constants, and seed-varied super-opcode layouts) — high-entropy 64-bit constant comparisons resist algebraic and SMT inversion even from decompiled C (`2^64` brute-force required, `2^-128` collision probability; tiny 8-bit inputs such as `u8 == 173` remain brute-forceable over 256 values by information theory), while offline binaries remain fundamentally reversible with sufficient time/compute.
- **Tier 2 (`--external-key`, `--fir-lease`, WASM `--fir-shield`)**: Zero decryption key bytes inside client binaries or browser files; Watermarked Ephemeral Streaming V5 (`FBN5` Poly-VM v4 PIC `.firbin` + raw inline-syscall runner + `v1.4.16` 128-bit Tardos dual-opcode collusion-resistant fingerprint; `FWM5` `.firwasm` ephemeral X25519 where `session_key` is never sent in JSON + `v1.4.16` 128 live Tardos secret-pair fingerprint sites; single-leaker & 2-user collusion forensic attribution via `firl-trace-watermark` integer Z-score `Z >= +3.80σ`, zero `libm`, zero false accusations across innocent users), default-required `--key-out <path>` (`0600`, `--print-key-unsafe` opt-in), derived per-binary `--external-key` `FIR_EXEC_KEY` (`K_ext`, `"JUDECCA-EXT-KEY-V3\0"`), separate `/lease` vs `/rpc` web proof domains, and revocable per-`bin_id` `FIR_USER_TOKEN` ACLs. *Honest caveat:* local RAM execution can still be dumped by a determined authorized user with custom kernel/`ptrace`/browser tooling (128-bit Tardos watermarking attributes single leakers and 2-user colluders, and Poly-VM v4 raises reversing cost after a dump; use `--fir-enclave` when secret logic must never enter client RAM).
- **Tier 3 (native `--fir-enclave` & WASM `--target wasm32 --fir-enclave` / `POST /rpc`)**: **0 bytes of secret functions** in the client binary or browser; secret logic runs inside a zero-syscall, 1M-instruction fuel-limited server `HMAC-SHA256`-signed `.firsrv` v3 sandbox with a `FIR_ENCLAVE_FLAG_PUBLIC` export allowlist (optionally narrowed by `--allow-fn`) and **per-token / per-`user_id` RPC rate limits + rapid enumeration anomaly alerts**, blocking even authorized-client `gdb` dumps or browser hooks. *(Honest caveat: functions with a tiny input domain such as a single `u8` argument can still be enumerated by an authorized caller via black-box queries — design enclave APIs around wide inputs/context and rate limits.)*

### Does Judecca FIR have any external Rust crate dependencies?
**Zero.** On `main` (`v1.4.16`), there are **0 Rust files** and **0 external crates**. Download the standalone `judeccaFIR` binary (`make download-seed`) and rebuild offline with `make selfhost` using only your system C compiler/linker (`cc`).

### Is Judecca FIR truly free for commercial use?
**Yes.** Judecca FIR is licensed under the **MIT License**.
