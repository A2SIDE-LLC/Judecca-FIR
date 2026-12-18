# Troubleshooting & FAQ

## Common Compiler Errors

### `E1001: 0.1 word literal must be in 0..255`
- **Cause:** Default word width is 8-bit (`%u8;`), so numbers like `480` or `0xC41A28` exceed 255.
- **Fix:** Add **`word u64;`** on line 1 of your `.jds` file (or `%u64;` in `.jud`).

### `E1001: expected expression (current token: Step / Word / Repeat)`
- **Cause:** You used a reserved keyword as a variable or parameter name (e.g. `step`).
- **Fix:** Rename the variable (e.g. `step` -> `vel` or `stride`). See the keyword list in [JDS Language Reference](JDS-Language-Reference).

### `E2001: branch stack types differ`
- **Cause:** An `if` block returned or left a value on the stack without a matching `else` branch.
- **Fix:** Always pair `if { ... } else { ... }` when mutating or returning inside branches.

### Tier 2 (`--external-key` / `--fir-lease`) or Tier 3 (`--fir-enclave`) binary fails to start or exits with code `5`
- **Cause:**
  - For Tier 2 `--external-key` (`FIR3` AEAD), `FIR_EXEC_KEY` is missing or wrong — as of `v1.4.9`, pass the derived per-binary `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)` printed at build time (never the raw master key; zero key bytes are stored in the binary).
  - For Tier 2 `--fir-lease` (`firl-serve` V3 X25519 + HKDF-SHA256 + AEAD) or Tier 3 `--fir-enclave`, the server is unreachable, `FIR_USER_TOKEN` is missing/revoked in `--user-tokens-file`, or the token is not bound to the target `bin_id` (`<user>:<token>@<bin_id>` or `@*` required as of `v1.4.8`, unless `--allow-unbound-tokens` is passed; Lease V3 does **not** use legacy `FIR_LEASE` tokens or permit replay). For Tier 3 `.firsrv` v3 enclaves, also ensure the server has the matching `HMAC-SHA256` signing key (`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`; legacy v1 is rejected and unsigned v2 requires `--allow-unsigned-enclave`) and the invoked function is exported (`FIR_ENCLAVE_FLAG_PUBLIC` / `--enclave-export`, optionally narrowed by `--allow-fn`).
- **Fix:** Provide the matching `FIR_EXEC_KEY` (for `--external-key`), or verify `firl-serve` V3 is running and pass an active `FIR_USER_TOKEN` listed in `--user-tokens-file`:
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
Because **Personal Forge (`FIRF1`)** seals `.j9` payloads to a specific 256-bit seed. To share the same unseal/build identity across a team or CI, store one 64-hex seed in `.fir_forge.key` and pass it to `./judeccaFIR forge-seal` / `forge-unseal` (or `--seed`).

### Which security tier should I choose in `v1.4.10`?
- **Tier 1 (`--fir` / `--fir --shield=max` / `--with-stdlib --fir`)**: Offline Hardened Poly-VM v3 + MBA v2 (`5.7×` on 20M mod-LCG loop; on-the-fly `.rodata` decryption, offset-bound immediates + `_ret_ok`, `g_fir_ok_seal` + inline `TracerPid`) — raises static/automated reversing cost, though determined analysts can still reverse self-contained offline binaries.
- **Tier 2 (`--external-key`, `--fir-lease`, WASM `--fir-shield`)**: Zero decryption key bytes inside client binaries or browser files; Ephemeral Server Streaming V4 (`FBN4` `.firbin` `op=0x03`, `FWM4` `.firwasm` one-time `session_key`, `Cache-Control: no-store` — static `K_bin` never leaves the server), `--key-out <path>` (`0600`) for secret output, derived per-binary `--external-key` `FIR_EXEC_KEY` (`K_ext`, `"JUDECCA-EXT-KEY-V3\0"`), separate `/lease` vs `/rpc` web proof domains, and revocable per-`bin_id` `FIR_USER_TOKEN` ACLs. *Honest caveat:* any code executed locally in user/browser RAM (even ephemerally streamed) can still be captured by an authorized user hooking `mmap`/`WebAssembly.instantiate`.
- **Tier 3 (native `--fir-enclave` & WASM `--target wasm32 --fir-enclave` / `POST /rpc`)**: **0 bytes of secret functions** in the client binary or browser; secret logic runs inside a zero-syscall, 1M-instruction fuel-limited server `HMAC-SHA256`-signed `.firsrv` v3 sandbox with a `FIR_ENCLAVE_FLAG_PUBLIC` export allowlist (optionally narrowed by `--allow-fn`), blocking even authorized-client `gdb` dumps or browser hooks. *(Honest caveat: functions with a tiny input domain such as a single `u8` argument can still be enumerated by an authorized caller via black-box queries — design enclave APIs around wide inputs/context and rate limits.)*

### Does Judecca FIR have any external Rust crate dependencies?
**Zero.** On `main` (`v1.4.10`), there are **0 Rust files** and **0 external crates**. Download the standalone `judeccaFIR` binary (`make download-seed`) and rebuild offline with `make selfhost` using only your system C compiler/linker (`cc`).

### Is Judecca FIR truly free for commercial use?
**Yes.** Judecca FIR is licensed under the **MIT License**.
