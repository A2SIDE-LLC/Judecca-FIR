# 3-Tier Security Architecture, Lease V3 & Remote Enclave (`v1.4.8`)

`--fir` compiles JUDECCA programs into protected native executables for **Linux x86-64 (ELF64)** (plus `--target wasm32 --fir-shield` for WebAssembly). Non-Linux native targets (**Windows x86-64 PE32+ `.exe`**, **AArch64 Linux**, **Apple Silicon macOS**) remain experimental/stub container emitters and require `--allow-experimental-stub` (as of `v1.4.4`). The compiler core uses **0% Rust and 0 LLVM**; native Linux `--fir` builds lower code to temporary C (`0600`) and compile it using the system `cc` with `-fno-ident -Wl,--build-id=none`.

In **`v1.4.7`**, Judecca FIR replaces the legacy self-keyed `FIR2` whole-blob plain-x86 wrapper for offline Linux builds with **three explicit, honest security tiers** so you can match the protection model to your actual threat model:

| Tier | Flags / Components | Where Secret Keys / Logic Live | Honest Security Boundary |
|---|---|---|---|
| **Tier 1 — Offline Hardened** | `--fir`, `--fir --shield=max`, `--with-stdlib --fir` | Self-contained local binary (per-function `HMAC-SHA256` keys inside Hardened Poly-VM + MBA v2) | Raises static and automated reversing cost (`5.7×` on 20M mod-LCG loop, `~4.2×` faster than `v1.4.3`); determined analysts with custom dynamic/symbolic tooling can still eventually reverse an offline binary. |
| **Tier 2 — External-Key & Authenticated X25519 Lease V3** | `--fir --external-key`, `--fir --fir-lease`, `firl-serve` V3, `firl-keygen`, WASM `--fir-shield` + `firl-web-serve` V3 | **0 decryption key bytes** inside client binary or browser files; keys come from `FIR_EXEC_KEY` or X25519/session-authenticated servers | Prevents offline extraction and revokes unauthorized users instantly (`--user-tokens-file`); an *authorized* user with a valid token/session can still dump decrypted code from their own RAM during execution. |
| **Tier 3 — Server-Side Remote Enclave** | `--fir-enclave`, `--enclave-export`, `firl-serve` (`--allow-fn`), `firl-web-serve` `POST /rpc`, `0600` `.firsrv` v2 bundle | **0 bytes of secret functions** in the client; only `FIR_ENCLAVE_FLAG_PUBLIC` entrypoints are callable inside a zero-syscall, 1M-instruction fuel-limited server sandbox | Even an authorized user running `gdb` on the client cannot dump the secret logic, and revoking `FIR_USER_TOKEN` stops execution immediately. *Honest caveat:* functions with a tiny input domain (e.g., a single `u8` argument) can still be enumerated by an authorized caller via black-box queries — design enclave interfaces around wide inputs/context and rate limits. |

---

## Tier 1 — Offline Hardened (`--fir` / `--fir --shield=max` / `--with-stdlib --fir`)

For offline Linux builds, `v1.4.7` replaces the legacy self-keyed `FIR2` plain-x86 wrapper with **Hardened Polymorphic VM + MBA v2**:

1. **Per-Function Independent Keys**: Every function derives its own key via `HMAC-SHA256(seed, src_hash || fn_id)` with **no global `_fv_m` or `vm_seed`**.
2. **64-Slot Computed-Goto Runners**: **`~4.2×` faster than `v1.4.3`** (`5.7×` vs `24×` overhead on a 20M mod-LCG tight arithmetic loop).
3. **Dual MBA Aliases & Affine Stack Encoding**: Applies dual Mixed Boolean-Arithmetic aliases and affine stack value encoding to obscure arithmetic and stack traffic.
4. **Encrypted Strings & Shuffled Stdlib Hostcalls**: Supports `FPVM_STR` and `FPVM_HOSTCALL`, compiling all **7/7 functions of `examples/galaga.jds`** inside the VM.
5. **Silent Anti-Debug Taint Corruption**: Active tampering/debugging silently taints execution rather than printing obvious diagnostics.

```bash
# Offline Hardened Linux ELF64 (Tier 1 Hardened Poly-VM + MBA v2)
./judeccaFIR build app.jds --fir --seed "$SEED" -o app_tier1
./judeccaFIR build app.jds --fir --shield=max --seed "$SEED" -o app_tier1_max
./judeccaFIR build examples/galaga.jds --with-stdlib --fir -o galaga_tier1

# Experimental Windows PE32+ (.exe) stub container on Linux (requires --allow-experimental-stub)
./judeccaFIR build app.jds --fir --target windows-x86_64 --allow-experimental-stub -o app.exe
```

> **Honest threat model (Tier 1):** Because an offline self-contained binary runs locally without external secrets, determined analysts using custom dynamic or symbolic tooling can still eventually reverse it. Tier 1 raises static and automated reversing cost rather than providing unbreakable offline DRM.

---

## Tier 2 — External-Key & Authenticated X25519 Lease V3

Tier 2 keeps **zero decryption key bytes inside the client binary or browser files**.

### Native `--external-key` (`FIR3` AEAD)
Encrypts the executable payload with **`FIR3` AEAD** (`SHA-256 CTR` + Encrypt-then-MAC `HMAC-SHA256`), derives `K_bin` with domain-separated `"JUDECCA-EXT-KEY-V3\0"` (distinct from `--fir-lease`'s `"JUDECCA-BIN-KEY-V3\0"` as of `v1.4.8`), and requires `FIR_EXEC_KEY` at runtime:

```bash
./judeccaFIR build app.jds --fir --external-key -o app_ext
FIR_EXEC_KEY="$KEY_HEX" ./app_ext
```

### Native `--fir-lease` + `firl-serve` V3 (Ephemeral X25519 + HKDF-SHA256 + AEAD)
`v1.4.7` replaces the legacy `FIRL:` handshake with **Lease V3** in pure C11:
- **Ephemeral X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) + AEAD** over TCP — no static `AK`/`MK` inside the client binary, no plaintext `CHALLENGE`/`LEASE`, and no `FIR_LEASE` replay.
- **Revocable Per-`bin_id` Tokens (ACL Binding in `v1.4.8`)**: Clients authenticate with `FIR_USER_TOKEN`, checked against `--user-tokens-file` on `firl-serve` for instant revocation. As of `v1.4.8`, `firl-serve` requires tokens bound to specific `bin_id`(s) (`<user>:<token>@<bin_id>` or explicit `@*` wildcard, or `--allow-unbound-tokens`), preventing a token issued for app A from leasing or invoking app B.
- **Per-Binary Key Isolation**: Derives unique per-binary keys `K_bin = HMAC-SHA256(master_key, "JUDECCA-BIN-KEY-V3\0" || bin_id)` so compromising binary L1 reveals zero information about binary L2.
- **Keypair Generation (`firl-keygen`)**: New subcommand generates X25519 server keypairs.

```bash
# 1) Generate X25519 server keypair (see ./judeccaFIR --help for server/client options)
./judeccaFIR firl-keygen

# 2) Run firl-serve V3 with --user-tokens-file (instant per-user token revocation)
# 3) Build and run a Lease V3 binary with FIR_USER_TOKEN
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 -o app_leased
FIR_USER_TOKEN="<user-token>" ./app_leased
# Missing/revoked token or offline server -> fails closed (exit 5)
```

### WASM `--target wasm32 --fir-shield` (`JWE3` AEAD + 233 B Decoy-Only `app.wasm`)
- Ships a **233 B decoy-only `app.wasm`** containing **zero user functions or code** — re-exporting `main` or patching 1 byte of `global 0` is impossible because the real code is not in `app.wasm`.
- Encrypts the real WebAssembly module into `payload.enc` (**`JWE3` AEAD**) using per-`bin_id` keys served by `firl-web-serve` V3 behind authenticated `/api/lease-proof`.
- Uses a random `/dev/urandom` `forge_id` when `--seed` is omitted.

```bash
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-shield --web-out dist_web
```

> **Honest caveat (Tier 2):** An *authorized* user with a valid token or session who runs the binary or WASM locally can still dump decrypted code from their own RAM during execution. Use **Tier 3** when secret logic must never enter client RAM.

---

## Tier 3 — Server-Side Remote Enclave (`--fir-enclave` & `POST /rpc`)

When secret algorithms must never exist on the client device at all:
- `--fir-enclave` compiles pure secret functions into a `0600` **`.firsrv` v2** bytecode bundle hosted on `firl-serve` (native X25519-authenticated RPC) or `firl-web-serve` (`POST /rpc` with session-HMAC authentication).
- **Function Export Allowlist (`v1.4.8`)**: `.firsrv` v2 records `FIR_ENCLAVE_FLAG_PUBLIC`; by default only top-level entrypoints (`main` or client-called boundaries) are externally callable. Customize exported functions with `--enclave-export <fn1,fn2>` at build time or `--allow-fn <id>` as a server override.
- The server executes `.firsrv` functions inside a **zero-syscall, 1M-instruction fuel-limited sandbox** (as of `v1.4.8`, `word u64` `.jds` `while` loops without `max <N>` lower with a `1,000,000,000` bound + early `:break;`, so enclave/VM/native loops run accurately past 255 iterations and hit the 1M-step fuel limit cleanly on runaway loops).
- The client binary contains **0 bytes of the secret functions** — only authenticated RPC stubs. Even an authorized user running `gdb` on the client cannot dump the secret logic, and revoking `FIR_USER_TOKEN` stops execution immediately.

> **Honest caveat (Tier 3):** Even inside a server enclave, functions with a tiny input domain (for example, a single `u8` argument) can still be enumerated by an authorized caller via black-box queries. Design enclave interfaces around wide inputs/context and enforce server-side rate limits.

```bash
# Build native client stub + 0600 .firsrv v2 server bundle (see ./judeccaFIR --help for full flags)
./judeccaFIR build app.jds --fir-enclave [--enclave-export fn1,fn2] -o app_enclave
```

---

## Historical & Release Hardening Notes (`v1.4.5`–`v1.4.8`)

- **`v1.4.5` Hardening Notes**: `--allow-legacy-lease` is removed from `firl-serve` (exit code `2`). For WebAssembly `--web-out` + `firl-web-serve`, `loader.js` removes legacy `proofMix` and fetches signed proofs (or proxied leases) from `/api/lease-proof` (override via `window.__JUDECCA_LEASE_PROOF_URL__`, `credentials: 'include'`); keep `FIRL_PROOF_SECRET` strictly on the authenticated backend and never embed it in browser JS.
- **`v1.4.6` Hardening Notes**: `lease_proxy_example.py` is emitted whenever `--fir-lease` is configured (including `--fir-shield` builds), defaults to `127.0.0.1:19460`, refuses to start without both `FIRL_PROOF_SECRET` and `SESSION_TOKEN`, and verifies Bearer/cookie auth in constant time (`401` otherwise). Do not serve `lease_proxy_example.py` from a public webroot. `styx` `pkg_versions_contains` streams `.versions` line-by-line with no 4 MiB cap and fails closed (`HTTP 500`) on read errors; `forge-2fa-init` also rejects common predictable PIN patterns (`password*`, `qwerty*`, `abcd1234`, `123456*`, etc.).
- **`v1.4.7` Hardening Notes**: Replaced offline Linux `FIR2` plain-x86 wrapper with Tier 1 64-slot computed-goto Poly-VM + MBA v2 (`5.7×` on 20M mod-LCG loop); introduced Tier 2 zero-key `FIR3` AEAD, X25519 Lease V3 (`firl-serve` + `firl-keygen`), and 233 B decoy-only WASM `app.wasm` + `JWE3` `payload.enc`; introduced Tier 3 `--fir-enclave` server-side sandbox RPC.
- **`v1.4.8` Hardening Notes**:
  - **Per-`bin_id` token ACL binding**: `firl-serve` requires tokens bound to specific `bin_id`(s) (`<user>:<token>@<bin_id>`, explicit `@*` wildcard, or `--allow-unbound-tokens`), preventing a token for app A from leasing or invoking app B.
  - **External-key domain separation**: `--fir --external-key` derives `K_bin` with `"JUDECCA-EXT-KEY-V3\0"` (distinct from `--fir-lease`'s `"JUDECCA-BIN-KEY-V3\0"`).
  - **Enclave function export allowlist**: `.firsrv` v2 records `FIR_ENCLAVE_FLAG_PUBLIC`; only top-level entrypoints (`main` or client-called boundaries) are externally callable by default (`--enclave-export <fn1,fn2>` / `--allow-fn <id>`). Note that tiny input domains (e.g. a single `u8` argument) remain black-box enumerable by an authorized caller even inside an enclave — design interfaces around wide inputs/context and rate limits.
  - **Fixed `.jds` `while` loop 255-iteration cap**: `word u64` `.jds` `while` loops without `max <N>` lower with a `1,000,000,000` bound + early `:break;`, so enclave/VM/native loops run accurately past 255 iterations and cleanly hit the 1M-step fuel limit on runaway loops instead of silently returning iteration 255.
  - **`lease_proxy_example.py` hardening**: `Origin` header is mandatory (`403` when missing or mismatched) and sessions require explicit per-user `bin_id` binding (`SESSION_TOKENS` or `SESSION_TOKEN` + `ALLOWED_BIN_IDS`).
  - **2FA PIN hardening**: `forge-2fa-init` normalizes leetspeak (`@`/`4`→`a`, `3`→`e`, `1`/`!`→`i`/`l`, `0`→`o`, `$`/`5`→`s`, `7`→`t`) against an expanded keyboard/common password denylist, and `JUDECCA_2FA_STRICT_PIN=1` fails closed when unlocking legacy `<8`-char OTP key files (default remains a non-blocking `stderr` warning).
