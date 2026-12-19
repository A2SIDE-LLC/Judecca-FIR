# 3-Tier Security Architecture, Streaming V5 & Remote Enclave (`v1.4.15`)

`--fir` compiles JUDECCA programs into protected native executables for **Linux x86-64 (ELF64)** (plus `--target wasm32 --fir-shield` for WebAssembly). Non-Linux native targets (**Windows x86-64 PE32+ `.exe`**, **AArch64 Linux**, **Apple Silicon macOS**) remain experimental/stub container emitters and require `--allow-experimental-stub` (as of `v1.4.4`). The compiler core uses **0% Rust and 0 LLVM**; native Linux `--fir` builds lower code to temporary C (`0600`) and compile it using the system `cc` with `-fno-ident -Wl,--build-id=none`.

In **`v1.4.7`**, Judecca FIR replaces the legacy self-keyed `FIR2` whole-blob plain-x86 wrapper for offline Linux builds with **three explicit, honest security tiers** so you can match the protection model to your actual threat model:

| Tier | Flags / Components | Where Secret Keys / Logic Live | Honest Security Boundary |
|---|---|---|---|
| **Tier 1 — Offline Hardened** | `--fir`, `--fir --shield=max`, `--with-stdlib --fir` (+ optional `--forge-seed` private compiler) | Self-contained local binary (per-function `HMAC-SHA256` keys inside Hardened Poly-VM v4 + MBA v2; raw inline x86-64 syscalls, homomorphic affine stack `E(v)=(v*A+B) mod 2^64`, 6-round non-linear bijective constant comparison `FPVM_BIJ_EQ`/`NE`, super-opcode fusion, fast encrypted `.rodata` stream decryption, `g_fir_ok_seal`; when built with a `v1.4.15` `--forge-seed` compiler, procedurally synthesized 4-stage invertible `WRAP`/`UNWRAP` stack wrappers, 6-round non-linear bijections, and seed-varied super-opcode layouts) | Defeats public-source generic tools and linear/differential constant tracing, raising single-binary reversing to dedicated SMT/symbolic effort (fast stream decryption `~4–6×` + super-opcode fusion), while offline binaries remain fundamentally reversible with sufficient time/compute — use `--fir-enclave` when secret logic must never enter client RAM. |
| **Tier 2 — External-Key & Watermarked Ephemeral Streaming V5** | `--fir --external-key` (`--key-out` required by default), `--fir --fir-lease` (`FBN5` Poly-VM v4 PIC `.firbin`) + `firl-serve` V5, `firl-keygen`, WASM `--fir-shield` (`FWM5` X25519 `.firwasm`) + `firl-web-serve` V5, `firl-trace-watermark` | **0 decryption key bytes** inside client binary or browser files; static **`K_bin` never leaves the server**, WASM `session_key` is derived via ephemeral X25519 (never in `/lease` JSON), and every stream carries a **per-customer live watermark** | Prevents offline extraction and revokes unauthorized users instantly (`--user-tokens-file`). Local RAM execution can still be dumped by a determined *authorized* user with custom kernel/`ptrace`/browser tooling; live watermarking provides leak attribution (`firl-trace-watermark`) and Poly-VM v4 raises reversing cost after a dump. |
| **Tier 3 — Server-Side Remote Enclave** | `--fir-enclave` (native & `--target wasm32 --fir-enclave`), `--enclave-export`, `--enclave-sign-key-hex`, `--key-out` (required by default for auto-generated keys), `firl-serve` (`--allow-fn`), `firl-web-serve` `POST /rpc`, `0600` signed `.firsrv` v3 bundle | **0 bytes of secret functions** in the client; only `FIR_ENCLAVE_FLAG_PUBLIC` entrypoints are callable inside a zero-syscall, 1M-instruction fuel-limited server sandbox with **per-token / per-`user_id` RPC rate limits & enumeration anomaly alerts** | Even an authorized user running `gdb` on the client cannot dump the secret logic, and revoking `FIR_USER_TOKEN` stops execution immediately. *Honest caveat:* functions with a tiny input domain (e.g., a single `u8` argument) can still be enumerated by an authorized caller via black-box queries — design enclave interfaces around wide inputs/context and rate limits. |

---

## Tier 1 — Offline Hardened (`--fir` / `--fir --shield=max` / `--with-stdlib --fir`)

For offline Linux builds, `v1.4.7` replaces the legacy self-keyed `FIR2` plain-x86 wrapper with **Hardened Polymorphic VM + MBA v2**:

1. **Per-Function Independent Keys**: Every function derives its own key via `HMAC-SHA256(seed, src_hash || fn_id)` with **no global `_fv_m` or `vm_seed`**.
2. **64-Slot Computed-Goto Runners**: **`~4.2×` faster than `v1.4.3`** (`5.7×` vs `24×` overhead on a 20M mod-LCG tight arithmetic loop).
3. **Dual MBA Aliases & Affine Stack Encoding**: Applies dual Mixed Boolean-Arithmetic aliases and affine stack value encoding to obscure arithmetic and stack traffic.
4. **Encrypted Strings & Shuffled Stdlib Hostcalls**: Supports `FPVM_STR` and `FPVM_HOSTCALL`, compiling all **7/7 functions of `examples/galaga.jds`** inside the VM.
5. **Poly-VM v4 Hardening, Bijective Constant Comparison & Fusion (`v1.4.10`–`v1.4.15`)**: Eliminates the writable `_db` plaintext stack buffer via **loop-aware encrypted `.rodata` stream decryption** (fast `~4–6×` cached keystream for loop functions; `!has_loop` straight-line/recursive functions decrypt on the fly without per-call 264 B `_kp` rebuild/scrub or unused `_lrem` stack frame), applies **6-round non-linear bijective constant comparison (`FPVM_BIJ_EQ`/`NE`, `v1.4.15`)** transforming `x == CONST` / `x != CONST` into `P_site(x) == P_site(CONST)` via a guaranteed collision-free 64-bit bijection with per-site salt (active on official and forged builds, Tier 1 and Tier 2 PIC, so neither `CONST` nor `E(CONST)` ever appears in bytecode or CPU registers), performs **super-opcode fusion (`v1.4.15`)** for hot patterns (`loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`) inside the 64-slot randomized ISA (Tier 1 and Tier 2 PIC, cutting VM dispatch overhead while varying operand layouts per `--forge-seed`), executes **self-recursive functions up to depth `64` directly inside the VM** via an internal homomorphically encoded call frame stack (`_fr_pc`, `_fr_loc`, `_fr_lp`, `v1.4.14`) that eliminates C-ABI call/re-entry overhead, per-call key reconstruction, and plaintext argument/return decoding across recursive boundaries (keeping recursive arguments and intermediate return values in homomorphic `E(v)` form end-to-end, running in-VM `_fv_guard_*` every `16,384` internal calls to poison both `g_fir_ok_seal` and active `_A`/`_B`, scrubbing frames on exit, and falling back seamlessly to the C call stack at depth `>= 64`), uses **raw inline x86-64 syscalls** (immune to `LD_PRELOAD` libc hooks on `syscall`/`getenv`/`prctl`/`setrlimit`), applies **homomorphic affine stack encoding** `E(v) = (v * A + B) mod 2^64`, enforces offset-bound non-linear immediates + `_ret_ok` sentinel guard, and checks non-zero intact seal `g_fir_ok_seal` + out-of-line cold guard (`_fv_guard_*`) running raw-syscall `TracerPid` + `FNV-1a-64` bytecode integrity verification unconditionally on call `#0` and sampled every `4,096` calls thereafter (permanently poisoning `g_fir_ok_seal` on detection) alongside silent anti-debug taint corruption.
6. **Procedural Pipeline Synthesis (`v1.4.12`–`v1.4.15` `--forge-seed`)**: Forging your own compiler with `judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]` synthesizes a compile-time structural profile directly into `my_judeccaFIR` while verifying `B1 == B2` for your seed — in **`v1.4.15`**, replacing the fixed 4-way `F0..F3` switch with compile-time synthesis of **4-stage invertible stack wrappers (`WRAP`/`UNWRAP`)** from **6 bijective primitives** (`rotl`, `xor`, `add`, self-inverse `x^=(x>>S)`, `bswap64`, and odd-`mul` with exact inverse), **6-round non-linear bijections**, and **seed-varied super-opcode masks & operand layouts**, alongside bytecode stream decryption (`F0`–`F3`), MBA algebraic identity families (`F0`–`F3`), `g_fir_ok_seal` formulas (`F0`–`F3`) + raw-syscall anti-debug permutations (`P0`–`P5`), WASM constant splitting (`F0`–`F2`), and baked-in compiler domain binding for `.j9` / `forge-bind` (`--standard-domain` opts out). Treat `my_judeccaFIR` as a **private build tool** (do not publish it). See [Personal Forge](Personal-Forge.md).

```bash
# Offline Hardened Linux ELF64 (Tier 1 Hardened Poly-VM + MBA v2)
./judeccaFIR build app.jds --fir --seed "$SEED" -o app_tier1
./judeccaFIR build app.jds --fir --shield=max --seed "$SEED" -o app_tier1_max
./judeccaFIR build examples/galaga.jds --with-stdlib --fir -o galaga_tier1

# Experimental Windows PE32+ (.exe) stub container on Linux (requires --allow-experimental-stub)
./judeccaFIR build app.jds --fir --target windows-x86_64 --allow-experimental-stub -o app.exe
```

> **Honest threat model (Tier 1):** Tier 1 + `--forge-seed` procedural synthesis + `FPVM_BIJ_EQ`/`NE` defeat public-source generic tools and linear/differential constant tracing, raising single-binary reversing to dedicated SMT/symbolic effort, while offline self-contained binaries remain fundamentally reversible with sufficient time/compute — use Tier 2 V5 and Tier 3 (`--fir-enclave`) when secret logic must never enter client RAM.

---

## Tier 2 — External-Key & Watermarked Ephemeral Streaming V5 (`K_bin` & `session_key` Protected)

Tier 2 keeps **zero decryption key bytes inside the client binary or browser files**.

### Native `--external-key` (`FIR3` AEAD)
Encrypts the executable payload with **`FIR3` AEAD** (`SHA-256 CTR` + Encrypt-then-MAC `HMAC-SHA256`) and outputs/expects the derived per-binary `FIR_EXEC_KEY` = `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)` (never the master key itself, as of `v1.4.9`; domain-separated from `--fir-lease`'s `"JUDECCA-BIN-KEY-V3\0"`). As of `v1.4.11`, **`--key-out <path>` (`0600`) is required by default** (refusing to print secrets to `stderr` unless `--print-key-unsafe` is explicitly passed):

```bash
./judeccaFIR build app.jds --fir --external-key --key-out app_ext.key -o app_ext
FIR_EXEC_KEY="$(cat app_ext.key)" ./app_ext
```

### Native `--fir-lease` + `firl-serve` V5 (Watermarked Poly-VM PIC Streaming `FBN5`)
`v1.4.11` upgrades Ephemeral Server Streaming V4 (`v1.4.10`) to **Watermarked Streaming V5** in pure C11: `--fir-lease` emits a server-hosted signed `.firbin` bundle (`FBN5`) whose streamed payload is now a freestanding PIC **Poly-VM v4** binary (no longer plaintext x86-64; also carrying `v1.4.15` `FPVM_BIJ_EQ`/`NE` and super-opcode fusion), executed by a **raw inline-syscall runner** (`mmap`/`mprotect`/`munmap` + anti-debug) over ephemeral X25519 (`op=0x03`, `F4` framing; static `K_bin` never leaves the server, and legacy static key lease `op=0x01` is disabled by default unless `--allow-static-key-lease` is passed). `firl-serve` stamps a **per-customer live watermark** (`wm_bc_mask` bytecode re-masking + split-constant shares) into every customer's stream, traceable via `firl-trace-watermark`:
- **Ephemeral X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) + AEAD** over TCP — no static `AK`/`MK` inside the client binary, no plaintext `CHALLENGE`/`LEASE`, and no `FIR_LEASE` replay.
- **Revocable Per-`bin_id` Tokens (ACL Binding in `v1.4.8`)**: Clients authenticate with `FIR_USER_TOKEN`, checked against `--user-tokens-file` on `firl-serve` for instant revocation. As of `v1.4.8`, `firl-serve` requires tokens bound to specific `bin_id`(s) (`<user>:<token>@<bin_id>` or explicit `@*` wildcard, or `--allow-unbound-tokens`), preventing a token issued for app A from leasing or invoking app B.
- **Per-Binary Key Isolation**: Derives unique per-binary keys `K_bin = HMAC-SHA256(master_key, "JUDECCA-BIN-KEY-V3\0" || bin_id)` so compromising binary L1 reveals zero information about binary L2.
- **Keypair Generation (`firl-keygen`) & Forensic Attribution (`firl-trace-watermark`)**: Generate X25519 server keypairs with `firl-keygen`, and pinpoint the leaking customer token from a leaked native RAM dump via `firl-trace-watermark`.

```bash
# 1) Generate X25519 server keypair (see ./judeccaFIR --help for server/client options)
./judeccaFIR firl-keygen

# 2) Run firl-serve V5 with --lease-bundle app_leased.firbin --user-tokens-file tokens.txt
# 3) Build and run a Streaming V5 binary with FIR_USER_TOKEN
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 -o app_leased
FIR_USER_TOKEN="<user-token>" ./app_leased
# Missing/revoked token or offline server -> fails closed (exit 5)

# 4) Forensic leak tracing on a leaked RAM dump
./judeccaFIR firl-trace-watermark --dump leaked_ram.bin --key-hex "$KEY" --user-tokens-file tokens.txt
```

### WASM `--target wasm32 --fir-shield` (Streaming V5 `FWM5` `.firwasm` + X25519 + Live Watermark)
- Ships a **233 B decoy-only `app.wasm`** containing **zero user functions or code** — re-exporting `main` or patching 1 byte of `global 0` is impossible because the real code is not in `app.wasm`.
- As of `v1.4.11`, emits a server-hosted signed `.firwasm` bundle (`FWM5`, no static `payload.enc` in public webroot) with **split/obfuscated WASM constants**. `loader.js` and `firl-web-serve` perform **ephemeral X25519 key exchange** (`session_key` is NEVER sent in the HTTP `/lease` JSON response, so saved HAR/proxy logs cannot decrypt offline; `Cache-Control: no-store`; `/lease` proof domain `"JUDECCA-WEB-LEASE-V3\0"` remains separate from `POST /rpc`'s `"JUDECCA-WEB-RPC-V3\0"`).
- `firl-web-serve` stamps a **per-user live 10-byte SLEB128 split-constant watermark** into the `.wasm` in server RAM, traceable via `firl-trace-watermark` to pinpoint the exact leaking `user_id` for immediate revocation.
- Uses a random `/dev/urandom` `forge_id` when `--seed` is omitted.

```bash
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-shield --web-out dist_web
./judeccaFIR firl-trace-watermark --dump leaked.wasm --key-hex "$KEY" --user-tokens-file users.txt
```

> **Honest caveat (Tier 2):** Local RAM execution can still be dumped by a determined *authorized* user with custom kernel/`ptrace`/browser tooling. Live watermarking provides leak attribution (`firl-trace-watermark`) and Poly-VM v4 raises reversing cost after a dump; use **Tier 3** (`--fir-enclave`, native or WASM) when secret logic must never enter client RAM.

---

## Tier 3 — Server-Side Remote Enclave (`--fir-enclave` & `POST /rpc`)

When secret algorithms must never exist on the client device at all:
- `--fir-enclave` compiles pure secret functions into a `0600` **`HMAC-SHA256`-signed `.firsrv` v3** bytecode bundle (`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`; auto-generated keys require `--key-out <path>` (`0600`) by default unless `--print-key-unsafe` is passed; legacy v1 is unconditionally rejected and unsigned v2 is rejected by default unless `--allow-unsigned-enclave` is passed) hosted on `firl-serve` (native X25519-authenticated RPC) or `firl-web-serve` (`POST /rpc` with `"JUDECCA-WEB-RPC-V3\0"` session-HMAC authentication), enforcing **per-token / per-`user_id` RPC rate limits + rapid enumeration anomaly alerts** in addition to IP limits (`v1.4.11`).
- **Function Export Allowlist (`v1.4.8`–`v1.4.9`)**: `.firsrv` v2/v3 records `FIR_ENCLAVE_FLAG_PUBLIC`; by default only top-level entrypoints (`main` or client-called boundaries) are externally callable. Customize exported functions at build time with `--enclave-export <fn1,fn2>`, and optionally restrict further on the server with `--allow-fn <id>` (a narrowing server-side allowlist intersected with `FIR_ENCLAVE_FLAG_PUBLIC` public exports — it never widens private functions).
- The server executes `.firsrv` functions inside a **zero-syscall, 1M-instruction fuel-limited sandbox** (as of `v1.4.9`, **all** `.jds` `while` loops without `max <N>` — both `word u8` and `word u64` — lower with a `1,000,000,000` bound + early `:break;`, so enclave/VM/native loops run accurately past 255 iterations and hit the 1M-step fuel limit cleanly on runaway loops).
- The client binary contains **0 bytes of the secret functions** — only authenticated RPC stubs. Even an authorized user running `gdb` on the client cannot dump the secret logic, and revoking `FIR_USER_TOKEN` stops execution immediately.

> **Honest caveat (Tier 3):** Even inside a server enclave, functions with a tiny input domain (for example, a single `u8` argument) can still be enumerated by an authorized caller via black-box queries. Design enclave interfaces around wide inputs/context and enforce server-side rate limits.

```bash
# Build native client stub + 0600 signed .firsrv v3 server bundle (--key-out writes key to 0600 file)
./judeccaFIR build app.jds --fir-enclave [--enclave-export fn1,fn2] --key-out enclave.key -o app_enclave

# Build WASM Tier 3 enclave (decoy app.wasm + RPC loader.js -> firl-web-serve POST /rpc; 0 secret bytes in browser)
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-enclave --web-out dist_enclave
```

---

## Historical & Release Hardening Notes (`v1.4.5`–`v1.4.15`)

- **`v1.4.5` Hardening Notes**: `--allow-legacy-lease` is removed from `firl-serve` (exit code `2`). For WebAssembly `--web-out` + `firl-web-serve`, `loader.js` removes legacy `proofMix` and fetches signed proofs (or proxied leases) from `/api/lease-proof` (override via `window.__JUDECCA_LEASE_PROOF_URL__`, `credentials: 'include'`); keep `FIRL_PROOF_SECRET` strictly on the authenticated backend and never embed it in browser JS.
- **`v1.4.6` Hardening Notes**: `lease_proxy_example.py` is emitted whenever `--fir-lease` is configured (including `--fir-shield` builds), defaults to `127.0.0.1:19460`, refuses to start without both `FIRL_PROOF_SECRET` and `SESSION_TOKEN`, and verifies Bearer/cookie auth in constant time (`401` otherwise). Do not serve `lease_proxy_example.py` from a public webroot. `styx` `pkg_versions_contains` streams `.versions` line-by-line with no 4 MiB cap and fails closed (`HTTP 500`) on read errors; `forge-2fa-init` also rejects common predictable PIN patterns (`password*`, `qwerty*`, `abcd1234`, `123456*`, etc.).
- **`v1.4.7` Hardening Notes**: Replaced offline Linux `FIR2` plain-x86 wrapper with Tier 1 64-slot computed-goto Poly-VM + MBA v2 (`5.7×` on 20M mod-LCG loop); introduced Tier 2 zero-key `FIR3` AEAD, X25519 Lease V3 (`firl-serve` + `firl-keygen`), and 233 B decoy-only WASM `app.wasm` + `JWE3` `payload.enc`; introduced Tier 3 `--fir-enclave` server-side sandbox RPC.
- **`v1.4.8` Hardening Notes**:
  - **Per-`bin_id` token ACL binding**: `firl-serve` requires tokens bound to specific `bin_id`(s) (`<user>:<token>@<bin_id>`, explicit `@*` wildcard, or `--allow-unbound-tokens`), preventing a token for app A from leasing or invoking app B.
  - **External-key domain separation**: `--fir --external-key` derives `K_bin` with `"JUDECCA-EXT-KEY-V3\0"` (distinct from `--fir-lease`'s `"JUDECCA-BIN-KEY-V3\0"`).
  - **Enclave function export allowlist**: `.firsrv` v2 records `FIR_ENCLAVE_FLAG_PUBLIC`; only top-level entrypoints (`main` or client-called boundaries) are externally callable by default (`--enclave-export <fn1,fn2>`, plus narrowing server-side `--allow-fn <id>` intersection). Note that tiny input domains (e.g. a single `u8` argument) remain black-box enumerable by an authorized caller even inside an enclave — design interfaces around wide inputs/context and rate limits.
  - **Fixed `.jds` `while` loop 255-iteration cap**: `word u64` `.jds` `while` loops without `max <N>` lower with a `1,000,000,000` bound + early `:break;`, so enclave/VM/native loops run accurately past 255 iterations and cleanly hit the 1M-step fuel limit on runaway loops instead of silently returning iteration 255.
  - **`lease_proxy_example.py` hardening**: `Origin` header is mandatory (`403` when missing or mismatched) and sessions require explicit per-user `bin_id` binding (`SESSION_TOKENS` or `SESSION_TOKEN` + `ALLOWED_BIN_IDS`).
  - **2FA PIN hardening**: `forge-2fa-init` normalizes leetspeak (`@`/`4`→`a`, `3`→`e`, `1`/`!`→`i`/`l`, `0`→`o`, `$`/`5`→`s`, `7`→`t`) against an expanded keyboard/common password denylist, and `JUDECCA_2FA_STRICT_PIN=1` fails closed when unlocking legacy `<8`-char OTP key files (default remains a non-blocking `stderr` warning).
- **`v1.4.9` Hardening Notes**:
  - **Derived per-binary `FIR_EXEC_KEY`**: `--fir --external-key` prints and expects the derived per-binary `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)` (never the master key itself), preventing cross-mode key derivation even if an operator reuses a master key.
  - **Signed `.firsrv` v3 & v1 removal**: Legacy `.firsrv` v1 bundles are unconditionally rejected; `.firsrv` v3 bundles are authenticated with `HMAC-SHA256` (`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`, auto-generated or derived from `--fir-key-hex`), and unsigned v2 is rejected by default unless `--allow-unsigned-enclave` is passed.
  - **Accurate `--allow-fn` description**: Clarified `--allow-fn <id>` as a narrowing server-side allowlist (intersection with `FIR_ENCLAVE_FLAG_PUBLIC` public exports — never widens private functions).
  - **Fixed `word u8` `while` loop 255-iteration cap**: All `.jds` `while` loops (`u8` and `u64`) without `max <N>` lower with a `1,000,000,000` bound + early `:break;`.
  - **Separate `/lease` vs `/rpc` proof domains & threaded `lease_proxy_example.py`**: `POST /rpc` uses `"JUDECCA-WEB-RPC-V3\0"` (distinct from `/lease`'s `"JUDECCA-WEB-LEASE-V3\0"`), and `lease_proxy_example.py` uses `ThreadingHTTPServer` with per-IP concurrency caps.
  - **Strength-based 2FA PIN check, Unicode normalization & default-strict unlock**: `forge-2fa-init` rejects leading/trailing whitespace padding (` `, `\t`, `\r`, `\n`, `\v`, `\f`, `U+00A0`, `U+3000`) and control characters, normalizes fullwidth ASCII / Latin-1 accents / combining diacritics (`U+0300..U+036F`), detects keyboard walks and `Word+Year`/`Word+digits` patterns, and enforces an effective entropy floor (`≥ 40` bits); unlocking legacy `<8`-char OTP key files is rejected by default unless `JUDECCA_2FA_ALLOW_LEGACY_PIN=1` is set.
- **`v1.4.10` Hardening Notes**:
  - **Poly-VM v3 (K1 offline hardening)**: Eliminated the writable `_db` plaintext stack buffer via on-the-fly `.rodata` byte decryption, added offset-bound non-linear immediates + `_ret_ok` sentinel guard (blocking automated trace/oracle probing and linear difference leaks), and introduced a non-zero intact seal `g_fir_ok_seal` + inline per-function `TracerPid` check (blocking 1-write flag zeroing). Offline self-contained binaries still execute locally without external secrets, so determined analysts with custom dynamic/symbolic tooling can eventually reverse them.
  - **Ephemeral Server Streaming V4 (K2 & K4 — `K_bin` never leaves the server)**: Native `--fir-lease` emits a server-hosted signed `.firbin` bundle (`FBN4`) and streams ephemerally X25519-re-encrypted payloads (`op=0x03`, `F4` framing) per execution (static key lease `op=0x01` disabled by default unless `--allow-static-key-lease`); Web WASM `--target wasm32 --fir-shield` emits a server-hosted signed `.firwasm` bundle (`FWM4`, no static `payload.enc` in public webroot) and `firl-web-serve` `POST /lease` returns a fresh random one-time `session_key` + re-encrypted payload per request (`Cache-Control: no-store`, static `K_bin` never transmitted). Any code executed locally in user/browser RAM (even ephemerally streamed) can still be captured by an authorized user hooking `mmap`/`WebAssembly.instantiate`; use `--fir-enclave` (native or WASM) when secret logic must never enter client RAM.
  - **WASM `--target wasm32 --fir-enclave`**: Emits a decoy `app.wasm` + RPC `loader.js` executing secret functions on `firl-web-serve` `POST /rpc` (**0 bytes of secret logic in browser**).
  - **`--key-out <path>` (`0600`)**: Writes `FIR_EXEC_KEY` / `FIRL_ENCLAVE_KEY_HEX` to a `0600` file instead of logging secrets to `stderr`/CI logs.
  - **`lease_proxy_example.py` hardening**: Enforces a strict `3.0 s` total-request wall-clock deadline (defeating distributed slow-drip exhaustion), `MAX_PER_IP = 4`, and per-token `:lease` / `:rpc` scope separation.
  - **2FA PIN hardening & full unlock policy**: Rejects invisible Unicode format characters (`Cf` category), strips internal spaces/emojis/separators to detect obfuscated weak patterns, detects calendar dates, Dvorak / alternating-row keyboard walks, brand/device stems, and sequential Hangul syllables (while accepting genuine non-sequential Korean passphrases), and enforces the full strength policy on OTP key file unlock (`JUDECCA_2FA_ALLOW_LEGACY_PIN=1` to bypass).
- **`v1.4.11` Hardening Notes**:
  - **Tier 1 Poly-VM v4**: Raw inline x86-64 syscalls (immune to `LD_PRELOAD` libc hooks on `syscall`/`getenv`/`prctl`/`setrlimit`), homomorphic affine stack encoding `E(v) = (v * A + B) mod 2^64` (constants never materialized in plaintext during `PUSH_U64`/`EQ`/`ADD`/`SUB`), and fast encrypted `.rodata` stream decryption restoring speed from `15×` down to `~4–6×`.
  - **Tier 2 Native Streaming V5 (`FBN5` `.firbin`)**: Streamed payload is now a freestanding PIC **Poly-VM v4** binary (no longer plaintext x86-64), runner uses raw inline syscalls (`mmap`/`mprotect`/`munmap` + anti-debug), and `firl-serve` stamps a per-customer live watermark (`wm_bc_mask` bytecode re-masking + split-constant shares) into every customer's stream.
  - **Web WASM V5 (`FWM5` `.firwasm`)**: `loader.js` + `firl-web-serve` perform ephemeral X25519 key exchange (`session_key` is NEVER sent in the HTTP `/lease` JSON response — saved HAR/proxy logs cannot decrypt offline), WASM constants are split/obfuscated, and `firl-web-serve` stamps a per-user live 10-byte SLEB128 split-constant watermark into the `.wasm` in server RAM.
  - **Forensic leak tracing (`firl-trace-watermark`)**: Extracts the embedded customer watermark from a leaked native RAM dump or leaked `.wasm` and pinpoints the exact leaking customer token or `user_id` for immediate revocation.
  - **Tier 3 Enclave per-account rate limiting**: `firl-serve` and `firl-web-serve` enforce per-token / per-`user_id` RPC rate limits + rapid enumeration anomaly alerts (in addition to IP limits).
  - **Default-safe `--key-out <path>` (`0600`)**: `--external-key` and auto-generated `--fir-enclave` keys require `--key-out <path>` by default (refusing to print secrets to `stderr` unless `--print-key-unsafe` is explicitly passed).
  - **2FA PIN v3**: Cyrillic/Greek confusable-to-ASCII normalization, expanded date variants (month names, Korean/CJK dates, 2-digit years, `2kYY`), Korean Dubeolsik Jamo keyboard walks, reversed+leet detection, and `0 / 10,000` false rejections on random strong 8-char PINs (`0 / 30` on natural Korean passphrases).
- **`v1.4.12` Hardening Notes (Structurally Unique Per-User Compiler `--forge-seed`)**:
  - **Official reproducible builds & per-seed fixed point**: Official release binaries (built without `--forge-seed`) remain 100% bit-identical (`B1 == B2`) for public verification. Forging a private compiler with `judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]` bakes compile-time structural profiles directly into `my_judeccaFIR` while still verifying `B1 == B2` fixed-point reproducibility for your seed.
  - **Baked structural families**: **4 bijective VM stack encoding families** (`F0` pure affine, `F1` bit-rotated affine, `F2` XOR-sandwich affine, `F3` byte-swapped XOR affine), **4 bytecode stream decryption formulas** (`F0`–`F3`) with compiler-unique multipliers/rotations, **4 MBA algebraic identity families** (`F0`–`F3`), **4 `g_fir_ok_seal` derivation formulas** (`F0`–`F3`) + **6 raw-syscall anti-debug check permutations** (`P0`–`P5`), and **3 WASM constant-splitting families** (`F0` XOR, `F1` ADD/SUB, `F2` mixed XOR+ADD).
  - **Baked-in compiler domain binding (`.j9` / `forge-bind`)**: A `.j9` sealed by `my_judeccaFIR` only unlocks on `my_judeccaFIR` — even if both `.j9` AND `--seed` leak, official `judeccaFIR` or another forged compiler silently executes the decoy (`--standard-domain` opts out).
  - **Public Forge Fingerprint & default-safe `--key-out`**: `--version` reports `judeccaFIR 1.4.12 (forge=<8-hex>, enc=F<n>, ks=F<n>, mba=F<n>, guard=P<n>)` (non-secret). `--forge-seed auto` requires `--key-out <path>` (`0600`) by default (`--print-key-unsafe` opt-in).
  - **Honest operational & security guidance**: Treat `my_judeccaFIR` as a **private build tool** (do not publish it, since it embeds your structural forge constants). Forging a structurally unique compiler breaks public-source-derived tooling and increases single-binary reversing cost, while **not** making a local offline binary mathematically unbreakable against dedicated black-box dynamic analysis — use Tier 2 V5 (VM + customer watermarking) and Tier 3 (`--fir-enclave`) according to threat model.
- **`v1.4.13` Performance & Hardening Notes (Recursive Poly-VM v4 Performance Fix)**:
  - **Out-of-line cold guard (`_fv_guard_*`)**: Moved per-function raw-syscall `TracerPid` + `FNV-1a-64` bytecode integrity verification into an out-of-line cold guard (`_fv_guard_*`) invoked unconditionally on call `#0` and sampled every `4,096` calls thereafter (permanently poisoning `g_fir_ok_seal` on detection).
  - **Loop-aware keystream evaluation**: Straight-line and recursive functions (`!has_loop`) now decrypt on the fly without per-call 264 B `_kp` rebuild/scrub or unused `_lrem` stack frame overhead.
  - **Eliminated recursive syscall bottleneck**: `fib(34)` under `--fir --shield=max` now finishes in milliseconds instead of minutes, with zero regression on loop throughput and full call-`#0` + periodic anti-debug/integrity protection.
- **`v1.4.14` Performance & Hardening Notes (VM-Internal Encoded Self-Recursion)**:
  - **Internal homomorphically encoded call frame stack (`_fr_pc`, `_fr_loc`, `_fr_lp`)**: Self-recursive Poly-VM v4 functions execute up to depth `64` directly inside the VM, eliminating C-ABI call/re-entry overhead, per-call key reconstruction, and plaintext argument/return decoding across recursive boundaries (keeping recursive arguments and intermediate return values in homomorphic `E(v)` form end-to-end).
  - **In-VM guard sampling & frame scrubbing**: Invokes `_fv_guard_*` periodically every `16,384` internal calls (poisoning both `g_fir_ok_seal` and active `_A`/`_B` on detection) and scrubs internal call frames on exit.
  - **Seamless C-stack fallback**: Recursion depth `>= 64` transparently falls back to the C call stack without changing function semantics.
- **`v1.4.15` Performance & Hardening Notes (Procedural Compiler Synthesis, 6-Round Non-Linear Bijective Constant Comparison & Super-Opcode Fusion)**:
  - **Procedural Pipeline Synthesis (`--forge-seed`)**: Replaces the fixed 4-way `F0..F3` switch with compile-time synthesis of **4-stage invertible stack wrappers (`WRAP`/`UNWRAP`)** from **6 bijective primitives** (`rotl`, `xor`, `add`, self-inverse `x^=(x>>S)`, `bswap64`, and odd-`mul` with exact inverse), **6-round non-linear bijections**, and **seed-varied super-opcode masks & operand layouts** — defeating fixed-template scripts derived from public source.
  - **6-Round Non-Linear Bijective Constant Comparison (`FPVM_BIJ_EQ`/`NE`)**: Transforms `x == CONST` / `x != CONST` into `P_site(x) == P_site(CONST)` using a guaranteed collision-free 64-bit bijection with per-site salt (active on both official and forged builds, Tier 1 and Tier 2 PIC) so neither `CONST` nor `E(CONST)` ever appears in bytecode or CPU registers.
  - **Super-Opcode Fusion**: Fuses hot patterns (`loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`) inside the 64-slot randomized ISA (both Tier 1 and Tier 2 PIC), cutting VM dispatch overhead on loops and recursion while varying operand layouts per `--forge-seed`.
  - **Honest security boundary**: Defeats public-source generic tools and linear/differential constant tracing, raising single-binary reversing to dedicated SMT/symbolic effort, while offline binaries remain fundamentally reversible with sufficient time/compute — use `--fir-enclave` when secret logic must never enter client RAM.
