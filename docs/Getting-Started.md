# Getting Started (`v1.6.0` — No Rust Required)

## Prerequisites

- **Required**:
  - Linux x86-64 with a standard C compiler/linker (`cc` / `gcc` or `clang`). Native Linux `--fir` and `--with-stdlib` builds lower code to temporary C files (`0600`) compiled/linked by `cc`; self-rebuilds link the thin OS driver.
  - **No Rust toolchain (`rustc` / `cargo`) and no LLVM required for the compiler core.**
- **Optional**:
  - `libSDL2-2.0.so.0` (Linux) for live 60 FPS GUI windows (`examples/galaga.jds`, falls back automatically to headless PPM mode if absent).
  - `x86_64-w64-mingw32-gcc` (or `FIR_CC_WINDOWS`) for real runnable Windows x86-64 PE32+ `.exe` cross-compilation (`--target windows-x86_64`).
  - `aarch64-linux-gnu-gcc` (or `FIR_CC_AARCH64`) for real runnable Linux AArch64 ELF64 cross-compilation (`--target aarch64-linux`).

## 1. Download & Verify the `v1.6.0` Standalone Compiler (`libc.so.6` only)

```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/judeccaFIR-v1.6.0-linux-x86_64.tar.gz
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt.sig
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf judeccaFIR-v1.6.0-linux-x86_64.tar.gz
./judeccaFIR --version
# -> judeccaFIR 1.6.0
# Optional: verify the RFC 8032 Ed25519 release signature
./judeccaFIR sig-verify SHA256SUMS.txt SHA256SUMS.txt.sig <release-pubkey-hex>
```

> **Note:** Need the historical Rust stage-0 bootstrap seed? It is archived intact on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch.

## 2. 60-Second Quickstart

### Run a `.jds` Program
```bash
cat > hello.jds <<'JDS'
word u8;

fn mix(a: word, b: word) -> word {
    return (a + b * 2) % 251;
}

fn main() -> word {
    return mix(8, 17);
}
JDS

./judeccaFIR check hello.jds --json
./judeccaFIR run hello.jds --function main --print-result
# Output: 42
```

> **New in `v1.6.0` (`.jds` Language Power-Up & Strict Diagnostics):** Alongside 100%-compatible unsigned `word u64`/`word u8`, `.jds` now supports **first-class signed `i64`** (`let x: i64 = -42;`, signed `< <= > >= / % >>`, `print(x)` prints `-42`, safe div/mod-by-zero & UB-free `INT64_MIN`), **first-class zero-`libm` IEEE-754 `f64`** (`let pi: f64 = 3.14;`, `+ - * / == != < <= > >=`, unary `-`, `f64()`/`i64()`/`u64()` casts, `print(pi)` prints `3.14`), **large fixed arrays (`N > 64`, up to `65,536`)** (`[0; 1024]`, `[0.0; 4096]` lowering automatically to standalone bounds-checked buffers without `--with-stdlib`, while `N <= 64` retains zero-heap scalar SROA), **multi-file relative `import "rel/path.jds";`** (path-traversal/cycle rejection + diamond deduplication) and **>65KB chunked surface normalization** (lifting the old 65,534-byte single-file surface limit), plus `struct`/`impl` SROA, `enum`/`match`, built-in `bytes_*_u16`, true short-circuit `&&`/`||`, `assert(cond)`, type-aware `print(...)`, exact `file:line:col`, `E3001`, and `E3002`. See [JDS Language Reference](JDS-Language-Reference.md).

### Compile Across the 3 Honest Security Tiers & Real Cross-Targets (`v1.6.0`)
```bash
# Static low-entropy secret audit (v1.6.0: W4001/E4001)
./judeccaFIR security-audit hello.jds --json

# Tier 1 — Offline Hardened Linux ELF64 (64-slot computed-goto Poly-VM v4 + MBA v2 + _fv_owh128)
./judeccaFIR build hello.jds --fir --strict-secret-entropy --anti-step -o hello_fir
./hello_fir; echo "exit=$?"
# exit=42

# Tier 1 (v1.5.1–v1.6.0) — Selective virtualization, opt-in --vm-fast & --wrap-every-op
./judeccaFIR build hello.jds --fir --fir-only mix -o hello_selective
./judeccaFIR build hello.jds --fir --vm-fast -o hello_fast

# Tier 2 — External-Key FIR3 AEAD (0 key bytes in binary; --key-out required by default)
./judeccaFIR build hello.jds --fir --external-key --key-out hello_ext.key -o hello_ext

# Tier 2 — Watermarked Streaming V5 (FBN5 Poly-VM v4 PIC .firbin; 128-bit Tardos collusion-resistant fingerprint)
./judeccaFIR firl-keygen
./judeccaFIR build hello.jds --fir --fir-lease 127.0.0.1:9443 -o hello_leased

# Tier 3 — Server-Side Remote Enclave (0 bytes of secret logic in native client or browser; adaptive --enclave-probe-limit)
./judeccaFIR build hello.jds --fir-enclave --key-out enclave.key -o hello_enclave
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-enclave --web-out dist_enclave

# Real runnable Windows PE32+ (.exe) & Linux AArch64 ELF64 cross-compiles (v1.6.0)
# Uses x86_64-w64-mingw32-gcc (FIR_CC_WINDOWS) / aarch64-linux-gnu-gcc (FIR_CC_AARCH64) automatically
./judeccaFIR build hello.jds --fir --shield=max --target windows-x86_64 -o hello.exe
./judeccaFIR build hello.jds --fir --target aarch64-linux -o hello_arm64
file hello.exe hello_arm64
# Optional stub container fallback when no cross-compiler is installed:
./judeccaFIR build hello.jds --fir --target windows-x86_64 --allow-experimental-stub -o hello_stub.exe
```

### Build & Play the Pure `.jds` Galaga Arcade Game (No Hand-Written C, ~40 KB)
```bash
make galaga
./galaga
```

### Rebuild the Compiler Itself (0% Rust), Spawn a Private Variant (`.jvar`) & Run All Tests
```bash
# Official bit-identical rebuild (B1 == B2, SHA-256 308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7) & test suite
make selfhost
make test

# Variant Forge: private 0600 blueprint -> Mode A compiler or Mode B derivative language
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang

# Or lightweight --forge-seed procedural synthesis (do NOT publish ./my_judeccaFIR)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)
```

## CLI Command Reference (`judeccaFIR 1.6.0`)

| Command | Description |
|---|---|
| `judeccaFIR` / `judeccaFIR wizard` | Interactive TTY beginner wizard (`L` switches KO/EN/JA; non-TTY prints `Usage:`) |
| `judeccaFIR gui [--size WxH] [--web [--port N]]` | Built-in Native Compiler Studio (`libc.so.6` only; `dlopen` X11 + Cairo/PangoCairo) |
| `judeccaFIR --version` | Print compiler version (`judeccaFIR 1.6.0`, plus non-secret public Forge/Variant fingerprint on `--forge-seed`/`--variant` builds) |
| `judeccaFIR init <dir>` | Scaffold a new `.jds` starter project |
| `judeccaFIR check <file> [--json]` | Validate syntax & semantics (exact `file:line:col` syntax locations, `E3001` call-site arity checks, `E3002` lexical-scope undefined variable checks, multi-file relative `import` validation) & emit structured JSON diagnostics for IDEs |
| `judeccaFIR security-audit <file.jds> [--json]` | (`v1.6.0`) Static low-entropy secret detector (`W4001` / `E4001`) flagging `<= 16-bit` secret equality comparisons in Tier 1 offline builds and recommending `>= 64-bit` secrets or Tier 3 `--fir-enclave` |
| `judeccaFIR sig-keygen` / `sig-sign` / `sig-verify` | (`v1.6.0`) Built-in zero-dependency RFC 8032 Ed25519 signing (`libc.so.6` ONLY) for release tarballs, `SHA256SUMS.txt` (`.sig`), and build artifacts |
| `judeccaFIR fmt <file> [-w\|--write]` | Canonical `.jds` formatter |
| `judeccaFIR run <file> [--with-stdlib] [--function <name>] [--print-result]` | Compile & execute `.jds`/`.jai`/`.jud`/`.j9` (auto-unseals `.j9`; `v1.6.0` supports `i64`, zero-`libm` `f64`, arrays up to `65,536`, multi-file `import`, and >65KB files without `--with-stdlib`) |
| `judeccaFIR build <file> [--with-stdlib] [--function <name>] [--target ...] -o <out>` | Build native executable (`linux-x86_64`, real `windows-x86_64` PE32+ `.exe` via `x86_64-w64-mingw32-gcc` / `FIR_CC_WINDOWS`, real `aarch64-linux` ELF64 via `aarch64-linux-gnu-gcc` / `FIR_CC_AARCH64`, or `--target wasm32`) |
| `judeccaFIR build <file> --fir [--shield=max] [--with-stdlib] [--fir-only <fn1,fn2,...> \| --fir-exclude <fn1,fn2,...>] [--vm-fast] [--wrap-every-op] [--anti-step] [--strict-secret-entropy] [--external-key] [--key-out <path>] [--print-key-unsafe] [--fir-lease <host:port>] [--target ...] [--allow-experimental-stub] -o <out>` | Tier 1 offline Hardened Poly-VM v4 + MBA v2 (`--fir`; boundary-wrapped homomorphic hot ALU + `--wrap-every-op`, arithmetic super-opcodes + branchless fast path, `--vm-fast` with leaf-helper inlining & call-`#0` sealed cache, selective `--fir-only` / `--fir-exclude`, plus `v1.6.0` `--strict-secret-entropy` (`E4001`) and opt-in `--anti-step` / `FIR_ANTI_STEP=1` monotonic clock check in `_fv_guard_*`), Tier 2 zero-key `FIR3` (`--external-key`), or Tier 2 Watermarked Streaming V5 (`--fir-lease` `FBN5`); `--target windows-x86_64` & `aarch64-linux` cross-compile real binaries when MinGW/AArch64 GCC is installed (Win32 `IsDebuggerPresent`/`CheckRemoteDebuggerPresent` + `FNV-1a` under `--shield=max`; `--allow-experimental-stub` preserved for stub containers) |
| `judeccaFIR build <file> --fir-enclave [--enclave-export <fn1,fn2>] [--enclave-sign-key-hex <hex>] [--key-out <path>] [--print-key-unsafe] -o <out>` | Tier 3 server-side remote enclave (0 secret bytes in client; `0600` `HMAC-SHA256`-signed `.firsrv` v3 bundle with `FIR_ENCLAVE_FLAG_PUBLIC` export allowlist; `--key-out` required by default for auto-generated keys) |
| `judeccaFIR build <file.jds\|file.jjs> --target wasm32 [--fir-shield \| --fir-enclave] [-o <out.wasm> \| --web-out <dir>]` | Zero-LLVM WASM 1.0 (`--fir-shield`: 233 B decoy `app.wasm` + server-hosted `FWM5` X25519 `.firwasm` with live watermark; `--fir-enclave`: decoy `app.wasm` + `POST /rpc` `loader.js`, 0 secret bytes in browser) |
| `judeccaFIR transpile <in> <jud\|j9\|ghost> <out>` | Losslessly convert between syntax tiers |
| `judeccaFIR forge-seal <real> <decoy> <seed64hex> <out.j9> [--standard-domain]` | Seal real source invisibly inside a runnable decoy `.j9` (HMAC-SHA256 nonces; domain-bound to forged compiler unless `--standard-domain` is passed) |
| `judeccaFIR forge-unseal <sealed.j9> <seed64hex> <out>` | Unseal `.j9` (real source on owner seed, decoy on any other seed) |
| `judeccaFIR firl-keygen` | Generate an X25519 server keypair for `firl-serve` |
| `judeccaFIR firl-trace-watermark --dump <file> ...` | Extract embedded customer watermark or 128-bit Tardos collusion-resistant fingerprint from a leaked native RAM dump or leaked `.wasm` to attribute single leakers and 2-user colluders (`Z >= +3.80σ`, zero `libm`, zero false accusations) |
| `judeccaFIR firl-serve --bind <addr:port> ... [--user-tokens-file <path>] [--allow-unbound-tokens] [--allow-static-key-lease] [--enclave-sign-key-hex <hex>] [--allow-unsigned-enclave] [--allow-fn <id>] [--enclave-probe-limit <N>]` | Start the Watermarked Streaming V5 (`FBN5` Poly-VM PIC `.firbin` `op=0x03`, 128-bit Tardos dual-opcode fingerprint + live watermark, `K_bin` server-only; per-`bin_id` token ACLs `<user>:<token>@<bin_id>` / `@*`) & Tier 3 signed `.firsrv` v3 enclave TCP server (per-token RPC rate limits & `v1.6.0` adaptive probe lockout `--enclave-probe-limit N`, default `32`/60s, returning `ERR_PROBE_LOCKOUT`) |
| `judeccaFIR firl-web-serve --bind <addr:port> ... --origin <origin> [--enclave-sign-key-hex <hex>] [--allow-unsigned-enclave] [--enclave-probe-limit <N>]` | Start the Streaming V5 (`FWM5` `.firwasm` ephemeral X25519, no `session_key` in JSON, 128 live Tardos secret-pair fingerprint sites, `Cache-Control: no-store`, `"JUDECCA-WEB-LEASE-V3\0"`) & Tier 3 signed `.firsrv` v3 `POST /rpc` (`"JUDECCA-WEB-RPC-V3\0"`, per-`user_id` RPC rate limits & `v1.6.0` adaptive probe lockout `--enclave-probe-limit N`, default `32`/60s, returning HTTP `429`) web server |
| `judeccaFIR variant-init <out.jvar> [--name ...] [--ext ...] [--dialect auto\|none] [--topology 0..3\|auto] [--hash 0..2\|auto] [--bc-framing 0..3\|auto] [--wrap-steps 4..8] [--mix-rounds 2..8]` | (`v1.5.0`) Create a private `0600` declarative `.jvar` Variant Forge blueprint (zero shell / zero C injection) |
| `judeccaFIR spawn-variant --variant <file.jvar> --name <lang> --ext <.ext> [--dialect auto\|none] --out-dir <dir>` | (`v1.5.0`) Mode B: spawn a standalone `B1 == B2` self-hosted derivative compiler (`libc.so.6` only), detached `src/` tree, starter sample, and comment/string-aware `migrate` subcommand |
| `judeccaFIR selfc build-standalone <out> [--self-dir <dir>] [--driver-c <file>] [--variant <file.jvar>] [--forge-seed <64-hex\|auto>] [--key-out <path>] [--print-key-unsafe]` | Rebuild `judeccaFIR` itself from `compiler-self/*.jud` with 0% Rust (`B1 == B2`); with `--variant` (Mode A) or `--forge-seed`, bake a structurally unique private compiler profile |
