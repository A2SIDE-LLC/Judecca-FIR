# Getting Started (`v1.5.2` — No Rust Required)

## Prerequisites

- **Required**:
  - Linux x86-64 with a standard C compiler/linker (`cc` / `gcc` or `clang`). Native Linux `--fir` and `--with-stdlib` builds lower code to temporary C files (`0600`) compiled/linked by `cc`; self-rebuilds link the thin OS driver.
  - **No Rust toolchain (`rustc` / `cargo`) and no LLVM required for the compiler core.**
- **Optional**:
  - `libSDL2-2.0.so.0` (Linux) for live 60 FPS GUI windows (`examples/galaga.jds`, falls back automatically to headless PPM mode if absent).

## 1. Download the `v1.5.2` Standalone Compiler (`libc.so.6` only)

```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.5.2/judeccaFIR-v1.5.2-linux-x86_64.tar.gz
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.5.2/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf judeccaFIR-v1.5.2-linux-x86_64.tar.gz
./judeccaFIR --version
# -> judeccaFIR 1.5.2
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

> **New in `v1.5.2` (`.jds` Surface Language & Strict Diagnostics):** `.jds` supports zero-overhead SROA `struct`/`impl` methods (`self`, field access/mutation, trailing commas), `enum` (`S::B` & `S.B`) + `match` (expression & statement, `_`, `|`, single-eval scrutinee), stack-expanded fixed arrays (`[0; 8]`, `[1, 2, 3, 4]`, `a[i]`, `a[i] = v`, `a.len()`, bounds-safe up to `N <= 64`) plus built-in dynamic `bytes_new_u16`/`bytes_get_u16`/`bytes_set_u16`/`bytes_len_u16` (even without `--with-stdlib`), true short-circuit `&&`/`||`, `assert(cond)`, and type-aware `print(...)` (`print("hello")` prints text, `print(n)` prints integers). `word u64` / `word u8` use unsigned wraparound arithmetic with safe div-by-zero (`7 / 0 == 0`). `check`/`build`/`run` report exact `file:line:col` syntax errors, strict call-site arity checks (`E3001`), and lexical-scope undefined variable checks (`E3002`). See [JDS Language Reference](JDS-Language-Reference.md).

### Compile Across the 3 Honest Security Tiers (`v1.5.2`)
```bash
# Tier 1 — Offline Hardened Linux ELF64 (64-slot computed-goto Poly-VM v4 + MBA v2 + _fv_owh128)
./judeccaFIR build hello.jds --fir -o hello_fir
./hello_fir; echo "exit=$?"
# exit=42

# Tier 1 (v1.5.1–v1.5.2) — Selective virtualization, opt-in --vm-fast (v1.5.2 shielded leaf-helper inlining & call-#0 sealed key-schedule cache) & --wrap-every-op
./judeccaFIR build hello.jds --fir --fir-only mix -o hello_selective
./judeccaFIR build hello.jds --fir --vm-fast -o hello_fast

# Tier 2 — External-Key FIR3 AEAD (0 key bytes in binary; --key-out required by default)
./judeccaFIR build hello.jds --fir --external-key --key-out hello_ext.key -o hello_ext

# Tier 2 — Watermarked Streaming V5 (FBN5 Poly-VM v4 PIC .firbin; 128-bit Tardos collusion-resistant fingerprint)
./judeccaFIR firl-keygen
./judeccaFIR build hello.jds --fir --fir-lease 127.0.0.1:9443 -o hello_leased

# Tier 3 — Server-Side Remote Enclave (0 bytes of secret logic in native client or browser)
./judeccaFIR build hello.jds --fir-enclave --key-out enclave.key -o hello_enclave
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-enclave --web-out dist_enclave

# Experimental Windows PE32+ (.exe) container stub on Linux (requires --allow-experimental-stub)
./judeccaFIR build hello.jds --fir --target windows-x86_64 --allow-experimental-stub -o hello.exe
file hello.exe
# hello.exe: PE32+ executable for MS Windows 6.00 (console), x86-64, 2 sections
```

### Build & Play the Pure `.jds` Galaga Arcade Game (No Hand-Written C, ~40 KB)
```bash
make galaga
./galaga
```

### Rebuild the Compiler Itself (0% Rust), Spawn a Private Variant (`.jvar`) & Run All Tests
```bash
# Official bit-identical rebuild (B1 == B2, SHA-256 7d9c9f601aa740a3cba10706db2c610c33e006ef903ebb6abebc18e406231087) & test suite
make selfhost
make test

# Variant Forge: private 0600 blueprint -> Mode A compiler or Mode B derivative language
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang

# Or lightweight --forge-seed procedural synthesis (do NOT publish ./my_judeccaFIR)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.5.2 (forge=<8-hex>, synth=W4H128, ...)
```

## CLI Command Reference (`judeccaFIR 1.5.2`)

| Command | Description |
|---|---|
| `judeccaFIR` / `judeccaFIR wizard` | Interactive TTY beginner wizard (`L` switches KO/EN/JA; non-TTY prints `Usage:`) |
| `judeccaFIR gui [--size WxH] [--web [--port N]]` | Built-in Native Compiler Studio (`libc.so.6` only; `dlopen` X11 + Cairo/PangoCairo) |
| `judeccaFIR --version` | Print compiler version (`judeccaFIR 1.5.2`, plus non-secret public Forge/Variant fingerprint on `--forge-seed`/`--variant` builds) |
| `judeccaFIR init <dir>` | Scaffold a new `.jds` starter project |
| `judeccaFIR check <file> [--json]` | Validate syntax & semantics (`v1.5.2`: exact `file:line:col` syntax locations, `E3001` call-site arity checks, `E3002` lexical-scope undefined variable checks) & emit structured JSON diagnostics for IDEs |
| `judeccaFIR fmt <file> [-w\|--write]` | Canonical `.jds` formatter |
| `judeccaFIR run <file> [--with-stdlib] [--function <name>] [--print-result]` | Compile & execute `.jds`/`.jai`/`.jud`/`.j9` (auto-unseals `.j9`; enforces `v1.5.2` strict diagnostics) |
| `judeccaFIR build <file> [--with-stdlib] [--function <name>] -o <out>` | Build native ELF64 executable (with optional stdlib runtime; built-in `bytes_*_u16` buffers work even without `--with-stdlib`) |
| `judeccaFIR build <file> --fir [--shield=max] [--with-stdlib] [--fir-only <fn1,fn2,...> \| --fir-exclude <fn1,fn2,...>] [--vm-fast] [--wrap-every-op] [--external-key] [--key-out <path>] [--print-key-unsafe] [--fir-lease <host:port>] [--target ...] [--allow-experimental-stub] -o <out>` | Tier 1 offline Hardened Poly-VM v4 + MBA v2 (`--fir`; `v1.5.1` adds boundary-wrapped homomorphic hot ALU default ON + `--wrap-every-op`, arithmetic super-opcode fusion `MUL_IMM`/`ADD_IMM_S`/`MOD_IMM` + verified branchless binary fast path always ON, opt-in `--vm-fast` / `FIR_VM_FAST=1` ephemeral pre-decoded direct-threaded VM — upgraded in `v1.5.2` with shielded leaf-helper inlining into encrypted Poly-VM bytecode & call-`#0` sealed key-schedule cache — and selective virtualization `--fir-only` / `--fir-exclude` with strict typo rejection & non-empty shield enforcement), Tier 2 zero-key `FIR3` (`--external-key` + `--key-out` required by default), or Tier 2 Watermarked Streaming V5 (`--fir-lease` `FBN5` Poly-VM PIC `.firbin` + `FIR_USER_TOKEN`) |
| `judeccaFIR build <file> --fir-enclave [--enclave-export <fn1,fn2>] [--enclave-sign-key-hex <hex>] [--key-out <path>] [--print-key-unsafe] -o <out>` | Tier 3 server-side remote enclave (0 secret bytes in client; `0600` `HMAC-SHA256`-signed `.firsrv` v3 bundle with `FIR_ENCLAVE_FLAG_PUBLIC` export allowlist; `--key-out` required by default for auto-generated keys) |
| `judeccaFIR build <file.jds\|file.jjs> --target wasm32 [--fir-shield \| --fir-enclave] [-o <out.wasm> \| --web-out <dir>]` | Zero-LLVM WASM 1.0 (`--fir-shield`: 233 B decoy `app.wasm` + server-hosted `FWM5` X25519 `.firwasm` with live watermark; `--fir-enclave`: decoy `app.wasm` + `POST /rpc` `loader.js`, 0 secret bytes in browser) |
| `judeccaFIR transpile <in> <jud\|j9\|ghost> <out>` | Losslessly convert between syntax tiers |
| `judeccaFIR forge-seal <real> <decoy> <seed64hex> <out.j9> [--standard-domain]` | Seal real source invisibly inside a runnable decoy `.j9` (HMAC-SHA256 nonces; domain-bound to forged compiler unless `--standard-domain` is passed) |
| `judeccaFIR forge-unseal <sealed.j9> <seed64hex> <out>` | Unseal `.j9` (real source on owner seed, decoy on any other seed) |
| `judeccaFIR firl-keygen` | Generate an X25519 server keypair for `firl-serve` |
| `judeccaFIR firl-trace-watermark --dump <file> ...` | Extract embedded customer watermark or 128-bit Tardos collusion-resistant fingerprint from a leaked native RAM dump or leaked `.wasm` to attribute single leakers and 2-user colluders (`Z >= +3.80σ`, zero `libm`, zero false accusations) |
| `judeccaFIR firl-serve --bind <addr:port> ... [--user-tokens-file <path>] [--allow-unbound-tokens] [--allow-static-key-lease] [--enclave-sign-key-hex <hex>] [--allow-unsigned-enclave] [--allow-fn <id>]` | Start the Watermarked Streaming V5 (`FBN5` Poly-VM PIC `.firbin` `op=0x03`, 128-bit Tardos dual-opcode fingerprint + live watermark, `K_bin` server-only; per-`bin_id` token ACLs `<user>:<token>@<bin_id>` / `@*`) & Tier 3 signed `.firsrv` v3 enclave TCP server (per-token RPC rate limits & enumeration alerts) |
| `judeccaFIR firl-web-serve --bind <addr:port> ... --origin <origin> [--enclave-sign-key-hex <hex>] [--allow-unsigned-enclave]` | Start the Streaming V5 (`FWM5` `.firwasm` ephemeral X25519, no `session_key` in JSON, 128 live Tardos secret-pair fingerprint sites, `Cache-Control: no-store`, `"JUDECCA-WEB-LEASE-V3\0"`) & Tier 3 signed `.firsrv` v3 `POST /rpc` (`"JUDECCA-WEB-RPC-V3\0"`, per-`user_id` RPC rate limits) web server |
| `judeccaFIR variant-init <out.jvar> [--name ...] [--ext ...] [--dialect auto\|none] [--topology 0..3\|auto] [--hash 0..2\|auto] [--bc-framing 0..3\|auto] [--wrap-steps 4..8] [--mix-rounds 2..8]` | (`v1.5.0`) Create a private `0600` declarative `.jvar` Variant Forge blueprint (zero shell / zero C injection) |
| `judeccaFIR spawn-variant --variant <file.jvar> --name <lang> --ext <.ext> [--dialect auto\|none] --out-dir <dir>` | (`v1.5.0`) Mode B: spawn a standalone `B1 == B2` self-hosted derivative compiler (`libc.so.6` only), detached `src/` tree, starter sample, and comment/string-aware `migrate` subcommand |
| `judeccaFIR selfc build-standalone <out> [--self-dir <dir>] [--driver-c <file>] [--variant <file.jvar>] [--forge-seed <64-hex\|auto>] [--key-out <path>] [--print-key-unsafe]` | Rebuild `judeccaFIR` itself from `compiler-self/*.jud` with 0% Rust (`B1 == B2`); with `--variant` (Mode A) or `--forge-seed`, bake a structurally unique private compiler profile |
