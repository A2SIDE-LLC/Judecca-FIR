# Getting Started (`v1.4.9` — No Rust Required)

## Prerequisites

- **Required**:
  - Linux x86-64 with a standard C compiler/linker (`cc` / `gcc` or `clang`). Native Linux `--fir` and `--with-stdlib` builds lower code to temporary C files (`0600`) compiled/linked by `cc`; self-rebuilds link the thin OS driver.
  - **No Rust toolchain (`rustc` / `cargo`) and no LLVM required for the compiler core.**
- **Optional**:
  - `libSDL2-2.0.so.0` (Linux) for live 60 FPS GUI windows (`examples/galaga.jds`, falls back automatically to headless PPM mode if absent).

## 1. Download the `v1.4.9` Standalone Compiler (`libc.so.6` only)

```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.9/judeccaFIR-v1.4.9-linux-x86_64.tar.gz
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.9/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf judeccaFIR-v1.4.9-linux-x86_64.tar.gz
./judeccaFIR --version
# -> judeccaFIR 1.4.9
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

### Compile Across the 3 Honest Security Tiers (`v1.4.9`)
```bash
# Tier 1 — Offline Hardened Linux ELF64 (64-slot computed-goto Poly-VM + MBA v2)
./judeccaFIR build hello.jds --fir -o hello_fir
./hello_fir; echo "exit=$?"
# exit=42

# Tier 2 — External-Key FIR3 AEAD (0 key bytes in binary; supply FIR_EXEC_KEY at runtime)
./judeccaFIR build hello.jds --fir --external-key -o hello_ext

# Tier 2 — Authenticated X25519 Lease V3 (generate X25519 server keypair with firl-keygen)
./judeccaFIR firl-keygen
./judeccaFIR build hello.jds --fir --fir-lease 127.0.0.1:9443 -o hello_leased

# Tier 3 — Server-Side Remote Enclave (0 bytes of secret logic in client; 0600 .firsrv bundle)
./judeccaFIR build hello.jds --fir-enclave -o hello_enclave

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

### Rebuild the Compiler Itself (0% Rust) & Run All Tests
```bash
make selfhost
make test
```

## CLI Command Reference (`judeccaFIR 1.4.9`)

| Command | Description |
|---|---|
| `judeccaFIR` / `judeccaFIR wizard` | Interactive TTY beginner wizard (`L` switches KO/EN/JA; non-TTY prints `Usage:`) |
| `judeccaFIR gui [--size WxH] [--web [--port N]]` | Built-in Native Compiler Studio (`libc.so.6` only; `dlopen` X11 + Cairo/PangoCairo) |
| `judeccaFIR --version` | Print standalone compiler version (`judeccaFIR 1.4.9`) |
| `judeccaFIR init <dir>` | Scaffold a new `.jds` starter project |
| `judeccaFIR check <file> [--json]` | Validate syntax & emit structured JSON diagnostics for IDEs |
| `judeccaFIR fmt <file> [-w\|--write]` | Canonical `.jds` formatter |
| `judeccaFIR run <file> [--with-stdlib] [--function <name>] [--print-result]` | Compile & execute `.jds`/`.jai`/`.jud`/`.j9` (auto-unseals `.j9`) |
| `judeccaFIR build <file> [--with-stdlib] [--function <name>] -o <out>` | Build native ELF64 executable (with optional stdlib runtime) |
| `judeccaFIR build <file> --fir [--shield=max] [--with-stdlib] [--external-key] [--fir-lease <host:port>] [--target ...] [--allow-experimental-stub] -o <out>` | Tier 1 offline Hardened Poly-VM + MBA v2 (`--fir`), Tier 2 zero-key `FIR3` (`--external-key` + `FIR_EXEC_KEY`), or Tier 2 X25519 Lease V3 (`--fir-lease` + `FIR_USER_TOKEN`) |
| `judeccaFIR build <file> --fir-enclave [--enclave-export <fn1,fn2>] [--enclave-sign-key-hex <hex>] -o <out>` | Tier 3 server-side remote enclave (0 secret bytes in client; `0600` `HMAC-SHA256`-signed `.firsrv` v3 bundle with `FIR_ENCLAVE_FLAG_PUBLIC` export allowlist) |
| `judeccaFIR build <file.jds\|file.jjs> --target wasm32 [--fir-shield] [-o <out.wasm> \| --web-out <dir>]` | Zero-LLVM WASM 1.0 (`--fir-shield` emits 233 B decoy-only `app.wasm` + `JWE3` AEAD `payload.enc`) |
| `judeccaFIR transpile <in> <jud\|j9\|ghost> <out>` | Losslessly convert between syntax tiers |
| `judeccaFIR forge-seal <real> <decoy> <seed64hex> <out.j9>` | Seal real source invisibly inside a runnable decoy `.j9` (HMAC-SHA256 nonces) |
| `judeccaFIR forge-unseal <sealed.j9> <seed64hex> <out>` | Unseal `.j9` (real source on owner seed, decoy on any other seed) |
| `judeccaFIR firl-keygen` | Generate an X25519 server keypair for `firl-serve` V3 |
| `judeccaFIR firl-serve --bind <addr:port> ... [--user-tokens-file <path>] [--allow-unbound-tokens] [--enclave-sign-key-hex <hex>] [--allow-unsigned-enclave] [--allow-fn <id>]` | Start the Lease V3 (X25519 + HKDF-SHA256 + AEAD, per-`bin_id` token ACLs `<user>:<token>@<bin_id>` / `@*`) & Tier 3 signed `.firsrv` v3 enclave TCP server (`--allow-fn` narrows public exports) |
| `judeccaFIR firl-web-serve --bind <addr:port> ... --origin <origin> [--enclave-sign-key-hex <hex>] [--allow-unsigned-enclave]` | Start the Lease V3 (`JWE3` `payload.enc` behind `/api/lease-proof`, `"JUDECCA-WEB-LEASE-V3\0"`) & Tier 3 signed `.firsrv` v3 `POST /rpc` (`"JUDECCA-WEB-RPC-V3\0"`) web server |
| `judeccaFIR selfc build-standalone <out> [--self-dir <dir>] [--driver-c <file>]` | Rebuild `judeccaFIR` itself from `compiler-self/*.jud` with 0% Rust |
