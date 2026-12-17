# Getting Started (`v1.0.0` — No Rust Required)

## Prerequisites

- **Required**:
  - Linux x86-64 with a standard C linker (`cc` / `gcc` or `clang`) for linking native executables and self-rebuilds.
  - **No Rust toolchain (`rustc` / `cargo`) and no LLVM required.**
- **Optional**:
  - `libSDL2-2.0.so.0` (Linux) for live 60 FPS GUI windows (`examples/galaga.jds`, falls back automatically to headless PPM mode if absent).

## 1. Download the `v1.0.0` Standalone Compiler (1.9 MB)

```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
make download-seed
./judecca-selfhost --version
# -> judecca-selfhost 1.0.0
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

./judecca-selfhost check hello.jds --json
./judecca-selfhost run hello.jds --function main --print-result
# Output: 42
```

### Compile a Protected ~15 KB Linux ELF64 or Windows PE32+ `.exe` (`--fir`)
```bash
# Linux ELF64
./judecca-selfhost build hello.jds --fir -o hello_fir
./hello_fir; echo "exit=$?"
# exit=42

# Emit experimental/stub Windows PE32+ (.exe) container on Linux (requires --allow-experimental-stub)
./judecca-selfhost build hello.jds --fir --target windows-x86_64 --allow-experimental-stub -o hello.exe
file hello.exe
# hello.exe: PE32+ executable for MS Windows 6.00 (console), x86-64, 2 sections
```

### Build & Play the Pure `.jds` Galaga Arcade Game (No Hand-Written C, ~40 KB)
```bash
make galaga
./galaga
```

### Rebuild the Compiler Itself (0% Rust) & Run All 8 Tests
```bash
make selfhost
make test
```

## CLI Command Reference (`judecca-selfhost 1.0.0`)

| Command | Description |
|---|---|
| `judecca-selfhost --version` | Print standalone compiler version (`judecca-selfhost 1.0.0`) |
| `judecca-selfhost init <dir>` | Scaffold a new `.jds` starter project |
| `judecca-selfhost check <file> [--json]` | Validate syntax & emit structured JSON diagnostics for IDEs |
| `judecca-selfhost fmt <file> [-w\|--write]` | Canonical `.jds` formatter |
| `judecca-selfhost run <file> [--with-stdlib] [--function <name>] [--print-result]` | Compile & execute `.jds`/`.jai`/`.jud`/`.j9` |
| `judecca-selfhost build <file> [--with-stdlib] [--function <name>] -o <out>` | Build native ELF64 executable (with optional 24-hostcall stdlib) |
| `judecca-selfhost build <file> --fir [--target linux-x86_64\|windows-x86_64] [--allow-experimental-stub] [--fir-lease <host:port> --fir-key-hex <64-hex>] -o <out>` | Build FIR2 whole-blob Linux ELF64 (non-Linux native targets require `--allow-experimental-stub` and emit experimental/stub containers) |
| `judecca-selfhost transpile <in> <jud\|j9\|ghost> <out>` | Losslessly convert between syntax tiers |
| `judecca-selfhost forge-seal <real> <decoy> <seed64hex> <out.j9>` | Seal real source invisibly inside a runnable decoy `.j9` |
| `judecca-selfhost forge-unseal <sealed.j9> <seed64hex> <out>` | Unseal `.j9` (real source on owner seed, decoy on any other seed) |
| `judecca-selfhost firl-serve --bind <addr:port> --key-hex <64-hex> [--max-requests N]` | Start the `FIRL:` 2-of-2 TCP lease server (`--allow-legacy-lease` removed in `v1.4.5`; exits with code `2`) |
| `judecca-selfhost selfc build-standalone <out> [--self-dir <dir>] [--driver-c <file>]` | Rebuild `judecca-selfhost` itself from `compiler-self/*.jud` with 0% Rust |
