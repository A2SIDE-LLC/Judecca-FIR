# Getting Started

## Prerequisites

- **Required**:
  - Rust toolchain (`rustc` + `cargo`, Rust 2021 edition, **zero external crates** — builds completely offline)
  - C compiler (`cc` / `gcc` or `clang`) for `--fir` native executables
- **Optional**:
  - `x86_64-w64-mingw32-gcc` for `--target windows` PE64 `.exe` cross-compilation
  - `libSDL2-2.0.so.0` (Linux) for live 60 FPS GUI windows (`examples/galaga.jds`)

## Build Your Personal Judecca FIR Compiler

```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
cargo build --release
```

> **Note:** On build, `build.rs` automatically generates a unique 256-bit **Personal Forge** identity for your compiler binary unless you supply a fixed `JUDECCA_FIR_FORGE_KEY` or `.fir_forge.key` file.

Check your builder's unique identity:

```bash
./target/release/judecca forge-info
```

## 60-Second Quickstart

### 1. Run a `.jds` Program (VM)
```bash
cat > hello.jds <<'JDS'
fn gcd(a: word, b: word) -> word {
    if b > 0 { return gcd(b, a % b); } else { return a; }
}
fn main(a: word, b: word) -> word {
    return gcd(a, b) + 100;
}
print(main(48, 18));
JDS

./target/release/judecca run hello.jds
# Output: 106
```

### 2. Compile a Protected ~18 KB Native Executable (`--fir`)
```bash
./target/release/judecca build hello.jds --fir --function main --args 48,18 -o hello_fir
./hello_fir
# Output: 106
```

### 3. Build & Play the 0-Line-C Pure `.jds` Galaga Arcade Game
```bash
./target/release/judecca build examples/galaga.jds --fir --with-stdlib --function main -o galaga
./galaga
```

## CLI Command Reference

| Command | Description |
|---|---|
| `judecca run <file> [--forge-state]` | Execute `.jds`/`.jai`/`.jud`/`.j9` in the VM |
| `judecca check <file> [--json]` | Typecheck & validate syntax (structured JSON for IDEs) |
| `judecca transpile <file> --to <jds\|jai\|jud\|j9\|j9-stealth> [-o <out>]` | Convert losslessly between any of the 5 syntax tiers |
| `judecca build <file> --fir [--with-stdlib] [--target windows] [--fir-key <key>] -o <out>` | Build FIR2 Speck128-protected Linux ELF64 or Windows PE64 `.exe` |
| `judecca forge-info` | Display this builder's Personal Forge ID, state bias, and ISA seed |
| `judecca forge-keygen [-o <path>]` | Generate a 256-bit hex key for reproducible team/CI builders |
| `judecca forge-seal <real> --decoy <decoy> -o <out.j9>` | Seal real source invisibly inside a runnable decoy file |
| `judecca fir-keygen -o <fir.key>` | Generate a 48-byte FIR2 server lease master key |
| `judecca fir-lease --fir-key <fir.key> --ttl <sec>` | Issue a time-limited `FIRL:` lease token |
| `judecca fir-stdlib-emit [-o <path.c>]` | Emit this builder's shuffled C99 stdlib (`f64`, FS, TCP, GUI) |
