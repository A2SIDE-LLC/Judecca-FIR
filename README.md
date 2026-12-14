<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/judecca-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/judecca-logo-light.svg" />
    <img alt="Judecca FIR" src="assets/judecca-logo-dark.svg" width="380" />
  </picture>
</p>

<p align="center">
  <strong>A zero-dependency, self-hosting 5-tier programming language where every build forges a unique compiler — copied source runs decoys, and generic unpackers break.</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki">Wiki</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.0.0">Pre-built Releases</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">FIR2 Shield</a> ·
  <a href="LICENSE">MIT License</a>
</p>

---

## Pure JUDECCA GUI Demo (0 Lines of C, ~43 KB Binary)

`examples/galaga.jds` is a complete 60 FPS Galaga arcade game written **100% in JUDECCA `.jds`** and compiled into a standalone **43 KB** Speck128-protected executable with shuffled GUI hostcalls:

<p align="center">
  <img src="assets/galaga-demo.gif" alt="Pure JUDECCA Galaga Demo" width="300" />
</p>

```bash
cargo build --release
./target/release/judecca build examples/galaga.jds --fir --with-stdlib --function main -o galaga
./galaga
```

---

## Same Program Across All 5 Tiers

All 5 syntax tiers normalize losslessly to the same canonical IR and can import/call each other directly (`judecca transpile <file> --to <jds|jai|jud|j9|j9-stealth>`):

| Tier | Syntax | Example (`gcd`) |
|---|---|---|
| **Tier 1 — Heaven (`.jds`)** | Rust-like human syntax | `fn gcd(a: word, b: word) -> word { if b > 0 { return gcd(b, a % b); } else { return a; } }` |
| **Tier 2 — Purgatory (`.jai`)** | Unambiguous AI S-expr | `(judecca-ai 1 (word u8) (fn gcd ((a word) (b word)) word (if (> b 0) (call gcd b (% a b)) a)))` |
| **Tier 3 — Core (`.jud`)** | Postfix stack IR | `%u8; :gcd<a:word b:word> -> word { b 0 > ?{ b a b % :gcd }:{ a }; };` |
| **Tier 4 — Inferno (`.j9`)** | Runic maze encoding | `judecca transpile gcd.jds --to j9 -o gcd.j9` |
| **Tier 5 — Ghost (`.j9`)** | Invisible Unicode stego | `judecca transpile gcd.jds --to j9-stealth -o gcd_ghost.j9` *(or keyed dual-layer via `forge-seal`)* |

---

## Key Features

- **Zero External Rust Crates**: Compiles completely offline using only the Rust standard library (`std`).
- **Self-Hosting Core**: 600+ self-compiled functions in `compiler-self/*.jud` reaching a byte-identical `B1 == B2 == B3` fixed point.
- **Personal Forge (`FIRF1`)**: Every `cargo build` bakes a unique 256-bit seed (`build.rs`) personalizing dual-layer `.j9` sealing (`forge-seal`), `--forge-state`, and VM/hostcall shuffling.
- **FIR2 Shield (`--fir`)**: Speck128/128-CTR per-function encryption & stack wipe, 64-bit ARX MAC, 4-share key splitting, 46-handler stateful MBA VM, decoy functions, Linux ELF64 & Windows PE64 `.exe`.
- **2-of-2 Server Lease (`FIRL:`)**: Bind builds to a server-held `fir.key`; offline or expired runs exit cleanly with code `5`.
- **Native Stdlib + `f64`**: IEEE-754 `f64` AOT + Speck128 constant unmasking, POSIX/Win32 FS, BSD/Winsock2 TCP sockets, 60 FPS SDL2/X11/Win32 GUI.

---

## Reproducible Defense & Performance Proof

### 1. Verify Personal Forge Isolation (Builder A vs Builder B)
```bash
# Build two independent compilers with different 256-bit forge keys
JUDECCA_FIR_FORGE_KEY=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo build --release
cp target/release/judecca /tmp/judecca-A
JUDECCA_FIR_FORGE_KEY=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb cargo build --release
cp target/release/judecca /tmp/judecca-B

printf "%%u8;\n77 !;\n" > /tmp/real.jud
printf "%%u8;\n13 !;\n" > /tmp/decoy.jud
/tmp/judecca-A forge-seal /tmp/real.jud --decoy /tmp/decoy.jud -o /tmp/secret.j9

/tmp/judecca-A run /tmp/secret.j9   # -> 77 (authentic builder)
/tmp/judecca-B run /tmp/secret.j9   # -> 13 (silent decoy fallback, zero errors)
```

### 2. Verify 2-of-2 Server Lease (`FIRL:`) Offline Blocking
```bash
./target/release/judecca fir-keygen -o /tmp/fir.key
./target/release/judecca build examples/gcd.jud --fir --fir-key /tmp/fir.key --function gcd --args 48,18 -o /tmp/gcd_leased
/tmp/gcd_leased; echo "offline exit=$?"   # -> offline exit=5
FIR_LEASE=$(./target/release/judecca fir-lease --fir-key /tmp/fir.key --ttl 60) /tmp/gcd_leased
```

### 3. Measured Release Benchmarks (`gcd(48, 18) + 100`, 50-run median)

| Target | Binary Size | Median Execution Time | Notes |
|---|---:|---:|---|
| **C (`cc -O2`)** | `15.6 KB` | `0.757 ms` | Baseline |
| **`Judecca FIR2` (`--fir` + Personal Forge)** | **`18.2 KB`** | **`0.670 ms`** | Speck128 + 46-handler VM + Forge ISA |
| **JUDECCA CLI (`run` + dual `.j9` unseal)** | — | `1.193 ms` | `+0.018 ms` (18 µs) unseal overhead |
| **Python 3** | — | `20.256 ms` | Baseline |

### 4. Run the Zero-Rust Verification Suite
```bash
make download-seed   # fetches v1.0.0 judecca-selfhost (1.9 MB, 0% Rust)
make test            # runs all 8 end-to-end tests including self-rebuild fixed point
```

---

## Zero-Rust Self-Hosting & Bootstrap Seed

- **Standalone Self-Hosted Compiler (`main` branch — 0% Rust)**: Download `judecca-selfhost` from [GitHub Releases (`v1.0.0`)](https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.0.0) (`make download-seed`) and rebuild the compiler from `compiler-self/*.jud` with `make selfhost` — no Rust toolchain required.
- **Historical Rust Bootstrap Seed**: The original Rust stage-0 seed and Cargo test suite are preserved intact on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch.

---

## Documentation

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — Full multi-page wiki with sidebar navigation
- **[Getting Started](docs/Getting-Started.md)** — Prerequisites, build, 60-second quickstart, CLI reference
- **[Tutorials: Zero to Game](docs/Tutorials-Zero-to-Game.md)** — 4 copy-paste beginner tutorials (calculator -> 25-line 60 FPS GUI app)
- **[JDS Language Reference](docs/JDS-Language-Reference.md)** — Complete .jds syntax, types, loops, structs, operators & reserved keywords
- **[Troubleshooting & FAQ](docs/Troubleshooting-and-FAQ.md)** — Instant fixes for common errors (E1001, E2001, exit 5)
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost stealth, `word u64;`
- **[Personal Forge (`FIRF1`)](docs/Personal-Forge.md)** — Per-builder 256-bit seed, dual-layer `.j9` sealing, `--forge-state`
- **[FIR2 Shield & Server Lease (`FIRL:`)](docs/FIR2-Shield-and-Server-Lease.md)** — Speck128 VM, Linux/Windows `.exe`, 2-of-2 server leases
- **[Stdlib: `f64`, FS, Sockets & GUI](docs/Stdlib-f64-and-GUI.md)** — Pure `.jds` 60 FPS GUI (`examples/galaga.jds`), `f64` AOT, FS & TCP
- **[Tools, IDE & Self-Hosting](docs/Tools-and-IDE.md)** — VS Code extension, JSON diagnostics, Web Studio, bootstrap

---

## License

Released under the [MIT License](LICENSE).

---

<p align="center">
  <sub>Developed by</sub><br />
  <a href="https://a2side.com">
    <img src="assets/a2side.png" alt="A2SIDE LLC" width="140" />
  </a>
</p>
