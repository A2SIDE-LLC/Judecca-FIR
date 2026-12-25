# Tools, IDE & Self-Hosting (`v1.6.0`)

## Built-In Native Studio (`judeccaFIR gui`), Wizard, LSP 3.17, Ed25519 Signing & `security-audit`

`judeccaFIR 1.6.0` embeds a zero-browser Native Desktop Studio (`./judeccaFIR gui`), an interactive TTY wizard (`./judeccaFIR`), a zero-Rust LSP 3.17 server (`./judeccaFIR lsp`), `bindgen`, **built-in RFC 8032 Ed25519 signing** (`sig-keygen`, `sig-sign`, `sig-verify`), **`security-audit`** (`W4001`/`E4001` static low-entropy secret detector), hardened **`styx`** package manager (`--pin-pubkey`, `--pin-sha256`, `--require-pinned-key`, `E5032` TOFU mismatch fail-closed, 128-client & `/24`-subnet caps, slow-header eviction), `firl-keygen`, `firl-trace-watermark` (128-bit Tardos collusion-resistant Z-score attribution), and **Judecca Variant Forge** (`variant-init`, `--variant`, `spawn-variant`, and derivative `migrate`) — plus `v1.5.1`–`v1.6.0` Poly-VM performance, selective shielding & boundary-hardening flags (`--fir-only`, `--fir-exclude`, `--vm-fast`, `--wrap-every-op`, `--anti-step`, `--strict-secret-entropy`), real runnable `windows-x86_64` & `aarch64-linux` cross-targets, and `v1.6.0` `.jds` surface desugaring (`i64`, zero-`libm` `f64`, arrays up to `65,536`, multi-file `import`, >65KB chunked normalization, `file:line:col`, `E3001`, `E3002`) — all inside a single `libc.so.6`-only binary.

## VS Code Extension (`editors/vscode-judecca/`)

The repository includes a ready-to-use VS Code extension supporting all 5 JUDECCA syntax tiers:
- TextMate syntax highlighting for `.jds`, `.jai`, `.jud`, and `.j9`
- Live diagnostics powered by `./judeccaFIR lsp` and `./judeccaFIR check <file> --json`
- Canonical formatting via `./judeccaFIR fmt <file> --write`
- Commands for transpiling between tiers and inspecting Ghost stealth files

### Structured JSON Diagnostics, Strict Semantic Checks & `security-audit` (`v1.5.2`–`v1.6.0`)
```bash
./judeccaFIR check app.jds --json
# {"ok":true,"path":"app.jds","functions":["mix","main"],"digest":"c5f3cb6341fb5abc"}

# v1.6.0 static low-entropy secret audit (W4001 warning; --strict-secret-entropy turns into E4001 build error)
./judeccaFIR security-audit app.jds --json
```
In `v1.5.2`–`v1.6.0`, `check`, `build`, `run`, and `security-audit` report:
- **Exact `file:line:col` syntax error locations** (replacing the generic `1:1: surface normalization failed` error).
- **Strict call-site arity checks (`E3001`)**: catches argument count mismatches (e.g., `add(1)` for `fn add(a, b)`) in both `check` and `build`.
- **Strict lexical-scope undefined variable checks (`E3002`)**: catches undefined identifiers (e.g., `nope`) in `check` before C codegen.
- **Static low-entropy secret audit (`W4001` / `E4001`, `v1.6.0`)**: flags `<= 16-bit` secret equality comparisons in Tier 1 offline builds and recommends `>= 64-bit` secrets or Tier 3 `--fir-enclave`.

## Built-In RFC 8032 Ed25519 Release Signing & `styx` Verification (`v1.6.0`)

`judeccaFIR 1.6.0` includes zero-dependency **RFC 8032 Ed25519** key generation, signing, and verification (`libc.so.6` ONLY). Official release tarballs and `SHA256SUMS.txt` ship with `.sig` files, and `styx` enforces pinned Ed25519 keys and TOFU verification:

```bash
# Generate an Ed25519 signing keypair (0600 private key + public key)
./judeccaFIR sig-keygen --key-out release.sk --pub-out release.pk

# Sign and verify any artifact or SHA256SUMS.txt
./judeccaFIR sig-sign   SHA256SUMS.txt release.sk SHA256SUMS.txt.sig
./judeccaFIR sig-verify SHA256SUMS.txt SHA256SUMS.txt.sig "$(cat release.pk)"

# Hardened styx package installation with pinned Ed25519 key / SHA-256 & strict mode
STYX_REQUIRE_PINNED=1 ./judeccaFIR styx install --pin-pubkey "<ed25519-hex>" --pin-sha256 "<sha256-hex>"
# ~/.styx/trusted_keys TOFU mismatch fails closed with E5032; styx serve enforces 128-client cap, /24-subnet cap & slow-header eviction.
```

## Web Studio (`tools/fir-studio/studio.py`)

A lightweight local web playground for writing code, live-transpiling across all 5 tiers, and running snippets in the browser:

```bash
python3 tools/fir-studio/studio.py
```

## 100% Rust-Free Self-Hosting (`compiler-self/`), `--forge-seed` & Variant Forge (`v1.6.0`)

As of `v1.6.0`, the `main` branch contains **0 Rust files** and the compiler core uses **0 LLVM**. The entire compiler is written in **20 pure `.jud` modules (865 compiled functions)** that rebuild themselves into a byte-identical standalone binary (`libc.so.6` only):

| Forensic Check | Verified Result (`v1.6.0`) |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` only |
| `nm -C` Rust symbols | **0** (`865` pure `judecca_fn_*` functions) |
| `strings` Rust artifacts | **0** |
| Official self-rebuild fixed point (`B1 == B2`) | `sha256(B1) == sha256(B2)` = `308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7` (100% bit-identical public release + `.sig` Ed25519 signature) |
| Forged / Variant fixed point (`--forge-seed` / `--variant`) | `sha256(B1) == sha256(B2)` for your seed / `.jvar` blueprint (structurally unique private binary) |
| `rustc`/`cargo` trap test (`exit 99`) | **0 invocations** |

### Rebuilding the Compiler, Spawning a Variant & Running the Test Suite (Zero Rust)

```bash
make download-seed   # fetches v1.6.0 judeccaFIR standalone binary
make selfhost        # rebuilds ./judeccaFIR from compiler-self/*.jud (official B1 == B2)
make test            # runs tests/run_tests.sh with 0 calls to rustc/cargo

# Variant Forge: private .jvar blueprint -> Mode A compiler or Mode B derivative language
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang

# v1.5.1–v1.6.0 selective virtualization, VM performance & boundary-hardening controls (works on stock and Variant compilers)
./my_compiler build app.jds --fir --fir-only check_license,verify_key -o app_selective
./my_compiler build app.jds --fir --fir-exclude render_frame -o app_fast_render
./my_compiler build app.jds --fir --vm-fast -o app_vm_fast   # v1.5.2+: includes shielded leaf-helper inlining & call-#0 sealed key-schedule cache
./my_compiler build app.jds --fir --strict-secret-entropy --anti-step -o app_hardened
./my_compiler build app.jds --fir --wrap-every-op -o app_wrap_all

# Or lightweight --forge-seed procedural synthesis (do NOT publish ./my_judeccaFIR)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)
```

> **Security Note:** Treat `./my_judeccaFIR`, `./my_compiler`, and your Mode B derivative compiler as **private build tools** (never publish them or your `.jvar` blueprint, as they embed your structural constants). See [Judecca Variant Forge](Variant-Forge.md) for Mode A + Mode B private compiler/VM/language spawning (4 VM dispatch topologies `T0`–`T3`, 4..8-step `wrap_chain` with `v1.5.1` boundary-wrapped hot ALU default ON & `--wrap-every-op` opt-in, 3 hash families `H0`–`H2` + 2..8 `mix_chain` rounds, 4 bytecode framings, custom wire/container magics & `0` `Judecca`/`FIR` strings, plus `--vm-fast` & `--fir-only`/`--fir-exclude` with honest speed-vs-security trade-offs) and [Personal Forge (`FIRF1`) & `--forge-seed`](Personal-Forge.md) for `--forge-seed` synthesis and `.j9` compiler domain binding.

> **Bootstrap Provenance:** The original Rust stage-0 compiler, independent semantic oracle (`oracle_run`), and 151 Cargo unit tests are preserved intact on the [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) branch.

## License

Judecca FIR is released under the **MIT License** — completely free for personal, open-source, and commercial use.
