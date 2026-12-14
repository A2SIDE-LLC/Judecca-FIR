# Judecca FIR Test Suite

Run the Rust test suite with Cargo:

```bash
cargo test
```

## Key Test Suites
- `cargo test --lib fir_forge`: Personal Forge (`FIRF1`) key derivation, keyed dual-layer Ghost `.j9` sealing/unsealing, and `--forge-state` roundtrip tests.
- `cargo test --test fir_shield`: `FIR2` standalone obfuscated binary builder, `Speck128/128-CTR` + `Speck128 CBC-MAC64`, 4-share key reconstruction, 46-handler stateful MBA VM, and `FIRL:` server lease enforcement tests.
- `cargo test --test surface_triple`: 5-Tier lossless transpilation (`.jds`, `.jai`, `.jud`, `.j9`, `j9-stealth`), UTF-8/bytes/arrays/records/enums, and cross-syntax execution parity tests.
- `cargo test --test g0_acceptance`: Core IR, effect system, and specification contract checks.
