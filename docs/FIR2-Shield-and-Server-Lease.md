# FIR2 Shield & Server Lease (`FIRL:`)

`--fir` compiles JUDECCA programs into standalone, protected native executables (~15–18 KB) for **Linux x86-64 (ELF64)** and **Windows x86-64 (PE32+ `.exe`)** — emitted directly by pure `.jud` modules (`compiler-self/fir_shield_self.jud` and `compiler-self/fir_pe_self.jud`) with **0% Rust and no LLVM or MinGW required**.

## FIR2 Protection Architecture

1. **Per-Function Encryption & Stack Wipe**: Every function payload is encrypted with **Speck128/128-CTR** and authenticated with a **64-bit Speck128 ARX MAC**. Functions are decrypted on demand into stack memory, executed, and wiped on return.
2. **4-Share Algebraic Key Splitting**: The decryption key is never stored as a contiguous literal; it is reconstructed at runtime from 4 algebraic shares.
3. **46-Handler Stateful MBA VM**: 23 VM operations × 2 polymorphic homophones = 46 shuffled handlers with `xorshift64*` rolling keystream state and Mixed Boolean-Arithmetic (MBA) expressions.
4. **Decoy Vaults**: Argument-dependent decoy functions are interwoven with real code.

## Building Linux & Windows Executables (`judecca-selfhost 1.0.0`)

### Linux ELF64
```bash
./judecca-selfhost build app.jds --fir -o app_linux
./app_linux
```

### Windows PE32+ `.exe` (Direct Cross-Compile on Linux — No MinGW Required)
```bash
./judecca-selfhost build app.jds --fir --target windows-x86_64 -o app.exe
file app.exe
# app.exe: PE32+ executable for MS Windows 6.00 (console), x86-64, 2 sections
```

## 2-of-2 Live Server Lease Binding (`firl-serve` + `--fir-lease`)

For online or licensed software where offline execution must be cryptographically impossible, bind the build to a live `FIRL:` TCP lease server:

### Step 1: Start the `FIRL:` Lease Server
```bash
KEY="$(printf '%02x' $(seq 1 32))"
./judecca-selfhost firl-serve --bind 127.0.0.1:9443 --key-hex "$KEY" &
```

### Step 2: Build a Lease-Bound Executable
```bash
./judecca-selfhost build app.jds --fir \
  --fir-lease 127.0.0.1:9443 \
  --fir-key-hex "$KEY" \
  -o app_leased
```

### Step 3: Verify Online Pass vs Offline Blocking
```bash
./app_leased; echo "server ON exit=$?"    # -> runs normally (e.g. exit=42)
# Stop firl-serve, then run again:
./app_leased; echo "server OFF exit=$?"   # -> exit=5 (denied; missing second key share)
```

- **Protocol Format**: `FIRL:` + 44-byte binary payload (`version`, `expires_at_unix`, `session_nonce`, `key_share`, `Speck128-MAC64`) hex-encoded.
- **Security Property**: Without a live, valid `FIRL:` response from the server holding the master key, the second key share does not exist anywhere in the binary.
