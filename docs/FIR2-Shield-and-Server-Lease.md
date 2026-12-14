# FIR2 Shield & Server Lease (`FIRL:`)

`--fir` compiles JUDECCA programs into standalone, heavily obfuscated native executables (~18 KB) for **Linux x86-64 (ELF64)** and **Windows x86-64 (PE64 `.exe`)**.

## FIR2 Protection Architecture

Every `--fir` build generates a freshly randomized C99 VM & loader (mixed with your builder's `FIR_FORGE_ISA_SEED`):
1. **Per-Function Encryption & Wipe**: Every function's bytecode is encrypted with **Speck128/128-CTR** and authenticated with a **64-bit Speck128 ARX MAC**. Functions are decrypted on demand into stack memory, executed, and immediately wiped after returning.
2. **4-Share Algebraic Key Splitting**: The decryption key is never stored as a contiguous literal; it is reconstructed at runtime from 4 algebraic shares.
3. **46-Handler Stateful MBA VM**: 23 VM operations × 2 polymorphic homophones = 46 shuffled handlers with `xorshift64*` rolling keystream state and Mixed Boolean-Arithmetic (MBA) expressions.
4. **Decoy Vaults**: 2–3 realistic argument-dependent decoy functions are interwoven with real functions.

## Building Linux & Windows Executables

### Linux ELF64
```bash
judecca build app.jds --fir --function main --args 48,18 -o app_linux
./app_linux
```

### Windows PE64 `.exe` (Cross-Compile on Linux)
Requires `x86_64-w64-mingw32-gcc`:
```bash
judecca build app.jds --fir --target windows --function main --args 48,18 -o app.exe
```

## 2-of-2 Server Lease Binding (`FIRL:`)

For online/licensed software where offline execution must be cryptographically impossible, bind the executable to a **48-byte server master key** (`fir.key`):

### Step 1: Generate a Server Master Key (Keep on Server Only!)
```bash
judecca fir-keygen -o fir.key
```

### Step 2: Build a Lease-Bound Executable
```bash
judecca build app.jds --fir --fir-key fir.key --function main --args 48,18 -o app_leased
```

### Step 3: Verify Offline Blocking
```bash
./app_leased
echo $?
# Exits with code 5 (no valid FIR_LEASE token -> cannot reconstruct decryption key)
```

### Step 4: Issue a Time-Limited `FIRL:` Token & Run
```bash
TOKEN=$(judecca fir-lease --fir-key fir.key --ttl 300)
FIR_LEASE="$TOKEN" ./app_leased
# Runs normally until TTL expires; expired tokens also exit with code 5
```

- **Token Format**: `FIRL:` + 44-byte binary payload (`version`, `expires_at_unix`, `session_nonce`, `key_share`, `Speck128-MAC64`) hex-encoded.
- **Security Property**: Without a valid `FIR_LEASE` from the server holding `fir.key`, the second key share does not exist anywhere in the binary.
