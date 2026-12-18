# FIR2 Shield & Server Lease (`FIRL:`)

`--fir` compiles JUDECCA programs into standalone, protected native executables (~15–18 KB) for **Linux x86-64 (ELF64)** (plus experimental/stub **Windows x86-64 PE32+ `.exe`** container output, which requires `--allow-experimental-stub` as of `v1.4.4`). The compiler core uses **0% Rust and 0 LLVM**; native Linux `--fir` builds lower code to temporary C (`0600`) and compile it using the system `cc` with `-fno-ident -Wl,--build-id=none` (`v1.4.4`).

## FIR2 Protection Architecture

1. **Encrypted Whole-Blob `FIR2` Container & Wipe**: `--fir` wraps the payload in an encrypted whole-blob `FIR2` container (decoded and wiped after execution; **not** yet per-function decryption).
2. **4-Share Key Splitting**: The container key is split into 4 algebraic shares and reconstructed at runtime rather than stored as a contiguous literal.
3. **46-Handler Polymorphic Stack-VM (`--with-stdlib --shield=max`)**: Runs **only** on the `--with-stdlib --shield=max` C path (**not** standalone `--fir`). Eligible functions are lowered into a per-build randomized 46-handler polymorphic stack-VM (permuted opcodes + XOR-stream-masked bytecode via `fir_poly_vm_build_map`) with MBA (Mixed Boolean-Arithmetic) and `volatile` split-constant encoding. Expect roughly **~21× runtime overhead** on tight arithmetic loops (measured in independent `v1.4.3` testing).
4. **Decoy Paths**: Argument- and check-dependent decoy functions are interwoven with real code.

> **Threat-model caveat:** Any self-contained offline binary executes in user space, so determined attackers with dynamic analysis or memory dumping can still inspect runtime behavior. In addition, **offline `--fir` and `--shield=max` binaries can also be statically unpacked/devirtualized without execution**, because decryption keys/masks reside inside the binary and the compiler's permutation algorithm is open-source. `--shield=max` raises casual static/automated reversing cost rather than providing mathematically unbreakable DRM, and adds roughly **~21× runtime overhead** on tight arithmetic loops (measured in independent `v1.4.3` testing).

## Building Linux & Windows Executables (`judecca-selfhost 1.0.0`)

### Linux ELF64
```bash
./judecca-selfhost build app.jds --fir -o app_linux
./app_linux
```

### Windows PE32+ `.exe` (Experimental / Stub Container Output)
```bash
./judecca-selfhost build app.jds --fir --target windows-x86_64 --allow-experimental-stub -o app.exe
file app.exe
# app.exe: PE32+ executable for MS Windows 6.00 (console), x86-64, 2 sections
```

## Live Server Lease Binding (`firl-serve` + `--fir-lease`)

To gate execution on a live `FIRL:` TCP lease server (loopback/TLS-proxy deployment, protecting against casual offline reuse), bind the build to `firl-serve` (which uses a non-blocking concurrent `poll()` loop with idle timeouts as of `v1.4.4` to mitigate idle-connection DoS). As of `v1.4.5`, `--allow-legacy-lease` has been removed: `firl-serve` no longer allows unauthenticated legacy leases, and passing the flag exits with code `2`. A future redesign (user-bound auth + non-static key shares) is planned for stronger online-only guarantees:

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
- **`v1.4.5` Hardening Notes**: `--allow-legacy-lease` is removed from `firl-serve` (exit code `2`). For WebAssembly `--web-out` + `firl-web-serve`, `loader.js` removes legacy `proofMix` and fetches signed proofs (or proxied leases) from `/api/lease-proof` (override via `window.__JUDECCA_LEASE_PROOF_URL__`, `credentials: 'include'`); keep `FIRL_PROOF_SECRET` strictly on the authenticated backend and never embed it in browser JS.
- **`v1.4.6` Hardening Notes**: `lease_proxy_example.py` is emitted whenever `--fir-lease` is configured (including `--fir-shield` builds), defaults to `127.0.0.1:19460`, refuses to start without both `FIRL_PROOF_SECRET` and `SESSION_TOKEN`, and verifies Bearer/cookie auth in constant time (`401` otherwise). Do not serve `lease_proxy_example.py` from a public webroot. `styx` `pkg_versions_contains` streams `.versions` line-by-line with no 4 MiB cap and fails closed (`HTTP 500`) on read errors; `forge-2fa-init` also rejects common predictable PIN patterns (`password*`, `qwerty*`, `abcd1234`, `123456*`, etc.).
