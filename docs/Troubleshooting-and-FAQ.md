# Troubleshooting & FAQ

## Common Compiler Errors

### `E1001: 0.1 word literal must be in 0..255`
- **Cause:** Default word width is 8-bit (`%u8;`), so numbers like `480` or `0xC41A28` exceed 255.
- **Fix:** Add **`word u64;`** on line 1 of your `.jds` file (or `%u64;` in `.jud`).

### `E1001: expected expression (current token: Step / Word / Repeat)`
- **Cause:** You used a reserved keyword as a variable or parameter name (e.g. `step`).
- **Fix:** Rename the variable (e.g. `step` -> `vel` or `stride`). See the keyword list in [JDS Language Reference](JDS-Language-Reference).

### `E2001: branch stack types differ`
- **Cause:** An `if` block returned or left a value on the stack without a matching `else` branch.
- **Fix:** Always pair `if { ... } else { ... }` when mutating or returning inside branches.

### Built `--fir --fir-key` binary exits immediately with code `5`
- **Cause:** The executable is bound to a 2-of-2 `FIRL:` server lease, and `FIR_LEASE` is missing, tampered, or expired.
- **Fix:** Issue a fresh lease token from the matching `fir.key`:
  ```bash
  FIR_LEASE=$(judecca fir-lease --fir-key fir.key --ttl 300) ./your_app
  ```

### GUI window doesn't open on Linux
- **Cause:** `libSDL2-2.0.so.0` is not installed.
- **Fix:** Install SDL2 (`sudo pacman -S sdl2` on Arch, `sudo apt install libsdl2-2.0-0` on Debian/Ubuntu), or test headlessly with `FIR_GUI_HEADLESS_PPM=/tmp/out.ppm ./your_app`.

### Windows `.exe` cross-compile fails on Linux
- **Cause:** `x86_64-w64-mingw32-gcc` is not installed.
- **Fix:** Install MinGW-w64 (`sudo pacman -S mingw-w64-gcc` on Arch, `sudo apt install gcc-mingw-w64-x86-64` on Debian/Ubuntu).

---

## Frequently Asked Questions

### Do end-users need Rust installed to run my compiled app?
**No.** Executables built with `judecca build --fir` are standalone native Linux ELF64 or Windows PE64 `.exe` binaries (~18–43 KB) with zero Rust runtime dependency.

### Why did my teammate get a different result from my `.j9` file?
Because **Personal Forge (`FIRF1`)** seals `.j9` payloads to a specific 256-bit seed. To share the same unseal/build identity across a team or CI, store one 64-hex seed in `.fir_forge.key` and pass it to `./judecca-selfhost forge-seal` / `forge-unseal` (or `--seed`).

### Does Judecca FIR have any external Rust crate dependencies?
**Zero.** On `main` (`v1.0.0`), there are **0 Rust files** and **0 external crates**. Download the 1.9 MB `judecca-selfhost` binary (`make download-seed`) and rebuild offline with `make selfhost` using only your system C linker (`cc`).

### Is Judecca FIR truly free for commercial use?
**Yes.** Judecca FIR is licensed under the **MIT License**.
