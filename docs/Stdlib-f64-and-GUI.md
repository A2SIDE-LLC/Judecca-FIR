# Stdlib: `f64`, Filesystem, TCP Sockets & GUI

Judecca FIR includes a zero-dependency C99 standard library runtime (`runtime/fir_stdlib_rt.c` / `runtime/fir_stdlib_bridge.c`) with **Personal Forge shuffled hostcall IDs** (`FPVM_HOSTCALL` / `FIR_HOSTCALL`), enabling pure `.jds` programs to perform floating-point math, file I/O, TCP networking, and 60 FPS GUI rendering.

> **New in `v1.6.0`:** Basic IEEE-754 **`f64`** (`let pi: f64 = 3.14;`, `+ - * / == != < <= > >=`, unary `-`, `f64()`/`i64()`/`u64()` casts, `print(pi)` with **zero `libm` dependency**), signed **`i64`**, and **large fixed arrays up to `65,536`** (`[0; 1024]`, `[0.0; 4096]`) now work directly in `.jds` **without requiring `--with-stdlib`**. Use `--with-stdlib` when you need `fir_f64_sqrt`, filesystem I/O, TCP/HTTPS, FFI, or 2D/3D GUI.

## Pure `.jds` Built-in GUI & Timing Calls

When compiling with `--with-stdlib --fir`, the following built-ins are lowered directly into Tier 1 Hardened Poly-VM `FPVM_HOSTCALL` instructions (zero C glue code needed; `examples/galaga.jds` compiles all **7/7 functions** inside the VM):

| Built-in | Signature | Description |
|---|---|---|
| `gui_open` | `gui_open(width, height)` | Opens a 60 FPS SDL2 window (or offscreen framebuffer if `FIR_GUI_HEADLESS_PPM` is set) |
| `gui_clear` | `gui_clear(rgb)` | Fills the framebuffer with 24-bit `0xRRGGBB` color |
| `gui_rect` | `gui_rect(x, y, w, h, rgb)` | Draws a filled rectangle |
| `gui_pixel` | `gui_pixel(x, y, rgb)` | Draws a single pixel |
| `gui_num` | `gui_num(x, y, value, rgb)` | Renders a crisp 5×7 bitmap integer (HUD score/wave display) |
| `gui_present` | `gui_present()` | Presents frame to window & polls keyboard/quit events (saves PPM in headless mode) |
| `gui_key` | `gui_key(scancode) -> 0\|1` | Returns `1` if SDL scancode is pressed (`80`=Left, `79`=Right, `44`=Space, `20`=Q, `41`=ESC, `21`=R, `255`=Window Close) |
| `gui_sleep` | `gui_sleep(ms)` | Sleeps for `ms` milliseconds |
| `gui_close` | `gui_close()` | Closes the window and releases framebuffer resources |

### Pure `.jds` Galaga Example (No Hand-Written C)

`examples/galaga.jds` is a complete 60 FPS Galaga arcade game written 100% in `.jds`:

```bash
# Build a ~40 KB standalone Tier 1 protected Linux binary (7/7 functions in Poly-VM + MBA v2)
./judeccaFIR build examples/galaga.jds --with-stdlib --fir --function main -o galaga

# Play interactively (SDL2 window)
./galaga

# Or run a 90-frame headless smoke test & export a PPM screenshot
FIR_GUI_HEADLESS_PPM=/tmp/galaga.ppm ./galaga
```

## Emitting the Full C99 Stdlib (`f64`, FS, TCP, GUI)

To inspect or link the full shuffled C99 stdlib runtime (including `f64`, FS, and TCP sockets):

```bash
judecca fir-stdlib-emit -o fir_stdlib.c
```

### Exposed C99 Runtime APIs
- **IEEE-754 `f64` AOT**: `fir_f64_add`, `fir_f64_sub`, `fir_f64_mul`, `fir_f64_div`, `fir_f64_sqrt`, `fir_f64_ftoi`, `fir_f64_itof`, `fir_f64_cmp`, `fir_f64_unmask` (Speck128 masked double constants)
- **Filesystem (POSIX & Windows)**: `fir_fs_read`, `fir_fs_write`, `fir_fs_exists`, `fir_fs_size`
- **TCP Sockets (BSD & Winsock2)**: `fir_net_listen`, `fir_net_accept`, `fir_net_connect`, `fir_net_send`, `fir_net_recv`, `fir_net_close`
- **GUI Canvas**: `fir_gui_open`, `fir_gui_pixel`, `fir_gui_rect`, `fir_gui_save_ppm`, `fir_gui_close`, plus `fir_hostcall_vm(...)`
