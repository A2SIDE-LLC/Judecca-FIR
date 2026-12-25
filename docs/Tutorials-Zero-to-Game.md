# Tutorials: Zero to Game

Follow these 4 short tutorials in order — each takes 1–5 minutes and runs directly with `judecca`.

---

## Tutorial 1: Your First `.jds` Program (1 min)

Create `calc.jds`:

```rust
word u64;

fn double_plus(x: word, bias: word) -> word {
    return x * 2 + bias;
}

print(double_plus(21, 7));
```

Run it:

```bash
./judecca-selfhost run calc.jds
# Output: 49
```

---

## Tutorial 2: Compile a Protected ~18 KB Native Executable (2 min)

Compile `calc.jds` into a standalone Speck128-protected binary using `--fir`:

```bash
# Linux x86-64 executable
./judecca-selfhost build calc.jds --fir --function double_plus --args 21,7 -o calc_fir
./calc_fir
# Output: 49

# Real runnable Windows x86-64 .exe (v1.6.0: uses x86_64-w64-mingw32-gcc / FIR_CC_WINDOWS; add --allow-experimental-stub only for a stub container)
./judeccaFIR build calc.jds --fir --target windows-x86_64 --function double_plus --args 21,7 -o calc_fir.exe
```

Notice the binary is only **~18 KB**, runs in **< 1 ms**, and has zero plaintext bytecode inside.

---

## Tutorial 3: Hide Real Logic Inside a Runnable Decoy (`forge-seal`) (3 min)

Create two files:

```bash
cat > real.jds <<'JDS'
word u64;
fn secret() -> word { return 777; }
print(secret());
JDS

cat > decoy.jds <<'JDS'
word u64;
fn secret() -> word { return 100; }
print(secret());
JDS
```

Seal `real.jds` invisibly inside `decoy.jds`:

```bash
./judecca-selfhost forge-seal real.jds decoy.jds $(openssl rand -hex 32) dual.j9
```

Now test what happens:
```bash
# 1. Your own builder unlocks the real hidden layer:
./judecca-selfhost run dual.j9
# Output: 777

# 2. Portable mode (or any other user's builder!) silently runs the decoy:
JUDECCA_PORTABLE=1 ./judecca-selfhost run dual.j9
# Output: 100
```

Even if someone opens `dual.j9` in an editor, they only see `decoy.jds` (`return 100;`).

---

## Tutorial 4: Write a 60 FPS Interactive GUI App in 25 Lines of Pure `.jds` (5 min)

Zero C code required! Create `box.jds`:

```rust
word u64;

fn main() -> word {
    gui_open(480, 320);
    let mut x: word = 220;
    let mut y: word = 140;
    let mut running: word = 1;

    while running == 1 {
        // Quit on ESC (41), Q (20), or Window Close (255)
        if gui_key(41) == 1 || gui_key(20) == 1 || gui_key(255) == 1 {
            running = 0;
        } else {
            if gui_key(80) == 1 && x > 8 { x -= 5; } else { x = x; }   // Left
            if gui_key(79) == 1 && x < 432 { x += 5; } else { x = x; } // Right
        }

        gui_clear(0x0F1115);            // Deep obsidian background
        gui_rect(x, y, 40, 40, 0xC41A28); // Crimson player box
        gui_num(16, 16, x, 0xF5F6F8);     // Live X coordinate HUD
        gui_present();
        gui_sleep(16);                    // ~60 FPS
    }

    gui_close();
    return 0;
}
```

Compile & run:

```bash
./judecca-selfhost build box.jds --fir --with-stdlib --function main -o box
./box
```

Use **Left / Right arrows** to move the crimson square, and **ESC / Q** to quit!  
Once that works, check out the full 426-line `examples/galaga.jds` to see how a complete arcade game is structured.
