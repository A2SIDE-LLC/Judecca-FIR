# JDS Language Reference (Tier 1 — Heaven, `v1.5.2`)

`.jds` is the primary human-friendly syntax for Judecca FIR. If you have ever read Rust, TypeScript, C, or JavaScript, you will feel at home in 5 minutes. In **`v1.5.2`**, the surface desugarer (`runtime/fir_surface_desugar.c`) delivers complete support for `struct`/`impl` (zero-overhead SROA), `enum`/`match`, stack-expanded fixed arrays (`N <= 64`) + built-in `bytes_*_u16` dynamic buffers, true short-circuit `&&`/`||`, `assert(cond)`, type-aware `print(...)`, and strict semantic diagnostics (`file:line:col`, `E3001`, `E3002`).

---

## 1. Word Width & Unsigned Arithmetic (`word u8;` vs `word u64;`)

By default, a `.jds` file uses **unsigned 8-bit `word`** (`0..255`, modulo-256 wraparound arithmetic).  
For normal apps, coordinates, colors, or large numbers, put **`word u64;`** on **line 1** (**unsigned 64-bit wraparound arithmetic**, `0..2^64-1`):

```rust
word u64;

fn main() -> word {
    let width: word = 480;
    let crimson: word = 0xC41A28;
    return width + crimson;
}
```

> **Tip:** If you see `E1001: ... 0..255`, you forgot `word u64;` at the top of your file!
>
> **Arithmetic Semantics:** Both `word u8;` and `word u64;` use **unsigned wraparound arithmetic** (e.g., `0 - 1` wraps to `255` in `u8` or `0xFFFF_FFFF_FFFF_FFFF` in `u64`). Division and modulo by zero are **safe and return `0`** (`7 / 0 == 0`, `7 % 0 == 0`) instead of crashing.

---

## 2. Variables & Constants

```rust
word u64;

const MAX_HP = 100;

fn example() -> word {
    let base: word = 42;        // immutable variable
    let mut hp: word = MAX_HP;  // mutable variable
    hp = hp - 15;
    hp += 5;                    // compound assignment (+=, -=, *=, /=, %=)
    return base + hp;
}
```

---

## 3. Functions, Type-Aware `print` & `assert` (`v1.5.2`)

Every parameter and return type must specify its type (usually `word` or a declared `struct`):

```rust
word u64;

fn add(a: word, b: word) -> word {
    return a + b;
}

// Recursion works out of the box
fn fact(n: word) -> word {
    if n <= 1 {
        return 1;
    } else {
        return n * fact(n - 1);
    }
}

fn main() -> word {
    print("hello");        // v1.5.2 type-aware print: prints actual text "hello"
    print(add(10, 20));    // prints integer 30
    assert(fact(6) == 720); // prints failing line to stderr and exits non-zero if false (native & --fir)
    return 0;
}
```

- **Type-aware `print(...)` (`v1.5.2`)**: `print("hello")` prints the actual string text (`hello`), while `print(n)` prints integer values.
- **`assert(cond)` built-in (`v1.5.2`)**: Evaluates `cond`; if `0` (false), prints the failing source line to `stderr` and exits with a non-zero exit code. Works identically in native builds and `--fir` Poly-VM builds.

---

## 4. Control Flow

### `if` / `else`
Always include an `else` branch when returning or assigning inside `if` so both branches stay balanced:

```rust
word u64;

fn clamp(x: word, max_v: word) -> word {
    let mut out: word = x;
    if x > max_v {
        out = max_v;
    } else {
        out = x;
    }
    return out;
}
```

### `while` Loops
```rust
word u64;

fn sum_to(n: word) -> word {
    let mut i: word = 1;
    let mut total: word = 0;
    while i <= n {
        total += i;
        i += 1;
    }
    return total;
}
```
> **Note (`v1.4.8`–`v1.4.9`):** All `.jds` `while` loops without an explicit `max <N>` bound (`word u64;` as of `v1.4.8`, and `word u8;` as of `v1.4.9`) lower with a `1,000,000,000` bound + early `:break;`, eliminating the previous 255-iteration cap across enclave, VM, and native targets (runaway loops cleanly hit the 1M-step fuel limit in enclaves instead of silently returning at iteration 255).

### `for` Loops (`..` and `step`)
```rust
word u64;

fn sum_even(limit: word) -> word {
    let mut s: word = 0;
    for i in 0..limit step 2 {
        s += i;
    }
    return s;
}
```

### `match` (`v1.5.2` Expression & Statement, Wildcard `_`, Multi-Patterns `|`)
`match` works both as an expression and as a statement, supports `_` wildcard, `|` multi-patterns, trailing commas, `enum` variants (`S::B` & `S.B`), and guarantees **single-evaluation** of the scrutinee expression:

```rust
word u64;

enum State {
    Idle,
    Moving,
    Attack,
    Dead,
}

fn enemy_points(s: word) -> word {
    let pts: word = match s {
        State::Idle | State::Moving => 50,
        State.Attack => 150,
        _ => 10,
    };
    return pts;
}
```

---

## 5. Operators & Short-Circuit Semantics (`v1.5.2`)

| Category | Operators |
|---|---|
| Arithmetic | `+`, `-`, `*`, `/`, `%` (unsigned wraparound; `x / 0 == 0`, `x % 0 == 0`) |
| Bitwise | `&`, `|`, `^`, `<<`, `>>` |
| Comparison | `==`, `!=`, `<`, `<=`, `>`, `>=` |
| Logical | `&&`, `||`, `!` (**true short-circuiting** in `v1.5.2`) |
| Compound Assignment | `+=`, `-=`, `*=`, `/=`, `%=` |

> **Notes (`v1.5.2`):**
> - **True short-circuit `&&` and `||`**: The right-hand operand is **never evaluated** when the left-hand operand already determines the result (safe for guard conditions and side-effecting expressions).
> - **Unsigned wraparound & safe division**: `word u64;` (and `word u8;`) perform unsigned wraparound arithmetic, and division or modulo by `0` safely evaluates to `0` (`7 / 0 == 0`) rather than crashing.

---

## 6. Structs, Enums & `impl` Methods (Zero-Overhead SROA, `v1.5.2`)

`struct` values and `impl` methods (`self`, field access/mutation, trailing commas) are lowered by `runtime/fir_surface_desugar.c` via **zero-overhead SROA (Scalar Replacement of Aggregates)** — working seamlessly across `word u64` & `word u8`, native builds, `--fir`, `--vm-fast`, and Variant Forge. `enum` constants support both `S::B` and `S.B` syntax:

```rust
word u64;

struct Point {
    x: word,
    y: word,
}

enum State {
    Idle,
    Moving,
    Dead,
}

impl Point {
    fn manhattan(self) -> word {
        return self.x + self.y;
    }
}

fn demo() -> word {
    let mut p = Point { x: 3, y: 4, };
    p.x = p.x + 1;
    let st: word = State::Moving;
    assert(st == State.Moving);
    return p.manhattan(); // 8
}
```

---

## 7. Fixed-Size Arrays (`N <= 64`) & Built-In Dynamic Buffers (`v1.5.2`)

### Stack Fixed-Size Arrays (`N <= 64`, Bounds-Safe)
Fixed-size arrays are scalar-expanded directly on the stack with bounds-safe indexing (up to **`N <= 64`** elements):

```rust
word u64;

fn sum_arr() -> word {
    let mut a = [0; 8];
    let b: [word; 4] = [1, 2, 3, 4];
    a[0] = b[2];
    a[1] = b.len();
    return a[0] + a[1]; // 3 + 4 = 7
}
```

### Built-In Dynamic Byte Buffers (`bytes_*_u16` — No `--with-stdlib` Required)
For runtime-sized or `N > 64` buffers, use the built-in `bytes_new_u16` / `bytes_get_u16` / `bytes_set_u16` / `bytes_len_u16` intrinsics (available in `v1.5.2` even **without** `--with-stdlib`):

```rust
word u64;

fn buf_demo() -> word {
    let buf: word = bytes_new_u16(256);
    bytes_set_u16(buf, 10, 42);
    assert(bytes_len_u16(buf) == 256);
    return bytes_get_u16(buf, 10); // 42
}
```

---

## 8. Strict Semantic Diagnostics (`v1.5.2` — `check`, `build`, `run`)

- **Exact `file:line:col` syntax error locations**: Syntax errors pinpoint the exact file, line, and column (replacing the legacy generic `1:1: surface normalization failed`).
- **`E3001` (Call-Site Arity Check)**: Catches argument count mismatches (e.g., `add(1)` for `fn add(a, b)`) in both `check` and `build`.
- **`E3002` (Lexical-Scope Undefined Variable Check)**: Catches undefined identifiers (e.g., `nope`) in `check` before C codegen.

---

## 9. Cross-Syntax Imports

A `.jds` file can directly import functions written in `.jds`, `.jai`, `.jud`, or `.j9`:

```rust
import "math_util.jai";
import "secret.j9";
```

---

## 10. Reserved Keywords (Avoid as Variable Names!)

Do not name variables or parameters after these keywords:
`fn`, `let`, `mut`, `const`, `return`, `if`, `else`, `while`, `for`, `in`, `step`, `match`, `struct`, `enum`, `impl`, `type`, `word`, `print`, `import`, `dynamic`, `repeat`, `snapshot`, `true`, `false`, `break`, `continue`, `assert`.

*(For example, use `vel` or `stride` instead of `step`!)*
