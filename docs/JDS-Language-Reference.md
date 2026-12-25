# JDS Language Reference (Tier 1 — Heaven, `v1.6.0`)

`.jds` is the primary human-friendly syntax for Judecca FIR. If you have ever read Rust, TypeScript, C, or JavaScript, you will feel at home in 5 minutes. In **`v1.6.0`**, `.jds` adds **first-class signed `i64`**, **zero-`libm` IEEE-754 `f64`**, **large fixed arrays (`N > 64`, up to `65,536`)** without needing `--with-stdlib`, and **multi-file relative `import` + >65KB chunked surface normalization** — while preserving 100% backward compatibility with unsigned `word u64`/`u8`, zero-overhead SROA `struct`/`impl`, `enum`/`match`, `bytes_*_u16`, true short-circuit `&&`/`||`, `assert(cond)`, type-aware `print(...)`, and strict semantic diagnostics (`file:line:col`, `E3001`, `E3002`).

---

## 1. Numeric Types: Unsigned `word` (`u8`/`u64`), Signed `i64` & IEEE-754 `f64` (`v1.6.0`)

### Unsigned `word` (`word u8;` vs `word u64;`)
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
> **Unsigned Semantics:** Both `word u8;` and `word u64;` preserve 100% backward-compatible **unsigned wraparound arithmetic** (e.g., `0 - 1` wraps to `255` in `u8` or `0xFFFF_FFFF_FFFF_FFFF` in `u64`). Division and modulo by zero are **safe and return `0`** (`7 / 0 == 0`, `7 % 0 == 0`) instead of crashing.

### First-Class Signed `i64` & Zero-`libm` IEEE-754 `f64` (`v1.6.0`)
In **`v1.6.0`**, `.jds` supports first-class signed 64-bit integers (**`i64`**) and IEEE-754 double-precision floats (**`f64`**) directly in the surface language with **zero `libm` dependency**:

```rust
word u64;

fn main() -> word {
    // First-class signed i64: negative literals, signed < <= > >= / % >>, safe div/mod-by-zero & UB-free INT64_MIN
    let x: i64 = -42;
    let q: i64 = x / 7;        // -6
    let r: i64 = x % 5;        // -2
    assert(x < 0 && q == -6);
    print(x);                  // prints "-42"

    // First-class IEEE-754 f64 (zero libm dependency): + - * / == != < <= > >=, unary -
    let pi: f64 = 3.14;
    let neg_pi: f64 = -pi;
    let area: f64 = pi * 2.0 * 2.0;
    assert(neg_pi < 0.0 && area > 12.5);
    print(pi);                 // prints "3.14"

    // Explicit numeric casts: f64(), i64(), u64()
    let as_f: f64 = f64(x);    // -42.0
    let as_i: i64 = i64(area); // 12
    let as_u: word = u64(as_i);
    assert(as_f < 0.0 && as_u == 12);
    return as_u;
}
```

- **Signed `i64`**: Supports negative literals, unary `-`, signed comparisons (`<`, `<=`, `>`, `>=`), signed division/modulo (`/`, `%`), and arithmetic right shift (`>>`). `print(x)` formats signed values cleanly (e.g., `-42`). Division/modulo by zero safely returns `0`, and `INT64_MIN` edge cases (`INT64_MIN / -1`, `INT64_MIN % -1`, `-INT64_MIN`) are handled **UB-free**.
- **IEEE-754 `f64`**: Supports floating-point literals, `+`, `-`, `*`, `/`, comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`), unary `-`, explicit casts (`f64()`, `i64()`, `u64()`), and `print(pi)` (e.g., `3.14`) — with **zero `libm` dependency**.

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

## 3. Functions, Type-Aware `print` & `assert` (`v1.5.2`–`v1.6.0`)

Every parameter and return type must specify its type (`word`, `i64`, `f64`, or a declared `struct`):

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

- **Type-aware `print(...)` (`v1.5.2`–`v1.6.0`)**: `print("hello")` prints actual string text (`hello`), `print(n)` prints unsigned `word` integers, `print(x)` for `i64` prints signed integers (`-42`), and `print(pi)` for `f64` prints floating-point values (`3.14`).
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

## 5. Operators & Short-Circuit Semantics (`v1.5.2`–`v1.6.0`)

| Category | Operators |
|---|---|
| Arithmetic | `+`, `-`, `*`, `/`, `%`, unary `-` (`word`: unsigned wraparound; `i64`: signed, safe div/mod-by-zero `0`, UB-free `INT64_MIN`; `f64`: IEEE-754 `+ - * /` and unary `-`, zero `libm`) |
| Bitwise | `&`, `|`, `^`, `<<`, `>>` (`>>` is logical shift on `word`, signed arithmetic right shift on `i64`) |
| Comparison | `==`, `!=`, `<`, `<=`, `>`, `>=` (unsigned for `word`, signed for `i64`, IEEE-754 for `f64`) |
| Casts (`v1.6.0`) | `f64(expr)`, `i64(expr)`, `u64(expr)` |
| Logical | `&&`, `||`, `!` (**true short-circuiting** in `v1.5.2`+) |
| Compound Assignment | `+=`, `-=`, `*=`, `/=`, `%=` |

> **Notes (`v1.5.2`–`v1.6.0`):**
> - **True short-circuit `&&` and `||`**: The right-hand operand is **never evaluated** when the left-hand operand already determines the result (safe for guard conditions and side-effecting expressions).
> - **Safe integer arithmetic**: `word u64;` (and `word u8;`) perform unsigned wraparound arithmetic; `i64` performs signed 64-bit arithmetic with UB-free `INT64_MIN` handling; division or modulo by `0` safely evaluates to `0` (`7 / 0 == 0`) rather than crashing.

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

## 7. Fixed-Size Arrays (`N <= 64` SROA & Large `N <= 65,536` Buffers) & Dynamic Buffers (`v1.5.2`–`v1.6.0`)

### Small Stack Fixed-Size Arrays (`N <= 64`, Zero-Heap Scalar SROA)
Fixed-size arrays up to **`N <= 64`** elements keep **zero-heap scalar SROA** directly on the stack with bounds-safe indexing:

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

### Large Fixed-Size Arrays (`N > 64`, Up to `65,536` — No `--with-stdlib` Required, `v1.6.0`)
In **`v1.6.0`**, fixed arrays larger than 64 elements — up to **`65,536`** elements — automatically lower to standalone bounds-checked buffers **without requiring `--with-stdlib`**, supporting `word`, `i64`, and `f64` elements:

```rust
word u64;

fn big_buf_demo() -> word {
    let mut grid = [0; 1024];
    let mut weights = [0.0; 4096];
    grid[1023] = 77;
    weights[4095] = 3.5;
    assert(grid.len() == 1024 && weights.len() == 4096);
    return grid[1023]; // 77
}
```

### Built-In Dynamic Byte Buffers (`bytes_*_u16` — No `--with-stdlib` Required)
For runtime-sized buffers, use the built-in `bytes_new_u16` / `bytes_get_u16` / `bytes_set_u16` / `bytes_len_u16` intrinsics (available even **without** `--with-stdlib`):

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

## 9. Multi-File Relative `import`, Cross-Syntax Imports & >65KB Surface Support (`v1.6.0`)

A `.jds` file can split logic across multiple relative `.jds` modules or directly import `.jai`, `.jud`, or `.j9` files:

```rust
import "lib/math.jds";
import "math_util.jai";
import "secret.j9";
```

- **Multi-file relative imports (`v1.6.0`)**: Resolves `import "rel/path.jds";` relative to the importing file with **path-traversal rejection** (blocking `..` escapes), **import-cycle rejection**, and **diamond deduplication** (shared transitive modules are included once).
- **>65KB chunked surface normalization (`v1.6.0`)**: Lifts the previous 65,534-byte single-file surface normalization limit so large `.jds` source files and multi-file projects compile cleanly.

---

## 10. Reserved Keywords (Avoid as Variable Names!)

Do not name variables or parameters after these keywords or built-in type names:
`fn`, `let`, `mut`, `const`, `return`, `if`, `else`, `while`, `for`, `in`, `step`, `match`, `struct`, `enum`, `impl`, `type`, `word`, `i64`, `f64`, `u64`, `print`, `import`, `dynamic`, `repeat`, `snapshot`, `true`, `false`, `break`, `continue`, `assert`.

*(For example, use `vel` or `stride` instead of `step`!)*
