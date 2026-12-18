# JDS Language Reference (Tier 1 — Heaven)

`.jds` is the primary human-friendly syntax for Judecca FIR. If you have ever read Rust, TypeScript, C, or JavaScript, you will feel at home in 5 minutes.

---

## 1. Word Width (`word u8;` vs `word u64;`)

By default, a `.jds` file uses **8-bit `word`** (`0..255`).  
For normal apps, coordinates, colors, or large numbers, put **`word u64;`** on **line 1**:

```rust
word u64;

fn main() -> word {
    let width: word = 480;
    let crimson: word = 0xC41A28;
    return width + crimson;
}
```

> **Tip:** If you see `E1001: ... 0..255`, you forgot `word u64;` at the top of your file!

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

## 3. Functions & Output (`print`)

Every parameter and return type must specify its type (usually `word`):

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

print(add(10, 20));
print(fact(6));
```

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

### `match`
```rust
word u64;

fn enemy_points(kind: word) -> word {
    match kind {
        0 => 50,
        1 => 80,
        2 => 150,
        _ => 10,
    }
}
```

---

## 5. Operators

| Category | Operators |
|---|---|
| Arithmetic | `+`, `-`, `*`, `/`, `%` |
| Bitwise | `&`, `|`, `^`, `<<`, `>>` |
| Comparison | `==`, `!=`, `<`, `<=`, `>`, `>=` |
| Logical | `&&`, `||`, `!` |
| Compound Assignment | `+=`, `-=`, `*=`, `/=`, `%=` |

> **Note:** Division or modulo by `0` safely evaluates to `0` rather than crashing in hardened builds.

---

## 6. Structs, Enums & `impl`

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
```

---

## 7. Cross-Syntax Imports

A `.jds` file can directly import functions written in `.jds`, `.jai`, `.jud`, or `.j9`:

```rust
import "math_util.jai";
import "secret.j9";
```

---

## 8. Reserved Keywords (Avoid as Variable Names!)

Do not name variables or parameters after these keywords:
`fn`, `let`, `mut`, `const`, `return`, `if`, `else`, `while`, `for`, `in`, `step`, `match`, `struct`, `enum`, `impl`, `type`, `word`, `print`, `import`, `dynamic`, `repeat`, `snapshot`, `true`, `false`, `break`, `continue`, `assert`.

*(For example, use `vel` or `stride` instead of `step`!)*
