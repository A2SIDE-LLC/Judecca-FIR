# 5-Tier Syntax Guide

Judecca FIR supports **five fully interoperable surface syntaxes** that all normalize to the same canonical `.jud` core and bytecode IR. Every tier can import and call functions written in any other tier.

## Overview of the 5 Tiers

| Tier | Name | Extension | Target Audience | Style |
|---|---|---|---|---|
| **Tier 1** | **Heaven** | `.jds` | Human developers | Familiar Rust/TypeScript-like structured syntax (`fn`, `let`, `if/else`, `while`, `for`, `struct`, `enum`, `match`) |
| **Tier 2** | **Purgatory** | `.jai` | AI agents / LLMs | Unambiguous S-expression (Lisp-like) syntax for zero-ambiguity generation & AST editing |
| **Tier 3** | **Core** | `.jud` | Compiler & VM core | Stack-based postfix notation (`%u8;` / `%u64;`, state ops `~`, `snapshot`, self-modifying slots) |
| **Tier 4** | **Inferno** | `.j9` | Visual obfuscation | Runic maze encoding of canonical `.jud` |
| **Tier 5** | **Ghost** | `.j9` (stealth) | Invisible steganography | Zero-width / Variation Selector invisible Unicode encoding |

## Side-by-Side Example (`gcd`)

### Tier 1 — `.jds` (Heaven)
```rust
fn gcd(a: word, b: word) -> word {
    if b > 0 {
        return gcd(b, a % b);
    } else {
        return a;
    }
}
```

### Tier 2 — `.jai` (Purgatory)
```lisp
(judecca-ai 1
  (word u8)
  (fn gcd ((a word) (b word)) word
    (if (> b 0)
      (call gcd b (% a b))
      a)))
```

### Tier 3 — `.jud` (Core Stack)
```text
%u8;
:gcd<a:word b:word> -> word {
    b 0 > ?{ b a b % :gcd }:{ a };
};
```

## Lossless Transpilation

Convert any file to any other tier with a single command:

```bash
judecca transpile app.jds --to jai -o app.jai
judecca transpile app.jds --to jud -o app.jud
judecca transpile app.jds --to j9 -o app.j9
judecca transpile app.jds --to j9-stealth -o app_ghost.j9
judecca transpile app_ghost.j9 --to jds -o restored.jds
```

## 64-Bit Mode (`word u64;`)

By default, `.jud`/`.jds` operates in 8-bit `word` (`%u8;`, `0..255`). To use full 64-bit unsigned integers (coordinates, RGB colors, large counters), declare `word u64;` at the top of your `.jds` file (or `%u64;` in `.jud`):

```rust
word u64;
fn main() -> word {
    let color: word = 0xC41A28;
    return color;
}
```
