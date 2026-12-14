use judecca::{
    compile_source, run_bytecode,
    surface::{
        detect_surface_kind, normalize_to_jud, transpile_surface, SurfaceKind, TranspileTarget,
    },
    DEFAULT_FUEL, TraceLevel,
};

const CALC_JDS: &str = r#"
word u8;

// 1. Euclidean GCD (recursive)
fn gcd(a: word, b: word) -> word {
    if b > 0 {
        gcd(b, a % b)
    } else {
        a
    }
}

// 2. Modular exponentiation (recursive)
fn pow_mod(base: word, exp: word, m: word) -> word {
    if exp == 0 {
        1 % m
    } else {
        (base * pow_mod(base, exp - 1, m)) % m
    }
}

// 3. Modular factorial (recursive)
fn fact_mod(n: word, m: word) -> word {
    if n <= 1 {
        1 % m
    } else {
        (n * fact_mod(n - 1, m)) % m
    }
}

// 4. Modular Fibonacci (recursive)
fn fib_mod(n: word, m: word) -> word {
    if n <= 1 {
        n % m
    } else {
        (fib_mod(n - 1, m) + fib_mod(n - 2, m)) % m
    }
}

// 5. Operator dispatcher
fn eval_op(op: word, a: word, b: word) -> word {
    if op == 0 { a + b }
    else if op == 1 { a - b }
    else if op == 2 { a * b }
    else if op == 3 { if b > 0 { a / b } else { 0 } }
    else if op == 4 { if b > 0 { a % b } else { 0 } }
    else if op == 5 { a ^ b }
    else if op == 6 { gcd(a, b) }
    else { pow_mod(a, b, 251) }
}

// 6. Compound expression evaluator
fn rpn_eval(x: word, y: word, z: word) -> word {
    let t1 = eval_op(0, eval_op(6, x, y), fib_mod(z, 251));
    let t2 = eval_op(5, t1, fact_mod(5, 251));
    eval_op(0, t2, eval_op(7, x % 17, 5))
}

// 7. Test suite
fn calc_suite(seed: word) -> word {
    let c1 = eval_op(0, 42, 19); print(c1);
    let c2 = eval_op(2, 13, 17); print(c2);
    let c3 = eval_op(3, 200, 7); print(c3);
    let c4 = eval_op(6, 84, 36); print(c4);
    let c5 = eval_op(7, 7, 13);  print(c5);
    let c6 = rpn_eval(84, 36, 10) ^ seed; print(c6);
    c1 ^ c2 ^ c3 ^ c4 ^ c5 ^ c6
}

print(calc_suite(99));
"#;

#[test]
fn triple_syntax_heaven_purgatory_inferno_stealth_equivalence() {
    assert_eq!(detect_surface_kind(CALC_JDS, None), SurfaceKind::Jds);

    let jud = normalize_to_jud(CALC_JDS, None).expect("jds -> jud");
    assert_eq!(detect_surface_kind(&jud, None), SurfaceKind::Jud);

    let j9_maze = transpile_surface(CALC_JDS, None, TranspileTarget::J9).expect("jds -> j9");
    assert_eq!(detect_surface_kind(&j9_maze, None), SurfaceKind::J9Maze);
    // Inside the 2D maze body (lines starting with '│'), zero ASCII alphanumeric characters!
    for line in j9_maze.lines().filter(|l| l.starts_with('│')) {
        assert!(
            !line.chars().any(|c| c.is_ascii_alphanumeric()),
            "maze row leaked ASCII alphanumeric: {line}"
        );
    }

    let j9_stealth =
        transpile_surface(CALC_JDS, None, TranspileTarget::J9Stealth).expect("jds -> j9-stealth");
    assert_eq!(detect_surface_kind(&j9_stealth, None), SurfaceKind::J9Stealth);
    assert!(j9_stealth.contains("Project configuration file"));

    // All 4 representations compile to identical bytecode & output!
    let expected = vec![61u8, 221, 28, 12, 231, 88, 79];
    for (label, src) in [
        ("jds", CALC_JDS.to_owned()),
        ("jud", jud),
        ("j9-maze", j9_maze),
        ("j9-stealth", j9_stealth),
    ] {
        let prog = compile_source(&src).unwrap_or_else(|e| panic!("{label} compile failed: {e}"));
        let res = run_bytecode(&prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert!(res.error.is_none(), "{label} run failed: {:?}", res.error);
        assert_eq!(res.output, expected, "output mismatch for {label}");
    }
}

#[test]
fn heaven_v2_full_features_and_inferno_roundtrip() {
    let jds_v2 = r#"
/* Heaven v2 comprehensive test:
   const, struct, u16/u32/u64, arrays, bytes, result,
   for.. / for..=, while max, &&/||/!, compound assign, snapshot, dynamic fn */
word u8;

const ROUNDS = 5;
const MAGIC32 = 0x0001_0203;
const MASK_BIN = 0b0000_1111;

struct Point {
    x: word,
    y: word,
}

dynamic fn bump(v: word) -> word {
    v + 1
}

fn sum_u32(base: u32, n: word) -> u32 {
    let mut acc: u32 = base;
    for i in 1..=5 {
        acc += u32(i) * 100;
    }
    acc + u32(n)
}

fn test_point(a: word, b: word) -> word {
    // Out-of-order struct literal fields
    let p = Point { y: b, x: a };
    let q = p.with_x(p.x + 10);
    q.x + q.y
}

fn test_while_and_logic(start: word) -> word {
    let mut x = start;
    let mut steps = 0;
    while x > 1 && !(steps == 20) max 25 {
        if (x & 1) == 0 || x == 2 {
            x >>= 1;
        } else {
            x = x * 3 + 1;
        }
        steps += 1;
    }
    steps
}

fn test_containers() -> word {
    let arr = array_new(4);
    for i in 0..4 {
        arr[i] = i * 10 + 1;
    }
    let total = arr[0] + arr[1] + arr[2] + arr[3] + arr.len();
    arr.free();

    let a32 = array_u32_new(2);
    a32[0] = u32(0x0001_0005);
    a32[1] = u32(0x0002_0007);
    let sum32 = a32[0] + a32[1];
    let lo = word(sum32 & 0xFF);
    a32.free();

    let buf = bytes_new(2);
    buf[0] = 7;
    buf[1] = 8;
    let bsum = buf[0] + buf[1];
    buf.free();

    total + lo + bsum
}

fn test_result(flag: bool) -> word {
    let r = if flag { Ok(42) } else { Err(9) };
    if r.is_ok() {
        r.unwrap()
    } else {
        r.unwrap_or(99) + r.error()
    }
}

// 1. u32 synthesis + for..= + compound +=:
//    0x00010203 + (1+2+3+4+5)*100 + 7 = 66051 + 1500 + 7 = 67558 = 0x107E6 -> low byte 0xE6 (230)
let v32 = sum_u32(u32(MAGIC32), 7);
print(v32 & 0xFF);
// 2. high byte >> 8 & 0xFF = 0x07 (7)
print((v32 >> 8) & 0xFF);
// 3. struct Point: (3+10) + 4 = 17
print(test_point(3, 4));
// 4. Collatz steps from 6 -> 6->3->10->5->16->8->4->2->1 = 8 steps
print(test_while_and_logic(6));
// 5. containers: arr=(1+11+21+31)+4=68, lo=(5+7)=12, bsum=15 -> 95
print(test_containers());
// 6. result Ok(42) -> 42
print(test_result(true));
// 7. result Err(9) -> 99 + 9 = 108
print(test_result(false));
// 8. repeat(ROUNDS) + dynamic fn + MASK_BIN + snapshot: 0 -> bump 5 times = 5, & 0x0F = 5
let mut c = 0;
repeat(ROUNDS) {
    c = bump(c);
}
print(snapshot { c & MASK_BIN });
"#;

    let expected = vec![230, 7, 17, 8, 95, 42, 108, 5];

    let jud = transpile_surface(jds_v2, None, TranspileTarget::Jud).expect("lower jds_v2 -> jud");
    let prog_jds = compile_source(jds_v2).expect("compile jds_v2 directly");
    let run_jds = run_bytecode(&prog_jds, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(run_jds.error.is_none(), "jds_v2 run error: {:?}\njud:\n{}", run_jds.error, jud);
    assert_eq!(run_jds.output, expected);

    // Roundtrip via .j9 maze and j9-stealth
    let j9 = transpile_surface(jds_v2, None, TranspileTarget::J9).expect("jds_v2 -> j9");
    let stealth = transpile_surface(jds_v2, None, TranspileTarget::J9Stealth).expect("jds_v2 -> stealth");

    let run_j9 = run_bytecode(&compile_source(&j9).expect("compile j9"), 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run_j9.output, expected);

    let run_stealth = run_bytecode(&compile_source(&stealth).expect("compile stealth"), 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run_stealth.output, expected);
}

#[test]
fn heaven_v3_match_enum_strings_and_array_literals() {
    let jds_v3 = r#"
enum Op {
    Add,
    Sub,
    Xor = 10,
    Mix,
}

fn apply(op: word, a: word, b: word) -> word {
    match op {
        Op::Add => a + b,
        Op::Sub => a - b,
        Op::Xor | Op::Mix => {
            let t = a ^ b;
            t + op
        },
        _ => 0,
    }
}

fn grade(score: word) -> word {
    match score {
        0 => 0,
        1..=59 => 1,
        60..80 => 2,
        80 | 81 | 82 => 3,
        83..=100 => 4,
        _ => 9,
    }
}

fn check_res(x: word) -> word {
    let r = if x > 10 { Ok(x * 2) } else { Err(x + 50) };
    match r {
        Ok(v) => v + 1,
        Err(e) => e,
    }
}

// 1. enum + match: Op::Add(10, 5) = 15, Op::Mix(6, 3) = (6^3)+11 = 16
print(apply(Op::Add, 10, 5));
print(apply(Op::Mix, 6, 3));

// 2. match with ranges & OR patterns: 0->0, 55->1, 79->2, 81->3, 95->4
print(grade(0) + grade(55) * 10 + grade(79) * 2 + grade(81) + grade(95));
// 0 + 10 + 4 + 3 + 4 = 21

// 3. match Result Ok(v) / Err(e): check_res(12)=25, check_res(4)=54
print(check_res(12));
print(check_res(4));

// 4. array literal + typed u32 array literal
let arr = [10, 20, 30, 40];
let asum = arr[0] + arr[1] + arr[2] + arr[3];
arr.free();
print(asum); // 100

let a32 = [u32(0x0001_000A), u32(0x0002_0014)];
let lo = word((a32[0] + a32[1]) & 0xFF);
a32.free();
print(lo); // 0x0A + 0x14 = 30

// 5. char literal + byte string + UTF-8 multilingual string
let ch = 'A' + '\n'; // 65 + 10 = 75
print(ch);

let raw = b"ABC";
let bsum = raw[0] + raw[1] + raw[2]; // 65+66+67 = 198
raw.free();
print(bsum);

let s = utf8("Hello, 世界!"); // 10 chars, 7+3+3+1 = 14 UTF-8 bytes
let slen = s.len();
let sblen = s.byte_len();
s.free();
print(slen);  // 10
print(sblen); // 14
"#;

    let expected = vec![15, 16, 21, 25, 54, 100, 30, 75, 198, 10, 14];

    let jud = transpile_surface(jds_v3, None, TranspileTarget::Jud).expect("lower jds_v3 -> jud");
    let prog = compile_source(jds_v3).unwrap_or_else(|e| panic!("compile jds_v3 failed: {:?}\njud:\n{}", e, jud));
    let run = run_bytecode(&prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(run.error.is_none(), "jds_v3 run error: {:?}\njud:\n{}", run.error, jud);
    assert_eq!(run.output, expected);

    // Roundtrip via .j9 maze and j9-stealth
    let j9 = transpile_surface(jds_v3, None, TranspileTarget::J9).expect("jds_v3 -> j9");
    let stealth = transpile_surface(jds_v3, None, TranspileTarget::J9Stealth).expect("jds_v3 -> stealth");

    let run_j9 = run_bytecode(&compile_source(&j9).expect("compile j9"), 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run_j9.output, expected);

    let run_stealth = run_bytecode(&compile_source(&stealth).expect("compile stealth"), 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run_stealth.output, expected);
}

#[test]
fn ai_only_jai_tier_hello_world_and_gcd() {
    let jai_src = r#"
(judecca-ai v1 (word u8)
  (fn gcd ((a word) (b word)) -> word
    (meta (pure true) (harden native))
    (if (> b 0)
      (then (call gcd b (% a b)))
      (else a)))
  (main
    (let msg (bytes "Hello, World!"))
    (for i 0 13
      (print (bytes_get msg i)))
    (bytes_free msg)
    (print (call gcd 84 36))))
"#;
    let prog = compile_source(jai_src).expect("compile .jai");
    let run = run_bytecode(&prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(run.error.is_none(), "jai run error: {:?}", run.error);
    let mut expected: Vec<u8> = b"Hello, World!".to_vec();
    expected.push(12);
    assert_eq!(run.output, expected);

    // Also test .jds -> .jai -> .j9 -> run roundtrip!
    let jds_hello = r#"
word u8;
let msg = b"Hello, World!";
for i in 0..13 {
    print(msg[i]);
}
msg.free();
"#;
    let jai_out = transpile_surface(jds_hello, None, TranspileTarget::Jai).expect("jds -> jai");
    let j9_out = transpile_surface(&jai_out, None, TranspileTarget::J9).expect("jai -> j9");
    let run2 = run_bytecode(&compile_source(&j9_out).expect("compile j9"), 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    let expected_hello: Vec<u8> = b"Hello, World!".to_vec();
    assert_eq!(run2.output, expected_hello);
}

#[test]
fn heaven_v4_impl_destructuring_ternary_step_and_jai_v2() {
    let jds_v4 = r#"
struct Vec2 {
    x: word,
    y: word,
}

impl Vec2 {
    fn new(x: word, y: word) -> Vec2 {
        Vec2 { x, y }
    }

    fn manhattan(self) -> word {
        self.x + self.y
    }

    fn shift(self, dx: word, dy: word) -> Vec2 {
        let x = self.x + dx;
        let y = self.y + dy;
        Vec2 { x, y }
    }
}

let p = Vec2::new(3, 4);
let q = p.shift(5, 6); // (8, 10)
print(p.manhattan());  // 7
print(q.manhattan());  // 18

// Struct destructuring (shorthand + rename)
let Vec2 { x, y: py } = q;
print(x * 10 + py);    // 90

// Ternary `cond ? a : b`
let big = (py > x) ? (py - x) : (x - py);
print(big);            // 2

// `for i in start..=end step s`
let mut s = 0;
for i in 1..=9 step 2 {
    s += i;            // 1+3+5+7+9 = 25
}
print(s);
"#;

    let expected = vec![7, 18, 90, 2, 25];
    let jud = transpile_surface(jds_v4, None, TranspileTarget::Jud).expect("lower jds_v4");
    let prog = compile_source(jds_v4).unwrap_or_else(|e| panic!("compile jds_v4 failed: {:?}\njud:\n{}", e, jud));
    let run = run_bytecode(&prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(run.error.is_none(), "jds_v4 error: {:?}\njud:\n{}", run.error, jud);
    assert_eq!(run.output, expected);

    // .jai v2 parity test (enum, while, array, match, ok/err)
    let jai_v2 = r#"
(judecca-ai v1 (word u8)
  (enum Mode Fast (Balanced 5) Max)
  (fn score ((m word)) -> word
    (match m
      (case Mode::Fast 10)
      (case Mode::Balanced 50)
      (case Mode::Max 99)
      (default 0)))
  (main
    (print (call score Mode::Max))
    (let r (ok 41))
    (print (match r (ok v (+ v 1)) (err e e)))
    (let arr (array 3 6 9))
    (print (+ (array_get arr 0) (+ (array_get arr 1) (array_get arr 2))))
    (array_free arr)
    (let n 0)
    (while (< n 4) max 10
      (set n (+ n 1)))
    (print n)))
"#;
    let jai_jud = transpile_surface(jai_v2, None, TranspileTarget::Jud).expect("lower jai_v2");
    let jai_prog = compile_source(jai_v2).unwrap_or_else(|e| panic!("compile jai_v2 failed: {:?}\njud:\n{}", e, jai_jud));
    let jai_run = run_bytecode(&jai_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(jai_run.error.is_none(), "jai_v2 error: {:?}", jai_run.error);
    assert_eq!(jai_run.output, vec![99, 42, 18, 4]);
}

#[test]
fn all_14_types_and_5_tier_full_chain_equivalence() {
    let jds_all14 = r#"
word u8;

type Byte = word;
type Wide32 = u32;

struct Pair2 {
    a: Byte,
    b: Byte,
}

impl Pair2 {
    fn sum(self) -> Byte {
        self.a + self.b
    }
}

// void function
fn emit_double(x: Byte) -> void {
    print(x * 2);
}

fn check_wide(x: u16, y: Wide32, z: u64) -> word {
    let b16 = x.to_bytes();
    let x2 = b16.to_u16();
    b16.free();

    let b32 = y.to_bytes();
    let y2 = b32.to_u32();
    b32.free();

    let b64 = z.to_bytes();
    let z2 = b64.to_u64();
    b64.free();

    word(x2 & 0xFF) + word(y2 & 0xFF) + word(z2 & 0xFF)
}

// 1. void + word + type alias
emit_double(21); // 42

// 2. bool + assert
let ok_flag: bool = (10 > 3) && !(5 == 6);
assert(ok_flag);
print(ok_flag ? 1 : 0); // 1

// 3. u16, u32, u64 + bytes roundtrip
print(check_wide(u16(0x0102), u32(0x0001_0003), u64(0x0000_0001_0000_0004))); // 2+3+4 = 9

// 4. bytes + utf8
let raw = b"Hi!";
assert(raw.is_valid_utf8());
let s = raw.to_utf8();
raw.free();
let slen = s.len();
let back = s.to_bytes();
s.free();
let first_b = back[0];
back.free();
print(slen);    // 3
print(first_b); // 72 ('H')

// 5. array, array_u16, array_u32, array_u64
let a8 = [1, 2, 3];
let a16 = [u16(10), u16(20)];
let a32 = [u32(30), u32(40)];
let a64 = [u64(50), u64(60)];
let arr_total = a8[2] + word(a16[0]) + word(a32[1]) + word(a64[0]); // 3+10+40+50 = 103
a8.free();
a16.free();
a32.free();
a64.free();
print(arr_total); // 103

// 6. result
let r = Ok(77);
print(match r { Ok(v) => v, Err(e) => e }); // 77

// 7. named record + tuple (anonymous record) + destructuring
let p = Pair2 { a: 5, b: 6 };
print(p.sum()); // 11
let tup = (14, 25);
let (t0, t1) = tup;
print(t0 + t1 + tup.0); // 14+25+14 = 53

// 8. JUDECCA dyn_op + snapshot state isolation
let snap1 = snapshot { dyn_op(4, 5) };
let snap2 = snapshot { dyn_op1(4, 5) };
print(snap1);
print(snap2);
"#;

    let run_src = |label: &str, src: &str| -> Vec<u8> {
        let prog = compile_source(src)
            .unwrap_or_else(|e| panic!("{label}: compile failed: {e:?}\n--- SOURCE ---\n{src}"));
        let run = run_bytecode(&prog, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert!(run.error.is_none(), "{label}: runtime error: {:?} output_so_far={:?}\n--- SOURCE ---\n{src}", run.error, run.output);
        run.output
    };

    let out_jds = run_src("jds", jds_all14);
    assert_eq!(&out_jds[..8], &[42, 1, 9, 3, 72, 103, 77, 11]);
    assert_eq!(out_jds[8], 53);

    // Full 6-hop cross-tier chain!
    let jud = transpile_surface(jds_all14, None, TranspileTarget::Jud).expect("jds -> jud");
    assert_eq!(run_src("jud", &jud), out_jds);

    let jai = transpile_surface(&jud, None, TranspileTarget::Jai).expect("jud -> jai");
    assert_eq!(run_src("jai", &jai), out_jds);

    let jds_dec = transpile_surface(&jai, None, TranspileTarget::Jds).expect("jai -> jds");
    assert_eq!(run_src("jds_dec", &jds_dec), out_jds);

    let j9 = transpile_surface(&jds_dec, None, TranspileTarget::J9).expect("jds_dec -> j9");
    assert_eq!(run_src("j9", &j9), out_jds);

    let stealth = transpile_surface(&j9, None, TranspileTarget::J9Stealth).expect("j9 -> stealth");
    assert_eq!(run_src("stealth", &stealth), out_jds);

    let jds_final = transpile_surface(&stealth, None, TranspileTarget::Jds).expect("stealth -> jds");
    assert_eq!(run_src("jds_final", &jds_final), out_jds);
}

#[test]
fn decompile_official_jud_examples_to_jds_and_jai_equivalence() {
    let examples = [
        "examples/state_ops.jud",
        "examples/utf8.jud",
        "examples/array.jud",
        "examples/fixed_width.jud",
        "examples/array_wide.jud",
        "examples/fixed_arithmetic.jud",
        "examples/recursion.jud",
        "examples/result.jud",
        "examples/record.jud",
        "examples/record_schema.jud",
    ];

    for path in examples {
        let jud = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        let base_prog = compile_source(&jud).unwrap_or_else(|e| panic!("compile {path}: {e:?}"));
        let base_run = run_bytecode(&base_prog, 13, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert!(base_run.error.is_none(), "{path} base error: {:?}", base_run.error);

        let jds = transpile_surface(&jud, None, TranspileTarget::Jds)
            .unwrap_or_else(|e| panic!("{path} -> jds failed: {e:?}"));
        let jds_prog = compile_source(&jds)
            .unwrap_or_else(|e| panic!("{path} decompiled jds compile failed: {e:?}\n{jds}"));
        let jds_run = run_bytecode(&jds_prog, 13, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(jds_run.output, base_run.output, "{path} jds output mismatch\n{jds}");
        assert_eq!(jds_run.state, base_run.state, "{path} jds state mismatch\n{jds}");

        let jai = transpile_surface(&jud, None, TranspileTarget::Jai)
            .unwrap_or_else(|e| panic!("{path} -> jai failed: {e:?}"));
        let jai_prog = compile_source(&jai)
            .unwrap_or_else(|e| panic!("{path} decompiled jai compile failed: {e:?}\n{jai}"));
        let jai_run = run_bytecode(&jai_prog, 13, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(jai_run.output, base_run.output, "{path} jai output mismatch\n{jai}");
        assert_eq!(jai_run.state, base_run.state, "{path} jai state mismatch\n{jai}");
    }
}

#[test]
fn cross_syntax_5_tier_module_import_and_function_calls() {
    use judecca::compile_path;
    use std::fs;
    let dir = std::env::temp_dir().join("judecca_cross_syntax_5tier");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Forth-style `.jud` module
    fs::write(
        dir.join("forth_util.jud"),
        "%u8;\n:f_double<x:word> -> word { x 2 *; };\n",
    ).unwrap();

    // 2. AI Lisp-style `.jai` module
    fs::write(
        dir.join("ai_math.jai"),
        "(judecca-ai v1 (word u8)\n  (fn ai_add10 ((x word)) -> word (+ x 10)))\n",
    ).unwrap();

    // 3. 2D Rune Maze `.j9` module
    let rune_jds = "word u8;\nfn rune_xor(x: word) -> word { x ^ 0x55 }\n";
    let rune_j9 = transpile_surface(rune_jds, None, TranspileTarget::J9).unwrap();
    fs::write(dir.join("secret_rune.j9"), rune_j9).unwrap();

    // 4. Zero-Width Invisible `j9-stealth` module
    let ghost_jds = "word u8;\nfn ghost_bias(x: word) -> word { x + 7 }\n";
    let ghost_stealth = transpile_surface(ghost_jds, None, TranspileTarget::J9Stealth).unwrap();
    fs::write(dir.join("ghost_key.j9"), ghost_stealth).unwrap();

    // 5. Rust-style `.jds` main importing ALL 4 other syntaxes!
    let main_path = dir.join("main.jds");
    fs::write(
        &main_path,
        r#"word u8;
import forth_util;
import ai_math;
import secret_rune;
import ghost_key;

// 5 -> f_double(5)=10 -> ai_add10(10)=20 -> rune_xor(20)=65 -> ghost_bias(65)=72 ('H')
let a = f_double(5);
let b = ai_add10(a);
let c = rune_xor(b);
let d = ghost_bias(c);
print(a);
print(b);
print(c);
print(d);
"#,
    ).unwrap();

    let prog = compile_path(&main_path).expect("compile 5-syntax cross-import project");
    let run = run_bytecode(&prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(run.error.is_none(), "cross-syntax run error: {:?}", run.error);
    assert_eq!(run.output, vec![10, 20, 65, 72]);

    // Also verify Astra QA regression: transpile main.jds -> .jai (with imported fn signatures) & execute!
    let main_src = fs::read_to_string(&main_path).unwrap();
    let main_jai = transpile_surface(&main_src, Some(&main_path), TranspileTarget::Jai)
        .expect("transpile main.jds -> jai with imports");
    let main_jai_path = dir.join("main.jai");
    fs::write(&main_jai_path, &main_jai).unwrap();
    let prog_jai = compile_path(&main_jai_path)
        .unwrap_or_else(|e| panic!("compile main.jai failed: {e:?}
{main_jai}"));
    let run_jai = run_bytecode(&prog_jai, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(run_jai.error.is_none(), "main.jai run error: {:?}", run_jai.error);
    assert_eq!(run_jai.output, vec![10, 20, 65, 72]);

    let _ = fs::remove_dir_all(&dir);
}
