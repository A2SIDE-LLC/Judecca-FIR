use std::path::PathBuf;

use judecca::memory::{RegionId, RegionStore, TypedHandle, DEFAULT_MAX_OBJECTS};
use judecca::surface::{normalize_to_jud, transpile_surface, TranspileTarget};
use judecca::{
    compile_path, compile_source, run_bytecode, run_function_with_memory, BytecodeProgram,
    TraceLevel, Value, DEFAULT_FUEL, MAX_LOGICAL_HEAP,
};

fn load_surface_selfhost() -> BytecodeProgram {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("compiler-self/fir_surface_5tier.jud");
    compile_path(&path).expect("compile compiler-self/fir_surface_5tier.jud")
}

fn call_word(prog: &BytecodeProgram, fn_name: &str, input: &[u8]) -> u8 {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(input.to_vec()).expect("alloc input bytes");
    let res = run_function_with_memory(
        prog,
        fn_name,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        50_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert!(res.error.is_none(), "{fn_name} VM error: {:?}", res.error);
    match res.values.first() {
        Some(Value::Word(w)) => *w,
        other => panic!("{fn_name} unexpected return value: {other:?}"),
    }
}

fn call_bytes(prog: &BytecodeProgram, fn_name: &str, input: &[u8]) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(input.to_vec()).expect("alloc input bytes");
    let res = run_function_with_memory(
        prog,
        fn_name,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        500_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert!(res.error.is_none(), "{fn_name} VM error: {:?}", res.error);
    let out_raw = match res.values.first() {
        Some(Value::Bytes(raw)) => *raw,
        other => panic!("{fn_name} unexpected return value: {other:?}"),
    };
    let mem = RegionStore::from_snapshot(res.memory, DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP)
        .expect("restore VM memory");
    mem.as_slice(TypedHandle::<u8>::from_raw(out_raw))
        .expect("read output bytes")
        .to_vec()
}

fn run_jud(source: &str) -> Vec<u8> {
    let prog = compile_source(source)
        .unwrap_or_else(|e| panic!("compile .jud failed: {e}\n--- source ---\n{source}"));
    let res = run_bytecode(&prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(res.error.is_none(), "VM run failed: {:?}", res.error);
    res.output
}

#[test]
fn selfhost_tier1_jds_extended_while_for_const_and_gui_hostcalls() {
    let surf = load_surface_selfhost();

    // 1. Extended .jds with const, let mut, while ... max N, for i in a..b, if/else, fn
    let jds_exec = r#"
word u8;
const LIMIT = 20;
const STEP = 3;

fn sum_while(n: word) -> word {
    let mut i = 0;
    let mut acc = 0;
    while i < n max LIMIT {
        acc += i;
        i += 1;
    }
    return acc;
}

fn loop_for() -> word {
    let mut total = 0;
    for k in 1..6 {
        total = total + k * STEP;
    }
    return total;
}

print(sum_while(10));
print(loop_for());
"#;

    let self_jud = String::from_utf8(call_bytes(&surf, "jds_lower_to_jud", jds_exec.as_bytes()))
        .expect("valid UTF-8 .jud");
    assert!(!self_jud.is_empty(), "jds_lower_to_jud returned empty output");

    let self_out = run_jud(&self_jud);
    let ref_jud = normalize_to_jud(jds_exec, None).expect("reference normalize_to_jud");
    let ref_out = run_jud(&ref_jud);
    assert_eq!(self_out, ref_out, "self-hosted .jds diverged from Rust reference");
    assert_eq!(self_out, vec![45u8, 45u8]);

    // 2. Verify word u64 lowering and 64-bit execution
    let jds_u64 = r#"
word u64;
const MOD = 251;

fn compute(x: word) -> word {
    let mut acc = x * 1000;
    if acc >= 500000 {
        return (acc + 17) % MOD;
    } else {
        return acc % MOD;
    }
}

print(compute(600));
"#;
    let self_u64_jud = String::from_utf8(call_bytes(&surf, "jds_lower_to_jud", jds_u64.as_bytes()))
        .expect("valid UTF-8 u64 .jud");
    assert!(self_u64_jud.contains("%u64;"), "missing %u64;:\n{self_u64_jud}");
    let self_u64_out = run_jud(&self_u64_jud);
    let ref_u64_jud = normalize_to_jud(jds_u64, None).expect("ref u64 normalize_to_jud");
    assert_eq!(self_u64_out, run_jud(&ref_u64_jud));

    // 3. Verify GUI hostcall lowering to $hc<id,argc> and valid .jud compilation
    let jds_gui = r#"
word u8;
fn frame() -> word {
    gui_open(160, 120);
    gui_clear(0);
    gui_rect(10, 20, 30, 40, 255);
    gui_present();
    let k = gui_key(1);
    gui_sleep(16);
    gui_close();
    return k;
}
"#;
    let gui_jud = String::from_utf8(call_bytes(&surf, "jds_lower_to_jud", jds_gui.as_bytes()))
        .expect("valid UTF-8 GUI .jud");
    for expected_hc in [
        "$hc<1,2>",
        "$hc<2,1>",
        "$hc<3,5>",
        "$hc<6,0>",
        "$hc<7,1>",
        "$hc<8,1>",
        "$hc<9,0>",
    ] {
        assert!(
            gui_jud.contains(expected_hc),
            "missing GUI hostcall {expected_hc} in:\n{gui_jud}"
        );
    }
    compile_source(&gui_jud).expect("GUI hostcall .jud must compile cleanly");
}

#[test]
fn selfhost_tier2_jai_sexpr_matches_rust_reference() {
    let surf = load_surface_selfhost();

    let jai_src = r#"
(judecca-ai v1 (word u8)
  (const BASE 10)
  (fn gcd ((a word) (b word)) -> word
    (meta (pure true))
    (if (> b 0)
      (then (call gcd b (% a b)))
      (else a)))
  (main
    (let g (call gcd 84 36))
    (print g)
    (let acc 0)
    (let n 0)
    (while (< n 5) max 10
      (set acc (+ acc (+ n BASE)))
      (set n (+ n 1)))
    (print acc)
    (for i 1 4
      (print (* i g)))))
"#;

    let self_jud = String::from_utf8(call_bytes(&surf, "jai_lower_to_jud", jai_src.as_bytes()))
        .expect("valid UTF-8 .jud from .jai");
    assert!(!self_jud.is_empty(), "jai_lower_to_jud returned empty output");

    let self_out = run_jud(&self_jud);
    let ref_jud = normalize_to_jud(jai_src, None).expect("reference normalize_to_jud for .jai");
    let ref_out = run_jud(&ref_jud);

    assert_eq!(self_out, ref_out, "self-hosted .jai diverged from Rust reference");
    // gcd(84,36)=12; acc=10+11+12+13+14=60; 1*12=12, 2*12=24, 3*12=36
    assert_eq!(self_out, vec![12u8, 60, 12, 24, 36]);

    // Also verify numeric version form `(judecca-ai 1 ...)`
    let jai_vnum = r#"
(judecca-ai 1
  (fn add2 ((x word) (y word)) -> word
    (+ x y))
  (main
    (print (call add2 19 23))))
"#;
    let vnum_jud = String::from_utf8(call_bytes(&surf, "jai_lower_to_jud", jai_vnum.as_bytes()))
        .expect("valid UTF-8 .jud from numeric-version .jai");
    assert_eq!(run_jud(&vnum_jud), vec![42u8]);
}

#[test]
fn selfhost_tier4_j9_and_tier5_ghost_lossless_roundtrip() {
    let surf = load_surface_selfhost();

    let canonical_jud = "%u8;\n:sq<x:word> -> word { x x *; };\n7 :sq !;\n";

    // 1. Self-hosted .jud -> .j9 -> .jud lossless roundtrip
    let j9_bytes = call_bytes(&surf, "j9_encode_from_jud", canonical_jud.as_bytes());
    let j9_str = String::from_utf8(j9_bytes.clone()).expect("valid UTF-8 .j9 maze");
    assert!(j9_str.starts_with("//\u{25C8}JUDECCA-9\u{25C8}"), "missing J9 header");

    let decoded_j9 = call_bytes(&surf, "j9_decode_to_jud", &j9_bytes);
    assert_eq!(
        decoded_j9,
        canonical_jud.as_bytes(),
        "self-hosted .j9 roundtrip was not lossless"
    );

    // Cross-compatibility with Rust reference .j9
    let rust_decoded_j9 = normalize_to_jud(&j9_str, None).expect("Rust decode self-hosted .j9");
    assert_eq!(rust_decoded_j9, canonical_jud);

    let rust_j9 = transpile_surface(canonical_jud, None, TranspileTarget::J9)
        .expect("Rust encode .j9");
    let self_decoded_rust_j9 = call_bytes(&surf, "j9_decode_to_jud", rust_j9.as_bytes());
    assert_eq!(
        self_decoded_rust_j9,
        canonical_jud.as_bytes(),
        "self-hosted decoder failed on Rust-encoded .j9"
    );

    // 2. Self-hosted .jud -> Ghost -> .jud lossless roundtrip
    let ghost_bytes = call_bytes(&surf, "ghost_encode_from_jud", canonical_jud.as_bytes());
    let ghost_str = String::from_utf8(ghost_bytes.clone()).expect("valid UTF-8 Ghost stealth");
    assert!(ghost_str.contains("// Config:"), "missing English cover comment");

    let decoded_ghost = call_bytes(&surf, "ghost_decode_to_jud", &ghost_bytes);
    assert_eq!(
        decoded_ghost,
        canonical_jud.as_bytes(),
        "self-hosted Ghost roundtrip was not lossless"
    );

    // Cross-compatibility with Rust reference Ghost stealth
    let rust_decoded_ghost =
        normalize_to_jud(&ghost_str, None).expect("Rust decode self-hosted Ghost");
    assert_eq!(rust_decoded_ghost, canonical_jud);

    let rust_ghost = transpile_surface(canonical_jud, None, TranspileTarget::J9Stealth)
        .expect("Rust encode Ghost");
    let self_decoded_rust_ghost = call_bytes(&surf, "ghost_decode_to_jud", rust_ghost.as_bytes());
    assert_eq!(
        self_decoded_rust_ghost,
        canonical_jud.as_bytes(),
        "self-hosted decoder failed on Rust-encoded Ghost"
    );
}

#[test]
fn selfhost_surface_detect_kind_and_unified_normalize_all_5_tiers() {
    let surf = load_surface_selfhost();

    let jds_src = "word u8;\nfn f(x: word) -> word { return x * 3 + 1; }\nprint(f(14));\n";
    let jai_src = "(judecca-ai v1 (word u8) (fn f ((x word)) -> word (+ (* x 3) 1)) (main (print (call f 14))))";
    let jud_src = "%u8;\n:f<x:word> -> word { x 3 * 1 +; };\n14 :f !;\n";
    let j9_bytes = call_bytes(&surf, "j9_encode_from_jud", jud_src.as_bytes());
    let ghost_bytes = call_bytes(&surf, "ghost_encode_from_jud", jud_src.as_bytes());

    // 5-way auto-detection check: 0=.jud, 1=.jds, 2=.jai, 3=.j9, 4=Ghost
    assert_eq!(call_word(&surf, "surface_detect_kind", jud_src.as_bytes()), 0);
    assert_eq!(call_word(&surf, "surface_detect_kind", jds_src.as_bytes()), 1);
    assert_eq!(call_word(&surf, "surface_detect_kind", jai_src.as_bytes()), 2);
    assert_eq!(call_word(&surf, "surface_detect_kind", &j9_bytes), 3);
    assert_eq!(call_word(&surf, "surface_detect_kind", &ghost_bytes), 4);

    // Unified surface_normalize_to_jud produces identical runtime output across all 5 tiers
    let expected = vec![43u8];
    for (label, input) in [
        ("jud", jud_src.as_bytes()),
        ("jds", jds_src.as_bytes()),
        ("jai", jai_src.as_bytes()),
        ("j9", j9_bytes.as_slice()),
        ("ghost", ghost_bytes.as_slice()),
    ] {
        let norm_bytes = call_bytes(&surf, "surface_normalize_to_jud", input);
        let norm_jud = String::from_utf8(norm_bytes)
            .unwrap_or_else(|_| panic!("{label}: normalized output is not UTF-8"));
        assert_eq!(
            run_jud(&norm_jud),
            expected,
            "{label}: unified normalize runtime output mismatch"
        );
    }
}
