use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use judecca::memory::{RegionId, RegionStore, TypedHandle, DEFAULT_MAX_OBJECTS};
use judecca::surface::normalize_to_jud;
use judecca::{
    compile_path, compile_source, run_bytecode, run_function_with_memory, BytecodeProgram,
    TraceLevel, Value, DEFAULT_FUEL, MAX_LOGICAL_HEAP,
};

fn call_front_word(prog: &BytecodeProgram, fn_name: &str, input: &[u8]) -> u8 {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(input.to_vec()).expect("alloc input bytes");
    let res = run_function_with_memory(
        prog,
        fn_name,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        20_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert!(res.error.is_none(), "{fn_name} VM error: {:?}", res.error);
    match res.values.first() {
        Some(Value::Word(w)) => *w,
        other => panic!("{fn_name} unexpected return value: {other:?}"),
    }
}

fn call_front_bytes(prog: &BytecodeProgram, fn_name: &str, input: &[u8]) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(input.to_vec()).expect("alloc input bytes");
    let res = run_function_with_memory(
        prog,
        fn_name,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        200_000_000,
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

fn sha256_hex(path: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("run sha256sum");
    assert!(out.status.success(), "sha256sum failed");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_owned()
}

#[test]
fn fir_jds_front_self_hosted_lex_and_lower_end_to_end() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let front_path = manifest_dir.join("compiler-self/fir_jds_front.jud");
    let front = compile_path(&front_path).expect("compile fir_jds_front.jud");

    // 1. Core u8 .jds program exercising all 7 keywords:
    //    word, fn, let, if, else, return, print
    let sample_u8 = r#"
word u8;

// Arithmetic and function calls
fn mix(a: word, b: word) -> word {
    let sum = a + b * 2;
    return sum % 251;
}

// Branching with if / else if / else
fn clamp(x: word, lo: word, hi: word) -> word {
    if x < lo {
        return lo;
    } else if x > hi {
        return hi;
    } else {
        return x;
    }
}

let m = mix(10, 17);
print(m);
print(clamp(5, 10, 50));
print(clamp(90, 10, 50));
print(clamp(m, 10, 50));
"#;

    // Keywords in sample_u8:
    // word(1), fn(2), word(3), word(4), word(5), let(6), return(7),
    // fn(8), word(9), word(10), word(11), word(12), if(13), return(14),
    // else(15), if(16), return(17), else(18), return(19),
    // let(20), print(21), print(22), print(23), print(24) => 24 keywords.
    let kw_count = call_front_word(&front, "jds_count_keywords", sample_u8.as_bytes());
    assert_eq!(kw_count, 24, "unexpected .jds keyword count");

    let lowered_bytes = call_front_bytes(&front, "jds_lower_to_jud", sample_u8.as_bytes());
    assert!(!lowered_bytes.is_empty(), "jds_lower_to_jud returned empty output");
    let lowered_jud = String::from_utf8(lowered_bytes).expect("valid UTF-8 .jud output");

    assert!(lowered_jud.contains("%u8;"), "missing %u8; directive:\n{lowered_jud}");
    assert!(
        lowered_jud.contains(":mix<a:word b:word> -> word"),
        "missing lowered :mix header:\n{lowered_jud}"
    );
    assert!(
        lowered_jud.contains(":clamp<x:word lo:word hi:word> -> word"),
        "missing lowered :clamp header:\n{lowered_jud}"
    );

    // Compile and execute the self-host-lowered .jud output on the core VM.
    let self_prog = compile_source(&lowered_jud).expect("compile self-lowered .jud");
    let self_run = run_bytecode(&self_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(self_run.error.is_none(), "VM run error: {:?}", self_run.error);
    assert_eq!(self_run.output, vec![44u8, 10, 50, 44]);

    // Cross-check against the Rust reference surface frontend.
    let ref_jud = normalize_to_jud(sample_u8, None).expect("reference normalize_to_jud");
    let ref_prog = compile_source(&ref_jud).expect("compile reference .jud");
    let ref_run = run_bytecode(&ref_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(ref_run.error.is_none(), "reference VM error: {:?}", ref_run.error);
    assert_eq!(
        self_run.output, ref_run.output,
        "self-hosted .jds frontend diverged from reference frontend"
    );

    // 2. Verify word u64 lowering and 64-bit execution.
    let sample_u64 = r#"
word u64;

fn scale(x: word, k: word) -> word {
    let base = (x + 7) * k;
    if base >= 1000000 {
        return (base + 42) % 251;
    } else {
        return base % 251;
    }
}

print(scale(999993, 3));
"#;
    let lowered_u64_bytes = call_front_bytes(&front, "jds_lower_to_jud", sample_u64.as_bytes());
    assert!(!lowered_u64_bytes.is_empty(), "u64 lowering failed");
    let lowered_u64_jud = String::from_utf8(lowered_u64_bytes).expect("valid UTF-8 u64 .jud");
    assert!(lowered_u64_jud.contains("%u64;"), "missing %u64;:\n{lowered_u64_jud}");

    let u64_prog = compile_source(&lowered_u64_jud).expect("compile self-lowered u64 .jud");
    let u64_run = run_bytecode(&u64_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(u64_run.error.is_none(), "u64 VM error: {:?}", u64_run.error);
    // (999993 + 7) * 3 = 3000000 >= 1000000 => (3000000 + 42) % 251 = 90
    assert_eq!(u64_run.output, vec![90u8]);

    let ref_u64_jud = normalize_to_jud(sample_u64, None).expect("reference u64 normalize_to_jud");
    let ref_u64_prog = compile_source(&ref_u64_jud).expect("compile reference u64 .jud");
    let ref_u64_run = run_bytecode(&ref_u64_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(ref_u64_run.error.is_none(), "reference u64 VM error: {:?}", ref_u64_run.error);
    assert_eq!(u64_run.output, ref_u64_run.output);

    // 3. Fail-closed check on malformed .jds input.
    let bad_jds = "fn broken(a: word { return a; }";
    let bad_out = call_front_bytes(&front, "jds_lower_to_jud", bad_jds.as_bytes());
    assert!(bad_out.is_empty(), "malformed .jds must fail closed with empty output");
}

#[test]
fn fir_b2_bootstrap_b0_b1_b2_b3_byte_identical() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_dir = manifest_dir.join("compiler-self");
    let driver_c = manifest_dir.join("runtime/selfhost_driver.c");
    let out_dir = std::env::temp_dir().join(format!(
        "judecca_fir_b2_bootstrap_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&out_dir).expect("create temp bootstrap dir");

    // Prefer the release binary when available so B0 VM compilation runs at full speed.
    let release_bin = manifest_dir.join("target/release/judecca");
    let judecca_bin = if release_bin.exists() {
        release_bin
    } else {
        PathBuf::from(env!("CARGO_BIN_EXE_judecca"))
    };

    let out = Command::new(&judecca_bin)
        .args(["selfc", "bootstrap"])
        .arg(&self_dir)
        .arg(&out_dir)
        .arg("--driver-c")
        .arg(&driver_c)
        .output()
        .expect("run judecca selfc bootstrap");
    assert!(
        out.status.success(),
        "judecca selfc bootstrap failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("selfc bootstrap OK:"),
        "missing bootstrap OK marker:\n{stdout}"
    );

    let b1_o = fs::read(out_dir.join("b1/compiler.o")).expect("read B1.o");
    let b2_o = fs::read(out_dir.join("b2/compiler.o")).expect("read B2.o");
    let b3_o = fs::read(out_dir.join("b3/compiler.o")).expect("read B3.o");
    assert_eq!(b1_o, b2_o, "B1.o != B2.o");
    assert_eq!(b2_o, b3_o, "B2.o != B3.o");

    let b1_exe = fs::read(out_dir.join("B1")).expect("read B1");
    let b2_exe = fs::read(out_dir.join("B2")).expect("read B2");
    let b3_exe = fs::read(out_dir.join("B3")).expect("read B3");
    assert_eq!(b1_exe, b2_exe, "B1 != B2");
    assert_eq!(b2_exe, b3_exe, "B2 != B3");

    let obj_sha = sha256_hex(&out_dir.join("b2/compiler.o"));
    let exe_sha = sha256_hex(&out_dir.join("B2"));
    println!(
        "FIR B2 bootstrap verified: B1.o==B2.o==B3.o={}B (sha256={}) | B1==B2==B3={}B (sha256={})",
        b2_o.len(),
        obj_sha,
        b2_exe.len(),
        exe_sha
    );

    let _ = fs::remove_dir_all(&out_dir);
}
