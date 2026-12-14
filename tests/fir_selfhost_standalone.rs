use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use judecca::{compile_source, run_bytecode, TraceLevel, DEFAULT_FUEL};

fn run_ok(cmd: &mut Command, label: &str) -> String {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {label}: {e}"));
    assert!(
        out.status.success(),
        "{label} failed (status={:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn verify_elf64_relocatable(path: &Path) {
    let bytes = fs::read(path).expect("read compiled object file");
    assert!(
        bytes.len() >= 64,
        "ELF object too small: {} bytes",
        bytes.len()
    );
    assert_eq!(
        &bytes[0..4],
        b"\x7fELF",
        "missing ELF magic in {}",
        path.display()
    );
    assert_eq!(bytes[4], 2, "expected ELFCLASS64 (2)");
    assert_eq!(bytes[5], 1, "expected ELFDATA2LSB (1)");
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    assert_eq!(e_type, 1, "expected ET_REL (1), got {e_type}");
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    assert_eq!(e_machine, 62, "expected EM_X86_64 (62), got {e_machine}");
}

#[test]
fn fir_selfhost_standalone_zero_rust_end_to_end() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_dir = manifest_dir.join("compiler-self");
    let driver_c = manifest_dir.join("runtime/selfhost_driver.c");
    let work_dir = std::env::temp_dir().join(format!(
        "judecca_fir_selfhost_standalone_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).expect("create temp standalone dir");

    let standalone_bin = work_dir.join("judecca-selfhost");

    // Prefer release binary when present so B0 VM compilation runs at full speed.
    let release_bin = manifest_dir.join("target/release/judecca");
    let judecca_bin = if release_bin.exists() {
        release_bin
    } else {
        PathBuf::from(env!("CARGO_BIN_EXE_judecca"))
    };

    // Build the Rust-0% standalone judecca-selfhost binary (includes B1==B2==B3 verification).
    let build_stdout = run_ok(
        Command::new(&judecca_bin)
            .args(["selfc", "build-standalone"])
            .arg(&standalone_bin)
            .arg("--self-dir")
            .arg(&self_dir)
            .arg("--driver-c")
            .arg(&driver_c),
        "judecca selfc build-standalone",
    );
    assert!(
        build_stdout.contains("selfc bootstrap OK:"),
        "missing bootstrap fixed-point confirmation:\n{build_stdout}"
    );
    assert!(
        build_stdout.contains("selfc build-standalone OK:"),
        "missing standalone build confirmation:\n{build_stdout}"
    );
    assert!(standalone_bin.exists(), "standalone binary not created");

    // Verify 0% Rust runtime dependency via ldd.
    let ldd_out = run_ok(
        Command::new("ldd").arg(&standalone_bin),
        "ldd judecca-selfhost",
    );
    let ldd_lower = ldd_out.to_ascii_lowercase();
    assert!(
        !ldd_lower.contains("rust") && !ldd_lower.contains("libstd"),
        "unexpected Rust runtime dependency in ldd output:\n{ldd_out}"
    );

    // All subsequent checks execute ONLY the standalone judecca-selfhost binary.

    // 1. normalize: .jds and .jai -> .jud
    let jds_src = r#"
word u8;

fn mix(a: word, b: word) -> word {
    let s = a + b * 2;
    return s % 251;
}

print(mix(10, 17));
"#;
    let jds_path = work_dir.join("hello.jds");
    let jds_jud_path = work_dir.join("hello_jds.jud");
    fs::write(&jds_path, jds_src).expect("write hello.jds");
    run_ok(
        Command::new(&standalone_bin)
            .arg("normalize")
            .arg(&jds_path)
            .arg(&jds_jud_path),
        "judecca-selfhost normalize hello.jds",
    );
    let jds_jud = fs::read_to_string(&jds_jud_path).expect("read hello_jds.jud");
    assert!(jds_jud.contains("%u8;"), "missing %u8; in:\n{jds_jud}");
    assert!(jds_jud.contains(":mix<a:word b:word> -> word"));
    let jds_prog = compile_source(&jds_jud).expect("compile normalized .jds");
    let jds_run = run_bytecode(&jds_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(jds_run.error.is_none(), "VM error: {:?}", jds_run.error);
    assert_eq!(jds_run.output, vec![44u8]);

    let jai_src = r#"
(judecca-ai v1 (word u8)
  (fn add2 ((x word) (y word)) -> word
    (+ x y))
  (main
    (print (call add2 19 23))))
"#;
    let jai_path = work_dir.join("hello.jai");
    let jai_jud_path = work_dir.join("hello_jai.jud");
    fs::write(&jai_path, jai_src).expect("write hello.jai");
    run_ok(
        Command::new(&standalone_bin)
            .arg("normalize")
            .arg(&jai_path)
            .arg(&jai_jud_path),
        "judecca-selfhost normalize hello.jai",
    );
    let jai_jud = fs::read_to_string(&jai_jud_path).expect("read hello_jai.jud");
    assert!(jai_jud.contains("%u8;"), "missing %u8; in:\n{jai_jud}");
    let jai_prog = compile_source(&jai_jud).expect("compile normalized .jai");
    let jai_run = run_bytecode(&jai_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(jai_run.error.is_none(), "VM error: {:?}", jai_run.error);
    assert_eq!(jai_run.output, vec![42u8]);

    // 2. transpile: .jds -> .j9 & ghost -> normalize lossless roundtrip
    let j9_path = work_dir.join("hello.j9");
    let j9_back_path = work_dir.join("hello_from_j9.jud");
    run_ok(
        Command::new(&standalone_bin)
            .arg("transpile")
            .arg(&jds_path)
            .arg("j9")
            .arg(&j9_path),
        "judecca-selfhost transpile j9",
    );
    run_ok(
        Command::new(&standalone_bin)
            .arg("normalize")
            .arg(&j9_path)
            .arg(&j9_back_path),
        "judecca-selfhost normalize hello.j9",
    );
    let j9_back = fs::read_to_string(&j9_back_path).expect("read hello_from_j9.jud");
    assert_eq!(j9_back, jds_jud, "j9 roundtrip mismatch");

    let ghost_path = work_dir.join("hello.ghost");
    let ghost_back_path = work_dir.join("hello_from_ghost.jud");
    run_ok(
        Command::new(&standalone_bin)
            .arg("transpile")
            .arg(&jds_path)
            .arg("ghost")
            .arg(&ghost_path),
        "judecca-selfhost transpile ghost",
    );
    run_ok(
        Command::new(&standalone_bin)
            .arg("normalize")
            .arg(&ghost_path)
            .arg(&ghost_back_path),
        "judecca-selfhost normalize hello.ghost",
    );
    let ghost_back = fs::read_to_string(&ghost_back_path).expect("read hello_from_ghost.jud");
    assert_eq!(ghost_back, jds_jud, "ghost roundtrip mismatch");

    // 3. forge-seal + forge-unseal (Builder A recovers real; Builder B silently gets decoy)
    let seed_a = "aa".repeat(32);
    let seed_b = "bb".repeat(32);
    let real_path = work_dir.join("real.jud");
    let decoy_path = work_dir.join("decoy.jud");
    let sealed_path = work_dir.join("sealed.j9");
    let unsealed_a_path = work_dir.join("unsealed_a.jud");
    let unsealed_b_path = work_dir.join("unsealed_b.jud");

    let real_payload = b"%u8;\n42 !;\n";
    let decoy_payload = b"%u8;\n7 !;\n";
    fs::write(&real_path, real_payload).expect("write real.jud");
    fs::write(&decoy_path, decoy_payload).expect("write decoy.jud");

    run_ok(
        Command::new(&standalone_bin)
            .arg("forge-seal")
            .arg(&real_path)
            .arg(&decoy_path)
            .arg(&seed_a)
            .arg(&sealed_path),
        "judecca-selfhost forge-seal",
    );
    run_ok(
        Command::new(&standalone_bin)
            .arg("forge-unseal")
            .arg(&sealed_path)
            .arg(&seed_a)
            .arg(&unsealed_a_path),
        "judecca-selfhost forge-unseal (Builder A)",
    );
    run_ok(
        Command::new(&standalone_bin)
            .arg("forge-unseal")
            .arg(&sealed_path)
            .arg(&seed_b)
            .arg(&unsealed_b_path),
        "judecca-selfhost forge-unseal (Builder B)",
    );

    assert_eq!(
        fs::read(&unsealed_a_path).expect("read unsealed_a"),
        real_payload,
        "Builder A must recover exact real payload"
    );
    assert_eq!(
        fs::read(&unsealed_b_path).expect("read unsealed_b"),
        decoy_payload,
        "Builder B must silently receive exact decoy payload"
    );

    // 4. compile-program: direct .jds -> native ELF64 relocatable .o
    let obj_path = work_dir.join("hello.o");
    run_ok(
        Command::new(&standalone_bin)
            .arg("compile-program")
            .arg(&jds_path)
            .arg(&obj_path),
        "judecca-selfhost compile-program hello.jds",
    );
    verify_elf64_relocatable(&obj_path);

    let bin_size = fs::metadata(&standalone_bin)
        .expect("stat standalone binary")
        .len();
    println!(
        "Standalone judecca-selfhost verified: {}B, ldd:\n{}",
        bin_size, ldd_out
    );

    let _ = fs::remove_dir_all(&work_dir);
}
