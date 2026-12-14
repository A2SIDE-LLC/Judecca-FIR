use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_judecca"))
}

#[test]
fn fir_shield_builds_obfuscated_linux_elf_and_windows_exe() {
    let dir = std::env::temp_dir().join("judecca_fir_shield_test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let src = dir.join("demo.jud");
    fs::write(
        &src,
        "%u8;\n\
:gcd<a:word b:word> -> word {\n\
    b 0 > ?{ b a b % :gcd }:{ a };\n\
};\n\
:fir_main<a:word b:word> -> word {\n\
    [g::a b :gcd]; g !;\n\
    g 100 +;\n\
};\n",
    )
    .unwrap();

    let elf_out = dir.join("demo_fir");
    let b_elf = Command::new(bin())
        .args([
            "build",
            src.to_str().unwrap(),
            "--fir",
            "--function",
            "fir_main",
            "--argument",
            "84",
            "--argument",
            "36",
            "--print-result",
            "-o",
            elf_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        b_elf.status.success(),
        "FIR ELF build failed: {}",
        String::from_utf8_lossy(&b_elf.stderr)
    );

    // Zero plaintext FIR1 magic in stripped binary!
    let elf_bytes = fs::read(&elf_out).unwrap();
    assert_eq!(&elf_bytes[..4], b"\x7fELF");
    assert!(!elf_bytes.windows(4).any(|w| w == b"FIR1"), "plaintext FIR1 header leaked!");

    // Execute ELF and verify exact output: 12 then 112
    let run = Command::new(&elf_out).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "12\n112");

    // Cross-compile Windows PE64 .exe!
    let exe_out = dir.join("demo_fir.exe");
    let b_exe = Command::new(bin())
        .args([
            "build",
            src.to_str().unwrap(),
            "--fir",
            "--windows",
            "--function",
            "fir_main",
            "--argument",
            "84",
            "--argument",
            "36",
            "--print-result",
            "-o",
            exe_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        b_exe.status.success(),
        "FIR Windows .exe build failed: {}",
        String::from_utf8_lossy(&b_exe.stderr)
    );
    let exe_bytes = fs::read(&exe_out).unwrap();
    assert_eq!(&exe_bytes[..2], b"MZ");

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn fir_shield_server_lease_blocks_offline_and_expired_tokens() {
    let dir = std::env::temp_dir().join("judecca_fir_lease_test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let src = dir.join("leased.jud");
    fs::write(
        &src,
        "%u8;\n:gcd<a:word b:word> -> word { b 0 > ?{ b a b % :gcd }:{ a }; };\n:main_fn<a:word b:word> -> word { [g::a b :gcd]; g !; g 100 +; };\n",
    )
    .unwrap();
    let key = dir.join("fir.key");
    let kg = Command::new(bin())
        .args(["fir-keygen", "-o", key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(kg.status.success());

    let exe = dir.join("leased_app");
    let b = Command::new(bin())
        .args([
            "build", src.to_str().unwrap(),
            "--fir",
            "--fir-key", key.to_str().unwrap(),
            "--function", "main_fn",
            "--argument", "84", "--argument", "36",
            "--print-result",
            "-o", exe.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(b.status.success(), "leased build failed: {}", String::from_utf8_lossy(&b.stderr));

    // 1) Offline (no FIR_LEASE) -> MUST fail with exit code 5!
    let r_off = Command::new(&exe).env_remove("FIR_LEASE").output().unwrap();
    assert_eq!(r_off.status.code(), Some(5), "expected exit 5 without FIR_LEASE");
    assert!(r_off.stdout.is_empty());

    // 2) Expired FIR_LEASE (expires_at = 1) -> MUST fail with exit code 5!
    let exp_tok = Command::new(bin())
        .args(["fir-lease", "--fir-key", key.to_str().unwrap(), "--expires-at", "1"])
        .output()
        .unwrap();
    assert!(exp_tok.status.success());
    let exp_str = String::from_utf8_lossy(&exp_tok.stdout).trim().to_owned();
    let r_exp = Command::new(&exe).env("FIR_LEASE", &exp_str).output().unwrap();
    assert_eq!(r_exp.status.code(), Some(5), "expected exit 5 with expired FIR_LEASE");

    // 3) Valid FIR_LEASE (ttl = 3600) -> MUST succeed with 12 / 112!
    let ok_tok = Command::new(bin())
        .args(["fir-lease", "--fir-key", key.to_str().unwrap(), "--ttl", "3600"])
        .output()
        .unwrap();
    assert!(ok_tok.status.success());
    let ok_str = String::from_utf8_lossy(&ok_tok.stdout).trim().to_owned();
    assert!(ok_str.starts_with("FIRL:"));
    let r_ok = Command::new(&exe).env("FIR_LEASE", &ok_str).output().unwrap();
    assert!(r_ok.status.success(), "valid FIR_LEASE failed: {:?}", r_ok.status);
    assert_eq!(String::from_utf8_lossy(&r_ok.stdout).trim(), "12\n112");

    let _ = fs::remove_dir_all(&dir);
}
