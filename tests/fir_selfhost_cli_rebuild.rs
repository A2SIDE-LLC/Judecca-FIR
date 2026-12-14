use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn sha256_file(path: &Path) -> String {
    let out = run_ok(
        Command::new("sha256sum").arg(path),
        "sha256sum",
    );
    out.split_whitespace()
        .next()
        .expect("sha256sum output")
        .to_string()
}

#[test]
fn fir_selfhost_cli_tools_and_rust_free_rebuild() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_dir = manifest_dir.join("compiler-self");
    let driver_c = manifest_dir.join("runtime/selfhost_driver.c");
    let work_dir = std::env::temp_dir().join(format!(
        "judecca_selfhost_cli_rebuild_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).expect("create temp dir");

    let bin_v1 = work_dir.join("judecca-selfhost-v1");
    let bin_v2 = work_dir.join("judecca-selfhost-v2");
    let bin_v3 = work_dir.join("judecca-selfhost-v3");

    let release_bin = manifest_dir.join("target/release/judecca");
    let judecca_bin = if release_bin.exists() {
        release_bin
    } else {
        PathBuf::from(env!("CARGO_BIN_EXE_judecca"))
    };

    // Bootstrap v1 via Rust host once.
    let v1_out = run_ok(
        Command::new(&judecca_bin)
            .args(["selfc", "build-standalone"])
            .arg(&bin_v1)
            .arg("--self-dir")
            .arg(&self_dir)
            .arg("--driver-c")
            .arg(&driver_c),
        "bootstrap v1",
    );
    assert!(v1_out.contains("selfc bootstrap OK:"), "missing bootstrap OK:\n{v1_out}");
    assert!(v1_out.contains("selfc build-standalone OK:"), "missing standalone OK:\n{v1_out}");

    // 1. --version and version
    let ver_flag = run_ok(
        Command::new(&bin_v1).arg("--version"),
        "judecca-selfhost --version",
    );
    assert_eq!(ver_flag.trim(), "judecca-selfhost 0.9.0");
    let ver_cmd = run_ok(
        Command::new(&bin_v1).arg("version"),
        "judecca-selfhost version",
    );
    assert_eq!(ver_cmd.trim(), "judecca-selfhost 0.9.0");

    // 2. init <dir>
    let proj_dir = work_dir.join("starter_app");
    let init_out = run_ok(
        Command::new(&bin_v1).arg("init").arg(&proj_dir),
        "judecca-selfhost init",
    );
    assert!(init_out.contains("Initialized Judecca FIR project"));
    let main_jds = proj_dir.join("src/main.jds");
    let manifest_toml = proj_dir.join("judecca.toml");
    assert!(main_jds.exists(), "src/main.jds not created");
    assert!(manifest_toml.exists(), "judecca.toml not created");

    // 3. check & check --json on valid .jds
    let chk_plain = run_ok(
        Command::new(&bin_v1).arg("check").arg(&main_jds),
        "judecca-selfhost check valid",
    );
    assert!(chk_plain.starts_with("OK "), "unexpected plain check:\n{chk_plain}");
    assert!(chk_plain.contains("functions=1"), "expected functions=1:\n{chk_plain}");

    let chk_json = run_ok(
        Command::new(&bin_v1)
            .arg("check")
            .arg(&main_jds)
            .arg("--json"),
        "judecca-selfhost check --json valid",
    );
    let chk_json_trim = chk_json.trim();
    assert!(
        chk_json_trim.starts_with("{\"ok\":true,\"path\":\""),
        "invalid ok JSON header: {chk_json_trim}"
    );
    assert!(
        chk_json_trim.contains("\"functions\":[\"add\"]"),
        "missing function name in JSON: {chk_json_trim}"
    );
    assert!(
        chk_json_trim.contains("\"digest\":\"") && chk_json_trim.ends_with("\"}"),
        "missing digest in JSON: {chk_json_trim}"
    );

    // 4. check & check --json on invalid .jds
    let bad_jds = work_dir.join("broken.jds");
    fs::write(
        &bad_jds,
        "word u8;\nfn broken(a: word) -> word {\n    let x = a + ;\n",
    )
    .expect("write broken.jds");

    let bad_json = run_ok(
        Command::new(&bin_v1)
            .arg("check")
            .arg(&bad_jds)
            .arg("--json"),
        "judecca-selfhost check --json invalid",
    );
    let bad_json_trim = bad_json.trim();
    assert!(
        bad_json_trim.starts_with("{\"ok\":false,\"code\":\"E200"),
        "unexpected error JSON: {bad_json_trim}"
    );
    assert!(
        bad_json_trim.contains("\"line\":2,\"col\":"),
        "expected line 2 diagnostic for unclosed brace: {bad_json_trim}"
    );
    assert!(
        bad_json_trim.contains("\"message\":\"") && bad_json_trim.ends_with("\"}"),
        "missing message in error JSON: {bad_json_trim}"
    );

    let bad_plain = Command::new(&bin_v1)
        .arg("check")
        .arg(&bad_jds)
        .output()
        .expect("spawn check broken");
    assert!(
        !bad_plain.status.success(),
        "plain check on invalid file must exit non-zero"
    );

    // 5. fmt (stdout and --write, idempotent)
    let messy_jds = work_dir.join("messy.jds");
    fs::write(
        &messy_jds,
        "\r\n\r\n  word u8;   \r\n\r\n\r\nfn add(a: word, b: word) -> word {  \r\n  let s = a + b; // { comment }\r\n\t\treturn s;\r\n   }\r\n\r\n\r\n  print(add(19, 23));  \r\n\r\n",
    )
    .expect("write messy.jds");

    let expected_fmt =
        "word u8;\n\nfn add(a: word, b: word) -> word {\n    let s = a + b; // { comment }\n    return s;\n}\n\nprint(add(19, 23));\n";

    let fmt_stdout = run_ok(
        Command::new(&bin_v1).arg("fmt").arg(&messy_jds),
        "judecca-selfhost fmt stdout",
    );
    assert_eq!(fmt_stdout, expected_fmt, "fmt stdout mismatch");

    run_ok(
        Command::new(&bin_v1)
            .arg("fmt")
            .arg(&messy_jds)
            .arg("--write"),
        "judecca-selfhost fmt --write",
    );
    let written = fs::read_to_string(&messy_jds).expect("read formatted messy.jds");
    assert_eq!(written, expected_fmt, "fmt --write mismatch");

    // Idempotence check
    let fmt_again = run_ok(
        Command::new(&bin_v1).arg("fmt").arg(&messy_jds),
        "judecca-selfhost fmt idempotent",
    );
    assert_eq!(fmt_again, expected_fmt, "fmt is not idempotent");

    // Formatted file passes check --json
    let fmt_chk = run_ok(
        Command::new(&bin_v1)
            .arg("check")
            .arg(&messy_jds)
            .arg("--json"),
        "check formatted file",
    );
    assert!(fmt_chk.contains("\"ok\":true"), "formatted file failed check: {fmt_chk}");

    // 6. True Rust-free self-rebuild: v1 -> v2 -> v3
    let v2_out = run_ok(
        Command::new(&bin_v1)
            .args(["selfc", "build-standalone"])
            .arg(&bin_v2)
            .arg("--self-dir")
            .arg(&self_dir)
            .arg("--driver-c")
            .arg(&driver_c),
        "v1 selfc build-standalone -> v2 (0% Rust)",
    );
    assert!(
        v2_out.contains("selfc build-standalone OK:") && v2_out.contains("B1.o==B2.o="),
        "v1 -> v2 rebuild missing fixed-point confirmation:\n{v2_out}"
    );

    let v3_out = run_ok(
        Command::new(&bin_v2)
            .args(["selfc", "build-standalone"])
            .arg(&bin_v3)
            .arg("--self-dir")
            .arg(&self_dir)
            .arg("--driver-c")
            .arg(&driver_c),
        "v2 selfc build-standalone -> v3 (0% Rust)",
    );
    assert!(
        v3_out.contains("selfc build-standalone OK:") && v3_out.contains("B1.o==B2.o="),
        "v2 -> v3 rebuild missing fixed-point confirmation:\n{v3_out}"
    );

    let sha_v2 = sha256_file(&bin_v2);
    let sha_v3 = sha256_file(&bin_v3);
    assert_eq!(
        sha_v2, sha_v3,
        "Rust-free self-rebuild fixed point mismatch: sha256(v2)={sha_v2} != sha256(v3)={sha_v3}"
    );
    assert_eq!(
        fs::read(&bin_v2).expect("read v2"),
        fs::read(&bin_v3).expect("read v3"),
        "v2 and v3 bytes differ"
    );

    // 7. Verify ldd(v3) has 0% Rust (libc.so.6 only)
    let ldd_out = run_ok(
        Command::new("ldd").arg(&bin_v3),
        "ldd judecca-selfhost-v3",
    );
    let ldd_lower = ldd_out.to_ascii_lowercase();
    assert!(
        ldd_lower.contains("libc.so.6"),
        "expected libc.so.6 in ldd output:\n{ldd_out}"
    );
    assert!(
        !ldd_lower.contains("rust") && !ldd_lower.contains("libstd"),
        "unexpected Rust runtime dependency in ldd(v3):\n{ldd_out}"
    );
    for line in ldd_out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        assert!(
            trimmed.contains("libc.so.6")
                || trimmed.contains("linux-vdso.so")
                || trimmed.contains("ld-linux"),
            "unexpected shared library in ldd(v3): {trimmed}\nfull ldd:\n{ldd_out}"
        );
    }

    // 8. Verify v3 works end-to-end
    let v3_ver = run_ok(
        Command::new(&bin_v3).arg("--version"),
        "v3 --version",
    );
    assert_eq!(v3_ver.trim(), "judecca-selfhost 0.9.0");
    let v3_chk = run_ok(
        Command::new(&bin_v3)
            .arg("check")
            .arg(&main_jds)
            .arg("--json"),
        "v3 check --json",
    );
    assert!(v3_chk.contains("\"ok\":true"), "v3 check failed: {v3_chk}");

    println!(
        "Rust-free self-rebuild verified! sha256(v2)==sha256(v3)={sha_v3}\nldd(v3):\n{ldd_out}"
    );

    let _ = fs::remove_dir_all(&work_dir);
}
