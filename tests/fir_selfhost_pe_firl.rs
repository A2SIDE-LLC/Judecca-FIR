use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn extract_elf_text_section(obj_bytes: &[u8]) -> Vec<u8> {
    assert!(obj_bytes.len() >= 64 && &obj_bytes[0..4] == b"\x7fELF");
    let e_shoff = u64::from_le_bytes(obj_bytes[40..48].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(obj_bytes[58..60].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(obj_bytes[60..62].try_into().unwrap()) as usize;
    let e_shstrndx = u16::from_le_bytes(obj_bytes[62..64].try_into().unwrap()) as usize;
    let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = u64::from_le_bytes(obj_bytes[shstr_hdr + 24..shstr_hdr + 32].try_into().unwrap()) as usize;

    for i in 0..e_shnum {
        let hdr = e_shoff + i * e_shentsize;
        let name_off = u32::from_le_bytes(obj_bytes[hdr..hdr + 4].try_into().unwrap()) as usize;
        let name_start = shstr_off + name_off;
        let name_end = obj_bytes[name_start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| name_start + p)
            .unwrap_or(name_start);
        if &obj_bytes[name_start..name_end] == b".text" {
            let sec_off = u64::from_le_bytes(obj_bytes[hdr + 24..hdr + 32].try_into().unwrap()) as usize;
            let sec_size = u64::from_le_bytes(obj_bytes[hdr + 32..hdr + 40].try_into().unwrap()) as usize;
            return obj_bytes[sec_off..sec_off + sec_size].to_vec();
        }
    }
    panic!("no .text section found in ELF object");
}

fn verify_pe64_exe(path: &Path, plain_text: &[u8]) {
    let bytes = fs::read(path).expect("read PE64 .exe");
    assert!(bytes.len() >= 0x400, "PE64 image too small: {}B", bytes.len());
    assert_eq!(&bytes[0..2], b"MZ", "missing DOS MZ magic");

    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    assert!(lfanew + 24 + 240 <= bytes.len(), "invalid e_lfanew={lfanew}");
    assert_eq!(&bytes[lfanew..lfanew + 4], b"PE\0\0", "missing PE\\0\\0 signature");

    let coff = lfanew + 4;
    let machine = u16::from_le_bytes(bytes[coff..coff + 2].try_into().unwrap());
    assert_eq!(machine, 0x8664, "expected AMD64 machine 0x8664, got 0x{machine:04x}");
    let num_sections = u16::from_le_bytes(bytes[coff + 2..coff + 4].try_into().unwrap());
    assert_eq!(num_sections, 2, "expected 2 sections (.text, .rdata)");
    let opt_size = u16::from_le_bytes(bytes[coff + 16..coff + 18].try_into().unwrap()) as usize;
    assert_eq!(opt_size, 240, "expected PE32+ optional header size 240");

    let opt = coff + 20;
    let opt_magic = u16::from_le_bytes(bytes[opt..opt + 2].try_into().unwrap());
    assert_eq!(opt_magic, 0x020B, "expected PE32+ magic 0x020B, got 0x{opt_magic:04x}");

    let sec_table = opt + opt_size;
    // Section 0: .text
    assert_eq!(&bytes[sec_table..sec_table + 6], b".text\0");
    let text_chars = u32::from_le_bytes(bytes[sec_table + 36..sec_table + 40].try_into().unwrap());
    assert_eq!(text_chars, 0x6000_0020, "unexpected .text characteristics");

    // Section 1: .rdata containing FIR2 container
    let s1 = sec_table + 40;
    assert_eq!(&bytes[s1..s1 + 7], b".rdata\0");
    let rdata_vsize = u32::from_le_bytes(bytes[s1 + 8..s1 + 12].try_into().unwrap()) as usize;
    let rdata_raw_ptr = u32::from_le_bytes(bytes[s1 + 20..s1 + 24].try_into().unwrap()) as usize;
    let rdata_chars = u32::from_le_bytes(bytes[s1 + 36..s1 + 40].try_into().unwrap());
    assert_eq!(rdata_chars, 0x4000_0040, "unexpected .rdata characteristics");
    assert!(rdata_raw_ptr + rdata_vsize <= bytes.len());
    assert_eq!(
        &bytes[rdata_raw_ptr..rdata_raw_ptr + 4],
        b"FIR2",
        ".rdata section must start with FIR2 magic"
    );

    // Ensure plaintext machine code does not leak into PE64 binary.
    if plain_text.len() >= 12 {
        assert!(
            !contains_subslice(&bytes, plain_text),
            "plaintext function bytes must be encrypted inside PE64 binary"
        );
    }
}

#[test]
fn fir_selfhost_elf_pe64_and_firl_lease_end_to_end() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_dir = manifest_dir.join("compiler-self");
    let driver_c = manifest_dir.join("runtime/selfhost_driver.c");
    let work_dir = std::env::temp_dir().join(format!(
        "judecca_fir_selfhost_pe_firl_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).expect("create temp work dir");

    let standalone_bin = work_dir.join("judecca-selfhost");
    let release_bin = manifest_dir.join("target/release/judecca");
    let judecca_bin = if release_bin.exists() {
        release_bin
    } else {
        PathBuf::from(env!("CARGO_BIN_EXE_judecca"))
    };

    // 1. Build Rust-0% standalone judecca-selfhost (verifies B1==B2==B3 + compiles fir_pe_self.jud).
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
    assert!(build_stdout.contains("selfc bootstrap OK:"));
    assert!(build_stdout.contains("selfc build-standalone OK:"));

    let ldd_out = run_ok(
        Command::new("ldd").arg(&standalone_bin),
        "ldd judecca-selfhost",
    );
    let ldd_lower = ldd_out.to_ascii_lowercase();
    assert!(
        !ldd_lower.contains("rust") && !ldd_lower.contains("libstd"),
        "unexpected Rust runtime dependency in ldd output:\n{ldd_out}"
    );

    // Multi-function program returning 42.
    let prog_src = r#"%u8;
:mix<a:word b:word> -> word {
    a b 2 * + 251 %;
};
:main<> -> word {
    8 17 :mix;
};
"#;
    let prog_path = work_dir.join("prog.jud");
    fs::write(&prog_path, prog_src).expect("write prog.jud");

    // Extract plaintext .text bytes from unencrypted compile-program output for encryption check.
    let plain_obj_path = work_dir.join("prog_plain.o");
    run_ok(
        Command::new(&standalone_bin)
            .arg("compile-program")
            .arg(&prog_path)
            .arg(&plain_obj_path),
        "judecca-selfhost compile-program",
    );
    let plain_text = extract_elf_text_section(&fs::read(&plain_obj_path).expect("read plain obj"));
    assert!(plain_text.len() >= 12, "unexpected tiny plaintext .text: {}B", plain_text.len());

    // 2. Emit --fir Linux ELF64 executable using judecca-selfhost (0% Rust) and execute it.
    let fir_elf_path = work_dir.join("prog_fir.elf");
    run_ok(
        Command::new(&standalone_bin)
            .arg("build")
            .arg(&prog_path)
            .arg("-o")
            .arg(&fir_elf_path)
            .arg("--fir"),
        "judecca-selfhost build --fir (ELF64)",
    );
    let fir_elf_bytes = fs::read(&fir_elf_path).expect("read fir ELF64");
    assert_eq!(&fir_elf_bytes[0..4], b"\x7fELF", "output must be ELF64");
    assert!(
        contains_subslice(&fir_elf_bytes, b"FIR2"),
        "FIR2 magic must be present in --fir ELF64 binary"
    );
    assert!(
        !contains_subslice(&fir_elf_bytes, &plain_text),
        "plaintext function bytes must be encrypted in --fir ELF64 binary"
    );

    let elf_status = Command::new(&fir_elf_path)
        .status()
        .expect("execute --fir ELF64 binary");
    assert_eq!(
        elf_status.code(),
        Some(42),
        "expected exit code 42 from --fir ELF64 binary, got {:?}",
        elf_status.code()
    );

    // 3. Emit --fir --target windows-x86_64 PE32+ .exe using judecca-selfhost (0% Rust).
    let fir_pe_path = work_dir.join("prog_fir.exe");
    run_ok(
        Command::new(&standalone_bin)
            .arg("build")
            .arg(&prog_path)
            .arg("-o")
            .arg(&fir_pe_path)
            .arg("--fir")
            .arg("--target")
            .arg("windows-x86_64"),
        "judecca-selfhost build --fir --target windows-x86_64",
    );
    verify_pe64_exe(&fir_pe_path, &plain_text);

    // 4. Spawn judecca-selfhost firl-serve on ephemeral localhost port, build --fir --fir-lease binary,
    //    verify PASS while server is up and FAIL/denied when server is down.
    let lease_key_hex: String = (0u8..32).map(|b| format!("{:02x}", b.wrapping_mul(17).wrapping_add(1))).collect();
    let mut server = Command::new(&standalone_bin)
        .args([
            "firl-serve",
            "--bind",
            "127.0.0.1:0",
            "--key-hex",
            &lease_key_hex,
            "--max-requests",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn judecca-selfhost firl-serve");

    let srv_stdout = server.stdout.take().expect("capture firl-serve stdout");
    let mut reader = BufReader::new(srv_stdout);
    let mut listen_line = String::new();
    reader
        .read_line(&mut listen_line)
        .expect("read firl-serve listening line");
    let listen_addr = listen_line
        .trim()
        .strip_prefix("firl-serve listening on ")
        .unwrap_or_else(|| panic!("unexpected firl-serve banner: {listen_line:?}"))
        .to_owned();

    let leased_elf_path = work_dir.join("prog_leased.elf");
    run_ok(
        Command::new(&standalone_bin)
            .arg("build")
            .arg(&prog_path)
            .arg("-o")
            .arg(&leased_elf_path)
            .arg("--fir")
            .arg("--fir-lease")
            .arg(&listen_addr)
            .arg("--fir-key-hex")
            .arg(lease_key_hex),
        "judecca-selfhost build --fir --fir-lease",
    );

    // Run with lease server UP -> PASS (exit code 42).
    let up_status = Command::new(&leased_elf_path)
        .env_remove("FIR_LEASE")
        .status()
        .expect("execute leased ELF64 with server up");
    assert_eq!(
        up_status.code(),
        Some(42),
        "expected exit code 42 with firl-serve up, got {:?}",
        up_status.code()
    );

    // Wait for firl-serve (--max-requests 1) to exit cleanly.
    let srv_status = server.wait().expect("wait firl-serve");
    assert!(
        srv_status.success(),
        "firl-serve exited with non-zero status: {:?}",
        srv_status.code()
    );

    // Run with lease server DOWN -> FAIL / denied (exit code 5).
    let down_status = Command::new(&leased_elf_path)
        .env_remove("FIR_LEASE")
        .status()
        .expect("execute leased ELF64 with server down");
    assert_eq!(
        down_status.code(),
        Some(5),
        "expected exit code 5 (lease denied) with firl-serve down, got {:?}",
        down_status.code()
    );

    let _ = fs::remove_dir_all(&work_dir);
}
