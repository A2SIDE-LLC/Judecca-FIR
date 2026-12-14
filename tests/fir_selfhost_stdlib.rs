use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use judecca::fir_stdlib::{speck128_mask_f64, FirHostcallTable};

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

fn verify_elf64_executable(path: &Path) {
    let bytes = fs::read(path).expect("read compiled executable");
    assert!(bytes.len() >= 64, "ELF binary too small: {} bytes", bytes.len());
    assert_eq!(&bytes[0..4], b"\x7fELF", "missing ELF magic in {}", path.display());
    assert_eq!(bytes[4], 2, "expected ELFCLASS64 (2)");
    assert_eq!(bytes[5], 1, "expected ELFDATA2LSB (1)");
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    assert!(
        e_type == 2 || e_type == 3,
        "expected ET_EXEC (2) or ET_DYN (3), got {e_type}"
    );
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    assert_eq!(e_machine, 62, "expected EM_X86_64 (62), got {e_machine}");
}

#[test]
fn fir_selfhost_stdlib_and_galaga_zero_rust() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_dir = manifest_dir.join("compiler-self");
    let driver_c = manifest_dir.join("runtime/selfhost_driver.c");
    let work_dir = std::env::temp_dir().join(format!(
        "judecca_fir_selfhost_stdlib_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).expect("create temp dir");

    let standalone_bin = work_dir.join("judecca-selfhost");

    let release_bin = manifest_dir.join("target/release/judecca");
    let judecca_bin = if release_bin.exists() {
        release_bin
    } else {
        PathBuf::from(env!("CARGO_BIN_EXE_judecca"))
    };

    // 1. Build standalone judecca-selfhost (verifies B1==B2==B3 + compiles fir_stdlib_self.jud)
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

    // 2. Verify bit-exact parity of pure-JUDECCA fir_stdlib_self.jud vs Rust FirHostcallTable
    for &seed in &[0x1357_9bdf_2468_ace0u64, 0xfedc_ba98_7654_3210u64] {
        let expected: Vec<String> = FirHostcallTable::from_seed(seed)
            .all_ids()
            .iter()
            .map(|id| format!("{id:04x}"))
            .collect();
        let out = run_ok(
            Command::new(&standalone_bin)
                .arg("stdlib-table")
                .arg(format!("{seed:016x}")),
            "judecca-selfhost stdlib-table",
        );
        assert_eq!(
            out.trim(),
            expected.join(","),
            "fir_stdlib_self.jud hostcall table mismatch for seed 0x{seed:016x}"
        );
    }

    // 3. Build & run a .jds program using f64 + FS + TCP + GUI hostcalls (ZERO Rust)
    let seed: u64 = 0x1357_9bdf_2468_ace0;
    let mask_key: [u64; 2] = [0x0123_4567_89ab_cdef, 0xf0e1_d2c3_b4a5_9687];
    let masked_16 = speck128_mask_f64(16.0, mask_key, 7, seed);

    let stdlib_jds = format!(
        r#"
word u64;

fn main() -> word {{
    // --- f64 arithmetic, sqrt, cmp, ftoi, itof, Speck128 unmask ---
    let a = f64_itof(9);
    let b = f64_itof(7);
    let sum = f64_add(a, b);
    let unmasked = f64_unmask({masked_16}, {k0}, {k1}, 7);
    let cmp_eq = f64_cmp(sum, unmasked);
    let root = f64_sqrt(unmasked);
    let prod = f64_mul(root, f64_itof(10));
    let f64_res = f64_ftoi(prod);

    // --- FS write / exists / size / read / delete ---
    let w = fs_write(1, 0x1122334455667788);
    let ex1 = fs_exists(1);
    let sz = fs_size(1);
    let rv = fs_read(1);
    let del = fs_delete(1);
    let ex0 = fs_exists(1);
    let fs_ok = if w == 8 && ex1 == 1 && sz == 8 && rv == 0x1122334455667788 && del == 0 && ex0 == 0 {{
        1
    }} else {{
        0
    }};

    // --- TCP loopback listen / local_port / connect / accept / send / recv / close ---
    let lfd = net_listen(0);
    let port = net_local_port(lfd);
    let cfd = net_connect(port);
    let sfd = net_accept(lfd);
    let sn = net_send(cfd, 0xCAFEBABE12345678);
    let rcv = net_recv(sfd);
    let c1 = net_close(cfd);
    let c2 = net_close(sfd);
    let c3 = net_close(lfd);
    let net_ok = if sn == 8 && rcv == 0xCAFEBABE12345678 && c1 == 0 && c2 == 0 && c3 == 0 {{
        1
    }} else {{
        0
    }};

    // --- GUI open / clear / rect / line / pixel / num / ticks_ms / present / close ---
    let t0 = gui_ticks_ms();
    gui_open(64, 48);
    gui_clear(0x102030);
    gui_rect(4, 4, 24, 16, 0xFF3366);
    gui_line(0, 0, 63, 47, 0x00FFAA);
    gui_pixel(32, 24, 0xFFFFFF);
    gui_num(8, 28, f64_res, 0xFFEE00);
    let q = gui_present();
    gui_close();
    let t1 = gui_ticks_ms();
    let gui_ok = if q == 0 && t1 >= t0 {{ 1 }} else {{ 0 }};

    // Expected: f64_res(40) + (cmp_eq == 0 ? 100 : 0) + fs_ok*1000 + net_ok*10000 + gui_ok*100000 = 111140
    let cmp_ok = if cmp_eq == 0 {{ 100 }} else {{ 0 }};
    f64_res + cmp_ok + fs_ok * 1000 + net_ok * 10000 + gui_ok * 100000
}}
"#,
        masked_16 = masked_16,
        k0 = mask_key[0],
        k1 = mask_key[1],
    );

    let stdlib_jds_path = work_dir.join("stdlib_all.jds");
    let stdlib_exe_path = work_dir.join("stdlib_all");
    let stdlib_ppm_path = work_dir.join("stdlib_all.ppm");
    fs::write(&stdlib_jds_path, &stdlib_jds).expect("write stdlib_all.jds");

    run_ok(
        Command::new(&standalone_bin)
            .arg("build")
            .arg(&stdlib_jds_path)
            .arg("--with-stdlib")
            .arg("--function")
            .arg("main")
            .arg("--print-result")
            .arg("--seed")
            .arg(format!("{seed:016x}"))
            .arg("-o")
            .arg(&stdlib_exe_path),
        "judecca-selfhost build stdlib_all.jds --with-stdlib",
    );
    verify_elf64_executable(&stdlib_exe_path);

    let run_out = run_ok(
        Command::new(&stdlib_exe_path)
            .env("FIR_GUI_HEADLESS", "1")
            .env("FIR_GUI_HEADLESS_PPM", &stdlib_ppm_path),
        "execute stdlib_all binary",
    );
    assert_eq!(run_out.trim(), "111140", "unexpected stdlib_all result: {run_out}");

    let ppm_bytes = fs::read(&stdlib_ppm_path).expect("read stdlib_all.ppm");
    assert!(ppm_bytes.starts_with(b"P6\n64 48\n255\n"), "invalid PPM header");
    assert_eq!(ppm_bytes.len(), b"P6\n64 48\n255\n".len() + 64 * 48 * 3);

    // 4. Verify `judecca-selfhost run` subcommand directly
    let direct_run_out = run_ok(
        Command::new(&standalone_bin)
            .arg("run")
            .arg(&stdlib_jds_path)
            .arg("--with-stdlib")
            .arg("--function")
            .arg("main")
            .arg("--print-result")
            .arg("--seed")
            .arg(format!("{seed:016x}"))
            .env("FIR_GUI_HEADLESS", "1"),
        "judecca-selfhost run stdlib_all.jds --with-stdlib",
    );
    assert_eq!(direct_run_out.trim(), "111140");

    // 5. Build & execute examples/galaga.jds into a real native ELF64 executable (ZERO Rust)
    let galaga_jds = manifest_dir.join("examples/galaga.jds");
    let galaga_exe = work_dir.join("galaga_selfhost");
    let galaga_ppm = work_dir.join("galaga_selfhost.ppm");

    run_ok(
        Command::new(&standalone_bin)
            .arg("build")
            .arg(&galaga_jds)
            .arg("--with-stdlib")
            .arg("--function")
            .arg("main")
            .arg("--print-result")
            .arg("-o")
            .arg(&galaga_exe),
        "judecca-selfhost build examples/galaga.jds --with-stdlib",
    );
    verify_elf64_executable(&galaga_exe);

    let ldd_out = run_ok(Command::new("ldd").arg(&galaga_exe), "ldd galaga_selfhost");
    let ldd_lower = ldd_out.to_ascii_lowercase();
    assert!(
        !ldd_lower.contains("rust") && !ldd_lower.contains("libstd"),
        "unexpected Rust runtime dependency in galaga_selfhost:\n{ldd_out}"
    );

    let galaga_out = run_ok(
        Command::new(&galaga_exe)
            .env("FIR_GUI_HEADLESS", "1")
            .env("FIR_GUI_HEADLESS_PPM", &galaga_ppm),
        "execute galaga_selfhost headless 90-frame demo",
    );
    let score: u64 = galaga_out
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("expected numeric score from galaga_selfhost, got '{galaga_out}': {e}"));
    println!("galaga_selfhost 90-frame headless score = {score}");

    let galaga_ppm_bytes = fs::read(&galaga_ppm).expect("read galaga_selfhost.ppm");
    assert!(
        galaga_ppm_bytes.starts_with(b"P6\n480 640\n255\n"),
        "invalid galaga PPM header"
    );
    assert_eq!(
        galaga_ppm_bytes.len(),
        b"P6\n480 640\n255\n".len() + 480 * 640 * 3
    );

    let _ = fs::remove_dir_all(&work_dir);
}
