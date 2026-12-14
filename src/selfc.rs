use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use judecca::memory::{RegionId, RegionStore, TypedHandle, DEFAULT_MAX_OBJECTS};
use judecca::{
    compile_path, run_function_with_memory, BytecodeProgram, JudeccaError, TraceLevel, Value,
    MAX_LOGICAL_HEAP,
};

const MODULES: [&str; 9] = [
    "lexer",
    "parser",
    "ir",
    "optimizer",
    "dynamic",
    "codegen",
    "object",
    "bytecode",
    "compiler",
];

const EXT_MODULES: [&str; 6] = [
    "fir_surface_5tier",
    "fir_forge_self",
    "fir_shield_self",
    "fir_stdlib_self",
    "fir_pe_self",
    "fir_cli_tools_self",
];

struct FnDef {
    name: String,
    proto: String,
    body: String,
}

fn vm_call_word_1(
    facade: &BytecodeProgram,
    fn_name: &str,
    input: &[u8],
) -> Result<u8, JudeccaError> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store
        .alloc(input.to_vec())
        .map_err(|e| JudeccaError::new("E5001", format!("{fn_name} memory allocation failed: {e}"), None))?;
    let res = run_function_with_memory(
        facade,
        fn_name,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        20_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    if let Some(err) = res.error {
        return Err(JudeccaError::new("E5001", format!("{fn_name} execution error: {err}"), None));
    }
    match res.values.first() {
        Some(Value::Word(w)) => Ok(*w),
        other => Err(JudeccaError::new("E5001", format!("{fn_name} invalid return value: {other:?}"), None)),
    }
}

fn vm_call_bytes_1(
    facade: &BytecodeProgram,
    fn_name: &str,
    input: &[u8],
) -> Result<Vec<u8>, JudeccaError> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store
        .alloc(input.to_vec())
        .map_err(|e| JudeccaError::new("E5001", format!("{fn_name} memory allocation failed: {e}"), None))?;
    let res = run_function_with_memory(
        facade,
        fn_name,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        200_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    if let Some(err) = res.error {
        return Err(JudeccaError::new("E5001", format!("{fn_name} execution error: {err}"), None));
    }
    let out_raw = match res.values.first() {
        Some(Value::Bytes(raw)) => *raw,
        other => {
            return Err(JudeccaError::new("E5001", format!("{fn_name} invalid return value: {other:?}"), None));
        }
    };
    let mem = RegionStore::from_snapshot(res.memory, DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP)
        .map_err(|e| JudeccaError::new("E5001", format!("{fn_name} memory restore failed: {e}"), None))?;
    Ok(mem
        .as_slice(TypedHandle::<u8>::from_raw(out_raw))
        .map_err(|e| JudeccaError::new("E5001", format!("{fn_name} failed to read result: {e}"), None))?
        .to_vec())
}

fn load_module_units(
    facade: &BytecodeProgram,
    src: &str,
    records_out: &mut String,
    defs: &mut Vec<FnDef>,
) -> Result<(), JudeccaError> {
    let mut cur_name: Option<String> = None;
    let mut cur_fn = String::new();

    let flush = |cur_name: &mut Option<String>,
                 cur_fn: &mut String,
                 defs: &mut Vec<FnDef>|
     -> Result<(), JudeccaError> {
        if let Some(name) = cur_name.take() {
            let proto_bytes = vm_call_bytes_1(facade, "extract_fn_proto", cur_fn.as_bytes())?;
            let proto = String::from_utf8(proto_bytes)
                .map_err(|e| JudeccaError::new("E5001", format!("proto UTF-8 error: {e}"), None))?;
            defs.push(FnDef {
                name,
                proto,
                body: std::mem::take(cur_fn),
            });
        }
        Ok(())
    };

    for raw_line in src.lines() {
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }
        let cls = vm_call_word_1(facade, "classify_module_line", t.as_bytes())?;
        if cls == 1 {
            flush(&mut cur_name, &mut cur_fn, defs)?;
            if let Some(lt) = t[1..].find('<') {
                cur_name = Some(t[1..1 + lt].to_owned());
            }
            cur_fn.push_str(t);
            cur_fn.push('\n');
        } else if cls == 2 {
            if cur_name.is_some() {
                cur_fn.push_str(t);
                cur_fn.push('\n');
            } else {
                records_out.push_str(t);
                records_out.push('\n');
            }
        }
    }
    flush(&mut cur_name, &mut cur_fn, defs)?;
    Ok(())
}

fn assemble_unit_source(
    facade: &BytecodeProgram,
    defs: &[FnDef],
    name_to_idx: &HashMap<String, usize>,
    idx: usize,
    records: &str,
) -> Result<String, JudeccaError> {
    let mut out = String::new();
    out.push_str("%u8;\n");
    out.push_str(records);

    let body = &defs[idx].body;
    let callees_bytes = vm_call_bytes_1(facade, "extract_fn_callees", body.as_bytes())?;
    let callees_text = String::from_utf8(callees_bytes)
        .map_err(|e| JudeccaError::new("E5001", format!("callees UTF-8 error: {e}"), None))?;
    let mut seen = HashSet::new();
    seen.insert(idx);

    for callee in callees_text.lines() {
        if callee.is_empty() {
            continue;
        }
        if let Some(&ci) = name_to_idx.get(callee) {
            if seen.insert(ci) {
                out.push_str(&defs[ci].proto);
                out.push('\n');
            }
        }
    }
    out.push_str(body);
    Ok(out)
}

fn sha256_hex(path: &Path) -> Result<String, JudeccaError> {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .map_err(|e| JudeccaError::new("E5001", format!("failed to run sha256sum: {e}"), None))?;
    if !out.status.success() {
        return Err(JudeccaError::new("E5001", "sha256sum failed", None));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_owned())
}

fn vm_compile_entry(
    facade: &BytecodeProgram,
    entry_fn: &str,
    unit_src: &str,
    unit_name: &str,
) -> Result<Vec<u8>, JudeccaError> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store
        .alloc(unit_src.as_bytes().to_vec())
        .map_err(|e| JudeccaError::new("E5001", format!("unit memory allocation failed ({unit_name}): {e}"), None))?;
    let res = run_function_with_memory(
        facade,
        entry_fn,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        200_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    if let Some(err) = res.error {
        return Err(JudeccaError::new(
            "E5001",
            format!("B0 VM compilation error ({unit_name}): {err}"),
            None,
        ));
    }
    let out_raw = match res.values.first() {
        Some(Value::Bytes(raw)) => *raw,
        other => {
            return Err(JudeccaError::new(
                "E5001",
                format!("B0 VM invalid return value ({unit_name}): {other:?}"),
                None,
            ));
        }
    };
    let mem = RegionStore::from_snapshot(res.memory, DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP)
        .map_err(|e| JudeccaError::new("E5001", format!("memory restore failed ({unit_name}): {e}"), None))?;
    let bytes = mem
        .as_slice(TypedHandle::<u8>::from_raw(out_raw))
        .map_err(|e| JudeccaError::new("E5001", format!("failed to read result ({unit_name}): {e}"), None))?
        .to_vec();
    if bytes.is_empty() {
        return Err(JudeccaError::new(
            "E5001",
            format!("B0 VM returned empty object ({unit_name})"),
            None,
        ));
    }
    Ok(bytes)
}

fn vm_compile_unit(
    facade: &BytecodeProgram,
    unit_src: &str,
    unit_name: &str,
) -> Result<Vec<u8>, JudeccaError> {
    vm_compile_entry(facade, "compile_unit_symbol_object", unit_src, unit_name)
}

fn run_cmd(cmd: &mut Command, label: &str) -> Result<(), JudeccaError> {
    let out = cmd
        .output()
        .map_err(|e| JudeccaError::new("E5001", format!("{label} execution failed: {e}"), None))?;
    if !out.status.success() {
        return Err(JudeccaError::new(
            "E5001",
            format!(
                "{label} failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            None,
        ));
    }
    Ok(())
}

fn command_bootstrap(self_dir: &Path, out_dir: &Path, driver_c: &Path) -> Result<(), JudeccaError> {
    fs::create_dir_all(out_dir)
        .map_err(|e| JudeccaError::new("E5001", format!("failed to create output directory: {e}"), None))?;

    // 1. Compile host driver once -> driver.o
    let driver_o = out_dir.join("driver.o");
    run_cmd(
        Command::new("cc")
            .args(["-O2", "-Wall", "-Wextra", "-c"])
            .arg(driver_c)
            .arg("-o")
            .arg(&driver_o),
        "cc driver.c",
    )?;

    // 2. Load compiler.jud facade and split all 9 self-host modules via compiler.jud
    let compiler_jud = self_dir.join("compiler.jud");
    let facade = compile_path(&compiler_jud)?;
    let mut records = String::new();
    let mut defs = Vec::new();
    for m in MODULES {
        let p = self_dir.join(format!("{m}.jud"));
        let src = fs::read_to_string(&p)
            .map_err(|e| JudeccaError::new("E5001", format!("failed to read {}: {e}", p.display()), None))?;
        load_module_units(&facade, &src, &mut records, &mut defs)?;
    }
    let name_to_idx: HashMap<String, usize> = defs
        .iter()
        .enumerate()
        .map(|(i, d)| (d.name.clone(), i))
        .collect();

    // 3. B0 (Rust VM) -> B1.o -> standalone executable B1
    let b1_dir = out_dir.join("b1");
    let b1_units_dir = b1_dir.join("units");
    fs::create_dir_all(&b1_units_dir)
        .map_err(|e| JudeccaError::new("E5001", format!("failed to create b1/units: {e}"), None))?;

    let mut b1_unit_paths = Vec::with_capacity(defs.len());
    for i in 0..defs.len() {
        let unit_src = assemble_unit_source(&facade, &defs, &name_to_idx, i, &records)?;
        let obj = vm_compile_unit(&facade, &unit_src, &defs[i].name)?;
        let opath = b1_units_dir.join(format!("{:04}_{}.o", i, defs[i].name));
        fs::write(&opath, &obj)
            .map_err(|e| JudeccaError::new("E5001", format!("failed to write {}: {e}", opath.display()), None))?;
        b1_unit_paths.push(opath);
    }

    let b1_o = b1_dir.join("compiler.o");
    let mut ld_cmd = Command::new("ld");
    ld_cmd.arg("-r").arg("-o").arg(&b1_o);
    for p in &b1_unit_paths {
        ld_cmd.arg(p);
    }
    run_cmd(&mut ld_cmd, "ld -r B1.o")?;

    let b1_exe = out_dir.join("B1");
    run_cmd(
        Command::new("cc")
            .args(["-Wl,--build-id=none", "-o"])
            .arg(&b1_exe)
            .arg(&driver_o)
            .arg(&b1_o),
        "cc link B1",
    )?;

    // 4. B1 (standalone executable) -> B2.o -> standalone executable B2
    let b2_dir = out_dir.join("b2");
    let b2_exe = out_dir.join("B2");
    run_cmd(
        Command::new(&b1_exe)
            .arg("compile-self")
            .arg(self_dir)
            .arg(&b2_dir)
            .arg("--driver-obj")
            .arg(&driver_o)
            .arg("--out-exe")
            .arg(&b2_exe),
        "B1 compile-self -> B2",
    )?;

    // 5. B2 (standalone executable) -> B3.o -> standalone executable B3
    let b3_dir = out_dir.join("b3");
    let b3_exe = out_dir.join("B3");
    run_cmd(
        Command::new(&b2_exe)
            .arg("compile-self")
            .arg(self_dir)
            .arg(&b3_dir)
            .arg("--driver-obj")
            .arg(&driver_o)
            .arg("--out-exe")
            .arg(&b3_exe),
        "B2 compile-self -> B3",
    )?;

    // 6. Verify byte-for-byte identity across B1, B2, B3
    let b2_o = b2_dir.join("compiler.o");
    let b3_o = b3_dir.join("compiler.o");
    let b1_o_bytes = fs::read(&b1_o).map_err(|e| JudeccaError::new("E5001", format!("{e}"), None))?;
    let b2_o_bytes = fs::read(&b2_o).map_err(|e| JudeccaError::new("E5001", format!("{e}"), None))?;
    let b3_o_bytes = fs::read(&b3_o).map_err(|e| JudeccaError::new("E5001", format!("{e}"), None))?;
    if b1_o_bytes != b2_o_bytes || b2_o_bytes != b3_o_bytes {
        return Err(JudeccaError::new(
            "E5001",
            format!(
                "bootstrap object mismatch: B1.o={}B, B2.o={}B, B3.o={}B",
                b1_o_bytes.len(),
                b2_o_bytes.len(),
                b3_o_bytes.len()
            ),
            None,
        ));
    }

    let b1_exe_bytes = fs::read(&b1_exe).map_err(|e| JudeccaError::new("E5001", format!("{e}"), None))?;
    let b2_exe_bytes = fs::read(&b2_exe).map_err(|e| JudeccaError::new("E5001", format!("{e}"), None))?;
    let b3_exe_bytes = fs::read(&b3_exe).map_err(|e| JudeccaError::new("E5001", format!("{e}"), None))?;
    if b1_exe_bytes != b2_exe_bytes || b2_exe_bytes != b3_exe_bytes {
        return Err(JudeccaError::new(
            "E5001",
            format!(
                "bootstrap standalone executable mismatch: B1={}B, B2={}B, B3={}B",
                b1_exe_bytes.len(),
                b2_exe_bytes.len(),
                b3_exe_bytes.len()
            ),
            None,
        ));
    }

    let obj_sha = sha256_hex(&b3_o)?;
    let exe_sha = sha256_hex(&b3_exe)?;
    println!(
        "selfc bootstrap OK: functions={} B1.o==B2.o==B3.o={}B sha256={} | B1==B2==B3={}B sha256={}",
        defs.len(),
        b3_o_bytes.len(),
        obj_sha,
        b3_exe_bytes.len(),
        exe_sha
    );
    Ok(())
}

fn command_compile_single(
    entry_fn: &str,
    in_path: &Path,
    out_path: &Path,
    compiler_jud: &Path,
) -> Result<(), JudeccaError> {
    let facade = compile_path(compiler_jud)?;
    let src = fs::read_to_string(in_path)
        .map_err(|e| JudeccaError::new("E5001", format!("failed to read {}: {e}", in_path.display()), None))?;
    let obj = vm_compile_entry(&facade, entry_fn, &src, &in_path.display().to_string())?;
    fs::write(out_path, &obj)
        .map_err(|e| JudeccaError::new("E5001", format!("failed to write {}: {e}", out_path.display()), None))?;
    Ok(())
}

fn command_compile_batch(manifest_path: &Path, compiler_jud: &Path) -> Result<(), JudeccaError> {
    let facade = compile_path(compiler_jud)?;
    let text = fs::read_to_string(manifest_path)
        .map_err(|e| JudeccaError::new("E5001", format!("failed to read {}: {e}", manifest_path.display()), None))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, '\t');
        let in_p = Path::new(parts.next().unwrap_or(""));
        let out_p = Path::new(parts.next().unwrap_or(""));
        if let Ok(src) = fs::read_to_string(in_p) {
            if let Ok(obj) = vm_compile_unit(&facade, &src, &in_p.display().to_string()) {
                let _ = fs::write(out_p, &obj);
            }
        }
    }
    Ok(())
}

pub fn build_full_selfhost_binary(
    self_dir: &Path,
    driver_c: &Path,
    out_bin: &Path,
    work_dir: Option<&Path>,
) -> Result<(), JudeccaError> {
    let owned_temp = if work_dir.is_none() {
        let dir = std::env::temp_dir().join(format!(
            "judecca_selfhost_build_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        Some(dir)
    } else {
        None
    };
    let work = work_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| owned_temp.clone().unwrap());

    command_bootstrap(self_dir, &work, driver_c)?;

    let b3_exe = work.join("B3");
    let driver_o = work.join("driver.o");
    let compiler_o = work.join("b3").join("compiler.o");
    let ext_dir = work.join("ext");
    let ext_o = work.join("ext.o");

    let mut mod_cmd = Command::new(&b3_exe);
    mod_cmd.arg("compile-modules").arg(&ext_dir).arg(&ext_o);
    for m in EXT_MODULES {
        mod_cmd.arg(self_dir.join(format!("{m}.jud")));
    }
    run_cmd(&mut mod_cmd, "B3 compile-modules")?;

    if let Some(parent) = out_bin.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                JudeccaError::new(
                    "E5001",
                    format!("failed to create output directory {}: {e}", parent.display()),
                    None,
                )
            })?;
        }
    }

    run_cmd(
        Command::new("cc")
            .args(["-Wl,--build-id=none", "-o"])
            .arg(out_bin)
            .arg(&driver_o)
            .arg(&compiler_o)
            .arg(&ext_o),
        "cc link standalone judecca-selfhost",
    )?;

    let bin_len = fs::metadata(out_bin)
        .map_err(|e| JudeccaError::new("E5001", format!("metadata failed: {e}"), None))?
        .len();
    let bin_sha = sha256_hex(out_bin)?;
    println!(
        "selfc build-standalone OK: {} ({}B, sha256={})",
        out_bin.display(),
        bin_len,
        bin_sha
    );

    if let Some(dir) = owned_temp {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

pub fn command_selfc(args: &[String]) -> Result<(), JudeccaError> {
    match args.first().map(String::as_str) {
        Some("bootstrap") => {
            let self_dir = args
                .get(1)
                .map(PathBuf::from)
                .ok_or_else(|| JudeccaError::new("E1001", "selfc bootstrap <compiler-self-dir> <out-dir>", None))?;
            let out_dir = args
                .get(2)
                .map(PathBuf::from)
                .ok_or_else(|| JudeccaError::new("E1001", "selfc bootstrap <compiler-self-dir> <out-dir>", None))?;
            let mut driver_c = PathBuf::from("runtime/selfhost_driver.c");
            let mut i = 3;
            while i + 1 < args.len() {
                if args[i] == "--driver-c" {
                    driver_c = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    return Err(JudeccaError::new(
                        "E1001",
                        format!("unknown selfc option: {}", args[i]),
                        None,
                    ));
                }
            }
            command_bootstrap(&self_dir, &out_dir, &driver_c)
        }
        Some(sub @ ("compile-unit" | "compile-program")) => {
            let in_path = args
                .get(1)
                .map(PathBuf::from)
                .ok_or_else(|| JudeccaError::new("E1001", format!("selfc {sub} <in.jud> <out.o>"), None))?;
            let out_path = args
                .get(2)
                .map(PathBuf::from)
                .ok_or_else(|| JudeccaError::new("E1001", format!("selfc {sub} <in.jud> <out.o>"), None))?;
            let mut compiler_jud = PathBuf::from("compiler-self/compiler.jud");
            let mut i = 3;
            while i + 1 < args.len() {
                if args[i] == "--compiler" {
                    compiler_jud = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    return Err(JudeccaError::new(
                        "E1001",
                        format!("unknown selfc option: {}", args[i]),
                        None,
                    ));
                }
            }
            let entry_fn = if sub == "compile-program" {
                "compile_program_symbol_object"
            } else {
                "compile_unit_symbol_object"
            };
            command_compile_single(entry_fn, &in_path, &out_path, &compiler_jud)
        }
        Some("compile-unit-batch") => {
            let manifest = args
                .get(1)
                .map(PathBuf::from)
                .ok_or_else(|| JudeccaError::new("E1001", "selfc compile-unit-batch <manifest.tsv>", None))?;
            let compiler_jud = PathBuf::from("compiler-self/compiler.jud");
            command_compile_batch(&manifest, &compiler_jud)
        }
        Some("build-standalone") => {
            let out_bin = args
                .get(1)
                .map(PathBuf::from)
                .ok_or_else(|| {
                    JudeccaError::new(
                        "E1001",
                        "Usage: judecca selfc build-standalone <out-bin> [--self-dir <dir>] [--driver-c <path>] [--work-dir <dir>]",
                        None,
                    )
                })?;
            let mut self_dir = PathBuf::from("compiler-self");
            let mut driver_c = PathBuf::from("runtime/selfhost_driver.c");
            let mut work_dir: Option<PathBuf> = None;
            let mut i = 2;
            while i + 1 < args.len() {
                if args[i] == "--self-dir" {
                    self_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--driver-c" {
                    driver_c = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--work-dir" {
                    work_dir = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else {
                    return Err(JudeccaError::new(
                        "E1001",
                        format!("unknown selfc build-standalone option: {}", args[i]),
                        None,
                    ));
                }
            }
            if i != args.len() {
                return Err(JudeccaError::new(
                    "E1001",
                    format!("missing value for option: {}", args[i]),
                    None,
                ));
            }
            build_full_selfhost_binary(&self_dir, &driver_c, &out_bin, work_dir.as_deref())
        }
        _ => Err(JudeccaError::new(
            "E1001",
            "usage: judecca selfc <bootstrap|compile-unit|compile-program> ...",
            None,
        )),
    }
}
