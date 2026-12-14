mod bench;
mod selfc;

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use judecca::{
    codegen_x86_64::lower_word_program_function,
    compile_path, compile_path_incremental, compile_source, deserialize_bytecode, format_program,
    load_session,
    native_engine::{
        execute_program_main_with_fuel_profile, execute_scalar_function_vm, execute_word_function_vm,
        execute_program_main_with_poll_profile, execute_program_main_with_profile,
        execute_scalar_function_vm_with_poll, execute_scalar_function_with_fuel_profile,
        execute_scalar_function_with_poll_profile, execute_scalar_function_with_profile,
        execute_word_function_vm_with_poll, execute_word_function_with_fuel_profile,
        execute_word_function_with_poll_profile, execute_word_function_with_profile,
        NativeCodeCache, NativeDynamicRuntime, NativeProgramArtifact,
    },
    new_session,
    object_x86_64::{
        link_object_with_system_ld, make_freestanding_exit_wrapper_with_context_values,
        make_freestanding_exit_wrapper_with_values, write_elf_relocatable,
    },
    optimizer::{optimize_program_with_profile, OptimizationProfile},
    oracle_run, parse, read_trace, replay_artifact, replay_dynamic_trace, run_bytecode,
    run_bytecode_with_memory, run_bytecode_with_memory_and_poll, save_session, save_session_update,
    serialize_bytecode, source_digest, write_trace, BytecodeProgram, DynamicPolicy, DynamicRuntime,
    DynamicTraceRecord, Instr, JudeccaError, SessionState, TraceEntry, TraceLevel, ValueType,
    DEFAULT_FUEL, LANGUAGE_VERSION,
};

fn read_text(path: &Path) -> Result<String, JudeccaError> {
    fs::read_to_string(path).map_err(|error| JudeccaError::new("E4002", error.to_string(), None))
}

fn load_program(path: &Path) -> Result<BytecodeProgram, JudeccaError> {
    let bytes =
        fs::read(path).map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
    deserialize_bytecode(&bytes)
}

fn apply_session_dynamic_versions(
    program: BytecodeProgram,
    session: &judecca::SessionState,
    state: judecca::Word,
    epoch: u64,
    memory: &judecca::memory::RegionSnapshot,
) -> Result<BytecodeProgram, JudeccaError> {
    if session.dynamic_versions.is_empty() {
        return Ok(program);
    }
    let mut runtime = DynamicRuntime::new_with_memory(program, state, epoch, memory.clone())?;
    runtime.restore_dynamic_versions(&session.dynamic_versions)?;
    Ok(runtime.program().clone())
}

fn write_dynamic_trace(path: &Path, record: &DynamicTraceRecord) -> Result<(), JudeccaError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
    }
    fs::write(path, record.to_bytes()?)
        .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))
}

fn parse_u64(value: &str, what: &str) -> Result<u64, JudeccaError> {
    value
        .parse::<u64>()
        .map_err(|_| JudeccaError::new("E1001", format!("invalid {} value: {}", what, value), None))
}

fn prepare_session_commit(session: &mut SessionState) -> Result<u64, JudeccaError> {
    let expected_revision = session.revision;
    session.revision = session
        .revision
        .checked_add(1)
        .ok_or_else(|| JudeccaError::new("E4001", "session revision overflowed", None))?;
    session.run_id = session
        .run_id
        .checked_add(1)
        .ok_or_else(|| JudeccaError::new("E4001", "session run ID overflowed", None))?;
    Ok(expected_revision)
}

fn parse_optimization_profile(value: Option<String>) -> Result<OptimizationProfile, JudeccaError> {
    match value.as_deref().unwrap_or("release") {
        "debug" => Ok(OptimizationProfile::Debug),
        "release" => Ok(OptimizationProfile::Release),
        other => Err(JudeccaError::new(
            "E1001",
            format!("unsupported optimization profile: {other}"),
            None,
        )),
    }
}

fn cli_value_type_name(ty: ValueType) -> &'static str {
    match ty {
        ValueType::Word => "word",
        ValueType::Bool => "bool",
        ValueType::Bytes => "bytes",
        ValueType::Utf8 => "utf8",
        ValueType::Array => "array",
        ValueType::U16 => "u16",
        ValueType::U32 => "u32",
        ValueType::U64 => "u64",
        ValueType::ArrayU16 => "array_u16",
        ValueType::ArrayU32 => "array_u32",
        ValueType::ArrayU64 => "array_u64",
        ValueType::Result => "result",
        ValueType::Record(_) => "record",
        ValueType::Void => "void",
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
        .collect()
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

fn usage() {
    println!("judecca {}", LANGUAGE_VERSION);
    println!("commands: check fmt build run transpile patch replay session verify test bench version");
    println!("build --emit bytecode|object|exe; object/exe require --target x86_64-linux --function NAME");
    println!("exe accepts one --argument VALUE per scalar parameter (word/bool/u16/u32/u64 ranges); context functions also accept --initial-state");
    println!(
        "run --engine native [--function NAME] uses the in-process W^X native path (word/bool/u16/u32/u64 scalar subset; main has no return value)"
    );
    println!("metering: --fuel N (instruction budget) or --meter poll --poll N (deterministic poll budget)");
    println!("optimization: --profile debug|release (default release); cache/artifact identity includes profile");
}

fn json_quote(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('"');
    for character in value.chars() {
        match character {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            character if character.is_control() => {
                result.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => result.push(character),
        }
    }
    result.push('"');
    result
}

fn command_transpile(path: &Path, args: &[String]) -> Result<(), JudeccaError> {
    use judecca::surface::{transpile_surface, TranspileTarget};
    let to_str = flag_value(args, "--to").unwrap_or_else(|| "jud".to_owned());
    let target = match to_str.as_str() {
        "jds" | "heaven" => TranspileTarget::Jds,
        "jud" => TranspileTarget::Jud,
        "jai" | "ai" => TranspileTarget::Jai,
        "j9" | "maze" | "hell" | "inferno" => TranspileTarget::J9,
        "j9-stealth" | "stealth" | "ghost" => TranspileTarget::J9Stealth,
        other => {
            return Err(JudeccaError::new(
                "E1001",
                format!("unsupported transpile target: {other} (jds | jai | jud | j9 | j9-stealth)"),
                None,
            ))
        }
    };
    let raw = read_text(path)?;
    let out = transpile_surface(&raw, Some(path), target)?;
    if let Some(out_path) = flag_value(args, "-o") {
        fs::write(&out_path, out.as_bytes())
            .map_err(|e| JudeccaError::new("E4002", e.to_string(), None))?;
        println!("transpiled {} -> {} (target={to_str})", path.display(), out_path);
    } else {
        print!("{out}");
    }
    Ok(())
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn command_check(path: &Path, args: &[String]) -> Result<(), JudeccaError> {
    let json = has_flag(args, "--json");
    match compile_path(path) {
        Ok(program) => {
            if json {
                let fn_names: Vec<String> = program
                    .functions
                    .iter()
                    .map(|f| format!("\"{}\"", json_escape_str(&f.name)))
                    .collect();
                println!(
                    "{{\"ok\":true,\"path\":\"{}\",\"functions\":[{}],\"digest\":\"{:016x}\"}}",
                    json_escape_str(&path.display().to_string()),
                    fn_names.join(","),
                    program.digest
                );
            } else {
                println!(
                    "OK {} functions={} digest={:016x}",
                    path.display(),
                    program.functions.len(),
                    program.digest
                );
            }
            Ok(())
        }
        Err(err) => {
            if json {
                let (line, col) = err.span.map(|sp| (sp.line, sp.column)).unwrap_or((1, 1));
                println!(
                    "{{\"ok\":false,\"code\":\"{}\",\"line\":{},\"col\":{},\"message\":\"{}\"}}",
                    json_escape_str(&err.code),
                    line,
                    col,
                    json_escape_str(&err.message)
                );
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

fn command_verify(path: &Path, args: &[String]) -> Result<(), JudeccaError> {
    let json = has_flag(args, "--json");
    let result = (|| {
        let program = if matches!(path.extension().and_then(|ext| ext.to_str()), Some("jud") | Some("jds") | Some("jai") | Some("j9")) {
            compile_path(path)?
        } else {
            load_program(path)?
        };
        program.validate()?;
        Ok::<BytecodeProgram, JudeccaError>(program)
    })();

    match result {
        Ok(program) => {
            let digest = format!("{:016x}", program.digest);
            if json {
                println!(
                    "{{\"schema\":1,\"status\":\"VERIFIED\",\"scope\":[\"syntax\",\"types\",\"effects\",\"bytecode_structure\",\"ssa_shape\"],\"semantic_contract\":\"NOT_CHECKED\",\"source\":{},\"program_digest\":{},\"functions\":{}}}",
                    json_quote(&path.display().to_string()),
                    json_quote(&digest),
                    program.functions.len()
                );
            } else {
                println!(
                    "VERIFIED {} scope=syntax,types,effects,bytecode_structure,ssa_shape digest={}",
                    path.display(),
                    digest
                );
            }
            Ok(())
        }
        Err(error) => {
            if json {
                let status = match error.code.as_str() {
                    "E8001" => "TOOL_ERROR",
                    "E9001" => "UNSUPPORTED",
                    _ => "COUNTEREXAMPLE",
                };
                println!(
                    "{{\"schema\":1,\"status\":{},\"scope\":[\"syntax\",\"types\",\"effects\",\"bytecode_structure\",\"ssa_shape\"],\"error_code\":{},\"message\":{}}}",
                    json_quote(status),
                    json_quote(&error.code),
                    json_quote(&error.message)
                );
            }
            Err(error)
        }
    }
}

fn command_fmt(path: &Path, args: &[String]) -> Result<(), JudeccaError> {
    let source = read_text(path)?;
    let program = parse(&source)?;
    let formatted = format_program(&program);
    if has_flag(args, "--write") {
        fs::write(path, formatted)
            .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
    } else {
        print!("{}", formatted);
    }
    Ok(())
}

fn layout_mix(seed: u64, index: usize) -> u64 {
    let mut value = seed ^ (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn remap_layout_code(code: &mut [Instr], old_to_new: &[usize]) -> Result<(), JudeccaError> {
    for instruction in code {
        match instruction {
            Instr::Call(index) => {
                let old_index = *index as usize;
                let new_index = old_to_new.get(old_index).copied().ok_or_else(|| {
                    JudeccaError::new(
                        "E8001",
                        format!("layout seed encountered invalid call index: {old_index}"),
                        None,
                    )
                })?;
                *index = u16::try_from(new_index).map_err(|_| {
                    JudeccaError::new("E8001", "layout function index exceeded u16 range", None)
                })?;
            }
            Instr::Snapshot(body) => remap_layout_code(body, old_to_new)?,
            Instr::Branch {
                then_code,
                else_code,
            } => {
                remap_layout_code(then_code, old_to_new)?;
                remap_layout_code(else_code, old_to_new)?;
            }
            Instr::Repeat { body, .. } => remap_layout_code(body, old_to_new)?,
            _ => {}
        }
    }
    Ok(())
}

fn apply_layout_seed(
    mut program: BytecodeProgram,
    seed: u64,
) -> Result<BytecodeProgram, JudeccaError> {
    let function_count = program.functions.len();
    if function_count < 2 {
        return Ok(program);
    }
    let mut order = (0..function_count).collect::<Vec<_>>();
    order.sort_by_key(|index| (layout_mix(seed, *index), *index));
    if order.iter().enumerate().all(|(new, old)| new == *old) {
        order.rotate_left(1);
    }
    let mut old_to_new = vec![0usize; function_count];
    for (new_index, old_index) in order.iter().copied().enumerate() {
        old_to_new[old_index] = new_index;
    }
    let old_functions = std::mem::take(&mut program.functions);
    program.functions = order
        .iter()
        .copied()
        .map(|old_index| old_functions[old_index].clone())
        .collect();
    for function in &mut program.functions {
        remap_layout_code(&mut function.code, &old_to_new)?;
    }
    remap_layout_code(&mut program.main, &old_to_new)?;
    let original_digest = program.digest;
    program.digest = source_digest(&format!(
        "JUDECCA-LAYOUT-SEED\0{seed:016x}\0{original_digest:016x}"
    ));
    program.validate()?;
    Ok(program)
}

fn command_forge_info() -> Result<(), JudeccaError> {
    println!("Judecca FIR Personal Forge");
    println!("  forge_id    : {}", judecca::fir_forge::FIR_FORGE_ID);
    println!("  seed_source : {}", judecca::fir_forge::FIR_FORGE_SOURCE);
    println!("  state_bias  : {}", judecca::fir_forge::FIR_FORGE_STATE_BIAS);
    println!("  epoch_bias  : 0x{:016x}", judecca::fir_forge::FIR_FORGE_EPOCH_BIAS);
    println!("  isa_seed    : 0x{:016x}", judecca::fir_forge::FIR_FORGE_ISA_SEED);
    Ok(())
}

fn command_forge_keygen(args: &[String]) -> Result<(), JudeccaError> {
    if let Some(out) = flag_value(args, "-o") {
        let hex = judecca::fir_forge::write_forge_key_file(Path::new(&out))?;
        println!("FIR Forge key generated -> {out}");
        println!("Rebuild with: JUDECCA_FIR_FORGE_KEY={hex} cargo build --release");
    } else {
        let hex = judecca::fir_forge::generate_forge_key_hex();
        println!("{hex}");
    }
    Ok(())
}

fn command_forge_seal(args: &[String]) -> Result<(), JudeccaError> {
    let real_path = args
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "forge-seal requires an input source path", None))?;
    let decoy_path = flag_value(args, "--decoy")
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "forge-seal requires --decoy <PATH>", None))?;
    let out_path = flag_value(args, "-o")
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "forge-seal requires -o <OUT.j9>", None))?;
    let real_src = read_text(&real_path)?;
    let decoy_src = read_text(&decoy_path)?;
    let sealed = judecca::fir_forge::seal_fir_dual_ghost(&real_src, &decoy_src);
    fs::write(&out_path, sealed.as_bytes())
        .map_err(|e| JudeccaError::new("E4002", e.to_string(), None))?;
    println!(
        "FIR Forge dual-layer ghost sealed -> {} (forge_id={})",
        out_path.display(),
        judecca::fir_forge::FIR_FORGE_ID
    );
    Ok(())
}

fn command_fir_keygen(args: &[String]) -> Result<(), JudeccaError> {
    let out = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--key"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("fir.key"));
    judecca::fir_shield::generate_fir_key_file(&out)?;
    println!("FIR server key generated (48 bytes, 0600): {}", out.display());
    Ok(())
}

fn command_fir_lease(args: &[String]) -> Result<(), JudeccaError> {
    let key_path = flag_value(args, "--fir-key")
        .or_else(|| flag_value(args, "--key"))
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "fir-lease requires --fir-key <PATH>", None))?;
    let expires_at = if let Some(raw) = flag_value(args, "--expires-at") {
        parse_u64(&raw, "expires-at")?
    } else if let Some(ttl_raw) = flag_value(args, "--ttl") {
        let ttl = parse_u64(&ttl_raw, "ttl")?;
        if ttl == 0 {
            0
        } else {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            now.saturating_add(ttl)
        }
    } else {
        0
    };
    let token = judecca::fir_shield::issue_fir_lease_token(&key_path, expires_at)?;
    println!("{token}");
    Ok(())
}

fn command_build_fir(path: &Path, args: &[String]) -> Result<(), JudeccaError> {
    let program = compile_path(path)?;
    let entry = flag_value(args, "--function").unwrap_or_else(|| {
        program
            .functions
            .last()
            .map(|f| f.name.clone())
            .unwrap_or_else(|| "main".to_owned())
    });
    let out_path = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--output"))
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "--fir build requires -o <PATH>", None))?;
    let mut call_args = Vec::new();
    for a in flag_values(args, "--argument") {
        call_args.push(parse_u64(&a, "argument")?);
    }
    let print_result = has_flag(args, "--print-result");
    let target_windows = has_flag(args, "--windows")
        || matches!(flag_value(args, "--target").as_deref(), Some("windows" | "win64" | "exe"));
    let fir_key = flag_value(args, "--fir-key").map(PathBuf::from);
    let with_stdlib = has_flag(args, "--with-stdlib");
    judecca::fir_shield::build_fir_shield_executable_with_stdlib(
        &program,
        &entry,
        &call_args,
        print_result,
        target_windows,
        fir_key.as_deref(),
        with_stdlib,
        &out_path,
    )?;
    println!(
        "built Judecca FIR Shield executable {} entry={} target={} stdlib={} functions={}",
        out_path.display(),
        entry,
        if target_windows { "windows-pe64" } else { "linux-elf64" },
        with_stdlib,
        program.functions.len()
    );
    Ok(())
}

fn command_fir_stdlib_emit(args: &[String]) -> Result<(), JudeccaError> {
    let source = judecca::fir_stdlib::emit_fir_stdlib_c_for_current_builder();
    if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
        let out_path = PathBuf::from(&out);
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    JudeccaError::new("E4002", format!("failed to create output directory: {e}"), None)
                })?;
            }
        }
        fs::write(&out_path, source.as_bytes()).map_err(|e| {
            JudeccaError::new("E4002", format!("failed to write fir_stdlib C source: {e}"), None)
        })?;
        println!(
            "emitted Judecca FIR stdlib C99 runtime -> {} (isa_seed=0x{:016x})",
            out_path.display(),
            judecca::fir_forge::FIR_FORGE_ISA_SEED
        );
    } else {
        print!("{source}");
    }
    Ok(())
}

fn command_build(path: &Path, args: &[String]) -> Result<(), JudeccaError> {
    if has_flag(args, "--fir") {
        return command_build_fir(path, args);
    }
    let profile = parse_optimization_profile(flag_value(args, "--profile"))?;

    let target = flag_value(args, "--target");
    let emit = flag_value(args, "--emit").unwrap_or_else(|| "bytecode".to_owned());
    if let Some(target_name) = target.as_deref() {
        if target_name != "bytecode" && target_name != "x86_64-linux" {
            return Err(JudeccaError::new(
                "E1001",
                format!("unsupported target {}", target_name),
                None,
            ));
        }
    }
    if emit != "bytecode" && emit != "object" && emit != "exe" {
        return Err(JudeccaError::new(
            "E1001",
            format!("unsupported emit format {}", emit),
            None,
        ));
    }
    if target.as_deref() == Some("x86_64-linux") && emit != "object" && emit != "exe" {
        return Err(JudeccaError::new(
            "E1001",
            "native build currently only supports --emit object or --emit exe",
            None,
        ));
    }
    if (emit == "object" || emit == "exe") && target.as_deref() != Some("x86_64-linux") {
        return Err(JudeccaError::new(
            "E1001",
            "--emit object/exe requires --target x86_64-linux",
            None,
        ));
    }
    if emit == "bytecode" && has_flag(args, "--function") {
        return Err(JudeccaError::new(
            "E1001",
            "--function can only be used with --emit object or --emit exe",
            None,
        ));
    }
    let output = flag_value(args, "-o")
        .ok_or_else(|| JudeccaError::new("E1001", "build requires an -o output path", None))?;
    let mut program = if let Some(cache_path) = flag_value(args, "--incremental-cache") {
        let build = compile_path_incremental(path, Path::new(&cache_path))?;
        println!(
            "incremental cache_hit={} unchanged={} invalidated={} interface_changed={}",
            build.report.cache_hit,
            build.report.unchanged_modules.len(),
            build.report.invalidated_modules.len(),
            build.report.interface_changed_modules.len()
        );
        build.program
    } else {
        compile_path(path)?
    };
    let layout_seed = flag_value(args, "--layout-seed")
        .map(|value| parse_u64(&value, "layout-seed"))
        .transpose()?;
    if let Some(seed) = layout_seed {
        program = apply_layout_seed(program, seed)?;
    }
    let output_path = PathBuf::from(output);
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
    }
    if let Some(report_path) = flag_value(args, "--opt-report") {
        let (_, report) = optimize_program_with_profile(&program, profile)?;
        let report_path = PathBuf::from(report_path);
        if let Some(parent) = report_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
        }
        fs::write(&report_path, format!("{}\n", report.to_json()))
            .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
    }
    if emit == "object" || emit == "exe" {
        let codegen_program = optimize_program_with_profile(&program, profile)?.0;
        let function_name = flag_value(args, "--function").ok_or_else(|| {
            JudeccaError::new(
                "E1001",
                "--emit object/exe requires --function",
                None,
            )
        })?;
        let function_index = codegen_program
            .functions
            .iter()
            .position(|function| function.name == function_name)
            .ok_or_else(|| {
                JudeccaError::new(
                    "E1001",
                    format!("function {} not found in program", function_name),
                    None,
                )
            })?;
        let function = &codegen_program.functions[function_index];
        let machine = lower_word_program_function(&codegen_program.functions, function_index)?;
        if emit == "object" {
            let bytes = write_elf_relocatable(&machine)?;
            fs::write(&output_path, bytes)
                .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
            println!(
                "built object {} function={} profile={} layout_seed={:?} digest={:016x}",
                output_path.display(),
                function_name,
                profile.name(),
                layout_seed,
                program.digest
            );
        } else {
            let argument_values = flag_values(args, "--argument");
            if argument_values.is_empty() && !machine.params.is_empty() {
                return Err(JudeccaError::new(
                    "E1001",
                    format!(
                        "--emit exe requires --argument values matching {} function parameter(s)",
                        machine.params.len()
                    ),
                    None,
                ));
            }
            let mut arguments = Vec::with_capacity(argument_values.len());
            for (index, argument) in argument_values.into_iter().enumerate() {
                let argument = parse_u64(&argument, "argument")?;
                let parameter_type = function.params.get(index).copied().ok_or_else(|| {
                    JudeccaError::new(
                        "E1001",
                        "freestanding exe argument count exceeds function parameter count",
                        None,
                    )
                })?;
                let max = match parameter_type {
                    ValueType::Word => u64::from(judecca::Word::MAX),
                    ValueType::Bool => 1,
                    ValueType::U16 => u64::from(u16::MAX),
                    ValueType::U32 => u64::from(u32::MAX),
                    ValueType::U64 => u64::MAX,
                    _ => {
                        return Err(JudeccaError::new(
                            "E9001",
                            "freestanding exe only supports scalar functions",
                            None,
                        ))
                    }
                };
                if argument > max {
                    return Err(JudeccaError::new(
                        "E1001",
                        format!(
                            "freestanding {:?} argument must be in range 0..{}",
                            parameter_type, max
                        ),
                        None,
                    ));
                }
                arguments.push(argument);
            }
            if arguments.len() != machine.params.len() {
                return Err(JudeccaError::new(
                    "E1001",
                    format!(
                        "freestanding exe argument count mismatch: expected={} actual={}",
                        machine.params.len(),
                        arguments.len()
                    ),
                    None,
                ));
            }
            let initial_state = if let Some(value) = flag_value(args, "--initial-state") {
                let value = parse_u64(&value, "initial-state")?;
                if value > 255 {
                    return Err(JudeccaError::new(
                        "E1001",
                        "native initial-state must be in range 0..255",
                        None,
                    ));
                }
                Some(value as u8)
            } else {
                None
            };
            if initial_state.is_some() && !machine.uses_context {
                return Err(JudeccaError::new(
                    "E1001",
                    "--initial-state cannot be used with a pure native function",
                    None,
                ));
            }
            let start = if machine.uses_context {
                make_freestanding_exit_wrapper_with_context_values(
                    &machine,
                    &arguments,
                    initial_state.unwrap_or(0),
                )?
            } else {
                make_freestanding_exit_wrapper_with_values(&machine, &arguments)?
            };
            let bytes = write_elf_relocatable(&start)?;
            let object_path = output_path.with_extension("judecca.o");
            fs::write(&object_path, bytes)
                .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
            let link_result = link_object_with_system_ld(&object_path, &output_path);
            if link_result.is_ok() {
                let _ = fs::remove_file(&object_path);
            }
            link_result?;
            println!(
                "built freestanding executable {} function={} arguments={:?} initial_state={:?} profile={} layout_seed={:?} digest={:016x}",
                output_path.display(),
                function_name,
                arguments,
                initial_state,
                profile.name(),
                layout_seed,
                program.digest
            );
        }
    } else {
        let bytes = serialize_bytecode(&program)?;
        fs::write(&output_path, bytes)
            .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
        println!(
            "built {} profile={} layout_seed={:?} digest={:016x}",
            output_path.display(),
            profile.name(),
            layout_seed,
            program.digest
        );
    }
    Ok(())
}

fn command_run(target: &Path, args: &[String]) -> Result<(), JudeccaError> {
    let engine = flag_value(args, "--engine").unwrap_or_else(|| "vm".to_owned());
    if engine != "vm" && engine != "native" {
        return Err(JudeccaError::new(
            "E1001",
            format!("unsupported execution engine {}", engine),
            None,
        ));
    }
    let jit = flag_value(args, "--jit").unwrap_or_else(|| "off".to_owned());
    if jit != "off" && jit != "auto" {
        return Err(JudeccaError::new(
            "E1001",
            format!("unsupported --jit mode: {jit}"),
            None,
        ));
    }
    if engine == "vm" && jit == "auto" {
        return Err(JudeccaError::new(
            "E1001",
            "--jit auto must be used with --engine native",
            None,
        ));
    }
    let profile = parse_optimization_profile(flag_value(args, "--profile"))?;
    let mut program = if matches!(target.extension().and_then(|ext| ext.to_str()), Some("jud") | Some("jds") | Some("jai") | Some("j9")) {
        compile_path(target)?
    } else {
        load_program(target)?
    };
    let initial_state = flag_value(args, "--initial-state")
        .map(|value| parse_u64(&value, "initial-state"))
        .transpose()?
        .unwrap_or(0);
    if initial_state > 255 {
        return Err(JudeccaError::new(
            "E1001",
            "u8 initial-state must be in range 0..255",
            None,
        ));
    }
    let session_path = flag_value(args, "--session").map(PathBuf::from);
    if session_path.is_some() && has_flag(args, "--initial-state") {
        return Err(JudeccaError::new(
            "E4001",
            "--session cannot be combined with --initial-state",
            None,
        ));
    }
    let mut session = if let Some(path) = &session_path {
        Some(load_session(path)?)
    } else {
        None
    };
    let forge_state = has_flag(args, "--forge-state");
    let (state, epoch) = if let Some(session) = &session {
        if session.program_digest != program.digest {
            return Err(JudeccaError::new(
                "E4001",
                "session program semantics do not match the current program",
                None,
            ));
        }
        (session.state, session.epoch)
    } else if forge_state && flag_value(args, "--initial-state").is_none() {
        (
            judecca::fir_forge::FIR_FORGE_STATE_BIAS,
            judecca::fir_forge::FIR_FORGE_EPOCH_BIAS,
        )
    } else {
        (initial_state as u8, 0)
    };
    let initial_memory = session
        .as_ref()
        .map(|session| session.memory.clone())
        .unwrap_or_else(|| judecca::memory::RegionSnapshot::empty(judecca::memory::RegionId(0)));
    if let Some(session) = &session {
        program = apply_session_dynamic_versions(program, session, state, epoch, &initial_memory)?;
    }

    if engine == "native" {

        let function_name = flag_value(args, "--function");
        let native_record_path = flag_value(args, "--record").map(PathBuf::from);
        let native_record_level = flag_value(args, "--record-level")
            .map(|level| TraceLevel::parse(&level))
            .transpose()?
            .unwrap_or(TraceLevel::Off);
        if native_record_path.is_some() && native_record_level != TraceLevel::Events {
            return Err(JudeccaError::new(
                "E1001",
                "native recording currently only supports --record-level events",
                None,
            ));
        }
        if native_record_path.is_none() && native_record_level != TraceLevel::Off {
            return Err(JudeccaError::new(
                "E1001",
                "--record-level events requires a --record path",
                None,
            ));
        }
        let native_fuel = flag_value(args, "--fuel")
            .map(|value| parse_u64(&value, "fuel"))
            .transpose()?;
        if has_flag(args, "--fuel") && native_fuel.is_none() {
            return Err(JudeccaError::new(
                "E1001",
                "--fuel requires an integer limit",
                None,
            ));
        }
        let meter_flag = flag_value(args, "--meter");
        let native_poll = flag_value(args, "--poll")
            .map(|value| parse_u64(&value, "poll"))
            .transpose()?;
        let meter = meter_flag.as_deref().unwrap_or(if native_poll.is_some() {
            "poll"
        } else {
            "fuel"
        });
        if meter != "fuel" && meter != "poll" {
            return Err(JudeccaError::new(
                "E1001",
                format!("unsupported native meter: {meter}"),
                None,
            ));
        }
        if native_fuel.is_some() && native_poll.is_some() {
            return Err(JudeccaError::new(
                "E1001",
                "--fuel and --poll cannot be used together",
                None,
            ));
        }
        if meter == "poll" && native_poll.is_none() {
            return Err(JudeccaError::new(
                "E1001",
                "--meter poll requires an integer --poll limit",
                None,
            ));
        }
        if meter == "fuel" && native_poll.is_some() {
            return Err(JudeccaError::new(
                "E1001",
                "--poll cannot be used with --meter fuel",
                None,
            ));
        }
        if meter_flag.as_deref() == Some("fuel")
            && has_flag(args, "--meter")
            && native_fuel.is_none()
        {
            return Err(JudeccaError::new(
                "E1001",
                "--meter fuel requires an integer --fuel limit",
                None,
            ));
        }
        if native_poll.is_some() && native_record_path.is_some() {
            return Err(JudeccaError::new(
                "E1001",
                "native poll execution cannot currently be combined with trace recording",
                None,
            ));
        }
        let raw_arguments = flag_values(args, "--argument")
            .into_iter()
            .map(|argument| parse_u64(&argument, "argument"))
            .collect::<Result<Vec<_>, _>>()?;
        if function_name.is_none() && !raw_arguments.is_empty() {
            return Err(JudeccaError::new(
                "E1001",
                "--argument cannot be used with top-level native main",
                None,
            ));
        }
        let typed_function = function_name
            .as_deref()
            .map(|name| {
                program
                    .functions
                    .iter()
                    .find(|function| function.name == name)
                    .ok_or_else(|| {
                        JudeccaError::new("E2002", format!("function not found: {name}"), None)
                    })
            })
            .transpose()?;
        let is_typed_scalar = typed_function.is_some_and(|function| {
            function
                .params
                .iter()
                .any(|ty| matches!(ty, ValueType::U16 | ValueType::U32 | ValueType::U64))
                || function
                    .returns
                    .iter()
                    .any(|ty| matches!(ty, ValueType::U16 | ValueType::U32 | ValueType::U64))
        });
        if is_typed_scalar {
            let function = typed_function.expect("typed scalar requires a function");
            if raw_arguments.len() != function.params.len() {
                return Err(JudeccaError::new(
                    "E2002",
                    format!(
                        "native scalar function argument count mismatch: expected={} actual={}",
                        function.params.len(),
                        raw_arguments.len()
                    ),
                    None,
                ));
            }
            for (argument, ty) in raw_arguments.iter().copied().zip(&function.params) {
                let max = match ty {
                    ValueType::Word => u64::from(judecca::Word::MAX),
                    ValueType::Bool => 1,
                    ValueType::U16 => u64::from(u16::MAX),
                    ValueType::U32 => u64::from(u32::MAX),
                    ValueType::U64 => u64::MAX,
                    _ => return Err(JudeccaError::new(
                        "E9001",
                        "typed scalar native functions only support word/bool/u16/u32/u64",
                        None,
                    )),
                };
                if argument > max {
                    return Err(JudeccaError::new(
                        "E2002",
                        format!("typed scalar argument out of range: max={max}"),
                        None,
                    ));
                }
            }
            let function_name = function_name.as_deref().unwrap();
            let result = if jit == "auto" {
                let mut cache = NativeCodeCache::new(64 * 1024 * 1024);
                let artifact = NativeProgramArtifact::prepare_for_entry_with_profile(
                    &program,
                    function_name,
                    profile,
                )?;
                if function.dynamic {
                    let native = if let Some(poll) = native_poll {
                        cache.execute_artifact_dynamic_scalar_function_with_poll(
                            &artifact,
                            function_name,
                            &raw_arguments,
                            state,
                            epoch,
                            &initial_memory,
                            poll,
                        )
                    } else if let Some(fuel) = native_fuel {
                        cache.execute_artifact_dynamic_scalar_function_with_fuel(
                            &artifact,
                            function_name,
                            &raw_arguments,
                            state,
                            epoch,
                            &initial_memory,
                            fuel,
                        )
                    } else {
                        cache.execute_artifact_dynamic_scalar_function(
                            &artifact,
                            function_name,
                            &raw_arguments,
                            state,
                            epoch,
                            &initial_memory,
                        )
                    };
                    match native {
                        Err(error) if matches!(error.code.as_str(), "E9001" | "E7001") => {
                            let fallback_fuel = native_fuel.unwrap_or(DEFAULT_FUEL);
                            let vm = if let Some(poll) = native_poll {
                                execute_scalar_function_vm_with_poll(
                                    &program,
                                    function_name,
                                    &raw_arguments,
                                    state,
                                    epoch,
                                    fallback_fuel,
                                    &initial_memory,
                                    poll,
                                )
                            } else {
                                execute_scalar_function_vm(
                                    &program,
                                    function_name,
                                    &raw_arguments,
                                    state,
                                    epoch,
                                    fallback_fuel,
                                    &initial_memory,
                                )
                            };
                            vm.map(
                                |result| judecca::native_engine::NativeScalarFunctionResult {
                                    value: result.value,
                                    state: result.state,
                                    epoch: result.epoch,
                                    memory: result.memory,
                                    output: result.output,
                                    code_bytes: 0,
                                    fuel_remaining: result.fuel_remaining,
                                },
                            )
                        }
                        result => result,
                    }
                } else if let Some(poll) = native_poll {
                    cache.execute_artifact_scalar_function_with_poll(
                        &artifact,
                        function_name,
                        &raw_arguments,
                        state,
                        epoch,
                        &initial_memory,
                        poll,
                    )
                } else if let Some(fuel) = native_fuel {
                    cache.execute_artifact_scalar_function_with_fuel(
                        &artifact,
                        function_name,
                        &raw_arguments,
                        state,
                        epoch,
                        &initial_memory,
                        fuel,
                    )
                } else {
                    cache.execute_artifact_scalar_function(
                        &artifact,
                        function_name,
                        &raw_arguments,
                        state,
                        epoch,
                        &initial_memory,
                    )
                }
            } else if let Some(poll) = native_poll {
                execute_scalar_function_with_poll_profile(
                    &program,
                    function_name,
                    &raw_arguments,
                    state,
                    epoch,
                    &initial_memory,
                    poll,
                    profile,
                )
            } else if let Some(fuel) = native_fuel {
                execute_scalar_function_with_fuel_profile(
                    &program,
                    function_name,
                    &raw_arguments,
                    state,
                    epoch,
                    &initial_memory,
                    fuel,
                    profile,
                )
            } else {
                execute_scalar_function_with_profile(
                    &program,
                    function_name,
                    &raw_arguments,
                    state,
                    epoch,
                    &initial_memory,
                    profile,
                )
            }?;
            if let Some(path) = native_record_path {
                let budget = native_fuel.unwrap_or(DEFAULT_FUEL);
                let steps = native_fuel
                    .map(|fuel| fuel.saturating_sub(result.fuel_remaining))
                    .unwrap_or(0);
                let record = judecca::TraceRecord::from_scalar_function_observation(
                    TraceLevel::Events,
                    &program,
                    function_name,
                    &raw_arguments,
                    state,
                    epoch,
                    &initial_memory,
                    Some(result.value),
                    &result.output,
                    result.state,
                    result.epoch,
                    &result.memory,
                    steps,
                    budget,
                    None,
                    &[],
                )?;
                write_trace(&path, &record)?;
            }
            if let Some(path) = session_path {
                let mut value = session.take().unwrap();
                value.state = result.state;
                value.epoch = result.epoch;
                value.output = result.output.clone();
                value.last_value = Some(judecca::SessionScalarValue {
                    function: function_name.to_owned(),
                    value_type: function.returns[0],
                    value: result.value,
                });
                value.memory = result.memory.clone();
                let expected_revision = prepare_session_commit(&mut value)?;
                save_session_update(&path, expected_revision, &value)?;
            }
            for value in &result.output {
                println!("{}", value);
            }
            println!("{}", result.value);
            return Ok(());
        }
        let mut arguments = Vec::with_capacity(raw_arguments.len());
        for argument in raw_arguments.iter().copied() {
            if argument > u64::from(judecca::Word::MAX) {
                return Err(JudeccaError::new(
                    "E1001",
                    "native engine argument must currently be in range 0..255",
                    None,
                ));
            }
            arguments.push(argument as u8);
        }
        let is_main = function_name.is_none();
        let result = if is_main {
            if jit == "auto" {
                let mut cache = NativeCodeCache::new(64 * 1024 * 1024);
                let (artifact, index) =
                    NativeProgramArtifact::prepare_main_with_profile(&program, profile)?;
                if let Some(poll) = native_poll {
                    cache.execute_artifact_word_function_index_with_poll(
                        &artifact,
                        index,
                        &[],
                        state,
                        epoch,
                        &initial_memory,
                        poll,
                    )
                } else if let Some(fuel) = native_fuel {
                    cache.execute_artifact_word_function_index_with_fuel_main(
                        &artifact,
                        index,
                        &[],
                        state,
                        epoch,
                        &initial_memory,
                        fuel,
                    )
                } else {
                    cache.execute_artifact_word_function_index(
                        &artifact,
                        index,
                        &[],
                        state,
                        epoch,
                        &initial_memory,
                    )
                }
            } else if let Some(poll) = native_poll {
                execute_program_main_with_poll_profile(
                    &program,
                    state,
                    epoch,
                    &initial_memory,
                    poll,
                    profile,
                )
            } else if let Some(fuel) = native_fuel {
                execute_program_main_with_fuel_profile(
                    &program,
                    state,
                    epoch,
                    &initial_memory,
                    fuel,
                    profile,
                )
            } else {
                execute_program_main_with_profile(&program, state, epoch, &initial_memory, profile)
            }
        } else if jit == "auto" {
            let mut cache = NativeCodeCache::new(64 * 1024 * 1024);
            let function_name = function_name.as_deref().unwrap();
            let artifact = NativeProgramArtifact::prepare_for_entry_with_profile(
                &program,
                function_name,
                profile,
                )?;
            let is_dynamic = artifact
                .program()
                .functions
                .iter()
                .find(|function| function.name == function_name)
                .map(|function| function.dynamic)
                .unwrap_or(false);
            if is_dynamic {
                let native = if let Some(poll) = native_poll {
                    cache.execute_artifact_dynamic_word_function_with_poll(
                        &artifact,
                        function_name,
                        &arguments,
                        state,
                        epoch,
                        &initial_memory,
                        poll,
                    )
                } else if let Some(fuel) = native_fuel {
                    cache.execute_artifact_dynamic_word_function_with_fuel(
                        &artifact,
                        function_name,
                        &arguments,
                        state,
                        epoch,
                        &initial_memory,
                        fuel,
                    )
                } else {
                    cache.execute_artifact_dynamic_word_function(
                        &artifact,
                        function_name,
                        &arguments,
                        state,
                        epoch,
                        &initial_memory,
                    )
                };
                match native {
                    Err(error) if matches!(error.code.as_str(), "E9001" | "E7001") => {
                        let fallback_fuel = native_fuel.unwrap_or(DEFAULT_FUEL);
                        let vm = if let Some(poll) = native_poll {
                            execute_word_function_vm_with_poll(
                                &program,
                                function_name,
                                &arguments,
                                state,
                                epoch,
                                fallback_fuel,
                                &initial_memory,
                                poll,
                            )
                        } else {
                            execute_word_function_vm(
                                &program,
                                function_name,
                                &arguments,
                                state,
                                epoch,
                                fallback_fuel,
                                &initial_memory,
                            )
                        };
                        vm.map(|result| judecca::native_engine::NativeFunctionResult {
                            value: result.value,
                            state: result.state,
                            epoch: result.epoch,
                            memory: result.memory,
                            output: result.output,
                            code_bytes: 0,
                            fuel_remaining: result.fuel_remaining,
                        })
                    }
                    result => result,
                }
            } else if let Some(poll) = native_poll {
                cache.execute_artifact_word_function_with_poll(
                    &artifact,
                    function_name,
                    &arguments,
                    state,
                    epoch,
                    &initial_memory,
                    poll,
                )
            } else if let Some(fuel) = native_fuel {
                cache.execute_artifact_word_function_with_fuel(
                    &artifact,
                    function_name,
                    &arguments,
                    state,
                    epoch,
                    &initial_memory,
                    fuel,
                )
            } else {
                cache.execute_artifact_word_function(
                    &artifact,
                    function_name,
                    &arguments,
                    state,
                    epoch,
                    &initial_memory,
                )
            }
        } else if let Some(poll) = native_poll {
            execute_word_function_with_poll_profile(
                &program,
                function_name.as_deref().unwrap(),
                &arguments,
                state,
                epoch,
                &initial_memory,
                poll,
                profile,
            )
        } else if let Some(fuel) = native_fuel {
            execute_word_function_with_fuel_profile(
                &program,
                function_name.as_deref().unwrap(),
                &arguments,
                state,
                epoch,
                &initial_memory,
                fuel,
                profile,
            )
        } else {
            execute_word_function_with_profile(
                &program,
                function_name.as_deref().unwrap(),
                &arguments,
                state,
                epoch,
                &initial_memory,
                profile,
            )
        }?;
        if let Some(path) = native_record_path {
            let budget = native_fuel.unwrap_or(DEFAULT_FUEL);
            let steps = native_fuel
                .map(|fuel| fuel.saturating_sub(result.fuel_remaining))
                .unwrap_or(0);
            let observed = judecca::RunResult {
                output: result.output.clone(),
                state: result.state,
                epoch: result.epoch,
                steps,
                fuel_budget: budget,
                events: Vec::new(),
                memory: result.memory.clone(),
                error: None,
            };
            let record = if is_main {
                judecca::TraceRecord::from_run_with_memory(
                    TraceLevel::Events,
                    &program,
                    state,
                    epoch,
                    &initial_memory,
                    &observed,
                )?
            } else {
                judecca::TraceRecord::from_function_observation(
                    TraceLevel::Events,
                    &program,
                    function_name.as_deref().unwrap(),
                    &arguments,
                    state,
                    epoch,
                    &initial_memory,
                    Some(result.value),
                    &result.output,
                    result.state,
                    result.epoch,
                    &result.memory,
                    steps,
                    budget,
                    None,
                    &[],
                )?
            };
            write_trace(&path, &record)?;
        }
        if let Some(path) = session_path {
            let mut value = session.take().unwrap();
            value.state = result.state;
            value.epoch = result.epoch;
            value.output = result.output.clone();
            value.last_value = if is_main {
                None
            } else {
                Some(judecca::SessionScalarValue {
                    function: function_name.as_deref().unwrap().to_owned(),
                    value_type: program
                        .functions
                        .iter()
                        .find(|function| Some(function.name.as_str()) == function_name.as_deref())
                        .and_then(|function| function.returns.first().copied())
                        .unwrap_or(ValueType::Word),
                    value: u64::from(result.value),
                })
            };
            if !is_main {
                value.output.push(result.value);
            }
            value.memory = result.memory.clone();
            let expected_revision = prepare_session_commit(&mut value)?;
            save_session_update(&path, expected_revision, &value)?;
        }
        for value in &result.output {
            println!("{}", value);
        }
        if !is_main {
            println!("{}", result.value);
        }
        return Ok(());
    }

    let vm_meter_flag = flag_value(args, "--meter");
    let vm_poll = flag_value(args, "--poll")
        .map(|value| parse_u64(&value, "poll"))
        .transpose()?;
    let fuel = flag_value(args, "--fuel")
        .map(|value| parse_u64(&value, "fuel"))
        .transpose()?
        .unwrap_or(DEFAULT_FUEL);
    let meter = vm_meter_flag
        .as_deref()
        .unwrap_or(if vm_poll.is_some() { "poll" } else { "fuel" });
    if meter != "fuel" && meter != "poll" {
        return Err(JudeccaError::new(
            "E1001",
            format!("unsupported VM meter: {meter}"),
            None,
        ));
    }
    if has_flag(args, "--fuel") && vm_poll.is_some() {
        return Err(JudeccaError::new(
            "E1001",
            "--fuel and --poll cannot be used together",
            None,
        ));
    }
    if meter == "poll" && vm_poll.is_none() {
        return Err(JudeccaError::new(
            "E1001",
            "--meter poll requires an integer --poll limit",
            None,
        ));
    }
    if meter == "fuel" && vm_poll.is_some() {
        return Err(JudeccaError::new(
            "E1001",
            "--poll cannot be used with --meter fuel",
            None,
        ));
    }
    let level = flag_value(args, "--record-level")
        .map(|value| TraceLevel::parse(&value))
        .transpose()?
        .unwrap_or(TraceLevel::Off);
    if vm_poll.is_some() && (has_flag(args, "--record") || level != TraceLevel::Off) {
        return Err(JudeccaError::new(
            "E1001",
            "VM poll execution cannot currently be combined with trace recording",
            None,
        ));
    }
    let run = if let Some(poll) = vm_poll {
        run_bytecode_with_memory_and_poll(
            &program,
            state,
            epoch,
            fuel,
            level,
            &initial_memory,
            poll,
        )
    } else {
        run_bytecode_with_memory(&program, state, epoch, fuel, level, &initial_memory)
    };

    if let Some(path) = flag_value(args, "--record") {
        let record = judecca::TraceRecord::from_run_with_memory(
            level,
            &program,
            state,
            epoch,
            &initial_memory,
            &run,
        )?;
        write_trace(Path::new(&path), &record)?;
    }

    if run.is_success() {
        if let Some(path) = session_path {
            let mut value = session.take().unwrap();
            value.state = run.state;
            value.epoch = run.epoch;
            value.output = run.output.clone();
            value.last_value = None;
            value.memory = run.memory.clone();
            let expected_revision = prepare_session_commit(&mut value)?;
            save_session_update(&path, expected_revision, &value)?;
        }
        for value in &run.output {
            println!("{}", value);
        }
        Ok(())
    } else {
        Err(run.error.unwrap())
    }
}

fn command_patch(target: &Path, args: &[String]) -> Result<(), JudeccaError> {
    let slot = flag_value(args, "--slot")
        .ok_or_else(|| JudeccaError::new("E1001", "patch requires --slot", None))?;
    let candidate_path = flag_value(args, "--candidate")
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "patch requires --candidate", None))?;
    let record_path = flag_value(args, "--record")
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "patch requires --record", None))?;
    let engine = flag_value(args, "--engine").unwrap_or_else(|| "vm".to_owned());
    if engine != "vm" && engine != "native" {
        return Err(JudeccaError::new(
            "E1001",
            format!("unsupported patch engine {}", engine),
            None,
        ));
    }

    let program = if matches!(target.extension().and_then(|ext| ext.to_str()), Some("jud") | Some("jds") | Some("jai") | Some("j9")) {
        compile_path(target)?
    } else {
        load_program(target)?
    };
    let session_path = flag_value(args, "--session").map(PathBuf::from);
    if session_path.is_some()
        && (has_flag(args, "--initial-state") || has_flag(args, "--initial-epoch"))
    {
        return Err(JudeccaError::new(
            "E4001",
            "--session cannot be combined with --initial-state/--initial-epoch",
            None,
        ));
    }
    let mut session = if let Some(path) = &session_path {
        Some(load_session(path)?)
    } else {
        None
    };
    if let Some(session) = &session {
        if session.program_digest != program.digest {
            return Err(JudeccaError::new(
                "E4001",
                "session program semantics do not match the current program",
                None,
            ));
        }
    }
    let function = program
        .functions
        .iter()
        .find(|function| function.name == slot)
        .ok_or_else(|| {
            JudeccaError::new(
                "E7001",
                format!("dynamic slot not found: {slot}"),
                None,
            )
        })?;
    if !function.dynamic {
        return Err(JudeccaError::new(
            "E7001",
            format!("function {} is not a [dynamic] slot", slot),
            None,
        ));
    }
    if function.returns.len() != 1
        || function.params.iter().any(|ty| {
            !matches!(
                ty,
                ValueType::Word
                    | ValueType::Bool
                    | ValueType::U16
                    | ValueType::U32
                    | ValueType::U64
            )
        })
        || !matches!(
            function.returns[0],
            ValueType::Word | ValueType::Bool | ValueType::U16 | ValueType::U32 | ValueType::U64
        )
    {
        return Err(JudeccaError::new(
            "E9001",
            "CLI patch only supports slots returning a single scalar (word/bool/u16/u32/u64)",
            None,
        ));
    }

    let arguments = flag_values(args, "--argument")
        .into_iter()
        .map(|value| parse_u64(&value, "argument"))
        .collect::<Result<Vec<_>, _>>()?;
    if arguments.len() != function.params.len() {
        return Err(JudeccaError::new(
            "E2002",
            format!(
                "patch argument count mismatch: expected={} actual={}",
                function.params.len(),
                arguments.len()
            ),
            None,
        ));
    }
    for (argument, ty) in arguments.iter().copied().zip(&function.params) {
        let max = match ty {
            ValueType::Word => u64::from(judecca::Word::MAX),
            ValueType::Bool => 1,
            ValueType::U16 => u64::from(u16::MAX),
            ValueType::U32 => u64::from(u32::MAX),
            ValueType::U64 => u64::MAX,
            _ => unreachable!("scalar signature checked above"),
        };
        if argument > max {
            return Err(JudeccaError::new(
                "E2002",
                format!(
                    "patch argument out of {} range: max={max}",
                    cli_value_type_name(*ty)
                ),
                None,
            ));
        }
    }

    let (state, epoch, initial_memory) = if let Some(session) = &session {
        (session.state, session.epoch, session.memory.clone())
    } else {
        let state = flag_value(args, "--initial-state")
            .map(|value| parse_u64(&value, "initial-state"))
            .transpose()?
            .unwrap_or(0);
        if state > u64::from(judecca::Word::MAX) {
            return Err(JudeccaError::new(
                "E1001",
                "u8 initial-state must be in range 0..255",
                None,
            ));
        }
        let epoch = flag_value(args, "--initial-epoch")
            .map(|value| parse_u64(&value, "initial-epoch"))
            .transpose()?
            .unwrap_or(0);
        (
            state as u8,
            epoch,
            judecca::memory::RegionSnapshot::empty(judecca::memory::RegionId(0)),
        )
    };
    let fuel = flag_value(args, "--fuel")
        .map(|value| parse_u64(&value, "fuel"))
        .transpose()?
        .unwrap_or(DEFAULT_FUEL);
    let candidate_source = read_text(&candidate_path)?;

    if engine == "native" {
        let mut runtime =
            NativeDynamicRuntime::new_with_memory(program, state, epoch, initial_memory)?;
        if let Some(session) = &session {
            runtime.restore_dynamic_versions(&session.dynamic_versions)?;
        }
        runtime.begin_trace()?;
        let expected_revision = runtime.revision(&slot)?;
        let activation = runtime.activate_source(&slot, expected_revision, &candidate_source);
        let revision = match activation {
            Ok(revision) => revision,
            Err(error) => {
                let trace = runtime.take_trace()?;
                write_dynamic_trace(&record_path, &trace)?;
                return Err(error);
            }
        };
        let result = runtime.call_live_scalar(&slot, &arguments, fuel);
        let trace = runtime.take_trace()?;
        write_dynamic_trace(&record_path, &trace)?;
        if let Some(error) = result.error {
            return Err(error);
        }
        if let Some(path) = &session_path {
            let mut value = session
                .take()
                .ok_or_else(|| JudeccaError::new("E4002", "missing session state", None))?;
            value.state = result.state;
            value.epoch = result.epoch;
            value.output = result.output.clone();
            value.last_value = Some(judecca::SessionScalarValue {
                function: slot.clone(),
                value_type: result.value_type,
                value: result.value.unwrap_or_default(),
            });
            value.memory = result.memory.clone();
            value.dynamic_versions = runtime.export_dynamic_versions()?;
            let expected_revision = prepare_session_commit(&mut value)?;
            save_session_update(path, expected_revision, &value)?;
        }
        println!(
            "PATCH OK engine=native slot={} revision={} type={} value={:?} output={:?} state={} epoch={} trace={}",
            slot,
            revision,
            cli_value_type_name(result.value_type),
            result.value,
            result.output,
            result.state,
            result.epoch,
            record_path.display()
        );
        Ok(())
    } else {
        let mut runtime = DynamicRuntime::new_with_memory(program, state, epoch, initial_memory)?;
        if let Some(session) = &session {
            runtime.restore_dynamic_versions(&session.dynamic_versions)?;
        }
        runtime.begin_trace()?;
        let expected_revision = runtime.revision(&slot)?;
        let activation = runtime
            .code_build(&slot, &candidate_source)
            .and_then(|candidate| runtime.code_validate(&candidate, DynamicPolicy::default()))
            .and_then(|approved| runtime.code_activate(&slot, expected_revision, approved));
        let revision = match activation {
            Ok(revision) => revision,
            Err(error) => {
                let trace = runtime.take_trace()?;
                write_dynamic_trace(&record_path, &trace)?;
                return Err(error);
            }
        };
        let result = runtime.code_call_live_scalar(&slot, &arguments, fuel);
        let trace = runtime.take_trace()?;
        write_dynamic_trace(&record_path, &trace)?;
        if let Some(error) = result.error {
            return Err(error);
        }
        if let Some(path) = &session_path {
            let mut value = session
                .take()
                .ok_or_else(|| JudeccaError::new("E4002", "missing session state", None))?;
            value.state = result.state;
            value.epoch = result.epoch;
            value.output = result.output.clone();
            value.last_value = Some(judecca::SessionScalarValue {
                function: slot.clone(),
                value_type: result.value_type,
                value: result.value.unwrap_or_default(),
            });
            value.memory = result.memory.clone();
            value.dynamic_versions = runtime.export_dynamic_versions()?;
            let expected_revision = prepare_session_commit(&mut value)?;
            save_session_update(path, expected_revision, &value)?;
        }
        println!(
            "PATCH OK engine=vm slot={} revision={} type={} value={:?} output={:?} state={} epoch={} trace={}",
            slot,
            revision,
            cli_value_type_name(result.value_type),
            result.value,
            result.output,
            result.state,
            result.epoch,
            record_path.display()
        );
        Ok(())
    }
}

fn command_replay(path: &Path, args: &[String]) -> Result<(), JudeccaError> {
    let mode = flag_value(args, "--mode").unwrap_or_else(|| "artifact".to_owned());
    if mode == "dynamic" {
        let bytes =
            fs::read(path).map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
        let record = DynamicTraceRecord::from_bytes(&bytes)?;
        let replay = replay_dynamic_trace(&record)?;
        println!(
            "DYNAMIC REPLAY OK events={} state={} epoch={}",
            replay.events.len(),
            replay.state,
            replay.epoch
        );
        return Ok(());
    }
    if mode != "artifact" {
        return Err(JudeccaError::new(
            "E1001",
            "supported replay modes are artifact or dynamic",
            None,
        ));
    }
    let record = read_trace(path)?;
    let run = replay_artifact(&record)?;
    match &record.entry {
        TraceEntry::Main => println!(
            "REPLAY OK steps={} state={} epoch={} output={:?}",
            run.steps, run.state, run.epoch, run.output
        ),
        TraceEntry::Function { return_value, .. } => println!(
            "REPLAY OK steps={} state={} epoch={} output={:?} return={:?}",
            run.steps, run.state, run.epoch, run.output, return_value
        ),
        TraceEntry::ScalarFunction { return_value, .. } => println!(
            "REPLAY OK steps={} state={} epoch={} output={:?} return={:?}",
            run.steps, run.state, run.epoch, run.output, return_value
        ),
    }
    Ok(())
}

fn command_session(args: &[String]) -> Result<(), JudeccaError> {
    let action = args.get(1).map(String::as_str).unwrap_or("");
    let path = args
        .get(2)
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "session path is required", None))?;
    match action {
        "init" => {
            let program_path = flag_value(args, "--program")
                .ok_or_else(|| JudeccaError::new("E1001", "--program is required", None))?;
            let program = load_program(Path::new(&program_path))?;
            let state = flag_value(args, "--state")
                .map(|value| parse_u64(&value, "state"))
                .transpose()?
                .unwrap_or(0);
            if state > 255 {
                return Err(JudeccaError::new(
                    "E1001",
                    "u8 state must be in range 0..255",
                    None,
                ));
            }
            save_session(&path, &new_session(&program, state as u8))?;
            println!("session initialized {}", path.display());
        }
        "show" => {
            let session = load_session(&path)?;
            println!("program_digest={:016x}", session.program_digest);
            println!("revision={}", session.revision);
            println!("run_id={}", session.run_id);
            println!("word_width={}", session.word_width);
            println!("state={}", session.state);
            println!("epoch={}", session.epoch);
            println!("output={:?}", session.output);
            println!("dynamic_versions={}", session.dynamic_versions.len());
            for dynamic_version in &session.dynamic_versions {
                println!(
                    "dynamic_slot={} dynamic_revision={}",
                    dynamic_version.slot, dynamic_version.revision
                );
            }
            if let Some(last_value) = &session.last_value {
                println!("last_function={}", last_value.function);
                println!("last_value_type={:?}", last_value.value_type);
                println!("last_value={}", last_value.value);
            } else {
                println!("last_function=");
            }
            println!("memory_objects={}", session.memory.active_objects());
            println!("memory_elements={}", session.memory.active_elements());
        }
        "reset" => {
            let program_path = flag_value(args, "--program").ok_or_else(|| {
                JudeccaError::new("E1001", "reset requires --program", None)
            })?;
            let program = load_program(Path::new(&program_path))?;
            let state = flag_value(args, "--state")
                .map(|value| parse_u64(&value, "state"))
                .transpose()?
                .unwrap_or(0);
            if state > 255 {
                return Err(JudeccaError::new(
                    "E1001",
                    "u8 state must be in range 0..255",
                    None,
                ));
            }
            save_session(&path, &new_session(&program, state as u8))?;
            println!("session reset {}", path.display());
        }
        _ => {
            return Err(JudeccaError::new(
                "E1001",
                "session action must be one of init/show/reset",
                None,
            ))
        }
    }
    Ok(())
}

fn command_test() -> Result<(), JudeccaError> {
    let cases = [
        ("raw", "%u8; 19 23 ~ !;", 7, vec![49], 36, 1),
        (
            "state-ops",
            include_str!("../examples/state_ops.jud"),
            0,
            vec![3, 21, 143, 142, 158],
            156,
            4,
        ),
        (
            "snapshot",
            "%u8; @{ 19 23 ~ 0 0 ~ - }  !;",
            7,
            vec![42],
            36,
            1,
        ),
        ("local", "%u8; [x::19]; x 23 + !;", 0, vec![42], 0, 0),
        ("branch", "%u8; true ?{ 1 !; }:{ 2 !; };", 0, vec![1], 0, 0),
        ("repeat", "%u8; 3 #{ 7 !; };", 0, vec![7, 7, 7], 0, 0),
        (
            "bytes",
            "%u8; [buf::4 :bytes_new]; buf 0 65 :bytes_set; buf 0 :bytes_get !; buf :bytes_len !; buf :bytes_free;",
            0,
            vec![65, 4],
            0,
            0,
        ),
        (
            "utf8",
            include_str!("../examples/utf8.jud"),
            0,
            vec![1, 1, 3, 3],
            0,
            0,
        ),
        (
            "array",
            include_str!("../examples/array.jud"),
            0,
            vec![19, 23, 4],
            0,
            0,
        ),
        (
            "fixed-width",
            include_str!("../examples/fixed_width.jud"),
            0,
            vec![
                0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11,
            ],
            0,
            0,
        ),
        (
            "array-wide",
            include_str!("../examples/array_wide.jud"),
            0,
            vec![
                2, 0x34, 0x12, 2, 42, 0, 0, 0, 2, 44, 0, 0, 0, 0, 0, 0, 0,
            ],
            0,
            0,
        ),
        (
            "fixed-arithmetic",
            include_str!("../examples/fixed_arithmetic.jud"),
            0,
            vec![3, 1, 6, 1, 1, 3, 2, 3, 8, 2, 0, 1, 203, 12],
            0,
            0,
        ),
        (
            "recursion",
            include_str!("../examples/recursion.jud"),
            0,
            vec![5],
            0,
            0,
        ),
        (
            "result",
            include_str!("../examples/result.jud"),
            0,
            vec![9, 1, 7, 100],
            0,
            0,
        ),
        (
            "record",
            include_str!("../examples/record.jud"),
            0,
            vec![3, 4, 4, 3],
            0,
            0,
        ),
        (
            "record-schema",
            include_str!("../examples/record_schema.jud"),
            0,
            vec![3, 4, 4, 3, 7],
            0,
            0,
        ),
    ];
    for (name, source, state, expected_output, expected_state, expected_epoch) in cases {
        let program = compile_source(source)?;
        let run = run_bytecode(&program, state, 0, DEFAULT_FUEL, TraceLevel::Off);
        if run.error.is_some()
            || run.output != expected_output
            || run.state != expected_state
            || run.epoch != expected_epoch
        {
            return Err(JudeccaError::new(
                "E8001",
                format!("{} smoke test failed", name),
                None,
            ));
        }
    }

    let invalid = compile_source("%u8; 1 0 / !;")?;
    let invalid_run = run_bytecode(&invalid, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    if invalid_run.error.as_ref().map(|error| error.code.as_str()) != Some("E3001") {
        return Err(JudeccaError::new(
            "E8001",
            "runtime error smoke test failed",
            None,
        ));
    }

    let raw = "%u8; 19 23 ~ !;";
    let program = compile_source(raw)?;
    let bytes = serialize_bytecode(&program)?;
    let restored = deserialize_bytecode(&bytes)?;
    let run = run_bytecode(&restored, 7, 0, DEFAULT_FUEL, TraceLevel::Full);
    let record = judecca::TraceRecord::from_run(TraceLevel::Full, &restored, 7, 0, &run)?;
    let decoded = judecca::TraceRecord::from_bytes(&record.to_bytes()?)?;
    replay_artifact(&decoded)?;

    let ast = parse(raw)?;
    let oracle = oracle_run(&ast, 7, 0, DEFAULT_FUEL);
    if run.output != oracle.output || run.state != oracle.state || run.epoch != oracle.epoch {
        return Err(JudeccaError::new(
            "E8001",
            "VM/oracle differential test failed",
            None,
        ));
    }
    println!("PASS core smoke tests (16 cases)");
    Ok(())
}

fn command_bench(args: &[String]) -> Result<(), JudeccaError> {
    let manifest = flag_value(args, "--manifest")
        .map(PathBuf::from)
        .ok_or_else(|| {
            JudeccaError::new("E1001", "bench requires a --manifest path", None)
        })?;
    let output = flag_value(args, "--output")
        .map(PathBuf::from)
        .ok_or_else(|| JudeccaError::new("E1001", "bench requires an --output path", None))?;
    bench::run(&manifest, &output)
}

fn dispatch(args: &[String]) -> Result<(), JudeccaError> {
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") | Some("version") => {
            println!("Judecca FIR {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        None | Some("--help") | Some("-h") => {
            usage();
            Ok(())
        }
        Some("check") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "check requires a target path", None))
            .and_then(|path| command_check(&path, &args[2..])),
        Some("fmt") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "fmt requires a target path", None))
            .and_then(|path| command_fmt(&path, &args[2..])),
        Some("forge-info") => command_forge_info(),
        Some("forge-keygen") => command_forge_keygen(&args[1..]),
        Some("forge-seal") => command_forge_seal(&args[1..]),
        Some("fir-keygen") => command_fir_keygen(&args[1..]),
        Some("fir-lease") => command_fir_lease(&args[1..]),
        Some("fir-stdlib-emit") => command_fir_stdlib_emit(&args[1..]),
        Some("build") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "build requires a target path", None))
            .and_then(|path| command_build(&path, &args[2..])),
        Some("run") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "run requires a target path", None))
            .and_then(|path| command_run(&path, &args[2..])),
        Some("patch") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "patch requires a target path", None))
            .and_then(|path| command_patch(&path, &args[2..])),
        Some("replay") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "replay requires a target path", None))
            .and_then(|path| command_replay(&path, &args[2..])),
        Some("session") => command_session(args),
        Some("verify") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "verify requires a target path", None))
            .and_then(|path| command_verify(&path, &args[2..])),
        Some("test") => command_test(),
        Some("bench") => command_bench(&args[1..]),
        Some("selfc") => selfc::command_selfc(&args[1..]),
        Some("transpile") => args
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| JudeccaError::new("E1001", "transpile requires a source path", None))
            .and_then(|path| command_transpile(&path, &args[2..])),
        Some(other) => Err(JudeccaError::new(
            "E1001",
            format!("unknown command {}", other),
            None,
        )),
    }
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error);
            ExitCode::from(1)
        }
    }
}
