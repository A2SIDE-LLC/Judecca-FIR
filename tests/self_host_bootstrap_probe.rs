//! G7 bootstrap diagnostic probe (ignored by default).
//!
//! Default mode (`PROBE_MODE=unit` or unset): compiles each function in
//! `compiler-self/*.jud` as a separate compilation unit (`compile_unit_symbol_object`)
//! with only its direct callees declared as extern prototypes, and queries
//! `diagnose_unit_compile` for exact factual failure reason codes.
//!
//! Legacy closure mode (`PROBE_MODE=closure`): compiles each function with its
//! full transitive callee closure via `compile_program_symbol_object`.
use std::collections::BTreeMap;
use std::path::Path;
use judecca::memory::{RegionId, RegionStore, TypedHandle};
use judecca::{compile_path, run_function_with_memory, TraceLevel, Value};

fn compile(facade: &judecca::BytecodeProgram, entry: &str, source: &str) -> (i64, Option<String>, u64) {
    let fuel = 200_000_000u64;
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(source.as_bytes().to_vec()).unwrap();
    let r = run_function_with_memory(
        facade,
        entry,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        fuel,
        TraceLevel::Off,
        &store.snapshot(),
    );
    let len = match (&r.error, r.values.first()) {
        (None, Some(Value::Bytes(o))) => {
            let m = RegionStore::from_snapshot(
                r.memory,
                judecca::memory::DEFAULT_MAX_OBJECTS,
                judecca::MAX_LOGICAL_HEAP,
            )
            .unwrap();
            m.as_slice(TypedHandle::<u8>::from_raw(*o)).unwrap().len() as i64
        }
        _ => -1,
    };
    (len, r.error.map(|e| format!("{} {}", e.code, e.message)), fuel - r.fuel_remaining)
}

fn diagnose_unit(facade: &judecca::BytecodeProgram, source: &str) -> u8 {
    let fuel = 200_000_000u64;
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(source.as_bytes().to_vec()).unwrap();
    let r = run_function_with_memory(
        facade,
        "diagnose_unit_compile",
        &[Value::Bytes(handle.raw())],
        0,
        0,
        fuel,
        TraceLevel::Off,
        &store.snapshot(),
    );
    match (&r.error, r.values.first()) {
        (None, Some(Value::Word(code))) => *code,
        _ => 255,
    }
}

fn reason_label(code: u8) -> &'static str {
    match code {
        0 => "OK",
        1 => "LEX_FAIL",
        2 => "TABLE_FAIL",
        3 => "NO_DEF",
        5 => "CODEGEN_FAIL",
        6 => "RELOC_OVERFLOW",
        7 => "ELF_EMIT_FAIL",
        10 => "IR_REC_OVERFLOW",
        11 => "IR_VAL_OVERFLOW",
        14 => "IR_STACK_OVERFLOW",
        15 => "IR_LOWER_FAIL",
        16 => "IR_END_FAIL",
        255 => "VM_ERR",
        _ => "UNKNOWN",
    }
}

/// Split a module into (header, [function texts]) at top-level `:name<` lines.
fn split(src: &str) -> (String, Vec<(String, String)>) {
    let mut header = String::new();
    let mut fns: Vec<(String, String)> = Vec::new();
    for line in src.split_inclusive('\n') {
        if line.starts_with(':') {
            let name = line[1..].split('<').next().unwrap().to_owned();
            fns.push((name, String::new()));
        }
        if line.trim_start().starts_with("import ") {
            continue;
        }
        match fns.last_mut() {
            Some((_, body)) => body.push_str(line),
            None => header.push_str(line),
        }
    }
    (header, fns)
}

fn extern_proto(body: &str) -> String {
    let sig = body.split('{').next().unwrap().trim_end();
    format!("{sig};\n")
}

fn callees(body: &str, names: &[String]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut code_only = String::new();
    for line in body.lines().skip(1) {
        code_only.push_str(line.split("//").next().unwrap());
        code_only.push('\n');
    }
    for (j, n) in names.iter().enumerate() {
        let pat = format!(":{n}");
        let mut found = false;
        for (pos, _) in code_only.match_indices(&pat) {
            if pos > 0 && code_only.as_bytes()[pos - 1] == b':' {
                continue;
            }
            let after = code_only[pos + pat.len()..].chars().next().unwrap_or(' ');
            if !(after.is_ascii_alphanumeric() || after == '_' || after == '<') {
                found = true;
            }
        }
        if found {
            out.push(j);
        }
    }
    out
}

fn depth(body: &str) -> usize {
    let b = body.as_bytes();
    let mut d: isize = 0;
    let mut maxd: isize = 0;
    let mut i = 0;
    let mut in_comment = false;
    while i < b.len() {
        let c = b[i];
        if in_comment {
            if c == b'\n' {
                in_comment = false;
            }
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            in_comment = true;
            i += 2;
            continue;
        }
        if c == b'{' {
            d += 1;
            if d > maxd {
                maxd = d;
            }
        }
        if c == b'}' {
            d -= 1;
        }
        i += 1;
    }
    (maxd - 1).max(0) as usize
}

fn locals(body: &str) -> usize {
    let mut set = std::collections::BTreeSet::new();
    for (pos, _) in body.match_indices("::") {
        let pre = &body[..pos];
        if let Some(open) = pre.rfind('[') {
            let name = &pre[open + 1..];
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                set.insert(name.to_owned());
            }
        }
    }
    set.len()
}

/// G7 diagnostic (BRCG4): compiles every function in compiler-self/*.jud as a separate compilation unit
/// and prints the actual failure reason code returned by the self-hosted compiler on failure.
/// Run: cargo test --release --test self_host_bootstrap_probe -- --ignored --nocapture
#[test]
#[ignore]
fn probe() {
    let facade = compile_path(Path::new("compiler-self/compiler.jud")).unwrap();
    let files = [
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
    let only = std::env::var("PROBE_FILE").ok();
    let mode = std::env::var("PROBE_MODE").unwrap_or_else(|_| "unit".to_owned());

    let mut fns: Vec<(String, String, String)> = Vec::new();
    let mut records = String::new();
    for f in files {
        let src = std::fs::read_to_string(format!("compiler-self/{f}.jud")).unwrap();
        let (header, list) = split(&src);
        for l in header.split_inclusive('\n') {
            if !l.trim_start().starts_with("//") && !l.starts_with("%u8") {
                records.push_str(l);
            }
        }
        for (n, b) in list {
            fns.push((f.to_owned(), n, b));
        }
    }
    let names: Vec<String> = fns.iter().map(|(_, n, _)| n.clone()).collect();
    let mut status: Vec<Option<bool>> = vec![None; fns.len()];

    let mut ok_cnt = 0usize;
    let mut fail_cnt = 0usize;
    let mut blocked_cnt = 0usize;
    let mut too_large_cnt = 0usize;
    let mut too_many_cnt = 0usize;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();

    for i in 0..fns.len() {
        let (file, name, body) = &fns[i];
        if let Some(o) = &only {
            if o != file {
                continue;
            }
        }
        let header_line = body.lines().next().unwrap();
        let params = header_line.matches(':').count().saturating_sub(1)
            - header_line.matches("::").count();
        let feat = format!(
            "depth={} locals={} nameLen={} params={} bodyB={}",
            depth(body),
            locals(body),
            name.len(),
            params,
            body.len()
        );

        let tag = if mode == "closure" {
            let mut need = vec![i];
            let mut k = 0;
            while k < need.len() {
                for c in callees(&fns[need[k]].2, &names) {
                    if !need.contains(&c) {
                        need.push(c);
                    }
                }
                k += 1;
            }
            let blocked: Vec<&str> = need
                .iter()
                .filter(|&&j| j != i && status[j] == Some(false))
                .map(|&j| names[j].as_str())
                .collect();
            let mut order = need.clone();
            order.sort();
            order.retain(|&j| j != i);
            order.push(i);
            let mut text = format!("%u8;\n{records}");
            for j in &order {
                text.push_str(&fns[*j].2);
            }
            if !header_line.contains("->") {
                text.push_str(":zz_entry<> -> word { 0; };\n");
            }
            if !blocked.is_empty() {
                blocked_cnt += 1;
                status[i] = Some(false);
                format!("BLOCKED {:?}", blocked.iter().take(4).collect::<Vec<_>>())
            } else if text.len() > 16320 {
                too_large_cnt += 1;
                status[i] = Some(false);
                format!("TOO-LARGE {}", text.len())
            } else if order.len() > 32 {
                too_many_cnt += 1;
                status[i] = Some(false);
                format!("TOO-MANY-FNS {}", order.len())
            } else {
                let (len, err, fuel) = compile(&facade, "compile_program_symbol_object", &text);
                status[i] = Some(len > 0);
                if len > 0 {
                    ok_cnt += 1;
                    format!("OK closureB={} fns={} fuel={fuel} {err:?}", text.len(), order.len())
                } else {
                    fail_cnt += 1;
                    format!("FAIL closureB={} fns={} fuel={fuel} {err:?}", text.len(), order.len())
                }
            }
        } else {
            // Separate compilation unit mode: only direct callees as extern prototypes.
            let mut direct = callees(body, &names);
            direct.retain(|&j| j != i);
            let mut text = format!("%u8;\n{records}");
            for &j in &direct {
                text.push_str(&extern_proto(&fns[j].2));
            }
            text.push_str(body);
            let fn_total = direct.len() + 1;
            if text.len() > 32640 {
                too_large_cnt += 1;
                *reasons.entry("TOO_LARGE_SRC".to_owned()).or_insert(0) += 1;
                format!("TOO-LARGE unitB={} externs={}", text.len(), direct.len())
            } else if fn_total > 48 {
                too_many_cnt += 1;
                *reasons.entry("TOO_MANY_FNS".to_owned()).or_insert(0) += 1;
                format!("TOO-MANY-FNS fns={fn_total}")
            } else {
                let (len, err, fuel) = compile(&facade, "compile_unit_symbol_object", &text);
                if len > 0 {
                    ok_cnt += 1;
                    format!("OK unitB={} externs={} objB={len} fuel={fuel}", text.len(), direct.len())
                } else {
                    fail_cnt += 1;
                    let code = diagnose_unit(&facade, &text);
                    let label = format!("{}({})", reason_label(code), code);
                    *reasons.entry(label.clone()).or_insert(0) += 1;
                    format!(
                        "FAIL reason={label} unitB={} externs={} fuel={fuel} {err:?}",
                        text.len(),
                        direct.len()
                    )
                }
            }
        };
        println!("PROBE {file:9} {i:3} {name:38} {tag} | {feat}");
    }
    println!(
        "SUMMARY mode={mode} total={} OK={ok_cnt} FAIL={fail_cnt} BLOCKED={blocked_cnt} TOO-LARGE={too_large_cnt} TOO-MANY-FNS={too_many_cnt}",
        ok_cnt + fail_cnt + blocked_cnt + too_large_cnt + too_many_cnt
    );
    for (k, v) in &reasons {
        println!("REASON {k:24} {v}");
    }
}
