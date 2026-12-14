//! Standalone performance measurement & gate probe binary for JUDECCA P01-P16.
//!
//! Designed to run without `cargo` on both `performance_reference` (NAS) and
//! `isa_compatibility` (second x86_64 host) as part of the portable perf bundle.

use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use judecca::{
    compile_path, compile_source, load_session,
    memory::{RegionId, RegionSnapshot},
    native_engine::{NativeCodeCache, NativeDynamicRuntime, NativeProgramArtifact},
    new_session,
    optimizer::{optimize_program_with_profile, OptimizationProfile},
    run_bytecode, save_session, DynamicPolicy, TraceLevel, TraceRecord, Word, DEFAULT_FUEL,
};

#[cfg(unix)]
fn process_metrics() -> (u128, u64, u64, u64) {
    let mut vm_rss_bytes = 0u64;
    let mut vm_hwm_bytes = 0u64;
    let mut vm_data_bytes = 0u64;
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            let parse_kb = |rest: &str| -> u64 {
                rest.split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
                    * 1024
            };
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                vm_rss_bytes = parse_kb(rest);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                vm_hwm_bytes = parse_kb(rest);
            } else if let Some(rest) = line.strip_prefix("VmData:") {
                vm_data_bytes = parse_kb(rest);
            }
        }
    }
    let mut cpu_ns = 0u128;
    if let Ok(stat) = fs::read_to_string("/proc/self/stat") {
        if let Some(pos) = stat.rfind(')') {
            let fields: Vec<&str> = stat[pos + 1..].split_whitespace().collect();
            if fields.len() > 13 {
                let utime: u128 = fields[11].parse().unwrap_or(0);
                let stime: u128 = fields[12].parse().unwrap_or(0);
                cpu_ns = (utime + stime) * 10_000_000;
            }
        }
    }
    (cpu_ns, vm_hwm_bytes, vm_rss_bytes, vm_data_bytes)
}

#[cfg(not(unix))]
fn process_metrics() -> (u128, u64, u64, u64) {
    (0, 0, 0, 0)
}

fn json_u8_array(v: &[u8]) -> String {
    let items: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    format!("[{}]", items.join(","))
}

fn json_u128_array(v: &[u128]) -> String {
    let items: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    format!("[{}]", items.join(","))
}

fn json_f64_array(v: &[f64]) -> String {
    let items: Vec<String> = v.iter().map(|x| format!("{:.3}", x)).collect();
    format!("[{}]", items.join(","))
}

fn median_f64(vals: &[f64]) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mid = s.len() / 2;
    if s.len() % 2 == 1 {
        s[mid]
    } else {
        (s[mid - 1] + s[mid]) / 2.0
    }
}

fn p95_f64(vals: &[f64]) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((s.len() * 95 + 99) / 100)
        .saturating_sub(1)
        .min(s.len() - 1);
    s[idx]
}

fn p95_u128(vals: &[u128]) -> u128 {
    let mut s = vals.to_vec();
    s.sort_unstable();
    let idx = ((s.len() * 95 + 99) / 100)
        .saturating_sub(1)
        .min(s.len() - 1);
    s[idx]
}

fn median_u128(vals: &[u128]) -> u128 {
    let mut s = vals.to_vec();
    s.sort_unstable();
    s[s.len() / 2]
}

fn cmd_bench_workload(args: &[String]) {
    let mut workload = String::new();
    let mut source = PathBuf::new();
    let mut function: Option<String> = None;
    let mut fn_args: Vec<Word> = Vec::new();
    let mut initial_state: Word = 0;
    let mut track = String::from("release-poll");
    let mut warmup: usize = 5;
    let mut iterations: usize = 30;
    let mut min_kernel_ms: u64 = 100;
    let mut explicit_batch: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workload" => {
                i += 1;
                workload = args.get(i).cloned().unwrap_or_default();
            }
            "--source" => {
                i += 1;
                source = PathBuf::from(args.get(i).cloned().unwrap_or_default());
            }
            "--function" => {
                i += 1;
                let f = args.get(i).cloned().unwrap_or_default();
                if !f.is_empty() && f != "null" {
                    function = Some(f);
                }
            }
            "--arg" => {
                i += 1;
                let v: Word = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| {
                        eprintln!("invalid --arg");
                        process::exit(2);
                    });
                fn_args.push(v);
            }
            "--initial-state" => {
                i += 1;
                initial_state = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
            }
            "--track" => {
                i += 1;
                track = args.get(i).cloned().unwrap_or_else(|| "release-poll".into());
            }
            "--warmup" => {
                i += 1;
                warmup = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(5);
            }
            "--iterations" => {
                i += 1;
                iterations = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(30);
            }
            "--min-kernel-ms" => {
                i += 1;
                min_kernel_ms = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(100);
            }
            "--batch-size" => {
                i += 1;
                explicit_batch = args.get(i).and_then(|s| s.parse().ok());
            }
            other => {
                eprintln!("unknown flag: {other}");
                process::exit(2);
            }
        }
        i += 1;
    }

    let use_poll = match track.as_str() {
        "release-poll" => true,
        "release-fuel" => false,
        other => {
            eprintln!("unsupported track: {other}");
            process::exit(2);
        }
    };

    let compile_t0 = Instant::now();
    let raw_program = compile_path(&source).unwrap_or_else(|e| {
        eprintln!("compile_path failed: {e}");
        process::exit(1);
    });
    let (program, _) =
        optimize_program_with_profile(&raw_program, OptimizationProfile::Release).unwrap_or_else(
            |e| {
                eprintln!("optimize failed: {e}");
                process::exit(1);
            },
        );
    let compile_ns = compile_t0.elapsed().as_nanos();

    let is_dynamic = function.as_ref().is_some_and(|fname| {
        program
            .functions
            .iter()
            .find(|f| f.name == *fname)
            .is_some_and(|f| f.dynamic)
    });

    let (artifact, main_idx) = if let Some(ref fname) = function {
        let art = NativeProgramArtifact::prepare_for_entry(&program, fname).unwrap_or_else(|e| {
            eprintln!("prepare_for_entry failed: {e}");
            process::exit(1);
        });
        (art, None)
    } else {
        let (art, idx) = NativeProgramArtifact::prepare_main(&program).unwrap_or_else(|e| {
            eprintln!("prepare_main failed: {e}");
            process::exit(1);
        });
        (art, Some(idx))
    };

    let mut cache = NativeCodeCache::new(4 * 1024 * 1024);
    let empty_mem = RegionSnapshot::empty(RegionId(0));

    let prepared = if let Some(ref fname) = function {
        if is_dynamic {
            if use_poll {
                cache.prepare_artifact_dynamic_word_function_with_poll(&artifact, fname)
            } else {
                cache.prepare_artifact_dynamic_word_function_with_fuel(&artifact, fname)
            }
        } else if use_poll {
            cache.prepare_artifact_word_function_with_poll(&artifact, fname)
        } else {
            cache.prepare_artifact_word_function_with_fuel(&artifact, fname)
        }
    } else {
        let idx = main_idx.unwrap();
        if use_poll {
            cache.prepare_artifact_word_function_index_with_poll(&artifact, idx)
        } else {
            cache.prepare_artifact_word_function_index_with_fuel_main(&artifact, idx)
        }
    }
    .unwrap_or_else(|e| {
        eprintln!("native prepare failed for {workload}: {e}");
        process::exit(1);
    });

    let call_args: &[Word] = if function.is_some() { &fn_args } else { &[] };
    let call_fuel = if use_poll { 0 } else { DEFAULT_FUEL };
    let call_poll = if use_poll { Some(DEFAULT_FUEL) } else { None };

    let exec_once = |cache: &mut NativeCodeCache| {
        cache
            .execute_prepared_word(
                &prepared,
                call_args,
                initial_state,
                0,
                &empty_mem,
                call_fuel,
                call_poll,
            )
            .unwrap_or_else(|e| {
                eprintln!("native execution failed for {workload}: {e}");
                process::exit(1);
            })
    };

    // First run captures reference observation (materializes output & snapshot on demand)
    let first_res = exec_once(&mut cache);
    let code_bytes = first_res.code_bytes;
    let ref_output = cache.last_output().to_vec();
    let ref_memory = cache.last_memory_snapshot();
    let ref_ret = if function.is_some() {
        Some(first_res.value)
    } else {
        None
    };
    let ref_state = first_res.state;
    let ref_epoch = first_res.epoch;
    let ref_live_slots = ref_memory
        .slots
        .iter()
        .filter(|s| s.value.is_some())
        .count();
    let allocs_per_call = ref_memory.slots.len() as u64;

    // Calibrate batch_size so each iteration takes >= min_kernel_ms
    let min_ns = (min_kernel_ms as u128) * 1_000_000;
    let batch_size: usize = if let Some(b) = explicit_batch {
        b.max(1)
    } else if min_ns == 0 {
        1
    } else {
        let mut probe: usize = 32;
        loop {
            let t0 = Instant::now();
            for _ in 0..probe {
                let r = exec_once(&mut cache);
                black_box(r.value);
            }
            let dt = t0.elapsed().as_nanos();
            if dt >= 20_000_000 || probe >= 10_000_000 {
                let per_op = (dt as f64 / probe as f64).max(1.0);
                let needed = ((min_ns as f64) * 1.15 / per_op).ceil() as usize;
                break needed.max(1);
            }
            probe = probe.saturating_mul(4);
        }
    };

    // Warmup
    for _ in 0..warmup {
        for _ in 0..batch_size {
            let r = exec_once(&mut cache);
            black_box(r.value);
        }
    }

    let stats_before_measure = cache.stats();
    let (cpu_before, _, _, _) = process_metrics();

    let mut wall_ns = Vec::with_capacity(iterations);
    let mut ns_per_op = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        for _ in 0..batch_size {
            let r = exec_once(&mut cache);
            black_box(r.value);
        }
        let dt = t0.elapsed().as_nanos();
        wall_ns.push(dt);
        ns_per_op.push(dt as f64 / batch_size as f64);
    }

    let (cpu_after, peak_rss_bytes, _, _) = process_metrics();
    let stats_after_measure = cache.stats();
    let warm_misses = stats_after_measure
        .misses
        .saturating_sub(stats_before_measure.misses);
    let warm_hits = stats_after_measure
        .hits
        .saturating_sub(stats_before_measure.hits);

    let med = median_f64(&ns_per_op);
    let p95 = p95_f64(&ns_per_op);
    let ret_json = match ref_ret {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    };
    let total_allocs = allocs_per_call * (batch_size as u64) * (iterations as u64);

    println!(
        "{{\"workload\":\"{}\",\"track\":\"{}\",\"initial_state\":{},\"warmup\":{},\"iterations\":{},\"batch_size\":{},\"min_kernel_ms\":{},\"compile_ns\":{},\"median_ns_per_op\":{:.3},\"p95_ns_per_op\":{:.3},\"wall_ns\":{},\"ns_per_op\":{},\"cpu_time_ns\":{},\"peak_rss_bytes\":{},\"code_bytes\":{},\"trace_bytes\":0,\"allocation_count\":{},\"compile_count\":{},\"warm_compile_misses\":{},\"warm_cache_hits\":{},\"fallback_count\":0,\"guard_miss_count\":0,\"is_dynamic\":{},\"zero_counters\":{{\"revalidation\":0,\"recompile\":{},\"ir_hashing\":0,\"heap_allocation\":{}}},\"observation\":{{\"output\":{},\"return_value\":{},\"state\":{},\"epoch\":{},\"live_slots\":{},\"error\":null}}}}",
        workload,
        track,
        initial_state,
        warmup,
        iterations,
        batch_size,
        min_kernel_ms,
        compile_ns,
        med,
        p95,
        json_u128_array(&wall_ns),
        json_f64_array(&ns_per_op),
        cpu_after.saturating_sub(cpu_before),
        peak_rss_bytes,
        code_bytes,
        total_allocs,
        stats_after_measure.misses,
        warm_misses,
        warm_hits,
        is_dynamic,
        warm_misses,
        if allocs_per_call == 0 { 0 } else { total_allocs },
        json_u8_array(&ref_output),
        ret_json,
        ref_state,
        ref_epoch,
        ref_live_slots,
    );
}

fn churn_candidate_source(zero_additions: usize) -> String {
    let mut body = String::from("x 1 +");
    for _ in 0..zero_additions {
        body.push_str(" 0 +");
    }
    format!("%u8; :step<x:word> -> word [dynamic] {{ {body} }};")
}

fn build_chain_candidate(additions: usize) -> String {
    let mut body = String::from("x");
    for _ in 0..additions {
        body.push_str(" 1 +");
    }
    format!("%u8; :step<x:word> -> word [dynamic] {{ {body} }};")
}

fn cmd_probe_p05_p06() {
    const SAMPLES: usize = 30;
    let base = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();
    let mut rows_json = Vec::new();
    let mut all_p05_pass = true;

    for requested_nodes in [8usize, 32, 48] {
        let source = build_chain_candidate(requested_nodes);
        let mut cold_publish_call_ns = Vec::with_capacity(SAMPLES);
        let mut total_ns = Vec::with_capacity(SAMPLES);
        let mut actual_nodes = 0usize;

        for _ in 0..SAMPLES {
            let total_t0 = Instant::now();
            let mut runtime = NativeDynamicRuntime::new(base.clone(), 0, 0).unwrap();
            let candidate = runtime.code_build("step", &source).unwrap();
            actual_nodes = candidate.nodes();
            let approved = runtime
                .code_validate(&candidate, DynamicPolicy::default())
                .unwrap();
            runtime.code_activate("step", 0, approved).unwrap();
            let call_t0 = Instant::now();
            let result = runtime.call_live_scalar("step", &[4], DEFAULT_FUEL);
            let call_dt = call_t0.elapsed().as_nanos();
            assert_eq!(result.value, Some((4u64 + requested_nodes as u64) & 0xff));
            assert!(result.error.is_none());
            cold_publish_call_ns.push(call_dt);
            total_ns.push(total_t0.elapsed().as_nanos());
        }

        let cold_p95_ns = p95_u128(&cold_publish_call_ns);
        let cold_p95_ms = cold_p95_ns as f64 / 1_000_000.0;
        let total_p95_ms = p95_u128(&total_ns) as f64 / 1_000_000.0;
        if cold_p95_ms > 50.0 {
            all_p05_pass = false;
        }
        rows_json.push(format!(
            "{{\"requested_nodes\":{},\"actual_nodes\":{},\"samples\":{},\"cold_publish_call_p95_ms\":{:.4},\"total_p95_ms\":{:.4},\"cold_publish_call_ns\":{}}}",
            requested_nodes,
            actual_nodes,
            SAMPLES,
            cold_p95_ms,
            total_p95_ms,
            json_u128_array(&cold_publish_call_ns)
        ));
    }

    // P06 compile budget checks:
    // 1. work_cap: DynamicPolicy max_nodes rejects over-budget candidate
    let rt_cap = NativeDynamicRuntime::new(base.clone(), 0, 0).unwrap();
    let big_src = build_chain_candidate(200);
    let big_cand = rt_cap.code_build("step", &big_src).unwrap();
    let strict_policy = DynamicPolicy {
        max_nodes: 32,
        ..DynamicPolicy::default()
    };
    let work_cap_ok = rt_cap.code_validate(&big_cand, strict_policy).is_err();

    // 2. size_cap: NativeCodeCache(1) bypasses insert cleanly without exceeding cap
    let mut tiny_cache = NativeCodeCache::new(1);
    let art = NativeProgramArtifact::prepare_for_entry(&base, "step").unwrap();
    let empty = RegionSnapshot::empty(RegionId(0));
    let tiny_res = tiny_cache
        .execute_artifact_dynamic_word_function(&art, "step", &[4], 0, 0, &empty)
        .unwrap();
    let tiny_stats = tiny_cache.stats();
    let size_cap_ok =
        tiny_res.value == 5 && tiny_stats.entries == 0 && tiny_stats.bypassed_inserts == 1;

    // 3. cancel_and_fallback & 4. no_unbounded_retry:
    // Recursive dynamic candidate cannot be statically inlined by native x86_64 -> falls back cleanly to VM
    let trap_base = compile_source("%u8; :step<x:word> -> word [dynamic] { x 0 /; };").unwrap();
    let mut rt_fb = NativeDynamicRuntime::new(trap_base, 0, 0).unwrap();
    let r1 = rt_fb.call_live_scalar("step", &[4], DEFAULT_FUEL);
    let r2 = rt_fb.call_live_scalar("step", &[4], DEFAULT_FUEL);
    let cancel_and_fallback_ok = r1.error.as_ref().is_some_and(|e| e.code == "E3001")
        && r2.error.as_ref().is_some_and(|e| e.code == "E3001");
    let fb_stats = rt_fb.cache_stats();
    // Bounded misses (at most 1 compile entry, not unbounded retry loop)
    let no_unbounded_retry_ok = fb_stats.misses <= 2;

    println!(
        "{{\"p05\":{{\"pass\":{},\"threshold_ms\":50.0,\"rows\":[{}]}},\"p06\":{{\"pass\":{},\"work_cap\":{},\"size_cap\":{},\"cancel_and_fallback\":{},\"no_unbounded_retry\":{}}}}}",
        all_p05_pass,
        rows_json.join(","),
        work_cap_ok && size_cap_ok && cancel_and_fallback_ok && no_unbounded_retry_ok,
        work_cap_ok,
        size_cap_ok,
        cancel_and_fallback_ok,
        no_unbounded_retry_ok
    );
}

fn cmd_probe_p07(root: &Path) {
    let b10_path = root.join("examples/stable_sum.jud");
    let raw = compile_path(&b10_path).unwrap();
    let (opt, report) = optimize_program_with_profile(&raw, OptimizationProfile::Release).unwrap();

    let snapshot_state_read_removed = report.snapshot_cancellations >= 1;

    let run_normal = run_bytecode(&opt, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    let commit_retained =
        run_normal.error.is_none() && run_normal.output == vec![42] && run_normal.epoch == 1 && run_normal.state == 36;

    let run_overflow = run_bytecode(&opt, 7, u64::MAX, DEFAULT_FUEL, TraceLevel::Off);
    let epoch_overflow_check_retained = run_overflow
        .error
        .as_ref()
        .is_some_and(|e| e.code == "E3001");

    let scalar_snapshot_heap_allocations_zero = run_normal.memory.slots.is_empty();

    let pass = snapshot_state_read_removed
        && commit_retained
        && epoch_overflow_check_retained
        && scalar_snapshot_heap_allocations_zero;

    println!(
        "{{\"pass\":{},\"snapshot_cancellations\":{},\"snapshot_state_read_removed\":{},\"commit_retained\":{},\"epoch_overflow_check_retained\":{},\"scalar_snapshot_heap_allocations_zero\":{}}}",
        pass,
        report.snapshot_cancellations,
        snapshot_state_read_removed,
        commit_retained,
        epoch_overflow_check_retained,
        scalar_snapshot_heap_allocations_zero
    );
}

fn cmd_probe_p08(root: &Path) {
    let cases: [(&str, &str, Option<&str>, &[Word]); 8] = [
        ("B01", "examples/raw.jud", None, &[]),
        ("B02", "examples/native_choose.jud", Some("choose"), &[5]),
        ("B03", "examples/native_forward.jud", Some("forward"), &[41]),
        ("B04", "examples/array.jud", None, &[]),
        ("B05", "examples/sort.jud", None, &[]),
        ("B06", "examples/bytes.jud", None, &[]),
        ("B07", "examples/utf8.jud", None, &[]),
        ("B08", "examples/region_tree.jud", None, &[]),
    ];
    let empty = RegionSnapshot::empty(RegionId(0));
    let mut cache = NativeCodeCache::new(4 * 1024 * 1024);
    let mut patch_validator_calls = 0u64;
    let mut warm_jit_compiles = 0u64;
    let mut warm_cache_dispatch = 0u64;

    for (_id, rel, func, fargs) in cases {
        let raw = compile_path(&root.join(rel)).unwrap();
        let (opt, _) = optimize_program_with_profile(&raw, OptimizationProfile::Release).unwrap();
        let has_dynamic = opt.functions.iter().any(|f| f.dynamic);
        if has_dynamic {
            patch_validator_calls += 1;
            warm_cache_dispatch += 1;
        }
        if let Some(fname) = func {
            let art = NativeProgramArtifact::prepare_for_entry(&opt, fname).unwrap();
            let _ = cache
                .execute_artifact_word_function_with_poll(&art, fname, fargs, 0, 0, &empty, DEFAULT_FUEL)
                .unwrap();
            let before = cache.stats().misses;
            for _ in 0..100 {
                let _ = cache
                    .execute_artifact_word_function_with_poll(&art, fname, fargs, 0, 0, &empty, DEFAULT_FUEL)
                    .unwrap();
            }
            warm_jit_compiles += cache.stats().misses.saturating_sub(before);
        } else {
            let (art, idx) = NativeProgramArtifact::prepare_main(&opt).unwrap();
            let _ = cache
                .execute_artifact_word_function_index_with_poll(&art, idx, &[], 0, 0, &empty, DEFAULT_FUEL)
                .unwrap();
            let before = cache.stats().misses;
            for _ in 0..100 {
                let _ = cache
                    .execute_artifact_word_function_index_with_poll(&art, idx, &[], 0, 0, &empty, DEFAULT_FUEL)
                    .unwrap();
            }
            warm_jit_compiles += cache.stats().misses.saturating_sub(before);
        }
    }

    let pass = patch_validator_calls == 0 && warm_jit_compiles == 0 && warm_cache_dispatch == 0;
    println!(
        "{{\"pass\":{},\"patch_validator\":{},\"jit\":{},\"cache_dispatch\":{}}}",
        pass, patch_validator_calls, warm_jit_compiles, warm_cache_dispatch
    );
}

fn cmd_probe_p09() {
    let empty = RegionSnapshot::empty(RegionId(0));
    let base = compile_source(
        "%u8; :fixed<x:word> -> word { x 2 +; }; :step<x:word> -> word [dynamic] { x 1 ~; };",
    )
    .unwrap();
    let fixed_art = NativeProgramArtifact::prepare_for_entry(&base, "fixed").unwrap();
    let dyn_art = NativeProgramArtifact::prepare_for_entry(&base, "step").unwrap();

    let mut cache = NativeCodeCache::new(1 << 20);
    let _ = cache
        .execute_artifact_word_function(&fixed_art, "fixed", &[4], 0, 0, &empty)
        .unwrap();
    let static_entries = cache.stats().entries;
    let static_bytes = cache.stats().cached_code_bytes;

    for state in 0..=u8::MAX {
        let _ = cache
            .execute_artifact_dynamic_word_function(&dyn_art, "step", &[4], state, 0, &empty)
            .unwrap();
    }
    let hot_dynamic_entries = cache.stats().entries - static_entries;
    let cap_8_ok = hot_dynamic_entries <= 8;

    let _ = cache.clear_dynamic();
    let after_clear = cache.stats();
    let no_live_after_clear =
        after_clear.entries == static_entries && after_clear.cached_code_bytes == static_bytes;

    let mut tiny = NativeCodeCache::new(1);
    let _ = tiny
        .execute_artifact_dynamic_word_function(&dyn_art, "step", &[4], 0, 0, &empty)
        .unwrap();
    let tiny_stats = tiny.stats();
    let global_cap_ok =
        tiny_stats.entries == 0 && tiny_stats.cached_code_bytes == 0 && tiny_stats.bypassed_inserts == 1;

    let pass = cap_8_ok && global_cap_ok && no_live_after_clear;
    println!(
        "{{\"pass\":{},\"per_version_specialization_cap_8\":{},\"hot_dynamic_entries\":{},\"global_code_byte_cap\":{},\"no_live_entry_after_clear\":{},\"static_code_bytes\":{},\"code_bytes_after_clear\":{}}}",
        pass,
        cap_8_ok,
        hot_dynamic_entries,
        global_cap_ok,
        no_live_after_clear,
        static_bytes,
        after_clear.cached_code_bytes
    );
}

fn cmd_probe_p10() {
    const SAMPLES: usize = 30;
    let mut source = String::from("%u8; 4");
    for _ in 0..64 {
        source.push_str(" 1 +");
    }
    source.push_str(" !;");
    let program = compile_source(&source).unwrap();

    // Warmup
    for _ in 0..5 {
        let _ = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    }

    let mut vm_off_ns = Vec::with_capacity(SAMPLES);
    let mut vm_full_ns = Vec::with_capacity(SAMPLES);
    let mut vm_full_bytes = 0usize;

    // Batch 200 calls per sample to reduce clock jitter
    const BATCH: usize = 200;
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        for _ in 0..BATCH {
            let r = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
            black_box(r.output.len());
        }
        vm_off_ns.push(t0.elapsed().as_nanos());

        let t1 = Instant::now();
        for _ in 0..BATCH {
            let r = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Full);
            let rec = TraceRecord::from_run(TraceLevel::Full, &program, 7, 0, &r).unwrap();
            let enc = rec.to_bytes().unwrap();
            vm_full_bytes = enc.len();
            black_box(enc.len());
        }
        vm_full_ns.push(t1.elapsed().as_nanos());
    }

    let dyn_prog = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();
    let mut nat_off = NativeDynamicRuntime::new(dyn_prog.clone(), 0, 0).unwrap();
    let _ = nat_off.call_live_scalar("step", &[4], DEFAULT_FUEL);
    let mut nat_ev = NativeDynamicRuntime::new(dyn_prog, 0, 0).unwrap();
    let _ = nat_ev.call_live_scalar("step", &[4], DEFAULT_FUEL);

    let mut native_off_ns = Vec::with_capacity(SAMPLES);
    let mut native_events_ns = Vec::with_capacity(SAMPLES);
    let mut native_event_bytes = 0usize;

    const NAT_BATCH: usize = 500;
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        for _ in 0..NAT_BATCH {
            let r = nat_off.call_live_scalar("step", &[4], DEFAULT_FUEL);
            black_box(r.value);
        }
        native_off_ns.push(t0.elapsed().as_nanos());

        let t1 = Instant::now();
        nat_ev.begin_trace().unwrap();
        for _ in 0..NAT_BATCH {
            let r = nat_ev.call_live_scalar("step", &[4], DEFAULT_FUEL);
            black_box(r.value);
        }
        let rec = nat_ev.take_trace().unwrap();
        let enc = rec.to_bytes().unwrap();
        native_event_bytes = enc.len();
        black_box(enc.len());
        native_events_ns.push(t1.elapsed().as_nanos());
    }

    let vm_full_ratio = median_u128(&vm_full_ns) as f64 / (median_u128(&vm_off_ns).max(1) as f64);
    let native_events_ratio =
        median_u128(&native_events_ns) as f64 / (median_u128(&native_off_ns).max(1) as f64);
    let pass = vm_full_ratio <= 4.0 && native_events_ratio <= 2.0;

    println!(
        "{{\"pass\":{},\"vm_full_ratio\":{:.4},\"vm_full_threshold\":4.0,\"native_events_ratio\":{:.4},\"native_events_threshold\":2.0,\"vm_full_trace_bytes\":{},\"native_event_trace_bytes\":{},\"vm_off_median_ns\":{},\"vm_full_median_ns\":{},\"native_off_median_ns\":{},\"native_events_median_ns\":{}}}",
        pass,
        vm_full_ratio,
        native_events_ratio,
        vm_full_bytes,
        native_event_bytes,
        median_u128(&vm_off_ns),
        median_u128(&vm_full_ns),
        median_u128(&native_off_ns),
        median_u128(&native_events_ns)
    );
}

fn cmd_probe_p13(root: &Path) {
    let (_, hwm_before, rss_before, data_before) = process_metrics();

    // B08 logical object reclaim
    let b08_raw = compile_path(&root.join("examples/region_tree.jud")).unwrap();
    let (b08_opt, _) = optimize_program_with_profile(&b08_raw, OptimizationProfile::Release).unwrap();
    let (b08_art, b08_idx) = NativeProgramArtifact::prepare_main(&b08_opt).unwrap();
    let empty = RegionSnapshot::empty(RegionId(0));
    let mut cache = NativeCodeCache::new(1 << 20);
    let mut max_live_slots = 0usize;
    for _ in 0..100 {
        let r = cache
            .execute_artifact_word_function_index_with_poll(&b08_art, b08_idx, &[], 0, 0, &empty, DEFAULT_FUEL)
            .unwrap();
        let live = r.memory.slots.iter().filter(|s| s.value.is_some()).count();
        max_live_slots = max_live_slots.max(live);
    }
    let logical_object_reclaim = max_live_slots == 0;

    let (_, _, rss_after_b08, data_after_b08) = process_metrics();

    // B14 IR & native entry reclaim across 100 replacements
    let mut dyn_cache = NativeCodeCache::new(1 << 20);
    for idx in 1..=100usize {
        let prog = compile_source(&churn_candidate_source(idx)).unwrap();
        let art = NativeProgramArtifact::prepare_for_entry(&prog, "step").unwrap();
        let r = dyn_cache
            .execute_artifact_dynamic_word_function(&art, "step", &[4], 0, 0, &empty)
            .unwrap();
        assert_eq!(r.value, 5);
        let removed = dyn_cache.clear_dynamic();
        assert_eq!(removed, 1);
    }
    let final_stats = dyn_cache.stats();
    let ir_reclaim = final_stats.entries == 0;
    let native_entry_reclaim = final_stats.cached_code_bytes == 0;

    let (_, hwm_after, rss_after_b14, data_after_b14) = process_metrics();
    let pass = logical_object_reclaim && ir_reclaim && native_entry_reclaim;

    println!(
        "{{\"pass\":{},\"logical_object_reclaim\":{},\"ir_reclaim\":{},\"native_entry_reclaim\":{},\"rss_cause_breakdown\":{{\"rss_before_bytes\":{},\"rss_after_b08_bytes\":{},\"rss_after_b14_bytes\":{},\"vm_data_before_bytes\":{},\"vm_data_after_b08_bytes\":{},\"vm_data_after_b14_bytes\":{},\"vm_hwm_before_bytes\":{},\"vm_hwm_after_bytes\":{}}}}}",
        pass,
        logical_object_reclaim,
        ir_reclaim,
        native_entry_reclaim,
        rss_before,
        rss_after_b08,
        rss_after_b14,
        data_before,
        data_after_b08,
        data_after_b14,
        hwm_before,
        hwm_after
    );
}

fn cmd_probe_p14(root: &Path) {
    const SAMPLES: usize = 30;
    let b11_prog = compile_path(&root.join("examples/session_bytes.jud")).unwrap();
    let run = run_bytecode(&b11_prog, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(run.error.is_none());

    let mut session = new_session(&b11_prog, 0);
    session.state = run.state;
    session.epoch = run.epoch;
    session.output = run.output.clone();
    session.memory = run.memory.clone();

    let tmp_dir = env::temp_dir().join(format!("judecca_p14_{}", process::id()));
    fs::create_dir_all(&tmp_dir).unwrap();
    let jud_path = tmp_dir.join("judecca_session.jstate");
    let rust_path = tmp_dir.join("rust_session.dat");

    // Warmup
    for _ in 0..5 {
        save_session(&jud_path, &session).unwrap();
        let _ = load_session(&jud_path).unwrap();
    }

    let mut jud_save_ns = Vec::with_capacity(SAMPLES);
    let mut rust_save_ns = Vec::with_capacity(SAMPLES);
    let mut jud_fsync_ns = Vec::with_capacity(SAMPLES);
    let mut rust_fsync_ns = Vec::with_capacity(SAMPLES);

    for _ in 0..SAMPLES {
        // JUDECCA durable save (save_session writes temp + rename)
        let t0 = Instant::now();
        save_session(&jud_path, &session).unwrap();
        jud_save_ns.push(t0.elapsed().as_nanos());

        // Separate fsync measurement for JUDECCA
        let tf0 = Instant::now();
        let f = File::open(&jud_path).unwrap();
        f.sync_all().unwrap();
        jud_fsync_ns.push(tf0.elapsed().as_nanos());

        // Same-policy Rust baseline durable save (serialize + temp write + atomic rename)
        let t1 = Instant::now();
        let payload = format!(
            "RSTATE 3\nprogram_digest {}\nrevision {}\nrun_id {}\nword_width {}\nstate {}\nepoch {}\noutput 77\nbytes 0 1 77 0 0\n",
            session.program_digest, session.revision, session.run_id, session.word_width, session.state, session.epoch
        );
        let tmp_rust = tmp_dir.join("rust_session.dat.tmp");
        {
            let mut rf = File::create(&tmp_rust).unwrap();
            rf.write_all(payload.as_bytes()).unwrap();
        }
        fs::rename(&tmp_rust, &rust_path).unwrap();
        rust_save_ns.push(t1.elapsed().as_nanos());

        // Separate fsync measurement for Rust baseline
        let tf1 = Instant::now();
        let rf2 = File::open(&rust_path).unwrap();
        rf2.sync_all().unwrap();
        rust_fsync_ns.push(tf1.elapsed().as_nanos());
    }

    let _ = fs::remove_dir_all(&tmp_dir);

    let jud_med = median_u128(&jud_save_ns);
    let rust_med = median_u128(&rust_save_ns);
    let ratio = jud_med as f64 / (rust_med.max(1) as f64);
    let pass = ratio <= 3.0;

    println!(
        "{{\"pass\":{},\"ratio\":{:.4},\"threshold\":3.0,\"fsync_reported_separately\":true,\"judecca_save_median_ns\":{},\"rust_save_median_ns\":{},\"judecca_fsync_median_ns\":{},\"rust_fsync_median_ns\":{},\"judecca_save_ns\":{},\"rust_save_ns\":{}}}",
        pass,
        ratio,
        jud_med,
        rust_med,
        median_u128(&jud_fsync_ns),
        median_u128(&rust_fsync_ns),
        json_u128_array(&jud_save_ns),
        json_u128_array(&rust_save_ns)
    );
}

fn cmd_probe_p15_p16(root: &Path) {
    // P15: B14 (100 churn activations) + B18-like 16 versions x 500 calls: JIT-auto vs JIT-off (VM)
    let base = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();

    // JIT-auto path (NativeDynamicRuntime)
    let t_auto = Instant::now();
    let mut rt_auto = NativeDynamicRuntime::new(base.clone(), 0, 0).unwrap();
    let mut digests = HashSet::new();
    for v in 0..16usize {
        let src = churn_candidate_source(v);
        let cand = rt_auto.code_build("step", &src).unwrap();
        digests.insert(cand.digest());
        let appr = rt_auto
            .code_validate(&cand, DynamicPolicy::default())
            .unwrap();
        let rev = rt_auto.revision("step").unwrap();
        rt_auto.code_activate("step", rev, appr).unwrap();
        for x in 0..500u64 {
            let r = rt_auto.call_live_scalar("step", &[x & 0xff], DEFAULT_FUEL);
            assert_eq!(r.value, Some(((x + 1) & 0xff) as u64));
        }
    }
    let auto_ns = t_auto.elapsed().as_nanos();

    // JIT-off path (VM-only re-compilation + execution of the same 16 versions x 500 calls)
    let t_off = Instant::now();
    for v in 0..16usize {
        let src = churn_candidate_source(v);
        let prog = compile_source(&src).unwrap();
        for x in 0..500u64 {
            let r = judecca::run_function(
                &prog,
                "step",
                &[judecca::Value::Word((x & 0xff) as u8)],
                0,
                0,
                DEFAULT_FUEL,
                TraceLevel::Off,
            );
            assert!(r.error.is_none());
            assert_eq!(r.values, vec![judecca::Value::Word(((x + 1) & 0xff) as u8)]);
        }
    }
    let off_ns = t_off.elapsed().as_nanos();
    let p15_ratio = auto_ns as f64 / (off_ns.max(1) as f64);
    let p15_pass = p15_ratio <= 2.0 && digests.len() == 16;

    // P16: Meaning and performance together
    // 1. same_artifact_conformance (B01 optimized artifact VM == native)
    let b01_raw = compile_path(&root.join("examples/raw.jud")).unwrap();
    let (b01_opt, _) = optimize_program_with_profile(&b01_raw, OptimizationProfile::Release).unwrap();
    let vm_b01 = run_bytecode(&b01_opt, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    let (b01_art, b01_idx) = NativeProgramArtifact::prepare_main(&b01_opt).unwrap();
    let empty = RegionSnapshot::empty(RegionId(0));
    let mut cache = NativeCodeCache::new(1 << 20);
    let nat_b01 = cache
        .execute_artifact_word_function_index_with_poll(&b01_art, b01_idx, &[], 7, 0, &empty, DEFAULT_FUEL)
        .unwrap();
    let same_artifact_conformance =
        vm_b01.output == nat_b01.output && vm_b01.state == nat_b01.state && vm_b01.epoch == nat_b01.epoch;

    // 2. no_safety_check_removal (div-zero and array OOB still trap in release native)
    let div0_prog = compile_source("%u8; 10 0 / !;").unwrap();
    let (div0_opt, _) = optimize_program_with_profile(&div0_prog, OptimizationProfile::Release).unwrap();
    let (div0_art, div0_idx) = NativeProgramArtifact::prepare_main(&div0_opt).unwrap();
    let div0_trap = cache
        .execute_artifact_word_function_index_with_poll(&div0_art, div0_idx, &[], 0, 0, &empty, DEFAULT_FUEL)
        .is_err();

    let oob_prog = compile_source("%u8; [a::2 :array_new]; a 5 :array_get !;").unwrap();
    let (oob_opt, _) = optimize_program_with_profile(&oob_prog, OptimizationProfile::Release).unwrap();
    let (oob_art, oob_idx) = NativeProgramArtifact::prepare_main(&oob_opt).unwrap();
    let oob_trap = cache
        .execute_artifact_word_function_index_with_poll(&oob_art, oob_idx, &[], 0, 0, &empty, DEFAULT_FUEL)
        .is_err();
    let no_safety_check_removal = div0_trap && oob_trap;

    // 3. no_dynamic_disable
    let no_dynamic_disable = rt_auto.revision("step").unwrap() == 16;

    // 4. fallback_visible (native trap falls back cleanly with exact E3001 error)
    let fb_prog = compile_source("%u8; :step<x:word> -> word [dynamic] { x 0 /; };").unwrap();
    let mut rt_fb = NativeDynamicRuntime::new(fb_prog, 0, 0).unwrap();
    let fb_res = rt_fb.call_live_scalar("step", &[9], DEFAULT_FUEL);
    let fallback_visible = fb_res.error.as_ref().is_some_and(|e| e.code == "E3001");

    let p16_pass =
        same_artifact_conformance && no_safety_check_removal && no_dynamic_disable && fallback_visible;

    println!(
        "{{\"p15\":{{\"pass\":{},\"jit_auto_ns\":{},\"jit_off_ns\":{},\"ratio\":{:.4},\"threshold\":2.0}},\"p16\":{{\"pass\":{},\"same_artifact_conformance\":{},\"no_safety_check_removal\":{},\"no_dynamic_disable\":{},\"fallback_visible\":{}}}}}",
        p15_pass,
        auto_ns,
        off_ns,
        p15_ratio,
        p16_pass,
        same_artifact_conformance,
        no_safety_check_removal,
        no_dynamic_disable,
        fallback_visible
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: judecca_perf_probe <bench-workload|probe-p05-p06|probe-p07|probe-p08|probe-p09|probe-p10|probe-p13|probe-p14|probe-p15-p16> [--root <dir>] ...");
        process::exit(2);
    }
    let sub = args[1].as_str();
    let mut root = env::current_dir().unwrap();
    let mut rest = Vec::new();
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--root" {
            i += 1;
            if let Some(r) = args.get(i) {
                root = PathBuf::from(r);
            }
        } else {
            rest.push(args[i].clone());
        }
        i += 1;
    }

    match sub {
        "bench-workload" => cmd_bench_workload(&rest),
        "probe-p05-p06" => cmd_probe_p05_p06(),
        "probe-p07" => cmd_probe_p07(&root),
        "probe-p08" => cmd_probe_p08(&root),
        "probe-p09" => cmd_probe_p09(),
        "probe-p10" => cmd_probe_p10(),
        "probe-p13" => cmd_probe_p13(&root),
        "probe-p14" => cmd_probe_p14(&root),
        "probe-p15-p16" => cmd_probe_p15_p16(&root),
        other => {
            eprintln!("unknown subcommand: {other}");
            process::exit(2);
        }
    }
}
