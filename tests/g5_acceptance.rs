//! Long-form optimizer differential acceptance corpus for G5-02.

use std::{collections::HashSet, time::Instant};

use judecca::{
    compile_source,
    native_engine::{NativeCodeCache, NativeDynamicRuntime, NativeProgramArtifact},
    optimizer::{optimize_program_with_profile, OptimizationProfile},
    run_bytecode, DynamicPolicy, TraceLevel, DEFAULT_FUEL,
};

const REQUIRED_PROGRAMS: u32 = 100_000;
const INITIAL_STATES: [u8; 16] = [
    0, 1, 2, 3, 7, 15, 31, 63, 95, 127, 159, 191, 223, 239, 247, 255,
];

fn generated_source(seed: u32) -> String {
    let mixed = seed.wrapping_mul(0x9e37_79b9).wrapping_add(0x7f4a_7c15);
    let a = (mixed & 0xff) as u8;
    let b = ((mixed >> 8) & 0xff) as u8;
    let c = ((mixed >> 16) & 0xff) as u8;
    let d = ((mixed >> 24) & 0xff) as u8;
    match seed % 10 {
        0 => format!("%u8; {a} {b} + {c} ^ {d} * !;"),
        1 => format!("%u8; @{{ {a} {b} ~ 0 0 ~ - {c} + {d} ^ }} !;"),
        2 => format!("%u8; {a} {b} ~0 {c} + {d} ^ !;"),
        3 => format!("%u8; {a} {b} ~1 {c} + {d} ^ !;"),
        4 => format!("%u8; {a} {b} ~2 {c} + {d} ^ !;"),
        5 => format!("%u8; {a} {b} ~3 {c} + {d} ^ !;"),
        6 => format!("%u8; {a} {b} > ?{{ {c} !; }}:{{ {d} !; }};"),
        7 => format!("%u8; {a} {c} + {b} 1 | / {d} ^ !;"),
        8 => format!("%u8; {a} {d} 7 & << {c} ^ !;"),
        _ => format!("%u8; :f<x:word> -> word {{ x {b} + {c} ^ {d} -; }}; {a} :f !;"),
    }
}

fn exhaustive_state_source(body: &str) -> String {
    format!("%u8; [a::0]; 256 #{{ [b::0]; 256 #{{ {body} b 1 + -> b; }}; a 1 + -> a; }};")
}

fn assert_run_same(label: &str, original: &judecca::RunResult, optimized: &judecca::RunResult) {
    // Optimization is allowed to change work/fuel consumption; semantic
    // observations, effects, and error class are the contract here.
    assert_same(label, original, optimized);
}

#[test]
#[ignore = "G5-03 formal u8 state variants, composition, and snapshot corpus"]
fn g5_03_u8_state_composition_and_snapshot_exhaustive() {
    let cases = [
        ("~0", exhaustive_state_source("a b ~0 !;")),
        ("~1", exhaustive_state_source("a b ~1 !;")),
        ("~2", exhaustive_state_source("a b ~2 !;")),
        ("~3", exhaustive_state_source("a b ~3 !;")),
        (
            "snapshot-correction",
            exhaustive_state_source("@{ a b ~ 0 0 ~ - } !;"),
        ),
        (
            "composition",
            exhaustive_state_source("a b ~0 :drop; a b ~1 :drop; a b ~2 :drop; a b ~3 !;"),
        ),
    ];
    let mut total_state_runs = 0u64;
    let mut total_output_values = 0u64;
    for (label, source) in cases {
        let program = compile_source(&source)
            .unwrap_or_else(|error| panic!("G5-03 {label} source failed: {error}"));
        let (optimized, report) =
            optimize_program_with_profile(&program, OptimizationProfile::Release)
                .unwrap_or_else(|error| panic!("G5-03 {label} optimize failed: {error}"));
        if label == "snapshot-correction" {
            assert_eq!(
                report.snapshot_cancellations, 1,
                "snapshot pass did not fire"
            );
        }
        for state in 0..=u8::MAX {
            let original = run_bytecode(&program, state, 0, 5_000_000, TraceLevel::Off);
            let actual = run_bytecode(&optimized, state, 0, 5_000_000, TraceLevel::Off);
            assert_run_same(&format!("{label} state={state}"), &original, &actual);
            assert_eq!(
                original.output.len(),
                256 * 256,
                "output {label} state={state}"
            );
            total_state_runs += 1;
            total_output_values += original.output.len() as u64;
        }
    }
    assert_eq!(total_state_runs, 6 * 256);
    assert_eq!(total_output_values, 6 * 256 * 256 * 256);
    println!(
        "G5-03 PASS variants=4 snapshot=1 composition=1 all_pairs_per_state=65536 initial_states=256 state_runs={} output_values={}",
        total_state_runs,
        total_output_values
    );
}

fn assert_same(label: &str, original: &judecca::RunResult, optimized: &judecca::RunResult) {
    assert_eq!(optimized.output, original.output, "output {label}");
    assert_eq!(optimized.state, original.state, "state {label}");
    assert_eq!(optimized.epoch, original.epoch, "epoch {label}");
    assert_eq!(optimized.memory, original.memory, "memory {label}");
    assert_eq!(
        optimized.error.as_ref().map(|error| error.code.as_str()),
        original.error.as_ref().map(|error| error.code.as_str()),
        "error {label}"
    );
}

#[test]
#[ignore = "G5-02 formal 100,000-program x 16-state optimized differential corpus"]
fn g5_02_optimized_differential_100k_programs_x16_states_and_next_run() {
    let requested = std::env::var("JUDECCA_G5_COUNT")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(REQUIRED_PROGRAMS);
    assert_eq!(
        requested, REQUIRED_PROGRAMS,
        "formal G5-02 must execute the full required corpus"
    );

    let mut digests = HashSet::with_capacity(requested as usize);
    let mut comparisons = 0u64;
    let mut next_run_comparisons = 0u64;
    let mut total_cancellations = 0usize;

    for seed in 0..requested {
        let source = generated_source(seed);
        let original = compile_source(&source).unwrap_or_else(|error| {
            panic!("G5-02 generated program seed={seed} failed to compile: {error}")
        });
        assert!(
            digests.insert(original.digest),
            "G5-02 canonical digest collision at seed={seed}"
        );
        let (optimized, report) =
            optimize_program_with_profile(&original, OptimizationProfile::Release)
                .unwrap_or_else(|error| panic!("G5-02 optimizer seed={seed}: {error}"));
        total_cancellations += report.snapshot_cancellations;

        for state in INITIAL_STATES {
            let epoch = u64::from(seed);
            let original_run = run_bytecode(&original, state, epoch, DEFAULT_FUEL, TraceLevel::Off);
            let optimized_run =
                run_bytecode(&optimized, state, epoch, DEFAULT_FUEL, TraceLevel::Off);
            assert_same(
                &format!("seed={seed} state={state} first"),
                &original_run,
                &optimized_run,
            );
            comparisons += 1;

            let original_next = run_bytecode(
                &original,
                original_run.state,
                original_run.epoch,
                DEFAULT_FUEL,
                TraceLevel::Off,
            );
            let optimized_next = run_bytecode(
                &optimized,
                optimized_run.state,
                optimized_run.epoch,
                DEFAULT_FUEL,
                TraceLevel::Off,
            );
            assert_same(
                &format!("seed={seed} state={state} next"),
                &original_next,
                &optimized_next,
            );
            next_run_comparisons += 1;
        }
    }

    assert_eq!(digests.len(), requested as usize);
    assert_eq!(
        comparisons,
        u64::from(requested) * INITIAL_STATES.len() as u64
    );
    assert_eq!(next_run_comparisons, comparisons);
    println!(
        "G5-02 PASS programs={} states_per_program={} comparisons={} next_run_comparisons={} unique_digests={} snapshot_cancellations={}",
        requested,
        INITIAL_STATES.len(),
        comparisons,
        next_run_comparisons,
        digests.len(),
        total_cancellations
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn json_u128_array(values: &[u128]) -> String {
    let mut result = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            result.push(',');
        }
        result.push_str(&value.to_string());
    }
    result.push(']');
    result
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn cold_candidate_source(repeated_additions: usize) -> String {
    let mut body = String::from("x");
    for _ in 0..repeated_additions {
        body.push_str(" 1 +");
    }
    format!(
        "%u8; :step<x:word> -> word [dynamic] {{ {body} }};",
        body = body
    )
}

#[test]
#[ignore = "G5-05 current-host cold dynamic candidate timing corpus"]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn g5_05_cold_dynamic_candidate_profiles() {
    const SAMPLES: usize = 30;
    let base = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };")
        .expect("G5-05 base program must compile");

    for requested_nodes in [8usize, 32, 48] {
        let source = cold_candidate_source(requested_nodes);
        let mut actual_nodes = None;
        let mut build_validate_ns = Vec::with_capacity(SAMPLES);
        let mut activate_ns = Vec::with_capacity(SAMPLES);
        let mut cold_publish_call_ns = Vec::with_capacity(SAMPLES);
        let mut total_ns = Vec::with_capacity(SAMPLES);

        for sample in 0..SAMPLES {
            let mut runtime = NativeDynamicRuntime::new(base.clone(), 0, 0)
                .unwrap_or_else(|error| panic!("G5-05 runtime sample={sample}: {error}"));
            let total_start = Instant::now();
            let build_start = Instant::now();
            let candidate = runtime.code_build("step", &source).unwrap_or_else(|error| {
                panic!("G5-05 build nodes={requested_nodes} sample={sample}: {error}")
            });
            let approved = runtime
                .code_validate(&candidate, DynamicPolicy::default())
                .unwrap_or_else(|error| {
                    panic!("G5-05 validate nodes={requested_nodes} sample={sample}: {error}")
                });
            build_validate_ns.push(build_start.elapsed().as_nanos());
            actual_nodes.get_or_insert(candidate.nodes());
            assert_eq!(actual_nodes, Some(candidate.nodes()));

            let activate_start = Instant::now();
            runtime
                .code_activate("step", 0, approved)
                .unwrap_or_else(|error| {
                    panic!("G5-05 activate nodes={requested_nodes} sample={sample}: {error}")
                });
            activate_ns.push(activate_start.elapsed().as_nanos());

            let call_start = Instant::now();
            let result = runtime.call_live_scalar("step", &[4], DEFAULT_FUEL);
            cold_publish_call_ns.push(call_start.elapsed().as_nanos());
            assert_eq!(
                result.value,
                Some(4u64.wrapping_add(requested_nodes as u64) & 0xff)
            );
            assert!(
                result.error.is_none(),
                "G5-05 cold call error: {:?}",
                result.error
            );
            let stats = runtime.cache_stats();
            assert_eq!(
                stats.misses, 1,
                "G5-05 must compile one native entry per fresh runtime"
            );
            assert_eq!(stats.hits, 0, "G5-05 fresh runtime must not have warm hits");
            total_ns.push(total_start.elapsed().as_nanos());
        }

        assert_eq!(build_validate_ns.len(), SAMPLES);
        assert_eq!(activate_ns.len(), SAMPLES);
        assert_eq!(cold_publish_call_ns.len(), SAMPLES);
        assert_eq!(total_ns.len(), SAMPLES);
        println!(
            "G5-05 DATA {{\"requested_nodes\":{},\"actual_nodes\":{},\"samples\":{},\"build_validate_ns\":{},\"activate_ns\":{},\"cold_publish_call_ns\":{},\"total_ns\":{}}}",
            requested_nodes,
            actual_nodes.expect("candidate node count"),
            SAMPLES,
            json_u128_array(&build_validate_ns),
            json_u128_array(&activate_ns),
            json_u128_array(&cold_publish_call_ns),
            json_u128_array(&total_ns),
        );
    }
}

fn churn_candidate_source(zero_additions: usize) -> String {
    let mut body = String::from("x 1 +");
    for _ in 0..zero_additions {
        body.push_str(" 0 +");
    }
    format!(
        "%u8; :step<x:word> -> word [dynamic] {{ {body} }};",
        body = body
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn json_usize_array(values: &[usize]) -> String {
    let mut result = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            result.push(',');
        }
        result.push_str(&value.to_string());
    }
    result.push(']');
    result
}
#[test]
#[ignore = "G5-05/B14 dynamic patch churn preparation corpus"]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn g5_b14_dynamic_patch_churn_profiles() {
    use std::collections::HashSet;

    let base = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };")
        .expect("B14 base program must compile");
    for count in [1usize, 10, 100, 1_000] {
        let mut runtime = NativeDynamicRuntime::new(base.clone(), 0, 0)
            .unwrap_or_else(|error| panic!("B14 runtime count={count}: {error}"));
        let mut digests = HashSet::with_capacity(count);
        let start = Instant::now();
        for index in 0..count {
            let source = churn_candidate_source(index);
            let candidate = runtime
                .code_build("step", &source)
                .unwrap_or_else(|error| panic!("B14 build count={count} index={index}: {error}"));
            assert!(
                digests.insert(candidate.digest()),
                "B14 digest collision index={index}"
            );
            let approved = runtime
                .code_validate(&candidate, DynamicPolicy::default())
                .unwrap_or_else(|error| {
                    panic!("B14 validate count={count} index={index}: {error}")
                });
            let revision = runtime.revision("step").unwrap();
            assert_eq!(revision, index as u64);
            runtime
                .code_activate("step", revision, approved)
                .unwrap_or_else(|error| {
                    panic!("B14 activate count={count} index={index}: {error}")
                });
            let result = runtime.call_live_scalar("step", &[4], DEFAULT_FUEL);
            assert_eq!(result.value, Some(5));
            assert!(result.error.is_none(), "B14 call error: {:?}", result.error);
        }
        let stats = runtime.cache_stats();
        assert_eq!(digests.len(), count);
        assert_eq!(runtime.revision("step").unwrap(), count as u64);
        assert_eq!(stats.misses, count as u64);
        assert_eq!(stats.hits, 0);
        println!(
            "B14 DATA {{\"activations\":{},\"unique_digests\":{},\"final_revision\":{},\"cache_misses\":{},\"cache_hits\":{},\"elapsed_ns\":{}}}",
            count,
            digests.len(),
            runtime.revision("step").unwrap(),
            stats.misses,
            stats.hits,
            start.elapsed().as_nanos(),
        );
    }
}

#[test]
#[ignore = "G5-05/P09 cache and guard pressure preparation corpus"]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn g5_b16_cache_guard_pressure_profiles() {
    const STATE_VARIANTS: usize = 256;
    const UNIQUE_DYNAMIC_ARTIFACTS: usize = 16;
    const CYCLE_REPLACEMENTS: usize = 256;

    fn candidate_source(zero_additions: usize) -> String {
        let mut body = String::from("x 1 +");
        for _ in 0..zero_additions {
            body.push_str(" 0 +");
        }
        format!(
            "%u8; :step<x:word> -> word [dynamic] {{ {body} }};",
            body = body
        )
    }

    let empty = judecca::memory::RegionSnapshot::empty(judecca::memory::RegionId(0));
    let base = compile_source(
        "%u8; :fixed<x:word> -> word { x 2 +; }; :step<x:word> -> word [dynamic] { x 1 ~; };",
    )
    .expect("B16 base program must compile");
    let fixed_artifact = NativeProgramArtifact::prepare_for_entry(&base, "fixed")
        .expect("B16 fixed artifact must prepare");
    let dynamic_artifact = NativeProgramArtifact::prepare_for_entry(&base, "step")
        .expect("B16 dynamic artifact must prepare");

    let mut cache = NativeCodeCache::new(1 << 20);
    let fixed = cache
        .execute_artifact_word_function(&fixed_artifact, "fixed", &[4], 0, 0, &empty)
        .expect("B16 fixed entry must execute");
    assert_eq!(fixed.value, 6);
    let static_entry_count = cache.stats().entries;
    let static_code_bytes = cache.stats().cached_code_bytes;
    assert_eq!(static_entry_count, 1);

    for state in 0..=u8::MAX {
        let result = cache
            .execute_artifact_dynamic_word_function(
                &dynamic_artifact,
                "step",
                &[4],
                state,
                0,
                &empty,
            )
            .unwrap_or_else(|error| panic!("B16 state={state} native call: {error}"));
        let expected_value = ((u16::from(state) + 5) & 0xff) as u8;
        let expected_state = ((u16::from(state) * 5 + 1) & 0xff) as u8;
        assert_eq!(result.value, expected_value, "B16 state={state} value");
        assert_eq!(result.state, expected_state, "B16 state={state} next state");
        assert_eq!(result.epoch, 1, "B16 state={state} epoch");
    }
    let hot_stats = cache.stats();
    assert_eq!(
        hot_stats.misses, 2,
        "one static and one dynamic canonical miss"
    );
    assert_eq!(hot_stats.hits, (STATE_VARIANTS - 1) as u64);
    let hot_dynamic_entries = hot_stats.entries - static_entry_count;
    assert_eq!(
        hot_dynamic_entries, 1,
        "state values must not create exact-state entries"
    );
    assert!(hot_dynamic_entries <= 8);

    let metered = cache
        .execute_artifact_dynamic_word_function_with_fuel(
            &dynamic_artifact,
            "step",
            &[4],
            7,
            0,
            &empty,
            100,
        )
        .expect("B16 metered dynamic call");
    assert_eq!(metered.value, 12);
    let polled = cache
        .execute_artifact_dynamic_word_function_with_poll(
            &dynamic_artifact,
            "step",
            &[4],
            8,
            0,
            &empty,
            1_000,
        )
        .expect("B16 polled dynamic call");
    assert_eq!(polled.value, 13);
    let profile_stats = cache.stats();
    let profile_entry_count = profile_stats.entries - static_entry_count;
    assert_eq!(profile_entry_count, 3);

    let mut unique_digests = HashSet::with_capacity(UNIQUE_DYNAMIC_ARTIFACTS);
    let unique_start = Instant::now();
    for index in 1..=UNIQUE_DYNAMIC_ARTIFACTS {
        let program = compile_source(&candidate_source(index))
            .unwrap_or_else(|error| panic!("B16 unique candidate {index}: {error}"));
        let artifact = NativeProgramArtifact::prepare_for_entry(&program, "step")
            .unwrap_or_else(|error| panic!("B16 unique artifact {index}: {error}"));
        assert!(
            unique_digests.insert(artifact.digest()),
            "B16 canonical digest collision at unique candidate {index}"
        );
        let result = cache
            .execute_artifact_dynamic_word_function(&artifact, "step", &[4], 0, 0, &empty)
            .unwrap_or_else(|error| panic!("B16 unique candidate {index} native call: {error}"));
        assert_eq!(result.value, 5);
    }
    assert_eq!(unique_digests.len(), UNIQUE_DYNAMIC_ARTIFACTS);
    let before_clear = cache.stats();
    let expected_dynamic_entries = profile_entry_count + UNIQUE_DYNAMIC_ARTIFACTS;
    assert_eq!(
        before_clear.entries,
        static_entry_count + expected_dynamic_entries
    );
    assert!(before_clear.cached_code_bytes > static_code_bytes);

    let removed_dynamic = cache.clear_dynamic();
    let after_clear = cache.stats();
    assert_eq!(removed_dynamic, expected_dynamic_entries);
    assert_eq!(after_clear.entries, static_entry_count);
    assert_eq!(after_clear.cached_code_bytes, static_code_bytes);
    let fixed_after_clear = cache
        .execute_artifact_word_function(&fixed_artifact, "fixed", &[4], 0, 0, &empty)
        .expect("B16 static entry must remain after dynamic clear");
    assert_eq!(fixed_after_clear.value, 6);
    assert_eq!(cache.stats().entries, static_entry_count);

    let mut tiny = NativeCodeCache::new(1);
    let tiny_result = tiny
        .execute_artifact_dynamic_word_function(&dynamic_artifact, "step", &[4], 0, 0, &empty)
        .expect("B16 quota-bypassed entry must still execute");
    assert_eq!(tiny_result.value, 5);
    let tiny_stats = tiny.stats();
    assert_eq!(tiny_stats.entries, 0);
    assert_eq!(tiny_stats.cached_code_bytes, 0);
    assert_eq!(tiny_stats.bypassed_inserts, 1);

    let mut cycle_cache = NativeCodeCache::new(1 << 20);
    let cycle_fixed = cycle_cache
        .execute_artifact_word_function(&fixed_artifact, "fixed", &[4], 0, 0, &empty)
        .expect("B16 cycle static entry");
    assert_eq!(cycle_fixed.value, 6);
    let cycle_baseline = cycle_cache.stats();
    let cycle_start = Instant::now();
    for index in 1..=CYCLE_REPLACEMENTS {
        let program = compile_source(&candidate_source(index))
            .unwrap_or_else(|error| panic!("B16 cycle candidate {index}: {error}"));
        let artifact = NativeProgramArtifact::prepare_for_entry(&program, "step")
            .unwrap_or_else(|error| panic!("B16 cycle artifact {index}: {error}"));
        let result = cycle_cache
            .execute_artifact_dynamic_word_function(&artifact, "step", &[4], 0, 0, &empty)
            .unwrap_or_else(|error| panic!("B16 cycle candidate {index} native call: {error}"));
        assert_eq!(result.value, 5);
        assert_eq!(cycle_cache.clear_dynamic(), 1);
        let stats = cycle_cache.stats();
        assert_eq!(stats.entries, cycle_baseline.entries);
        assert_eq!(stats.cached_code_bytes, cycle_baseline.cached_code_bytes);
    }
    let cycle_final = cycle_cache.stats();
    assert_eq!(cycle_final.entries, cycle_baseline.entries);
    assert_eq!(
        cycle_final.cached_code_bytes,
        cycle_baseline.cached_code_bytes
    );

    println!(
        "B16 DATA {{\"state_variants\":{},\"hot_dynamic_entries\":{},\"profile_entries\":{},\"unique_dynamic_artifacts\":{},\"entries_before_clear\":{},\"dynamic_removed\":{},\"entries_after_clear\":{},\"static_code_bytes\":{},\"code_bytes_before_clear\":{},\"code_bytes_after_clear\":{},\"tiny_entries\":{},\"tiny_bypassed_inserts\":{},\"cycle_replacements\":{},\"cycle_final_entries\":{},\"cycle_final_code_bytes\":{},\"cycle_elapsed_ns\":{},\"unique_elapsed_ns\":{},\"guard_model\":\"canonical_artifact_and_profile_key_no_exact_state_specialization\"}}",
        STATE_VARIANTS,
        hot_dynamic_entries,
        profile_entry_count,
        unique_digests.len(),
        before_clear.entries,
        removed_dynamic,
        after_clear.entries,
        static_code_bytes,
        before_clear.cached_code_bytes,
        after_clear.cached_code_bytes,
        tiny_stats.entries,
        tiny_stats.bypassed_inserts,
        CYCLE_REPLACEMENTS,
        cycle_final.entries,
        cycle_final.cached_code_bytes,
        cycle_start.elapsed().as_nanos(),
        unique_start.elapsed().as_nanos(),
    );
}

#[test]
#[ignore = "G5-05/P10 recording cost preparation corpus"]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn g5_b15_recording_profiles() {
    const SAMPLES: usize = 30;
    let mut source = String::from("%u8; 4");
    for _ in 0..64 {
        source.push_str(" 1 +");
    }
    source.push_str(" !;");
    let program = compile_source(&source).expect("B15 VM source must compile");
    let expected = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(expected.error.is_none());

    let mut vm_off_ns = Vec::with_capacity(SAMPLES);
    let mut vm_events_ns = Vec::with_capacity(SAMPLES);
    let mut vm_full_ns = Vec::with_capacity(SAMPLES);
    let mut vm_events_bytes = Vec::with_capacity(SAMPLES);
    let mut vm_full_bytes = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        vm_off_ns.push(start.elapsed().as_nanos());
        assert_eq!(run.output, expected.output);
        assert_eq!(run.state, expected.state);
        assert_eq!(run.epoch, expected.epoch);

        let start = Instant::now();
        let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Events);
        let record = judecca::TraceRecord::from_run(TraceLevel::Events, &program, 7, 0, &run)
            .expect("B15 events record");
        let encoded = record.to_bytes().expect("B15 events serialization");
        vm_events_ns.push(start.elapsed().as_nanos());
        vm_events_bytes.push(encoded.len());
        assert_eq!(run.output, expected.output);
        assert_eq!(run.state, expected.state);
        assert_eq!(run.epoch, expected.epoch);

        let start = Instant::now();
        let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Full);
        let record = judecca::TraceRecord::from_run(TraceLevel::Full, &program, 7, 0, &run)
            .expect("B15 full record");
        let encoded = record.to_bytes().expect("B15 full serialization");
        vm_full_ns.push(start.elapsed().as_nanos());
        vm_full_bytes.push(encoded.len());
        assert_eq!(run.output, expected.output);
        assert_eq!(run.state, expected.state);
        assert_eq!(run.epoch, expected.epoch);
    }

    let dynamic_program = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };")
        .expect("B15 native dynamic source must compile");
    let mut native_off =
        NativeDynamicRuntime::new(dynamic_program.clone(), 0, 0).expect("B15 native off runtime");
    let warm = native_off.call_live_scalar("step", &[4], DEFAULT_FUEL);
    assert_eq!(warm.value, Some(5));
    assert!(warm.error.is_none());
    let mut native_off_ns = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        let result = native_off.call_live_scalar("step", &[4], DEFAULT_FUEL);
        native_off_ns.push(start.elapsed().as_nanos());
        assert_eq!(result.value, Some(5));
        assert!(result.error.is_none());
    }
    let off_stats = native_off.cache_stats();
    assert_eq!(off_stats.misses, 1);
    assert!(off_stats.hits >= SAMPLES as u64);

    let mut native_events =
        NativeDynamicRuntime::new(dynamic_program, 0, 0).expect("B15 native events runtime");
    let warm = native_events.call_live_scalar("step", &[4], DEFAULT_FUEL);
    assert_eq!(warm.value, Some(5));
    assert!(warm.error.is_none());
    let mut native_events_ns = Vec::with_capacity(SAMPLES);
    let mut native_event_bytes = Vec::with_capacity(SAMPLES);
    let mut native_event_counts = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        native_events.begin_trace().expect("B15 begin native trace");
        let result = native_events.call_live_scalar("step", &[4], DEFAULT_FUEL);
        let record = native_events.take_trace().expect("B15 take native trace");
        let encoded = record.to_bytes().expect("B15 native trace serialization");
        native_events_ns.push(start.elapsed().as_nanos());
        native_event_bytes.push(encoded.len());
        native_event_counts.push(record.events.len());
        assert_eq!(result.value, Some(5));
        assert!(result.error.is_none());
    }
    let event_stats = native_events.cache_stats();
    assert_eq!(event_stats.misses, 1);
    assert!(event_stats.hits >= SAMPLES as u64);
    assert!(native_event_counts.iter().all(|count| *count == 1));

    println!(
        "B15 DATA {{\"samples\":{},\"vm_off_ns\":{},\"vm_events_ns\":{},\"vm_full_ns\":{},\"vm_events_bytes\":{},\"vm_full_bytes\":{},\"native_off_ns\":{},\"native_events_ns\":{},\"native_event_bytes\":{},\"native_event_counts\":{}}}",
        SAMPLES,
        json_u128_array(&vm_off_ns),
        json_u128_array(&vm_events_ns),
        json_u128_array(&vm_full_ns),
        json_usize_array(&vm_events_bytes),
        json_usize_array(&vm_full_bytes),
        json_u128_array(&native_off_ns),
        json_u128_array(&native_events_ns),
        json_usize_array(&native_event_bytes),
        json_usize_array(&native_event_counts),
    );
}

#[test]
fn b05_sort_and_b08_region_tree_match_vm_oracle_and_native() {
    use judecca::{
        memory::{RegionId, RegionSnapshot},
        native_engine::{
            execute_program_main_with_fuel_profile, execute_program_main_with_poll_profile,
        },
        oracle_run, parse,
    };

    let fixtures = [
        ("B05-sort", include_str!("../examples/sort.jud")),
        ("B08-region-tree", include_str!("../examples/region_tree.jud")),
    ];

    for (label, source) in fixtures {
        let ast = parse(source).unwrap_or_else(|err| panic!("{label} parse failed: {err}"));
        let program =
            compile_source(source).unwrap_or_else(|err| panic!("{label} compile failed: {err}"));
        let (optimized, _) = optimize_program_with_profile(&program, OptimizationProfile::Release)
            .unwrap_or_else(|err| panic!("{label} optimize failed: {err}"));

        let vm_raw = run_bytecode(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert!(vm_raw.error.is_none(), "{label} VM error: {:?}", vm_raw.error);

        let vm_opt = run_bytecode(&optimized, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_same(&format!("{label} vm_opt"), &vm_raw, &vm_opt);

        let oracle = oracle_run(&ast, 0, 0, DEFAULT_FUEL);
        assert_same(&format!("{label} oracle"), &vm_raw, &oracle);

        // Verify all region allocations were reclaimed (no live handles left).
        assert_eq!(
            vm_raw
                .memory
                .slots
                .iter()
                .filter(|slot| slot.value.is_some())
                .count(),
            0,
            "{label} leaked live region slots"
        );

        let initial_mem = RegionSnapshot::empty(RegionId(0));
        let native_fuel = execute_program_main_with_fuel_profile(
            &optimized,
            0,
            0,
            &initial_mem,
            DEFAULT_FUEL,
            OptimizationProfile::Release,
        )
        .unwrap_or_else(|err| panic!("{label} native fuel failed: {err}"));
        assert_eq!(native_fuel.output, vm_raw.output, "{label} native fuel output");
        assert_eq!(native_fuel.state, vm_raw.state, "{label} native fuel state");
        assert_eq!(native_fuel.epoch, vm_raw.epoch, "{label} native fuel epoch");
        assert_eq!(native_fuel.memory, vm_raw.memory, "{label} native fuel memory");

        let native_poll = execute_program_main_with_poll_profile(
            &optimized,
            0,
            0,
            &initial_mem,
            DEFAULT_FUEL,
            OptimizationProfile::Release,
        )
        .unwrap_or_else(|err| panic!("{label} native poll failed: {err}"));
        assert_eq!(native_poll.output, vm_raw.output, "{label} native poll output");
        assert_eq!(native_poll.state, vm_raw.state, "{label} native poll state");
        assert_eq!(native_poll.epoch, vm_raw.epoch, "{label} native poll epoch");
        assert_eq!(native_poll.memory, vm_raw.memory, "{label} native poll memory");
    }
}
