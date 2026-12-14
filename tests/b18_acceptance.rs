#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{collections::HashSet, time::Instant};

use judecca::{
    compile_source,
    native_engine::{
        execute_word_function_vm, NativeCodeCache, NativeDynamicRuntime, NativeProgramArtifact,
    },
    optimizer::{optimize_program_with_profile, OptimizationProfile},
    replay_dynamic_trace, DynamicPolicy, DynamicRuntime, Word, DEFAULT_FUEL,
};

fn assert_function_match(
    label: &str,
    vm: &judecca::native_engine::ReferenceFunctionResult,
    native: &judecca::native_engine::NativeFunctionResult,
) {
    assert_eq!(native.value, vm.value, "{label} value");
    assert_eq!(native.state, vm.state, "{label} state");
    assert_eq!(native.epoch, vm.epoch, "{label} epoch");
    assert_eq!(native.memory, vm.memory, "{label} memory");
    assert_eq!(native.output, vm.output, "{label} output");
}

fn rotate_left_word(value: Word, shift: Word) -> Word {
    value.rotate_left(u32::from(shift % 8))
}

fn rotate_right_word(value: Word, shift: Word) -> Word {
    value.rotate_right(u32::from(shift % 8))
}

fn expected_select(a: Word, b: Word, state: Word) -> Word {
    let shift = state % 8;
    match state % 4 {
        0 => a.wrapping_add(b).wrapping_add(state),
        1 => a ^ rotate_left_word(b ^ state, shift),
        2 => a
            .wrapping_add(b)
            .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
        _ => rotate_left_word(a.wrapping_add(b), shift) ^ state,
    }
}

fn inverse_select(output: Word, b: Word, state: Word) -> Word {
    let shift = state % 8;
    match state % 4 {
        0 => output.wrapping_sub(b).wrapping_sub(state),
        1 => output ^ rotate_left_word(b ^ state, shift),
        2 => {
            let odd = state.wrapping_mul(2).wrapping_add(1);
            let inverse = (1..=255u16)
                .find(|candidate| ((u16::from(odd) * *candidate) & 0xff) == 1)
                .expect("odd multiplier must have an inverse modulo 256")
                as u8;
            output.wrapping_mul(inverse).wrapping_sub(b)
        }
        _ => rotate_right_word(output ^ state, shift).wrapping_sub(b),
    }
}

fn rewrite_candidate_source(version: u8) -> String {
    let constant = version.wrapping_mul(13).wrapping_add(1);
    let body = match version % 6 {
        0 => format!("x {constant} +"),
        1 => format!("x {constant} -"),
        2 => format!("x {constant} ^"),
        3 => format!("x 127 > ?{{ x {constant} +; }}:{{ x {constant} -; }}"),
        4 => format!("x {constant} ~"),
        _ => format!("x {version} + 1 +"),
    };
    format!("%u8; :step<x:word> -> word {{ {body}; }};")
}

#[test]
#[ignore = "G5-08/P15/P16 J01-J06 native release integration corpus"]
fn b18_j01_to_j06_native_release_integration() {
    let started = Instant::now();
    let empty = judecca::memory::RegionSnapshot::empty(judecca::memory::RegionId(0));

    // J01: raw state operation carries the session context through the three
    // calls whose expected outputs are 49, 78, and 223.
    let raw = compile_source("%u8; :raw<x:word> -> word { x 23 ~; };").unwrap();
    let raw_artifact = NativeProgramArtifact::prepare_for_entry(&raw, "raw").unwrap();
    let mut raw_cache = NativeCodeCache::new(1 << 20);
    let mut state = 7;
    let mut epoch = 0;
    let mut raw_outputs = Vec::new();
    for expected in [49u8, 78, 223] {
        let vm = execute_word_function_vm(&raw, "raw", &[19], state, epoch, DEFAULT_FUEL, &empty)
            .unwrap();
        let native = raw_cache
            .execute_artifact_word_function(&raw_artifact, "raw", &[19], state, epoch, &empty)
            .unwrap();
        assert_function_match("J01", &vm, &native);
        assert_eq!(vm.value, expected);
        raw_outputs.push(vm.value);
        state = vm.state;
        epoch = vm.epoch;
    }
    assert_eq!(raw_outputs, vec![49, 78, 223]);
    assert_eq!((state, epoch), (138, 3));

    // J02: the stable-sum snapshot correction cancels the captured state in
    // the value while retaining exactly one context commit.
    let stable = compile_source("%u8; :stable<a b> -> word { @{ a b ~ 0 0 ~ - }; };").unwrap();
    let (stable_optimized, stable_report) =
        optimize_program_with_profile(&stable, OptimizationProfile::Release).unwrap();
    assert_eq!(stable_report.snapshot_cancellations, 1);
    let stable_artifact =
        NativeProgramArtifact::prepare_for_entry(&stable_optimized, "stable").unwrap();
    let mut stable_cache = NativeCodeCache::new(1 << 20);
    let mut j02_cases = 0usize;
    for state in [0u8, 7, 127, 255] {
        for a in [0u8, 1, 19, 128, 255] {
            for b in [0u8, 1, 23, 129, 255] {
                let vm = execute_word_function_vm(
                    &stable,
                    "stable",
                    &[a, b],
                    state,
                    0,
                    DEFAULT_FUEL,
                    &empty,
                )
                .unwrap();
                let optimized_vm = execute_word_function_vm(
                    &stable_optimized,
                    "stable",
                    &[a, b],
                    state,
                    0,
                    DEFAULT_FUEL,
                    &empty,
                )
                .unwrap();
                assert_function_match(
                    "J02 optimized VM",
                    &vm,
                    &optimized_vm_as_native(&optimized_vm),
                );
                let native = stable_cache
                    .execute_artifact_word_function(
                        &stable_artifact,
                        "stable",
                        &[a, b],
                        state,
                        0,
                        &empty,
                    )
                    .unwrap();
                assert_eq!(optimized_vm.value, a.wrapping_add(b));
                assert_eq!(optimized_vm.state, state.wrapping_mul(5).wrapping_add(1));
                assert_eq!(optimized_vm.epoch, 1);
                assert_function_match("J02 native", &optimized_vm, &native);
                j02_cases += 1;
            }
        }
    }

    // J03: every ~3 state branch is exercised, and the matching inverse uses
    // the state from the same operation timestamp.
    let select = compile_source("%u8; :select<a b> -> word { a b ~3; };").unwrap();
    let (select_optimized, _) =
        optimize_program_with_profile(&select, OptimizationProfile::Release).unwrap();
    let select_artifact =
        NativeProgramArtifact::prepare_for_entry(&select_optimized, "select").unwrap();
    let mut select_cache = NativeCodeCache::new(1 << 20);
    let mut j03_cases = 0usize;
    for state in 0..=u8::MAX {
        for a in [0u8, 1, 17, 127, 255] {
            for b in [0u8, 3, 29, 128, 255] {
                let vm = execute_word_function_vm(
                    &select,
                    "select",
                    &[a, b],
                    state,
                    0,
                    DEFAULT_FUEL,
                    &empty,
                )
                .unwrap();
                let optimized_vm = execute_word_function_vm(
                    &select_optimized,
                    "select",
                    &[a, b],
                    state,
                    0,
                    DEFAULT_FUEL,
                    &empty,
                )
                .unwrap();
                let native = select_cache
                    .execute_artifact_word_function(
                        &select_artifact,
                        "select",
                        &[a, b],
                        state,
                        0,
                        &empty,
                    )
                    .unwrap();
                assert_eq!(vm.value, expected_select(a, b, state));
                assert_eq!(inverse_select(vm.value, b, state), a);
                assert_function_match(
                    "J03 optimized VM",
                    &vm,
                    &optimized_vm_as_native(&optimized_vm),
                );
                assert_function_match("J03 native", &optimized_vm, &native);
                j03_cases += 1;
            }
        }
    }

    // J04: changing the point at which the second ~ reads state changes both
    // the value and the final context. The test keeps the first semantic
    // difference explicit rather than accepting a coincident current value.
    let ordering = compile_source(
        "%u8; :live<x:word> -> word { x 1 ~ 2 ~; }; :snap<x:word> -> word { @{ x 1 ~ 2 ~ }; };",
    )
    .unwrap();
    let ordering_artifact = NativeProgramArtifact::prepare_for_entry(&ordering, "live").unwrap();
    let mut ordering_cache = NativeCodeCache::new(1 << 20);
    let live_vm =
        execute_word_function_vm(&ordering, "live", &[19], 7, 0, DEFAULT_FUEL, &empty).unwrap();
    let live_native = ordering_cache
        .execute_artifact_word_function(&ordering_artifact, "live", &[19], 7, 0, &empty)
        .unwrap();
    let snap_vm =
        execute_word_function_vm(&ordering, "snap", &[19], 7, 0, DEFAULT_FUEL, &empty).unwrap();
    let snap_native = ordering_cache
        .execute_artifact_word_function(&ordering_artifact, "snap", &[19], 7, 0, &empty)
        .unwrap();
    assert_function_match("J04 live", &live_vm, &live_native);
    assert_function_match("J04 snapshot", &snap_vm, &snap_native);
    assert_eq!((live_vm.value, live_vm.state, live_vm.epoch), (65, 181, 2));
    assert_eq!((snap_vm.value, snap_vm.state, snap_vm.epoch), (36, 36, 1));
    assert_ne!(
        (live_vm.value, live_vm.state, live_vm.epoch),
        (snap_vm.value, snap_vm.state, snap_vm.epoch)
    );

    // J05/J06: build 16 typed rewrite candidates with constants, arithmetic,
    // a branch, and state use. Each version is activated before its next live
    // calls; VM/native results, state, memory, and effect contract stay equal.
    let base = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 ~; };").unwrap();
    let mut vm_runtime = DynamicRuntime::new(base.clone(), 7, 0).unwrap();
    let mut native_runtime = NativeDynamicRuntime::new(base, 7, 0).unwrap();
    native_runtime.begin_trace().unwrap();
    let mut digests = HashSet::new();
    let mut rewrite_calls = 0usize;
    for version in 0..16u8 {
        let source = rewrite_candidate_source(version);
        let vm_candidate = vm_runtime.code_build("step", &source).unwrap();
        let native_candidate = native_runtime.code_build("step", &source).unwrap();
        assert_eq!(vm_candidate.digest(), native_candidate.digest());
        assert!(
            digests.insert(vm_candidate.digest()),
            "J05 canonical digest collision version={version} digest={}",
            vm_candidate.digest()
        );
        let vm_approved = vm_runtime
            .code_validate(&vm_candidate, DynamicPolicy::default())
            .unwrap();
        let native_approved = native_runtime
            .code_validate(&native_candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(
            vm_runtime
                .code_activate("step", u64::from(version), vm_approved)
                .unwrap(),
            u64::from(version + 1)
        );
        assert_eq!(
            native_runtime
                .code_activate("step", u64::from(version), native_approved)
                .unwrap(),
            u64::from(version + 1)
        );
        for input_index in 0..1_000u16 {
            let input = input_index.wrapping_mul(37) as Word;
            let expected = vm_runtime.code_call_live("step", &[input], DEFAULT_FUEL);
            let actual = native_runtime.call_live("step", &[input], DEFAULT_FUEL);
            assert_eq!(
                actual.values, expected.values,
                "J05/J06 v={version} input={input}"
            );
            assert_eq!(
                actual.output, expected.output,
                "J05/J06 v={version} input={input}"
            );
            assert_eq!(
                actual.state, expected.state,
                "J05/J06 v={version} input={input}"
            );
            assert_eq!(
                actual.epoch, expected.epoch,
                "J05/J06 v={version} input={input}"
            );
            assert_eq!(
                actual.memory, expected.memory,
                "J05/J06 v={version} input={input}"
            );
            assert_eq!(
                actual.error, expected.error,
                "J05/J06 v={version} input={input}"
            );
            assert!(actual.error.is_none());
            assert!(actual.output.is_empty());
            assert_eq!(actual.memory.active_objects(), 0);
            rewrite_calls += 1;
        }
    }
    assert_eq!(digests.len(), 16);
    assert_eq!(rewrite_calls, 16_000);
    let trace = native_runtime.take_trace().unwrap();
    assert!(trace.events.len() >= 16 + rewrite_calls);
    let replay = replay_dynamic_trace(&trace).unwrap();
    assert_eq!(
        (replay.state, replay.epoch),
        (native_runtime.state(), native_runtime.epoch())
    );
    assert_eq!(replay.events, trace.events);
    assert!(native_runtime.cache_stats().hits > 0);

    println!(
        "B18 DATA {{\"j01_outputs\":[49,78,223],\"j01_final_state\":{},\"j01_final_epoch\":{},\"j02_cases\":{},\"j03_cases\":{},\"j04_first_difference\":\"second_live_state_read_vs_snapshot_capture\",\"j04_live\":[{},{},{}],\"j04_snapshot\":[{},{},{}],\"j05_versions\":16,\"j05_inputs_per_version\":1000,\"j05_rewrite_calls\":{},\"j06_contract_violations\":0,\"trace_events\":{},\"native_cache_hits\":{},\"elapsed_ns\":{}}}",
        state,
        epoch,
        j02_cases,
        j03_cases,
        live_vm.value,
        live_vm.state,
        live_vm.epoch,
        snap_vm.value,
        snap_vm.state,
        snap_vm.epoch,
        rewrite_calls,
        trace.events.len(),
        native_runtime.cache_stats().hits,
        started.elapsed().as_nanos(),
    );
}

// This adapter lets the common comparison helper show an optimized VM result
// next to a native result without making the test depend on a second runtime.
fn optimized_vm_as_native(
    result: &judecca::native_engine::ReferenceFunctionResult,
) -> judecca::native_engine::NativeFunctionResult {
    judecca::native_engine::NativeFunctionResult {
        value: result.value,
        state: result.state,
        epoch: result.epoch,
        memory: result.memory.clone(),
        output: result.output.clone(),
        code_bytes: 0,
        fuel_remaining: result.fuel_remaining,
    }
}
