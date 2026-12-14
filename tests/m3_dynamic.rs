use judecca::{
    compile_source, deserialize_bytecode, replay_dynamic_trace, serialize_bytecode, DynamicBinary,
    DynamicCompare, DynamicOp, DynamicPolicy, DynamicRuntime, Word, DEFAULT_FUEL,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use judecca::native_engine::NativeDynamicRuntime;

fn candidate_ops(version: u8) -> Vec<DynamicOp> {
    let constant = version.wrapping_mul(13).wrapping_add(1);
    match version % 6 {
        0 => vec![
            DynamicOp::argument(0),
            DynamicOp::word(constant),
            DynamicOp::binary(DynamicBinary::Add),
        ],
        1 => vec![
            DynamicOp::argument(0),
            DynamicOp::word(constant),
            DynamicOp::binary(DynamicBinary::Sub),
        ],
        2 => vec![
            DynamicOp::argument(0),
            DynamicOp::word(constant),
            DynamicOp::binary(DynamicBinary::Xor),
        ],
        3 => vec![
            DynamicOp::argument(0),
            DynamicOp::word(127),
            DynamicOp::compare(DynamicCompare::Greater),
            DynamicOp::branch(
                vec![
                    DynamicOp::argument(0),
                    DynamicOp::word(constant),
                    DynamicOp::binary(DynamicBinary::Add),
                ],
                vec![
                    DynamicOp::argument(0),
                    DynamicOp::word(constant),
                    DynamicOp::binary(DynamicBinary::Sub),
                ],
            ),
        ],
        4 => vec![
            DynamicOp::argument(0),
            DynamicOp::word(constant),
            DynamicOp::state(version % 4),
        ],
        _ => vec![
            DynamicOp::repeat(
                2,
                vec![
                    DynamicOp::word(1),
                    DynamicOp::word(1),
                    DynamicOp::binary(DynamicBinary::Add),
                    DynamicOp::Drop,
                ],
            ),
            DynamicOp::argument(0),
        ],
    }
}

fn activate_vm(runtime: &mut DynamicRuntime, version: u8) {
    let mut builder = runtime.code_builder("step").unwrap();
    for operation in candidate_ops(version) {
        builder.emit(operation);
    }
    let candidate = builder.build().unwrap();
    let approved = runtime
        .code_validate(&candidate, DynamicPolicy::default())
        .unwrap();
    runtime
        .code_activate("step", u64::from(version), approved)
        .unwrap();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn activate_native(runtime: &mut NativeDynamicRuntime, version: u8) {
    let mut builder = runtime.code_builder("step").unwrap();
    for operation in candidate_ops(version) {
        builder.emit(operation);
    }
    let candidate = builder.build().unwrap();
    let approved = runtime
        .code_validate(&candidate, DynamicPolicy::default())
        .unwrap();
    runtime
        .code_activate("step", u64::from(version), approved)
        .unwrap();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn dynamic_rewrite_stream_differentially_replays() {
    let program = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 ~; };").unwrap();
    let mut vm = DynamicRuntime::new(program.clone(), 7, 0).unwrap();
    let mut native = NativeDynamicRuntime::new(program, 7, 0).unwrap();
    native.begin_trace().unwrap();

    for version in 0..16u8 {
        activate_vm(&mut vm, version);
        activate_native(&mut native, version);

        for input_index in 0..1_000u16 {
            let input = input_index.wrapping_mul(37) as Word;
            let expected = vm.code_call_live("step", &[input], DEFAULT_FUEL);
            let actual = native.call_live("step", &[input], DEFAULT_FUEL);
            assert_eq!(
                actual.values, expected.values,
                "version={version} input={input}"
            );
            assert_eq!(
                actual.output, expected.output,
                "version={version} input={input}"
            );
            assert_eq!(
                actual.state, expected.state,
                "version={version} input={input}"
            );
            assert_eq!(
                actual.epoch, expected.epoch,
                "version={version} input={input}"
            );
            assert_eq!(
                actual.error.as_ref().map(|error| error.code.as_str()),
                expected.error.as_ref().map(|error| error.code.as_str()),
                "version={version} input={input}"
            );
        }
    }

    let trace = native.take_trace().unwrap();
    assert!(trace.events.len() >= 16 + 16_000);
    let replay = replay_dynamic_trace(&trace).unwrap();
    assert_eq!(
        (replay.state, replay.epoch),
        (native.state(), native.epoch())
    );
    assert_eq!(replay.events, trace.events);
    assert!(native.cache_stats().hits > 0);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn native_dynamic_artifact_candidate_activates_next_live_call() {
    let base = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();
    let artifact_source =
        compile_source("%u8; :step<x:word> -> word [dynamic] { x 11 +; }; 0 :step !;").unwrap();
    let artifact = deserialize_bytecode(&serialize_bytecode(&artifact_source).unwrap()).unwrap();
    let mut native = NativeDynamicRuntime::new(base, 0, 0).unwrap();

    let before = native.call_live("step", &[4], DEFAULT_FUEL);
    assert_eq!(before.error, None);
    assert_eq!(before.values, vec![5]);

    let artifact_bytes = serialize_bytecode(&artifact).unwrap();
    let candidate = native
        .code_build_from_bytes("step", &artifact_bytes)
        .unwrap();
    let approved = native
        .code_validate(&candidate, DynamicPolicy::default())
        .unwrap();
    assert_eq!(native.code_activate("step", 0, approved).unwrap(), 1);

    let after = native.call_live("step", &[4], DEFAULT_FUEL);
    assert_eq!(after.error, None);
    assert_eq!(after.values, vec![15]);
    assert_eq!((after.state, after.epoch), (0, 0));
    assert!(native.cache_stats().misses > 0);
}
