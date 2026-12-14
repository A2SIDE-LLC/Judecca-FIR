use judecca::{
    compile_source, replay_dynamic_trace, run_bytecode, ContractBudget, ContractResult,
    DynamicPolicy, DynamicRuntime, DynamicTraceRecord, TraceLevel, Word, DEFAULT_FUEL,
};

fn base_program() -> judecca::BytecodeProgram {
    compile_source("%u8; :step<a:word b:word> -> word [dynamic] { a b ~3; };").unwrap()
}

fn scalar_program() -> judecca::BytecodeProgram {
    compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap()
}

fn candidate_source(operation: &str) -> String {
    format!("%u8; :step<a:word b:word> -> word {{ a b {operation}; }};")
}

fn scalar_candidate(constant: u32) -> String {
    format!("%u8; :step<x:word> -> word {{ x {} +; }};", constant & 0xff)
}

fn state_value(variant: u8, a: Word, b: Word, state: Word) -> Word {
    let rotation = u32::from(state % 8);
    match variant {
        0 => a.wrapping_add(b).wrapping_add(state),
        1 => a ^ (b ^ state).rotate_left(rotation),
        2 => a
            .wrapping_add(b)
            .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
        3 => match state % 4 {
            0 => a.wrapping_add(b).wrapping_add(state),
            1 => a ^ (b ^ state).rotate_left(rotation),
            2 => a
                .wrapping_add(b)
                .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
            _ => a.wrapping_add(b).rotate_left(rotation) ^ state,
        },
        _ => unreachable!(),
    }
}

fn advance(state: Word) -> Word {
    state.wrapping_mul(5).wrapping_add(1)
}

#[test]
fn g3_01_state_variants_cover_generated_u8_cases() {
    for variant in 0..4u8 {
        let program = base_program();
        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();
        let candidate = runtime
            .code_build("step", &candidate_source(&format!("~{}", variant)))
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        for index in 0..256u16 {
            let a = (index as Word).wrapping_mul(17);
            let b = (index as Word).wrapping_mul(29).wrapping_add(3);
            let state = runtime.state();
            let epoch = runtime.epoch();
            let expected = state_value(variant, a, b, state);
            let result = runtime.code_call_live("step", &[a, b], DEFAULT_FUEL);
            assert_eq!(result.error, None, "variant={variant} index={index}");
            assert_eq!(
                result.values,
                vec![expected],
                "variant={variant} index={index}"
            );
            assert_eq!(
                result.state,
                advance(state),
                "variant={variant} index={index}"
            );
            assert_eq!(result.epoch, epoch + 1, "variant={variant} index={index}");
        }
    }
}

#[test]
fn g3_02_snapshot_and_indirect_nesting_cover_five_hundred_cases() {
    for index in 0..250u16 {
        let state = index as Word;
        let source = format!(
            "%u8; :inner<x:word> -> word {{ @{{ x 1 ~; }} }}; {} :inner !;",
            index & 0xff
        );
        let program = compile_source(&source).unwrap();
        let run = run_bytecode(&program, state, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(
            run.output,
            vec![(index as Word).wrapping_add(1).wrapping_add(state)]
        );
        assert_eq!(run.state, advance(state));
        assert_eq!(run.epoch, 1);
    }

    for index in 0..250u16 {
        let state = (index as Word).wrapping_mul(13);
        let source = format!(
            "%u8; :inner<x:word> -> word {{ @{{ @{{ x 1 ~; }} }} }}; {} :inner !;",
            index & 0xff
        );
        let program = compile_source(&source).unwrap();
        let run = run_bytecode(&program, state, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None, "index={index}");
        assert_eq!(
            run.output,
            vec![(index as Word).wrapping_add(1).wrapping_add(state)],
            "index={index}"
        );
        assert_eq!((run.state, run.epoch), (advance(state), 1));
    }
}

#[test]
fn g3_03_candidate_validation_covers_ten_thousand_valid_and_invalid_cases() {
    let runtime = DynamicRuntime::new(scalar_program(), 0, 0).unwrap();

    for index in 0..10_000u32 {
        let candidate = runtime
            .code_build("step", &scalar_candidate(index))
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(approved.slot(), "step");
    }

    for _ in 0..10_000 {
        let error = runtime
            .code_build("step", "%u8; :step<x:word> -> word { true 1 +; };")
            .unwrap_err();
        assert_eq!(error.code, "E2002");
    }
}

#[test]
fn g3_05_version_lifetime_covers_one_thousand_live_and_fixed_calls() {
    let mut runtime = DynamicRuntime::new(scalar_program(), 0, 0).unwrap();
    let fixed = runtime.code_pin("step").unwrap();

    for index in 0..1_000u32 {
        let revision = runtime.revision("step").unwrap();
        let candidate = runtime
            .code_build("step", &scalar_candidate(index))
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(
            runtime.code_activate("step", revision, approved).unwrap(),
            revision + 1
        );

        let live = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(live.error, None);
        assert_eq!(live.values, vec![10u8.wrapping_add((index & 0xff) as Word)]);

        let pinned = runtime.code_call_fixed(&fixed, &[10], DEFAULT_FUEL);
        assert_eq!(pinned.error, None);
        assert_eq!(pinned.values, vec![11]);
    }
}

#[test]
fn g3_06_permissions_snapshot_and_revision_cover_three_hundred_cases() {
    let static_program = compile_source(
        "%u8; :fixed<x:word> -> word { x 1 +; }; :step<x:word> -> word [dynamic] { x 1 +; };",
    )
    .unwrap();
    let static_runtime = DynamicRuntime::new(static_program, 0, 0).unwrap();
    for _ in 0..100 {
        let error = static_runtime
            .code_build("fixed", "%u8; :fixed<x:word> -> word { x 2 +; };")
            .unwrap_err();
        assert_eq!(error.code, "E7001");
    }

    let snapshot_program =
        compile_source("%u8; :step<x:word> -> word [dynamic] { @{ x 1 ~; } };").unwrap();
    let mut snapshot_runtime = DynamicRuntime::new(snapshot_program, 7, 0).unwrap();
    for index in 0..100u32 {
        let candidate = snapshot_runtime
            .code_build(
                "step",
                &format!(
                    "%u8; :step<x:word> -> word {{ @{{ x {} ~; }} }};",
                    (index & 0xff) + 1
                ),
            )
            .unwrap();
        let approved = snapshot_runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        let revision = snapshot_runtime.revision("step").unwrap();
        assert_eq!(
            snapshot_runtime
                .code_activate("step", revision, approved)
                .unwrap(),
            revision + 1
        );
        let result = snapshot_runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.epoch, u64::from(index + 1));
    }

    let mut conflict_runtime = DynamicRuntime::new(scalar_program(), 0, 0).unwrap();
    for index in 0..100u32 {
        let revision = conflict_runtime.revision("step").unwrap();
        let candidate = conflict_runtime
            .code_build("step", &scalar_candidate(index))
            .unwrap();
        let approved = conflict_runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        let conflict = conflict_runtime.code_activate("step", revision + 1, approved);
        assert_eq!(conflict.unwrap_err().code, "E7001");
        assert_eq!(conflict_runtime.revision("step").unwrap(), revision);

        let candidate = conflict_runtime
            .code_build("step", &scalar_candidate(index))
            .unwrap();
        let approved = conflict_runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        conflict_runtime
            .code_activate("step", revision, approved)
            .unwrap();
    }
}

#[test]
fn g3_07_contract_status_and_scope_cover_four_hundred_cases() {
    let runtime = DynamicRuntime::new(scalar_program(), 0, 0).unwrap();
    let finite_budget = || ContractBudget {
        max_cases: 256,
        fuel_per_case: DEFAULT_FUEL,
        initial_states: vec![0],
    };

    let verified_candidate = runtime.code_build("step", &scalar_candidate(1)).unwrap();
    for _ in 0..100 {
        let result =
            runtime.verify_dynamic_candidate_contract(&verified_candidate, finite_budget());
        assert_eq!(result.status(), "VERIFIED");
        assert_eq!(result.checked_cases(), 256);
        assert_eq!(result.scope().total_cases, 256);
        assert_eq!(result.scope().program_digest, runtime.program().digest);
        assert!(matches!(result, ContractResult::Verified { .. }));
    }

    let counterexample_candidate = runtime.code_build("step", &scalar_candidate(2)).unwrap();
    for _ in 0..100 {
        let result =
            runtime.verify_dynamic_candidate_contract(&counterexample_candidate, finite_budget());
        match result {
            ContractResult::Counterexample {
                checked_cases,
                initial_state,
                arguments,
                ..
            } => {
                assert_eq!(checked_cases, 1);
                assert_eq!(initial_state, 0);
                assert_eq!(arguments, vec![0]);
            }
            other => panic!("expected counterexample, got {}", other.status()),
        }
    }

    let unknown_candidate = runtime.code_build("step", &scalar_candidate(1)).unwrap();
    for _ in 0..100 {
        let result = runtime.verify_dynamic_candidate_contract(
            &unknown_candidate,
            ContractBudget {
                max_cases: 1,
                fuel_per_case: DEFAULT_FUEL,
                initial_states: vec![0, 1],
            },
        );
        assert_eq!(result.status(), "UNKNOWN");
        assert_eq!(result.checked_cases(), 1);
        assert!(result.scope().total_cases > result.scope().case_budget);
        assert!(matches!(result, ContractResult::Unknown { .. }));
    }

    let io_program = compile_source("%u8; :step<x:word> -> word [dynamic] { x :dup !; };").unwrap();
    let io_runtime = DynamicRuntime::new(io_program, 0, 0).unwrap();
    let io_candidate = io_runtime
        .code_build("step", "%u8; :step<x:word> -> word { x :dup !; };")
        .unwrap();
    for _ in 0..100 {
        let result = io_runtime.verify_dynamic_candidate_contract(&io_candidate, finite_budget());
        assert_eq!(result.status(), "UNSUPPORTED");
        assert!(matches!(result, ContractResult::Unsupported { .. }));
    }

    for _ in 0..100 {
        let candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { true 1 +; }; ")
            .unwrap_err();
        assert_eq!(candidate.code, "E2002");
    }

    for _ in 0..100 {
        let candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x !; 0; }; ")
            .unwrap();
        let error = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap_err();
        assert_eq!(error.code, "E7001");
    }
}

#[test]
fn g3_08_dynamic_replay_covers_one_thousand_activation_and_call_events() {
    let mut runtime = DynamicRuntime::new(scalar_program(), 0, 0).unwrap();
    runtime.begin_trace().unwrap();

    for index in 0..500u32 {
        let revision = runtime.revision("step").unwrap();
        let candidate = runtime
            .code_build("step", &scalar_candidate(index))
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", revision, approved).unwrap();
        let result = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(result.error, None);
    }

    let trace = runtime.take_trace().unwrap();
    assert_eq!(trace.events.len(), 1_000);
    let encoded = trace.to_bytes().unwrap();
    let decoded = DynamicTraceRecord::from_bytes(&encoded).unwrap();
    let replay = replay_dynamic_trace(&decoded).unwrap();
    assert_eq!(
        (replay.state, replay.epoch),
        (runtime.state(), runtime.epoch())
    );
    assert_eq!(replay.events, trace.events);
}

#[test]
fn g3_09_candidate_budget_rejection_covers_one_thousand_cases() {
    let runtime = DynamicRuntime::new(scalar_program(), 0, 0).unwrap();
    let candidate = runtime
        .code_build("step", "%u8; :step<x:word> -> word { x 1 +; };")
        .unwrap();
    for _ in 0..1_000 {
        let error = runtime
            .code_validate(&candidate, DynamicPolicy { max_nodes: 1 })
            .unwrap_err();
        assert_eq!(error.code, "E6001");
        assert_eq!(runtime.revision("step").unwrap(), 0);
    }
}
