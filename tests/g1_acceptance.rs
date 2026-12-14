use std::fs;
use std::path::PathBuf;

use judecca::memory::{RegionId, RegionSnapshot};
use judecca::native_engine::execute_word_function_vm;
use judecca::{
    build_ssa, compile_source, format_program, oracle_run, parse, run_bytecode, typecheck,
    verify_ssa, TraceLevel, Word, DEFAULT_FUEL,
};

fn assert_valid(source: &str) {
    let ast = parse(source).unwrap_or_else(|error| panic!("valid parse failed: {error}"));
    let formatted = format_program(&ast);
    let reparsed =
        parse(&formatted).unwrap_or_else(|error| panic!("formatted parse failed: {error}"));
    assert_eq!(
        format_program(&reparsed),
        formatted,
        "formatter was not canonical for {source:?}"
    );
    compile_source(source).unwrap_or_else(|error| panic!("valid compile failed: {error}"));
}

fn assert_invalid(source: &str) {
    let error = compile_source(source).expect_err("G1 invalid source unexpectedly compiled");
    assert!(
        error.code.starts_with('E'),
        "invalid source had no error code: {source:?} -> {error}"
    );
    assert!(
        error.span.is_some(),
        "invalid source had no origin span: {source:?} -> {error}"
    );
}

fn valid_case(index: usize) -> String {
    let a = ((index.wrapping_mul(73) + 19) & 0xff) as u8;
    let b = ((index.wrapping_mul(151) + 23) & 0xff) as u8;
    match index % 4 {
        0 => format!("%u8; {a} {b} + !;"),
        1 => format!("%u8; {a} {b} ~ !;"),
        2 => format!("%u8; true ?{{ {a} !; }}:{{ {b} !; }};"),
        _ => format!("%u8; :f<x:word> -> word {{ x {a} +; }}; {b} :f !;"),
    }
}

#[test]
fn g1_01_grammar_has_two_hundred_valid_and_invalid_cases() {
    for index in 0..200 {
        assert_valid(&valid_case(index));
    }

    for index in 0..200 {
        let source = match index / 50 {
            0 => format!("%u8; {} {} + $;", index, index + 1),
            1 => format!("%u8; true {} +;", index),
            2 => format!("%u8; {} :missing_{};", index, index),
            _ => format!("%u8; @{{ @{{ {}; }}; }};", index),
        };
        assert_invalid(&source);
    }
}

#[test]
fn g1_02_formatter_round_trips_one_thousand_generated_sources() {
    for index in 0..1000 {
        let source = format!("  // generated {index}\n{}", valid_case(index % 200));
        let parsed = parse(&source).unwrap_or_else(|error| panic!("{error}"));
        let first = format_program(&parsed);
        let second = format_program(
            &parse(&first).unwrap_or_else(|error| panic!("formatted parse failed: {error}")),
        );
        assert_eq!(first, second, "formatter drift at generated case {index}");
    }
}

#[test]
fn g1_03_u8_binary_operations_cover_all_operand_pairs_and_boundaries() {
    let cases = [
        ("+", false),
        ("-", false),
        ("*", false),
        ("/", false),
        ("%", false),
        ("^", false),
        ("&", false),
        ("|", false),
        ("<<", false),
        (">>", false),
        ("=", true),
        ("!=", true),
        ("<", true),
        ("<=", true),
        (">", true),
        (">=", true),
    ];

    for (operator, comparison) in cases {
        let return_type = if comparison { "bool" } else { "word" };
        let source = format!("%u8; :op<a:word b:word> -> {return_type} {{ a b {operator}; }};");
        let program = compile_source(&source)
            .unwrap_or_else(|error| panic!("operator {operator} did not compile: {error}"));

        for lhs in 0..=u8::MAX {
            for rhs in 0..=u8::MAX {
                let result = execute_word_function_vm(
                    &program,
                    "op",
                    &[lhs, rhs],
                    0,
                    0,
                    DEFAULT_FUEL,
                    &RegionSnapshot::empty(RegionId(0)),
                );
                let expected_error = match operator {
                    "/" | "%" if rhs == 0 => Some("E3001"),
                    "<<" | ">>" if rhs >= 8 => Some("E3001"),
                    _ => None,
                };
                match expected_error {
                    Some(code) => {
                        let error =
                            result.expect_err("invalid u8 operation unexpectedly succeeded");
                        assert_eq!(
                            error.code, code,
                            "wrong error for {operator} lhs={lhs} rhs={rhs}"
                        );
                    }
                    None => {
                        let actual = result.unwrap_or_else(|error| {
                            panic!("u8 operation failed: {operator} lhs={lhs} rhs={rhs}: {error}")
                        });
                        let expected = match operator {
                            "+" => lhs.wrapping_add(rhs),
                            "-" => lhs.wrapping_sub(rhs),
                            "*" => lhs.wrapping_mul(rhs),
                            "/" => lhs / rhs,
                            "%" => lhs % rhs,
                            "^" => lhs ^ rhs,
                            "&" => lhs & rhs,
                            "|" => lhs | rhs,
                            "<<" => lhs << rhs,
                            ">>" => lhs >> rhs,
                            "=" => u8::from(lhs == rhs),
                            "!=" => u8::from(lhs != rhs),
                            "<" => u8::from(lhs < rhs),
                            "<=" => u8::from(lhs <= rhs),
                            ">" => u8::from(lhs > rhs),
                            ">=" => u8::from(lhs >= rhs),
                            _ => unreachable!(),
                        };
                        assert_eq!(
                            actual.value, expected,
                            "wrong u8 result for {operator} lhs={lhs} rhs={rhs}"
                        );
                        assert_eq!((actual.state, actual.epoch), (0, 0));
                    }
                }
            }
        }
    }

    for source in ["%u8; 256;", "%u8; 1 8 <<;", "%u8; 1 8 >>;"] {
        assert_invalid(source);
    }
}

#[test]
fn g1_04_raw_state_session_sequence_matches_the_spec_example() {
    let program = compile_source("%u8; 19 23 ~ !;").unwrap();
    let mut state = 7;
    let mut epoch = 0;
    let mut output = Vec::new();
    for expected in [49, 78, 223] {
        let run = run_bytecode(&program, state, epoch, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(run.output, vec![expected]);
        output.extend(run.output);
        state = run.state;
        epoch = run.epoch;
    }
    assert_eq!(output, vec![49, 78, 223]);
    assert_eq!(state, 138);
    assert_eq!(epoch, 3);
}

#[test]
fn g1_05_snapshot_cancellation_is_exhaustive_in_the_real_vm() {
    let source = "%u8; :stable<a:word b:word> -> word { @{ a b ~ 0 0 ~ - } };";
    let program = compile_source(source).unwrap();
    let memory = RegionSnapshot::empty(RegionId(0));

    for state in 0..=Word::MAX {
        let next_state = state.wrapping_mul(5).wrapping_add(1);
        for lhs in 0..=Word::MAX {
            for rhs in 0..=Word::MAX {
                let result = execute_word_function_vm(
                    &program,
                    "stable",
                    &[lhs, rhs],
                    state,
                    41,
                    DEFAULT_FUEL,
                    &memory,
                )
                .unwrap_or_else(|error| {
                    panic!("snapshot VM failed for lhs={lhs} rhs={rhs} state={state}: {error}")
                });
                assert_eq!(
                    result.value,
                    lhs.wrapping_add(rhs),
                    "snapshot value mismatch lhs={lhs} rhs={rhs} state={state}"
                );
                assert_eq!(
                    (result.state, result.epoch),
                    (next_state, 42),
                    "snapshot context mismatch lhs={lhs} rhs={rhs} state={state}"
                );
            }
        }
    }
}

#[test]
fn g1_06_snapshot_execution_forms_preserve_the_single_commit_rule() {
    let empty = compile_source("%u8; @{};").unwrap();
    let empty_run = run_bytecode(&empty, 7, 2, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(empty_run.error, None);
    assert_eq!((empty_run.state, empty_run.epoch), (36, 3));

    let general = compile_source("%u8; @{ 1 2 ~ 3 4 ~1 } ! !;").unwrap();
    let general_run = run_bytecode(&general, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(general_run.error, None);
    assert_eq!(general_run.output, vec![130, 10]);
    assert_eq!((general_run.state, general_run.epoch), (36, 1));

    let unwrapped = compile_source("%u8; 19 23 ~ 0 0 ~ - !;").unwrap();
    let unwrapped_run = run_bytecode(&unwrapped, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(unwrapped_run.error, None);
    assert_eq!(unwrapped_run.output, vec![13]);
    assert_eq!((unwrapped_run.state, unwrapped_run.epoch), (181, 2));

    let nested = compile_source("%u8; @{ @{ 1 2 ~ } } !;").unwrap();
    let nested_run = run_bytecode(&nested, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(nested_run.error, None);
    assert_eq!(nested_run.output, vec![10]);
    assert_eq!((nested_run.state, nested_run.epoch), (36, 1));
}

#[test]
fn g1_07_two_hundred_type_and_effect_violations_are_rejected_before_execution() {
    for index in 0..50 {
        let sources = [
            format!("%u8; true {index} +;"),
            format!("%u8; true ?{{ {index}; }}:{{ true; }};"),
            format!("%u8; @{{ {index} !; }};"),
            format!("%u8; [x::0]; @{{ {index} -> x; }};"),
        ];
        for source in sources {
            assert_invalid(&source);
        }
    }
}

#[test]
fn g1_18_live_snapshot_and_indirect_call_contexts_are_checked() {
    for index in 0..50 {
        let argument = ((index * 17 + 3) & 0xff) as u8;

        let live = format!("%u8; :f<x:word> -> word {{ x 1 ~; }}; {argument} :f !;");
        let live_program = compile_source(&live).unwrap();
        let live_run = run_bytecode(&live_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(live_run.error, None);
        assert_eq!(
            live_run.output,
            vec![argument.wrapping_add(1).wrapping_add(7)]
        );
        assert_eq!((live_run.state, live_run.epoch), (36, 1));

        let shared = format!("%u8; :f<x:word> -> word {{ x 1 ~; }}; @{{ {argument} :f; }} !;");
        let shared_program = compile_source(&shared).unwrap();
        let shared_run = run_bytecode(&shared_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(shared_run.error, None);
        assert_eq!(
            shared_run.output,
            vec![argument.wrapping_add(1).wrapping_add(7)]
        );
        assert_eq!((shared_run.state, shared_run.epoch), (36, 1));

        let callee_snapshot =
            format!("%u8; :f<x:word> -> word {{ @{{ x 1 ~; }} }}; {argument} :f !;");
        let callee_program = compile_source(&callee_snapshot).unwrap();
        let callee_run = run_bytecode(&callee_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(callee_run.error, None);
        assert_eq!(
            callee_run.output,
            vec![argument.wrapping_add(1).wrapping_add(7)]
        );
        assert_eq!((callee_run.state, callee_run.epoch), (36, 1));

        let nested = format!(
            "%u8; :inner<x:word> -> word {{ @{{ x 1 ~; }} }}; @{{ {argument} :inner; }} !;"
        );
        let nested_program = compile_source(&nested).unwrap();
        let nested_run = run_bytecode(&nested_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(nested_run.error, None);
        assert_eq!(
            nested_run.output,
            vec![argument.wrapping_add(1).wrapping_add(7)]
        );
        assert_eq!((nested_run.state, nested_run.epoch), (36, 1));
    }
}

#[test]
fn g1_21_first_runtime_error_and_commit_order_are_stable() {
    for index in 0..25 {
        let div = compile_source(&format!("%u8; {} 0 / !;", index + 1)).unwrap();
        let div_run = run_bytecode(&div, 91, 4, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            div_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!((div_run.state, div_run.epoch), (91, 4));

        let shift = compile_source(&format!("%u8; {} 8 << !;", index + 1)).unwrap();
        let shift_run = run_bytecode(&shift, 91, 4, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            shift_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!((shift_run.state, shift_run.epoch), (91, 4));

        let body_trap = compile_source(&format!("%u8; @{{ {} 0 / :drop; }};", index + 1)).unwrap();
        let body_trap_run = run_bytecode(&body_trap, 91, u64::MAX, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            body_trap_run
                .error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!((body_trap_run.state, body_trap_run.epoch), (91, u64::MAX));

        let empty = compile_source("%u8; @{};").unwrap();
        let empty_run = run_bytecode(&empty, 91, u64::MAX, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            empty_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!((empty_run.state, empty_run.epoch), (91, u64::MAX));
    }
}

#[test]
fn g1_22_future_state_is_checked_after_each_completed_stateful_run() {
    let program = compile_source("%u8; 19 23 ~ !;").unwrap();
    let mut seed = 0x51a7_u32;

    for _ in 0..1000 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let initial = (seed & 0xff) as u8;
        let first = run_bytecode(&program, initial, 5, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(first.error, None);
        let first_output = initial.wrapping_add(19).wrapping_add(23);
        let first_state = initial.wrapping_mul(5).wrapping_add(1);
        assert_eq!(first.output, vec![first_output]);
        assert_eq!((first.state, first.epoch), (first_state, 6));

        let second = run_bytecode(
            &program,
            first.state,
            first.epoch,
            DEFAULT_FUEL,
            TraceLevel::Off,
        );
        assert_eq!(second.error, None);
        let second_output = first_state.wrapping_add(19).wrapping_add(23);
        let second_state = first_state.wrapping_mul(5).wrapping_add(1);
        assert_eq!(second.output, vec![second_output]);
        assert_eq!((second.state, second.epoch), (second_state, 7));
    }
}

#[test]
fn g1_08_session_restart_loop_preserves_state_epoch_and_revision() {
    let program = compile_source("%u8; 19 23 ~ !;").unwrap();
    let root = std::env::temp_dir().join(format!("judecca-g1-session-{}", std::process::id()));
    let path = root.join("nested").join("state.jstate");
    let _ = fs::remove_dir_all(&root);

    let mut session = judecca::new_session(&program, 7);
    judecca::save_session(&path, &session).unwrap();
    for expected_revision in 1..=1000u64 {
        let loaded = judecca::load_session(&path).unwrap();
        let run = run_bytecode(
            &program,
            loaded.state,
            loaded.epoch,
            DEFAULT_FUEL,
            TraceLevel::Off,
        );
        assert_eq!(run.error, None);
        let mut next = loaded;
        next.state = run.state;
        next.epoch = run.epoch;
        next.output.extend(run.output);
        next.revision += 1;
        next.run_id += 1;
        assert_eq!(next.revision, expected_revision);
        judecca::save_session(&path, &next).unwrap();
        session = judecca::load_session(&path).unwrap();
        assert_eq!(session.revision, expected_revision);
        assert_eq!(session.run_id, expected_revision);
        assert_eq!(session.state, run.state);
        assert_eq!(session.epoch, run.epoch);
    }
    assert_eq!(session.output.len(), 1000);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn g1_09_full_replay_repeats_one_thousand_success_and_error_records() {
    use judecca::{replay_artifact, TraceRecord};

    let success = compile_source("%u8; 19 23 ~ !;").unwrap();
    let failure = compile_source("%u8; 1 0 / !;").unwrap();
    let mut observed = 0usize;

    for index in 0..1000u64 {
        let (program, state, epoch) = if index % 2 == 0 {
            (&success, (index as u8).wrapping_mul(7), index)
        } else {
            (&failure, (index as u8).wrapping_mul(11), index)
        };
        let run = run_bytecode(program, state, epoch, DEFAULT_FUEL, TraceLevel::Full);
        let record = TraceRecord::from_run(TraceLevel::Full, program, state, epoch, &run).unwrap();
        let decoded = TraceRecord::from_bytes(&record.to_bytes().unwrap()).unwrap();

        for _ in 0..3 {
            let replay = replay_artifact(&decoded).unwrap();
            assert_eq!(replay.output, run.output);
            assert_eq!((replay.state, replay.epoch), (run.state, run.epoch));
            assert_eq!(
                replay.error.as_ref().map(|error| error.code.as_str()),
                run.error.as_ref().map(|error| error.code.as_str())
            );
            observed += 1;
        }
    }
    assert_eq!(observed, 3000);
}

#[test]
fn g1_10_bytecode_session_and_trace_corruption_are_rejected() {
    use judecca::{deserialize_bytecode, serialize_bytecode, TraceRecord};

    let program = compile_source("%u8; 1 2 + !;").unwrap();
    let bytecode = serialize_bytecode(&program).unwrap();
    let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Full);
    let trace = TraceRecord::from_run(TraceLevel::Full, &program, 7, 0, &run)
        .unwrap()
        .to_bytes()
        .unwrap();

    for index in 0..100 {
        let mut corrupted = bytecode.clone();
        let position = index % corrupted.len();
        corrupted[position] ^= 1 << (index % 8);
        assert!(deserialize_bytecode(&corrupted).is_err());

        let mut corrupted_trace = trace.clone();
        let position = index % corrupted_trace.len();
        corrupted_trace[position] ^= 1 << (index % 8);
        assert!(TraceRecord::from_bytes(&corrupted_trace).is_err());
    }

    let root = std::env::temp_dir().join(format!("judecca-g1-loader-{}", std::process::id()));
    let valid_path = root.join("valid.jstate");
    let corrupted_path = root.join("corrupted.jstate");
    let _ = fs::remove_dir_all(&root);
    judecca::save_session(&valid_path, &judecca::new_session(&program, 7)).unwrap();
    let session = fs::read(&valid_path).unwrap();
    for index in 0..100 {
        let mut corrupted = session.clone();
        let position = index % corrupted.len();
        corrupted[position] ^= 1 << (index % 8);
        fs::write(&corrupted_path, &corrupted).unwrap();
        assert!(judecca::load_session(&corrupted_path).is_err());
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn g1_11_save_failure_injection_keeps_old_or_complete_new_revision() {
    use judecca::{
        load_session, new_session, save_session, save_session_with_failpoint, SaveFailPoint,
    };

    let program = compile_source("%u8; 1 2 + !;").unwrap();
    let root = std::env::temp_dir().join(format!("judecca-g1-save-{}", std::process::id()));
    let path = root.join("state.jstate");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let mut old = new_session(&program, 7);
    old.revision = 1;
    old.run_id = 1;
    save_session(&path, &old).unwrap();

    let failpoints = [
        SaveFailPoint::AfterTempCreate,
        SaveFailPoint::AfterWrite,
        SaveFailPoint::AfterFileSync,
        SaveFailPoint::AfterRename,
        SaveFailPoint::BeforeDirectorySync,
        SaveFailPoint::AfterDirectorySync,
    ];

    for failpoint in failpoints {
        for index in 0..100u64 {
            save_session(&path, &old).unwrap();

            let mut new = old.clone();
            new.revision = 2;
            new.run_id = 2;
            new.state = (index as u8).wrapping_add(1);
            new.epoch = index;

            let error = save_session_with_failpoint(&path, &new, Some(failpoint)).unwrap_err();
            assert_eq!(error.code, "E4002");
            let loaded = load_session(&path).unwrap();
            let is_old = loaded.revision == old.revision
                && loaded.run_id == old.run_id
                && loaded.state == old.state
                && loaded.epoch == old.epoch;
            let is_new = loaded.revision == new.revision
                && loaded.run_id == new.run_id
                && loaded.state == new.state
                && loaded.epoch == new.epoch;
            assert!(
                is_old || is_new,
                "failure at {failpoint:?}, iteration {index} left a partial session: \
                 loaded revision={} run_id={} state={} epoch={}",
                loaded.revision,
                loaded.run_id,
                loaded.state,
                loaded.epoch
            );

            let temp = path.with_extension(format!("tmp.{}.{}", std::process::id(), new.run_id));
            assert!(
                !temp.exists(),
                "failure at {failpoint:?}, iteration {index} left a temp file"
            );
        }
    }

    let _ = fs::remove_dir_all(root);
}

#[test]
fn g1_12_session_lock_conflict_is_rejected_one_hundred_times() {
    let program = compile_source("%u8; 1 2 + !;").unwrap();
    let root = std::env::temp_dir().join(format!("judecca-g1-lock-{}", std::process::id()));
    let path = root.join("state.jstate");
    let lock = PathBuf::from(format!("{}.lock", path.display()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    for index in 0..100 {
        fs::write(&lock, format!("writer-{index}")).unwrap();
        let error =
            judecca::save_session(&path, &judecca::new_session(&program, index as u8)).unwrap_err();
        assert_eq!(error.code, "E4002");
        fs::remove_file(&lock).unwrap();
    }

    judecca::save_session(&path, &judecca::new_session(&program, 0)).unwrap();
    for index in 0..100u64 {
        let mut winner = judecca::load_session(&path).unwrap();
        let mut stale = winner.clone();
        let expected_revision = winner.revision;

        winner.revision += 1;
        winner.run_id += 1;
        winner.state = (index as u8).wrapping_add(1);
        judecca::save_session_update(&path, expected_revision, &winner).unwrap();

        stale.revision += 1;
        stale.run_id += 1;
        stale.state = (index as u8).wrapping_add(101);
        let error = judecca::save_session_update(&path, expected_revision, &stale).unwrap_err();
        assert_eq!(error.code, "E4001");

        let loaded = judecca::load_session(&path).unwrap();
        assert_eq!(loaded.revision, winner.revision);
        assert_eq!(loaded.run_id, winner.run_id);
        assert_eq!(loaded.state, winner.state);
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn g1_17_ssa_valid_and_invalid_cases_are_checked() {
    for index in 0..200 {
        let source = valid_case(index);
        let parsed = parse(&source).unwrap();
        let signatures = typecheck(&parsed).unwrap();
        let ssa = build_ssa(&parsed, &signatures).unwrap();
        verify_ssa(&ssa).unwrap();
    }

    for family in 0..4 {
        for index in 0..50 {
            let source = if family == 0 {
                "%u8; 1 2 + !;".to_owned()
            } else if family == 1 {
                "%u8; 1 2 ~ !;".to_owned()
            } else if family == 2 {
                "%u8; true ?{ 1 !; }:{ 2 !; };".to_owned()
            } else {
                "%u8; 4 #{ 1 2 ~ :drop; };".to_owned()
            };
            let parsed = parse(&source).unwrap();
            let signatures = typecheck(&parsed).unwrap();
            let mut ssa = build_ssa(&parsed, &signatures).unwrap();

            match family {
                0 => {
                    let first_id = ssa
                        .main
                        .instructions
                        .iter()
                        .find_map(|instruction| instruction.output.map(|(value, _)| value))
                        .unwrap();
                    let duplicate = ssa
                        .main
                        .instructions
                        .iter_mut()
                        .skip(1)
                        .find_map(|instruction| instruction.output.as_mut())
                        .unwrap();
                    duplicate.0 = first_id;
                }
                1 => {
                    let instruction = ssa
                        .main
                        .instructions
                        .iter_mut()
                        .find(|instruction| instruction.inputs.len() >= 1)
                        .unwrap();
                    instruction.inputs[0] = u32::MAX - index as u32;
                }
                2 => {
                    let position = ssa
                        .main
                        .instructions
                        .iter()
                        .position(|instruction| instruction.ctx_out.is_some())
                        .unwrap_or(0);
                    ssa.main.instructions[position].op = "unknown.ssa.op".to_owned();
                }
                _ => {
                    let instruction = ssa
                        .main
                        .instructions
                        .iter_mut()
                        .find(|instruction| instruction.ctx_out.is_some())
                        .unwrap();
                    instruction.ctx_out = Some(instruction.ctx_in);
                }
            }
            assert!(
                verify_ssa(&ssa).is_err(),
                "invalid SSA family={family} index={index} unexpectedly verified"
            );
        }
    }
}

#[test]
fn g1_23_unsupported_or_wrong_release_syntax_is_rejected_one_hundred_times() {
    for index in 0..25 {
        let cases = [
            format!("%u8; 1 2 ~{} !;", index + 4),
            format!("import module_{}; 1 !;", index),
            format!("%u8; :f<x:f32> -> f32 {{ x; }}; // {index}"),
            format!("%u8; :f<x:word> -> word [wat{}] {{ x; }};", index),
        ];
        for source in cases {
            assert_invalid(&source);
        }
    }
}

#[test]
fn g1_13_fuel_and_stack_output_resource_caps_fail_closed() {
    for index in 0..100u64 {
        let source = format!("%u8; {} #{{ 1 :drop; }};", index + 1);
        let program = compile_source(&source).unwrap();
        let run = run_bytecode(&program, 0, 0, 1, TraceLevel::Off);
        assert_eq!(
            run.error.as_ref().map(|error| error.code.as_str()),
            Some("E6001"),
            "fuel cap case {index} did not stop"
        );
    }

    let pushes = std::iter::repeat("0")
        .take(65_537)
        .collect::<Vec<_>>()
        .join(" ");
    let drains = (0..65_537).map(|_| "!").collect::<Vec<_>>().join(" ");
    let stack_program = compile_source(&format!("%u8; {pushes} {drains};")).unwrap();
    let stack_run = run_bytecode(&stack_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(
        stack_run.error.as_ref().map(|error| error.code.as_str()),
        Some("E6001")
    );

    let output_program = compile_source("%u8; 1048577 #{ 1 !; };").unwrap();
    let output_run = run_bytecode(&output_program, 0, 0, 3_000_000, TraceLevel::Off);
    assert_eq!(
        output_run.error.as_ref().map(|error| error.code.as_str()),
        Some("E6001")
    );
}

#[test]
fn g1_14_ten_thousand_generated_programs_match_the_independent_oracle() {
    for index in 0..10_000u32 {
        let a = ((index.wrapping_mul(73).wrapping_add(19)) & 0xff) as u8;
        let b = ((index.wrapping_mul(151).wrapping_add(23)) & 0xff) as u8;
        let source = match index % 5 {
            0 => format!("%u8; {a} {b} + !;"),
            1 => format!("%u8; {a} {b} ~ !;"),
            2 => format!("%u8; @{{ {a} {b} ~ 0 0 ~ - }} !;"),
            3 => format!("%u8; {a} {b} = ?{{ 1 !; }}:{{ 2 !; }};"),
            _ => format!("%u8; :f<x:word> -> word {{ x {b} +; }}; {a} :f !;"),
        };
        let ast = parse(&source).unwrap();
        let program = compile_source(&source).unwrap();
        for state in 0..16u8 {
            let vm = run_bytecode(&program, state, index as u64, DEFAULT_FUEL, TraceLevel::Off);
            let oracle = oracle_run(&ast, state, index as u64, DEFAULT_FUEL);
            assert_eq!(
                vm.output, oracle.output,
                "output mismatch at {index}/{state}"
            );
            assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
            assert_eq!(
                vm.error.as_ref().map(|error| error.code.as_str()),
                oracle.error.as_ref().map(|error| error.code.as_str())
            );
        }
    }
}

#[test]
fn g1_19_scalar_snapshot_runs_ten_thousand_times_without_logical_heap_allocation() {
    let program =
        compile_source("%u8; :stable<a:word b:word> -> word { @{ a b ~ 0 0 ~ - } };").unwrap();
    let memory = RegionSnapshot::empty(RegionId(0));

    for index in 0..10_000u32 {
        let lhs = (index & 0xff) as u8;
        let rhs = ((index.wrapping_mul(17).wrapping_add(5)) & 0xff) as u8;
        let result = execute_word_function_vm(
            &program,
            "stable",
            &[lhs, rhs],
            (index.wrapping_mul(31) & 0xff) as u8,
            index as u64,
            DEFAULT_FUEL,
            &memory,
        )
        .unwrap();
        assert_eq!(result.memory.active_objects(), 0);
        assert_eq!(result.memory.active_elements(), 0);
    }
}

#[test]
fn g1_20_fixed_benchmark_workloads_repeat_with_identical_observations() {
    let workloads = [
        "%u8; 1000 #{ 19 23 + :drop; };",
        "%u8; 1 2 ~0 :drop; 3 4 ~1 :drop; 5 6 ~2 :drop; 7 8 ~3 :drop;",
        "%u8; @{ 19 23 ~ 0 0 ~ - } !;",
    ];

    for source in workloads {
        let program = compile_source(source).unwrap();
        let mut observations = Vec::new();
        for _ in 0..3 {
            let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
            assert_eq!(run.error, None);
            observations.push((run.output, run.state, run.epoch, run.steps, run.fuel_budget));
        }
        assert!(
            observations.windows(2).all(|pair| pair[0] == pair[1]),
            "workload observation changed for {source:?}"
        );
    }
}
