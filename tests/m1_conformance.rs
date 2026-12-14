use std::fs::{self, File};

use judecca::{
    compile_source, deserialize_bytecode, format_program, load_session, new_session, oracle_run,
    parse, replay_artifact, run_bytecode, save_session, serialize_bytecode, source_digest,
    TraceLevel, TraceRecord, DEFAULT_FUEL,
};

fn assert_vm_matches_oracle(source: &str, state: u8, epoch: u64) {
    let ast = parse(source).unwrap_or_else(|error| panic!("parse failed: {error}"));
    let program = compile_source(source).unwrap_or_else(|error| panic!("compile failed: {error}"));
    let vm = run_bytecode(&program, state, epoch, DEFAULT_FUEL, TraceLevel::Off);
    let oracle = oracle_run(&ast, state, epoch, DEFAULT_FUEL);
    assert_eq!(vm.output, oracle.output, "output mismatch for {source:?}");
    assert_eq!(vm.state, oracle.state, "state mismatch for {source:?}");
    assert_eq!(vm.epoch, oracle.epoch, "epoch mismatch for {source:?}");
    assert_eq!(
        vm.error.as_ref().map(|error| &error.code),
        oracle.error.as_ref().map(|error| &error.code),
        "error mismatch for {source:?}"
    );
}

#[test]
fn generated_core_corpus_differentially_matches() {
    let mut seed = 0x5eed_u32;
    for index in 0..64 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let a = (seed & 0xff) as u8;
        seed = seed.rotate_left(7);
        let b = (seed & 0xff) as u8;
        let sources = [
            format!("%u8; {a} {b} + !;"),
            format!("%u8; {a} {b} ~ !;"),
            format!("%u8; @{{ {a} {b} ~ 0 0 ~ - }} !;"),
            format!("%u8; {a} {b} = ?{{ 1 !; }}:{{ 2 !; }};"),
            format!("%u8; :f<x:word> -> word {{ x 1 ~ }}; {a} :f !;"),
        ];
        for source in sources {
            for state in [0, 1, 7, 127, 255] {
                assert_vm_matches_oracle(&source, state, index as u64);
            }
        }
    }
}

#[test]
fn formatter_is_idempotent_for_generated_sources() {
    for value in 0..32u8 {
        let source = format!("%u8; {value} 23 + !; // case {value}\n");
        let first = format_program(&parse(&source).unwrap());
        let second = format_program(&parse(&first).unwrap());
        assert_eq!(first, second);
        assert_ne!(source_digest(&source), 0);
    }
}

#[test]
fn malformed_bytecode_and_trace_are_rejected() {
    let program = compile_source("%u8; true ?{ 1 !; }:{ 2 !; };").unwrap();
    let bytecode = serialize_bytecode(&program).unwrap();
    assert!(bytecode.len() > 16);
    for index in 0..100 {
        let mut corrupted = bytecode.clone();
        let corruption_index = index % corrupted.len();
        corrupted[corruption_index] ^= 1 << (index % 8);
        let error = deserialize_bytecode(&corrupted).unwrap_err();
        assert_eq!(error.code, "E5001");
    }
    for length in [0, 1, 7, bytecode.len() - 1] {
        let error = deserialize_bytecode(&bytecode[..length]).unwrap_err();
        assert_eq!(error.code, "E5001");
    }

    let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Full);
    let trace = TraceRecord::from_run(TraceLevel::Full, &program, 7, 0, &run).unwrap();
    let trace_bytes = trace.to_bytes().unwrap();
    for index in 0..100 {
        let mut corrupted = trace_bytes.clone();
        let corruption_index = index % corrupted.len();
        corrupted[corruption_index] ^= 1 << (index % 8);
        let error = TraceRecord::from_bytes(&corrupted).unwrap_err();
        assert_eq!(error.code, "E5001");
    }
    assert_eq!(
        replay_artifact(&TraceRecord::from_bytes(&trace_bytes).unwrap())
            .unwrap()
            .output,
        vec![1]
    );
}

#[test]
fn session_parent_creation_and_lock_conflict_are_checked() {
    let program = compile_source("%u8; 1 2 + !;").unwrap();
    let root = std::env::temp_dir().join(format!("judecca-m1-conformance-{}", std::process::id()));
    let path = root.join("deep").join("state.jstate");
    let _ = fs::remove_dir_all(&root);
    save_session(&path, &new_session(&program, 7)).unwrap();
    let restored = load_session(&path).unwrap();
    assert_eq!(restored.program_digest, program.digest);
    assert_eq!(restored.state, 7);

    let lock_path = path.with_file_name("state.jstate.lock");
    File::create(&lock_path).unwrap();
    let conflict = save_session(&path, &new_session(&program, 8)).unwrap_err();
    assert_eq!(conflict.code, "E4002");
    fs::remove_file(lock_path).unwrap();
    save_session(&path, &new_session(&program, 8)).unwrap();
    assert_eq!(load_session(&path).unwrap().state, 8);
    let _ = fs::remove_dir_all(root);
}
