use std::fs;
use std::path::{Path, PathBuf};

use judecca::memory::{
    deserialize_snapshot, serialize_snapshot, LogicalHandle, RegionId, RegionSlotSnapshot,
    RegionSnapshot, RegionStore, TypedHandle,
};
use judecca::{
    compile_path, compile_path_incremental, compile_source, deserialize_bytecode, new_session,
    oracle_run, parse, run_bytecode, run_function, save_session, serialize_bytecode, TraceLevel,
    Value, DEFAULT_FUEL,
};

fn assert_differential(source: &str, state: u8, epoch: u64) {
    let ast = parse(source).unwrap_or_else(|error| panic!("G2 parse failed: {error}"));
    let program =
        compile_source(source).unwrap_or_else(|error| panic!("G2 compile failed: {error}"));
    let vm = run_bytecode(&program, state, epoch, DEFAULT_FUEL, TraceLevel::Off);
    let oracle = oracle_run(&ast, state, epoch, DEFAULT_FUEL);
    assert_eq!(vm.output, oracle.output, "output mismatch for {source:?}");
    assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
    assert_eq!(
        vm.error.as_ref().map(|error| error.code.as_str()),
        oracle.error.as_ref().map(|error| error.code.as_str()),
        "error mismatch for {source:?}"
    );
}

fn has_path(paths: &[String], suffix: &str) -> bool {
    paths.iter().any(|path| path.ends_with(suffix))
}

#[test]
fn g2_01_twenty_nontrivial_examples_build_and_run() {
    let examples = [
        "examples/raw.jud",
        "examples/stable_sum.jud",
        "examples/state_ops.jud",
        "examples/bytes.jud",
        "examples/array.jud",
        "examples/array_wide.jud",
        "examples/fixed_width.jud",
        "examples/fixed_arithmetic.jud",
        "examples/result.jud",
        "examples/record.jud",
        "examples/record_schema.jud",
        "examples/recursion.jud",
        "examples/session_bytes.jud",
        "examples/utf8.jud",
        "examples/native_checked.jud",
        "examples/native_bool.jud",
        "examples/native_main.jud",
        "examples/native_memory.jud",
        "examples/native_output.jud",
        "examples/modules/main.jud",
    ];

    for path in examples {
        let program = compile_path(Path::new(path))
            .unwrap_or_else(|error| panic!("G2 example {path} did not compile: {error}"));
        let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert!(
            run.error.is_none(),
            "G2 example {path} failed at runtime: {:?}",
            run.error
        );
    }
}

#[test]
fn g2_02_types_arrays_records_results_and_modules_cover_five_hundred_cases() {
    for index in 0..500u32 {
        let a = ((index.wrapping_mul(73) + 19) & 0xff) as u8;
        let b = ((index.wrapping_mul(151) + 23) & 0xff) as u8;
        let source = match index % 5 {
            0 => format!("%u8; {a} {b} + !;"),
            1 => format!(
                "%u8; [buf::2 :bytes_new]; buf 0 {a} :bytes_set; \
                 buf 0 :bytes_get !; buf :bytes_len !; buf :bytes_free;"
            ),
            2 => format!(
                "%u8; [values::2 :array_new]; values 0 {a} :array_set; \
                 values 0 :array_get !; values :array_len !; values :array_free;"
            ),
            3 => format!("%u8; {a} :result_ok :result_is_ok ?{{ 1 !; }}:{{ 0 !; }};"),
            _ => format!(
                "%u8; [pair::{a} {b} :record_make]; \
                 pair :record_first !; pair :record_second !;"
            ),
        };
        assert_differential(&source, (index & 0xff) as u8, index as u64);
    }
}

#[test]
fn g2_wide_bytes_use_u16_length_and_index_with_vm_oracle_round_trip() {
    let source = "%u8; [wide::255 :u16_from_word 45 :u16_from_word :u16_add]; [buf::wide :bytes_new_u16]; buf wide 171 :bytes_set_u16; buf wide :bytes_get_u16 !; buf :bytes_free;";
    assert_differential(source, 0, 0);

    let function_source = "%u8; :size<dummy:word> -> u16 { [wide::255 :u16_from_word 45 :u16_from_word :u16_add]; [buf::wide :bytes_new_u16]; [actual::buf :bytes_len_u16]; buf :bytes_free; actual; };";
    let program = compile_source(function_source).expect("wide bytes function must compile");
    let result = run_function(
        &program,
        "size",
        &[Value::Word(0)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(result.error, None);
    assert_eq!(result.values, vec![Value::U16(300)]);

    let encoded = serialize_bytecode(&program).expect("wide bytes bytecode must serialize");
    let decoded = deserialize_bytecode(&encoded).expect("wide bytes bytecode must reload");
    let reloaded = run_function(
        &decoded,
        "size",
        &[Value::Word(0)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(reloaded.error, None);
    assert_eq!(reloaded.values, vec![Value::U16(300)]);
}

#[test]
fn g2_03_memory_bounds_stale_free_generation_and_overflow_cover_five_hundred_cases() {
    for index in 0..500u32 {
        let region = RegionId(index % 5 + 1);
        let mut store = RegionStore::<u8>::with_limits(region, 2, 8);
        let length = (index as usize % 4) + 1;
        let handle = store.alloc(vec![index as u8; length]).unwrap();
        assert_eq!(store.len(handle).unwrap(), length);
        assert_eq!(*store.get(handle, length - 1).unwrap(), index as u8);
        assert_eq!(store.get(handle, length).unwrap_err().code, "E3101");

        let wrong_region = TypedHandle::<u8>::from_raw(LogicalHandle::new(
            RegionId(region.0 + 100),
            handle.raw().generation,
            handle.raw().object,
        ));
        assert_eq!(store.validate(wrong_region).unwrap_err().code, "E3101");

        let old_raw = handle.raw();
        store.free(handle).unwrap();
        assert_eq!(store.validate(handle).unwrap_err().code, "E3101");
        assert_eq!(store.free(handle).unwrap_err().code, "E3101");

        let fresh = store.alloc(vec![0]).unwrap();
        assert_ne!(fresh.raw().generation, old_raw.generation);

        if index % 5 == 0 {
            let edge_snapshot = RegionSnapshot {
                region,
                slots: vec![RegionSlotSnapshot {
                    generation: u32::MAX,
                    value: Some(vec![1]),
                    retired: false,
                }],
            };
            let mut edge = RegionStore::from_snapshot(edge_snapshot, 2, 8).unwrap();
            let edge_handle = TypedHandle::<u8>::from_raw(LogicalHandle::new(region, u32::MAX, 0));
            edge.free(edge_handle).unwrap();
            assert!(edge.validate(edge_handle).is_err());
            assert_eq!(edge.alloc(vec![2]).unwrap().raw().object, 1);
        }
    }
}

#[test]
fn g2_04_one_hundred_thousand_allocations_reclaim_logical_memory() {
    let mut store = RegionStore::<u8>::with_limits(RegionId(9), 1, 8);
    for index in 0..100_000u32 {
        let handle = store.alloc(vec![(index & 0xff) as u8, 1]).unwrap();
        assert_eq!(store.active_objects(), 1);
        assert_eq!(store.active_elements(), 2);
        let alias = handle;
        assert_eq!(*store.get(alias, 0).unwrap(), (index & 0xff) as u8);
        store.free(handle).unwrap();
        assert_eq!(store.active_objects(), 0);
        assert_eq!(store.active_elements(), 0);
        assert!(store.validate(alias).is_err());
    }

    let snapshot = store.snapshot();
    assert_eq!(snapshot.active_objects(), 0);
    assert_eq!(snapshot.active_elements(), 0);
    let encoded = serialize_snapshot(&snapshot).unwrap();
    let restored = deserialize_snapshot(&encoded).unwrap();
    assert_eq!(restored, snapshot);
}

#[test]
fn g2_05_one_hundred_thousand_generated_programs_match_vm_and_oracle() {
    for index in 0..100_000u32 {
        let a = ((index.wrapping_mul(73) + 19) & 0xff) as u8;
        let b = ((index.wrapping_mul(151) + 23) & 0xff) as u8;
        let source = match index % 6 {
            0 => format!("%u8; {a} {b} + !;"),
            1 => format!("%u8; {a} {b} ~ !;"),
            2 => format!("%u8; @{{ {a} {b} ~ 0 0 ~ - }} !;"),
            3 => format!("%u8; {a} {b} = ?{{ 1 !; }}:{{ 2 !; }};"),
            4 => format!("%u8; :f<x:word> -> word {{ x {b} +; }}; {a} :f !;"),
            _ => format!("%u8; {} #{{ 1 :drop; }};", (index as usize % 31) + 1),
        };
        assert_differential(&source, (index & 0xff) as u8, index as u64);
    }
}

#[test]
fn g2_06_recursion_result_and_persistent_graph_cover_one_hundred_cases() {
    let root = std::env::temp_dir().join(format!("judecca-g2-persist-{}", std::process::id()));
    let path = root.join("state.jstate");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    for index in 0..100u32 {
        let count = (index % 32) as u8;
        let source = format!(
            "%u8; :count<n:word> -> word {{ \
             n 0 = ?{{ 0; }}:{{ n 1 - :count 1 +; }}; }}; \
             {count} :count !;"
        );
        assert_differential(&source, 0, index as u64);

        let trap = compile_source("%u8; 0 :result_err :result_unwrap !;").unwrap();
        let trap_run = run_bytecode(&trap, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            trap_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );

        let program = compile_source("%u8; 1 2 + !;").unwrap();
        let mut memory = RegionStore::<u8>::with_limits(RegionId(0), 4, 32);
        let handle = memory.alloc(vec![index as u8, 7]).unwrap();
        let mut session = new_session(&program, index as u8);
        session.revision = index as u64 + 1;
        session.run_id = index as u64 + 1;
        session.memory = memory.snapshot();
        save_session(&path, &session).unwrap();
        let restored = judecca::load_session(&path).unwrap();
        assert_eq!(restored.memory, session.memory);
        let restored_store = RegionStore::from_snapshot(restored.memory, 4, 32).unwrap();
        assert_eq!(*restored_store.get(handle, 1).unwrap(), 7);
    }

    let _ = fs::remove_dir_all(root);
}

fn write_module_fixture(root: &Path, helper: &str, main: &str) -> (PathBuf, PathBuf) {
    fs::create_dir_all(root).unwrap();
    fs::write(root.join("helper.jud"), helper).unwrap();
    let main_path = root.join("main.jud");
    let cache_path = root.join("build.jinc");
    fs::write(&main_path, main).unwrap();
    (main_path, cache_path)
}

#[test]
fn g2_07_private_abi_and_effect_changes_invalidate_one_hundred_cases_each() {
    let root = std::env::temp_dir().join(format!("judecca-g2-incremental-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let (main_path, cache_path) = write_module_fixture(
        &root,
        "%u8; :step<x:word> -> word { x 1 +; };",
        "%u8; import helper; 5 :step !;",
    );
    compile_path_incremental(&main_path, &cache_path).unwrap();
    for index in 0..100u32 {
        fs::write(
            root.join("helper.jud"),
            format!(
                "%u8; :step<x:word> -> word {{ x {} +; }};",
                (index & 0xff) + 2
            ),
        )
        .unwrap();
        let build = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(has_path(&build.report.invalidated_modules, "helper.jud"));
    }

    fs::write(
        root.join("helper.jud"),
        "%u8; :step<x:word y:word> -> word { x y +; };",
    )
    .unwrap();
    fs::write(&main_path, "%u8; import helper; 5 7 :step !;").unwrap();
    compile_path_incremental(&main_path, &cache_path).unwrap();
    for index in 0..100u32 {
        let name = format!("step{index}");
        fs::write(
            root.join("helper.jud"),
            format!(
                "%u8; :{name}<x:word y:word> -> word {{ x y + {} +; }};",
                index & 0xff
            ),
        )
        .unwrap();
        fs::write(&main_path, format!("%u8; import helper; 5 7 :{name} !;")).unwrap();
        let build = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(
            has_path(&build.report.interface_changed_modules, "helper.jud"),
            "ABI invalidation report: {:?}",
            build.report
        );
    }

    fs::write(
        root.join("helper.jud"),
        "%u8; :step<x:word> -> word { x 1 +; };",
    )
    .unwrap();
    fs::write(&main_path, "%u8; import helper; 5 :step !;").unwrap();
    compile_path_incremental(&main_path, &cache_path).unwrap();
    for index in 0..100u32 {
        let literal = (index / 2) & 0xff;
        let body = if index % 2 == 0 {
            format!("%u8; :step<x:word> -> word {{ x {} ~; }};", literal + 1)
        } else {
            format!("%u8; :step<x:word> -> word {{ x {} +; }};", literal + 1)
        };
        fs::write(root.join("helper.jud"), body).unwrap();
        let build = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(
            has_path(&build.report.interface_changed_modules, "helper.jud"),
            "effect invalidation report: {:?}",
            build.report
        );
    }

    let _ = fs::remove_dir_all(root);
}
