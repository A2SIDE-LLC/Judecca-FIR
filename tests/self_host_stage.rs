use judecca::memory::{LogicalHandle, RegionId, RegionStore, TypedHandle};
use judecca::{
    compile_path, compile_source, deserialize_bytecode, run_bytecode, run_function,
    run_function_with_memory, DynamicPolicy, DynamicRuntime, Instr, TraceLevel, Value, ValueType,
    DEFAULT_FUEL,
};

#[test]
fn self_host_lexer_kernel_classifies_and_scans_typed_bytes() {
    let program = compile_source(include_str!("../compiler-self/lexer.jud"))
        .expect("self-host lexer kernel must compile");

    for (input, expected) in [
        (b'0', 1u8),
        (b'9', 1),
        (b'A', 2),
        (b'z', 2),
        (b'_', 2),
        (b' ', 3),
        (b'\n', 3),
        (b'+', 0),
    ] {
        let result = run_function(
            &program,
            "classify",
            &[Value::Word(input)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
        );
        assert_eq!(result.error, None, "classify input={input}");
        assert_eq!(result.values, vec![Value::Word(expected)]);
    }

    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(b"19 23 ~ // 42\n".to_vec()).unwrap();
    let initial_memory = store.snapshot();
    let result = run_function_with_memory(
        &program,
        "count_digits",
        &[Value::Bytes(handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &initial_memory,
    );
    assert_eq!(result.error, None);
    assert_eq!(result.values, vec![Value::Word(6)]);
    assert_eq!(result.memory, initial_memory);
    assert!(!result.events.is_empty());
    assert!(result.steps > 0);
    assert_eq!(result.fuel_remaining, DEFAULT_FUEL - result.steps);

    let wrong_type = run_function(
        &program,
        "count_digits",
        &[Value::Word(1)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(wrong_type.values, Vec::<Value>::new());
    assert_eq!(
        wrong_type.error.as_ref().map(|error| error.code.as_str()),
        Some("E2002")
    );

    let digit_type = program
        .functions
        .iter()
        .find(|function| function.name == "is_digit")
        .expect("is_digit function")
        .returns
        .first()
        .copied();
    assert_eq!(digit_type, Some(ValueType::Bool));

    let token_source = b"19 23 ~ // 42\n".to_vec();
    let mut token_store = RegionStore::new(RegionId(0));
    let token_handle = token_store.alloc(token_source.clone()).unwrap();
    let token_result = run_function_with_memory(
        &program,
        "lex_token_kinds",
        &[Value::Bytes(token_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &token_store.snapshot(),
    );
    assert_eq!(token_result.error, None);
    let Value::Array(token_array) = token_result.values[0] else {
        panic!("lexer must return a typed token array");
    };
    let token_memory = RegionStore::from_snapshot(
        token_result.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let tokens = token_memory
        .as_slice(TypedHandle::<u8>::from_raw(token_array))
        .unwrap();
    assert_eq!(tokens, &[1, 1, 0, 1, 1, 0, 7, 0, 8, 8, 8, 8, 8, 8]);
    assert_eq!(
        token_memory.as_slice(token_handle).unwrap(),
        token_source.as_slice()
    );
    assert_eq!(token_result.events.len(), token_result.steps as usize);
    let stream_source = b"19 23 ~3; // 42\n".to_vec();
    let mut stream_store = RegionStore::new(RegionId(0));
    let stream_handle = stream_store.alloc(stream_source.clone()).unwrap();
    let stream_result = run_function_with_memory(
        &program,
        "lex_token_stream",
        &[Value::Bytes(stream_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &stream_store.snapshot(),
    );
    assert_eq!(stream_result.error, None);
    let Value::Array(stream_array) = stream_result.values[0] else {
        panic!("lexer must return a bounded token stream array");
    };
    let stream_memory = RegionStore::from_snapshot(
        stream_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let stream = stream_memory
        .as_slice(TypedHandle::<u8>::from_raw(stream_array))
        .unwrap();
    assert_eq!(
        &stream[..18],
        &[1, 4, 1, 0, 2, 19, 1, 3, 2, 23, 4, 6, 2, 0, 3, 8, 1, 0,]
    );
    assert_eq!(
        stream_memory.as_slice(stream_handle).unwrap(),
        stream_source.as_slice()
    );
    assert_eq!(stream_result.events.len(), stream_result.steps as usize);
}

#[test]
fn self_host_parser_kernel_uses_imported_lexer() {
    let program = compile_path(std::path::Path::new("compiler-self/parser.jud"))
        .expect("self-host parser kernel must compile through import graph");

    for (source, expected) in [
        (b"%u8; :f<x:word> -> word { x 1 +; };".as_slice(), true),
        (b"%u8; :f<x:word> -> word { x 1 +;".as_slice(), false),
        (b"} %u8;".as_slice(), false),
        (
            b"%u8; // } comment\n :f<x:word> -> word { @{ x 1 +; }; };".as_slice(),
            true,
        ),
    ] {
        let mut store = RegionStore::new(RegionId(0));
        let handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "parse_source",
            &[Value::Bytes(handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?}");
        assert_eq!(result.values, vec![Value::Bool(expected)]);
        assert!(result.events.len() > 0);
    }

    let parse_header = |source: &[u8]| -> Vec<u8> {
        let mut header_store = RegionStore::new(RegionId(0));
        let header_handle = header_store.alloc(source.to_vec()).unwrap();
        let header_result = run_function_with_memory(
            &program,
            "parse_function_header",
            &[Value::Bytes(header_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &header_store.snapshot(),
        );
        assert_eq!(header_result.error, None, "header source={source:?}");
        let Value::Array(header_array) = header_result.values[0] else {
            panic!("header parser must return a descriptor array");
        };
        let header_memory = RegionStore::from_snapshot(
            header_result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        header_memory
            .as_slice(TypedHandle::<u8>::from_raw(header_array))
            .unwrap()
            .to_vec()
    };

    assert_eq!(
        parse_header(b"%u8; :sum<a b>{ a b +; };").as_slice(),
        &[1, 6, 3, 2, 0, 9, 14, 16, 0, 0]
    );
    assert_eq!(
        parse_header(b"%u8; :f<a:word> -> bool { a 0 =; };").as_slice(),
        &[1, 6, 1, 1, 2, 12, 17, 19, 0, 0]
    );
    assert_eq!(
        parse_header(b"%u8; :f<a:bool> -> bool { a :not; };"),
        vec![1, 6, 1, 1, 2, 12, 17, 19, 1, 0]
    );
    assert_eq!(parse_header(b"%u8; :main<> { };")[0], 1);
    let dynamic_header = parse_header(b"%u8; :step<x:word> -> word [dynamic] { x 1 +; };");
    assert_eq!(dynamic_header[0], 1);
    assert_eq!(dynamic_header[9], 1);
    assert_eq!(parse_header(b"%u8; :f<a:wat> { };")[0], 0);
    assert_eq!(parse_header(b"%u8; :f<a> { ")[0], 0);

    let parse_body = |source: &[u8]| -> Vec<u8> {
        let mut body_store = RegionStore::new(RegionId(0));
        let body_handle = body_store.alloc(source.to_vec()).unwrap();
        let header_result = run_function_with_memory(
            &program,
            "parse_function_header",
            &[Value::Bytes(body_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &body_store.snapshot(),
        );
        assert_eq!(header_result.error, None, "body header source={source:?}");
        let Value::Array(header_array) = header_result.values[0] else {
            panic!("body summary requires a header descriptor");
        };
        let summary_result = run_function_with_memory(
            &program,
            "parse_function_body_summary",
            &[Value::Bytes(body_handle.raw()), Value::Array(header_array)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &header_result.memory,
        );
        assert_eq!(summary_result.error, None, "body source={source:?}");
        let Value::Array(summary_array) = summary_result.values[0] else {
            panic!("body parser must return a summary array");
        };
        let summary_memory = RegionStore::from_snapshot(
            summary_result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        summary_memory
            .as_slice(TypedHandle::<u8>::from_raw(summary_array))
            .unwrap()
            .to_vec()
    };

    let body_codes = |source: &[u8], indexes: &[u8]| -> Vec<u8> {
        let mut code_store = RegionStore::new(RegionId(0));
        let code_handle = code_store.alloc(source.to_vec()).unwrap();
        let token_result = run_function_with_memory(
            &program,
            "lex_token_stream",
            &[Value::Bytes(code_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &code_store.snapshot(),
        );
        assert_eq!(token_result.error, None);
        let Value::Array(token_array) = token_result.values[0] else {
            panic!("classifier requires a token stream");
        };
        indexes
            .iter()
            .copied()
            .map(|index| {
                let code_result = run_function_with_memory(
                    &program,
                    "body_operation_code",
                    &[
                        Value::Bytes(code_handle.raw()),
                        Value::Array(token_array),
                        Value::Word(index),
                    ],
                    0,
                    0,
                    DEFAULT_FUEL,
                    TraceLevel::Off,
                    &token_result.memory,
                );
                assert_eq!(code_result.error, None);
                let Value::Word(code) = code_result.values[0] else {
                    panic!("body classifier must return a word");
                };
                code
            })
            .collect()
    };

    assert_eq!(
        body_codes(b"%u8; :sum<a b>{ a b +; };", &[10, 11, 12, 13]),
        vec![2, 2, 3, 0]
    );

    let direct_match3 = |source: &[u8], index: u8| -> bool {
        let mut match_store = RegionStore::new(RegionId(0));
        let match_handle = match_store.alloc(source.to_vec()).unwrap();
        let token_result = run_function_with_memory(
            &program,
            "lex_token_stream",
            &[Value::Bytes(match_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &match_store.snapshot(),
        );
        let Value::Array(token_array) = token_result.values[0] else {
            panic!("token stream required");
        };
        let match_result = run_function_with_memory(
            &program,
            "token_match3",
            &[
                Value::Bytes(match_handle.raw()),
                Value::Array(token_array),
                Value::Word(index),
                Value::Word(100),
                Value::Word(117),
                Value::Word(112),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &token_result.memory,
        );
        assert_eq!(match_result.error, None);
        match_result.values == vec![Value::Bool(true)]
    };

    assert!(direct_match3(b"%u8; :f<a>{ a :dup + :drop; };", 11));

    assert_eq!(
        body_codes(
            b"%u8; :f<a>{ a :dup + :drop; };",
            &[9, 10, 11, 12, 13, 14, 15]
        ),
        vec![2, 10, 2, 3, 11, 2, 0]
    );

    assert_eq!(
        parse_body(b"%u8; :sum<a b>{ a b +; };").as_slice(),
        &[1, 2, 1, 0, 3, 255, 0, 0, 9, 14, 1]
    );
    assert_eq!(
        body_codes(
            b"%u8; :f<> -> bool { true false :and; };",
            &[10, 11, 12, 13, 14]
        ),
        vec![13, 14, 22, 2, 0]
    );
    assert_eq!(
        body_codes(b"%u8; :f<> -> bool { 1 2 <=; };", &[10, 11, 12, 13]),
        vec![1, 1, 18, 0]
    );
    assert_eq!(
        parse_body(b"%u8; :f<a:word> -> bool { a 0 =; };"),
        vec![1, 2, 1, 0, 3, 255, 0, 0, 12, 17, 2]
    );
    assert_eq!(
        parse_body(b"%u8; :f<> -> bool { true false :and; };"),
        vec![1, 2, 1, 0, 3, 255, 0, 0, 9, 15, 2]
    );
    assert_eq!(
        parse_body(b"%u8; :f<> -> bool { true :not; };"),
        vec![1, 1, 1, 0, 2, 255, 0, 0, 9, 14, 2]
    );
    assert_eq!(
        parse_body(b"%u8; :f<a:bool> -> bool { a :not; };"),
        vec![1, 1, 1, 0, 2, 255, 0, 0, 12, 17, 2]
    );
    assert_eq!(
        parse_body(b"%u8; :f<a:bool> -> bool { a true =; };"),
        vec![1, 2, 1, 0, 3, 255, 0, 0, 12, 17, 2]
    );
    assert_eq!(parse_body(b"%u8; :f<a:bool> -> bool { a 1 +; };")[0], 0);
    assert_eq!(parse_body(b"%u8; :f<> -> void { missing !; };")[0], 0);
    assert_eq!(parse_body(b"%u8; :f<a:word> -> void { b !; };")[0], 0);
    assert_eq!(parse_body(b"%u8; :f<> -> bool { true 1 +; }")[0], 0);
    assert_eq!(
        parse_body(b"%u8; :f<a:bool> -> void { a ?{ 1; }:{ 2; } !; };"),
        vec![1, 1, 0, 2, 5, 255, 0, 1, 12, 25, 0]
    );
    let branch_state = parse_body(b"%u8; :f<a:bool> -> void { a ?{ 1 1 ~0; }:{ 2 3 ~1; } !; };");
    assert_eq!(branch_state[0], 1);
    assert_eq!(branch_state[2], 0);
    assert_eq!(branch_state[3], 3);
    assert_eq!(branch_state[6], 2);
    assert_eq!(branch_state[7], 1);
    assert_eq!(
        parse_body(b"%u8; :f<a:word> -> void { a ?{ 1; }:{ 2; } !; };")[0],
        0
    );
    assert_eq!(
        parse_body(b"%u8; :f<a:bool> -> void { a ?{ 1; }:{ }; };")[0],
        0
    );
    let nested_branch =
        parse_body(b"%u8; :f<a:bool> -> word { a ?{ true ?{ 1; }:{ 2; }; }:{ 3; }; };");
    assert_eq!(nested_branch[0], 1);
    assert_eq!(nested_branch[1], 1);
    assert_eq!(nested_branch[2], 1);
    assert_eq!(nested_branch[3], 0);
    assert_eq!(nested_branch[4], 7);
    assert_eq!(nested_branch[6], 0);
    assert_eq!(nested_branch[7], 0);
    let branch_local = parse_body(b"%u8; :f<> -> word { true ?{ [x::19]; x; }:{ [x::20]; x; }; };");
    assert_eq!(branch_local[0], 1);
    assert_eq!(branch_local[1], 1);
    assert_eq!(branch_local[2], 1);
    assert_eq!(branch_local[3], 0);
    assert_eq!(branch_local[4], 6);
    assert_eq!(branch_local[6], 0);
    assert_eq!(branch_local[7], 0);
    assert_eq!(branch_local[10], 1);
    assert_eq!(
        parse_body(b"%u8; :f<> -> word { true ?{ [x::19]; }:{ [x::20]; }; x; };")[0],
        0
    );
    let branch_store =
        parse_body(b"%u8; :f<> -> word { [x::19]; 1 -> x; true ?{ 2 -> x; }:{ 3 -> x; }; x; };");
    assert_eq!(branch_store[0], 1);
    assert_eq!(branch_store[2], 1);
    assert_eq!(branch_store[3], 0);
    assert_eq!(branch_store[10], 1);
    assert_eq!(
        parse_body(b"%u8; :f<a:bool> -> word { a ?{ true ?{ 1; }:{ false; }; }:{ 3; }; };")[0],
        0
    );
    assert_eq!(
        parse_body(b"%u8; :f<a:bool> -> void { a ?{ 1; }:{ true; } !; };")[0],
        0
    );
    let repeat_summary = parse_body(b"%u8; :f<> -> void { 3 #{ 7 !; } };");
    assert_eq!(repeat_summary[0], 1);
    assert_eq!(repeat_summary[1], 1);
    assert_eq!(repeat_summary[2], 0);
    assert_eq!(repeat_summary[3], 2);
    assert_eq!(repeat_summary[4], 3);
    assert_eq!(repeat_summary[6], 0);
    assert_eq!(repeat_summary[7], 1);
    assert_eq!(parse_body(b"%u8; :f<> -> void { 3 #{ 7; } };")[0], 0);
    assert_eq!(parse_body(b"%u8; :f<> -> void { 2 #{ [x::1]; }; };")[0], 1);
    let repeat_local_store = parse_body(b"%u8; :f<> -> word { [x::1]; 2 #{ 3 -> x; }; x; };");
    assert_eq!(repeat_local_store[0], 1);
    assert_eq!(repeat_local_store[1], 1);
    let nested_repeat = parse_body(b"%u8; :f<> -> void { 3 #{ 1 #{ 7 !; }; }; };");
    assert_eq!(nested_repeat[0], 1);
    assert_eq!(nested_repeat[1], 1);
    assert_eq!(nested_repeat[2], 0);
    assert_eq!(nested_repeat[3], 2);
    assert_eq!(nested_repeat[4], 4);
    assert_eq!(nested_repeat[6], 0);
    assert_eq!(nested_repeat[7], 1);
    assert_eq!(
        parse_body(b"%u8; :f<> -> void { 3 #{ 1 #{ 7; }; } };")[0],
        0
    );
    assert_eq!(parse_body(b"%u8; :f<> -> void { #{ 7; } };")[0], 0);
    let local_summary = parse_body(b"%u8; :f<> -> void { [x::19]; 20 -> x; x !; };");
    assert_eq!(local_summary[0], 1);
    assert_eq!(local_summary[1], 1);
    assert_eq!(local_summary[2], 0);
    assert_eq!(local_summary[3], 2);
    assert_eq!(local_summary[4], 5);
    assert_eq!(local_summary[6], 0);
    assert_eq!(local_summary[7], 1);
    assert_eq!(parse_body(b"%u8; :f<> -> void { x !; };")[0], 0);
    assert_eq!(parse_body(b"%u8; :f<> -> void { [x::19]; y !; };")[0], 0);
    assert_eq!(
        parse_body(b"%u8; :f<> -> void { [x::19]; [x::20]; };")[0],
        0
    );
    assert_eq!(parse_body(b"%u8; :f<> -> void { 20 -> x; };")[0], 0);
    assert_eq!(
        parse_body(b"%u8; :f<> -> void { [x::19]; true -> x; };")[0],
        0
    );
    assert_eq!(
        parse_body(b"%u8; :f<> -> void { true ?{ [x::19]; }:{ }; };")[0],
        1
    );
    let snapshot_summary = parse_body(b"%u8; :f<a:word> -> word { @{ a 1 +; }; };");
    assert_eq!(snapshot_summary[0], 1);
    assert_eq!(snapshot_summary[1], 2);
    assert_eq!(snapshot_summary[2], 1);
    assert_eq!(snapshot_summary[3], 11);
    assert_eq!(snapshot_summary[4], 4);
    assert_eq!(snapshot_summary[6], 0);
    assert_eq!(snapshot_summary[7], 0);
    let snapshot_state = parse_body(b"%u8; :f<> -> void { @{ 1 2 ~0; } !; };");
    assert_eq!(snapshot_state[0], 1);
    assert_eq!(snapshot_state[2], 0);
    assert_eq!(snapshot_state[3], 11);
    assert_eq!(snapshot_state[4], 5);
    assert_eq!(snapshot_state[6], 1);
    assert_eq!(snapshot_state[7], 1);
    let nested_snapshot = parse_body(b"%u8; :f<> -> void { @{ @{ 1; }; }; };");
    assert_eq!(nested_snapshot[0], 1);
    assert_eq!(nested_snapshot[1], 1);
    assert_eq!(nested_snapshot[2], 1);
    assert_eq!(nested_snapshot[3], 11);
    assert_eq!(nested_snapshot[4], 3);
    assert_eq!(nested_snapshot[6], 0);
    assert_eq!(nested_snapshot[7], 0);
    let snapshot_local = parse_body(b"%u8; :f<> -> word { @{ [x::19]; 20 -> x; x; }; };");
    assert_eq!(snapshot_local[0], 1);
    assert_eq!(snapshot_local[1], 1);
    let nested_snapshot_local =
        parse_body(b"%u8; :f<> -> word { @{ [x::19]; @{ 20 -> x; }; x; }; };");
    assert_eq!(nested_snapshot_local[0], 1);
    assert_eq!(parse_body(b"%u8; [x::1]; @{ 2 -> x; };")[0], 0);
    assert_eq!(parse_body(b"%u8; [x::1]; @{ @{ 2 -> x; }; };")[0], 0);
    let snapshot_repeat_local =
        parse_body(b"%u8; :f<> -> word { @{ [x::1]; 2 #{ 3 -> x; }; x; }; };");
    assert_eq!(snapshot_repeat_local[0], 1);
    assert_eq!(
        parse_body(b"%u8; :step<a:word> -> word { a 1 ~3 !; };").as_slice(),
        &[1, 2, 0, 3, 4, 255, 1, 1, 12, 18, 0]
    );
    assert_eq!(
        parse_body(b"%u8; :f<a b>{ +; };").as_slice(),
        &[0, 0, 0, 0, 1, 10, 0, 0, 9, 12, 0]
    );

    assert_eq!(
        parse_body(b"%u8; :f<a>{ a :dup + :drop; };").as_slice(),
        &[1, 2, 0, 0, 4, 255, 0, 0, 8, 16, 0]
    );
    assert_eq!(
        parse_body(b"%u8; :f<a b>{ a b :swap -; };").as_slice(),
        &[1, 2, 1, 0, 4, 255, 0, 0, 9, 16, 1]
    );
    assert_eq!(
        parse_body(b"%u8; :f<> { :drop; };").as_slice(),
        &[0, 0, 0, 0, 1, 8, 0, 0, 7, 11, 0]
    );

    let direct_call = parse_body(b"%u8; :f<a:word> -> word { a :inc; };");
    assert_eq!(direct_call[0], 1);
    assert_eq!(direct_call[1], 1);
    assert_eq!(direct_call[2], 1);
    assert_eq!(direct_call[3], 0);
    assert_eq!(direct_call[4], 2);
    assert_eq!(direct_call[5], 255);
    assert_eq!(direct_call[10], 1);
    let direct_double = parse_body(b"%u8; :f<> -> word { 7 :double; };");
    assert_eq!(direct_double[0], 1);
    assert_eq!(direct_double[1], 1);
    assert_eq!(direct_double[2], 1);
    assert_eq!(direct_double[4], 2);
    assert_eq!(direct_double[10], 1);
    assert_eq!(parse_body(b"%u8; :f<> -> void { :inc; };")[0], 0);
    assert_eq!(parse_body(b"%u8; :f<> -> void { true :inc; };")[0], 0);
    assert_eq!(parse_body(b"%u8; :f<> -> void { 1 :unknown; };")[0], 0);

    let parse_body_with_table = |source: &[u8],
                                 call_table: LogicalHandle,
                                 mut memory: RegionStore<u8>|
     -> (Vec<u8>, RegionStore<u8>) {
        let source_handle = memory.alloc(source.to_vec()).unwrap();
        let header_result = run_function_with_memory(
            &program,
            "parse_function_header",
            &[Value::Bytes(source_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &memory.snapshot(),
        );
        assert_eq!(
            header_result.error, None,
            "call-table header source={source:?}"
        );
        let Value::Array(header_array) = header_result.values[0] else {
            panic!("call-table body header must be an array");
        };
        let summary_result = run_function_with_memory(
            &program,
            "parse_function_body_summary_with_table",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Array(header_array),
                Value::Array(call_table),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &header_result.memory,
        );
        assert_eq!(
            summary_result.error, None,
            "call-table body source={source:?}"
        );
        let Value::Array(summary_array) = summary_result.values[0] else {
            panic!("call-table body summary must be an array");
        };
        let summary_memory = RegionStore::from_snapshot(
            summary_result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let summary = summary_memory
            .as_slice(TypedHandle::<u8>::from_raw(summary_array))
            .unwrap()
            .to_vec();
        (summary, summary_memory)
    };

    let table_result = run_function(
        &program,
        "call_table_new",
        &[Value::Word(2)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(table_result.error, None);
    let Value::Array(table_handle) = table_result.values[0] else {
        panic!("call table constructor must return an array");
    };
    let mut table_memory = RegionStore::from_snapshot(
        table_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let helper_name = table_memory.alloc(b":helper".to_vec()).unwrap();
    let helper_table = run_function_with_memory(
        &program,
        "call_table_put_source",
        &[
            Value::Array(table_handle),
            Value::Word(0),
            Value::Bytes(helper_name.raw()),
            Value::Word(1),
            Value::Word(1),
            Value::Word(4),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &table_memory.snapshot(),
    );
    assert_eq!(helper_table.error, None);
    let Value::Array(helper_table_handle) = helper_table.values[0] else {
        panic!("call table insertion must return an array");
    };
    table_memory = RegionStore::from_snapshot(
        helper_table.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let duplicate_name = table_memory.alloc(b":helper".to_vec()).unwrap();
    let duplicate_payload_result = run_function_with_memory(
        &program,
        "symbol_payload_after_colon",
        &[Value::Bytes(duplicate_name.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &table_memory.snapshot(),
    );
    assert_eq!(duplicate_payload_result.error, None);
    let Value::Array(duplicate_name_array) = duplicate_payload_result.values[0] else {
        panic!("duplicate payload must return an array");
    };
    let duplicate_name_memory = RegionStore::from_snapshot(
        duplicate_payload_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let duplicate_match = run_function_with_memory(
        &program,
        "call_table_record_name_matches",
        &[
            Value::Array(helper_table_handle),
            Value::Word(2),
            Value::Array(duplicate_name_array),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &duplicate_name_memory.snapshot(),
    );
    assert_eq!(duplicate_match.error, None);
    assert_eq!(duplicate_match.values, vec![Value::Bool(true)]);
    let duplicate_result = run_function_with_memory(
        &program,
        "call_table_put_source",
        &[
            Value::Array(helper_table_handle),
            Value::Word(1),
            Value::Bytes(duplicate_name.raw()),
            Value::Word(1),
            Value::Word(1),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &duplicate_name_memory.snapshot(),
    );
    assert_eq!(duplicate_result.error, None);
    let Value::Array(duplicate_table_handle) = duplicate_result.values[0] else {
        panic!("duplicate insertion must return an array");
    };
    let duplicate_memory = RegionStore::from_snapshot(
        duplicate_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let duplicate_values = duplicate_memory
        .as_slice(TypedHandle::<u8>::from_raw(duplicate_table_handle))
        .unwrap();
    assert_eq!(duplicate_values.len(), 76);
    assert_eq!(duplicate_values[39], 0);
    table_memory = duplicate_memory;

    let combine_name = table_memory.alloc(b":combine".to_vec()).unwrap();
    let combine_result = run_function_with_memory(
        &program,
        "call_table_put_signature_source",
        &[
            Value::Array(helper_table_handle),
            Value::Word(1),
            Value::Bytes(combine_name.raw()),
            Value::Word(2),
            Value::Word(5),
            Value::Word(1),
            Value::Word(4),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &table_memory.snapshot(),
    );
    assert_eq!(combine_result.error, None);
    let Value::Array(combine_table_handle) = combine_result.values[0] else {
        panic!("two-argument insertion must return an array");
    };
    table_memory = RegionStore::from_snapshot(
        combine_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let (two_arg_call, table_memory) = parse_body_with_table(
        b"%u8; :caller<> -> word { 7 8 :combine; };",
        combine_table_handle,
        table_memory,
    );
    assert_eq!(two_arg_call[0], 1);
    assert_eq!(two_arg_call[1], 2);
    assert_eq!(two_arg_call[2], 1);
    assert_eq!(two_arg_call[3], 4);
    assert_eq!(two_arg_call[4], 3);
    assert_eq!(two_arg_call[10], 1);
    let (wrong_two_arg_call, table_memory) = parse_body_with_table(
        b"%u8; :caller<> -> word { true 8 :combine; };",
        combine_table_handle,
        table_memory,
    );
    assert_eq!(wrong_two_arg_call[0], 0);

    let zero_table_result = run_function_with_memory(
        &program,
        "call_table_new",
        &[Value::Word(2)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &table_memory.snapshot(),
    );
    assert_eq!(zero_table_result.error, None);
    let Value::Array(zero_table_handle) = zero_table_result.values[0] else {
        panic!("zero-argument call table constructor must return an array");
    };
    let mut zero_memory = RegionStore::from_snapshot(
        zero_table_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let constant_source = zero_memory
        .alloc(b"%u8; :constant<> -> word { 7; };".to_vec())
        .unwrap();
    let constant_definition = run_function_with_memory(
        &program,
        "parse_function_definition",
        &[Value::Bytes(constant_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &zero_memory.snapshot(),
    );
    assert_eq!(constant_definition.error, None);
    let Value::Array(constant_definition_handle) = constant_definition.values[0] else {
        panic!("zero-argument definition must return a descriptor");
    };
    zero_memory = RegionStore::from_snapshot(
        constant_definition.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let zero_table = run_function_with_memory(
        &program,
        "call_table_put_definition",
        &[
            Value::Array(zero_table_handle),
            Value::Word(0),
            Value::Bytes(constant_source.raw()),
            Value::Array(constant_definition_handle),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &zero_memory.snapshot(),
    );
    assert_eq!(zero_table.error, None);
    let Value::Array(zero_table_handle) = zero_table.values[0] else {
        panic!("zero-argument definition insertion must return an array");
    };
    zero_memory = RegionStore::from_snapshot(
        zero_table.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let flag_name = zero_memory.alloc(b":flag".to_vec()).unwrap();
    let zero_table = run_function_with_memory(
        &program,
        "call_table_put_signature_source",
        &[
            Value::Array(zero_table_handle),
            Value::Word(1),
            Value::Bytes(flag_name.raw()),
            Value::Word(0),
            Value::Word(0),
            Value::Word(2),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &zero_memory.snapshot(),
    );
    assert_eq!(zero_table.error, None);
    let Value::Array(zero_table_handle) = zero_table.values[0] else {
        panic!("zero-argument bool insertion must return an array");
    };
    zero_memory = RegionStore::from_snapshot(
        zero_table.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let (zero_arg_call, _zero_memory) = parse_body_with_table(
        b"%u8; :caller<> -> word { :constant :flag :drop; };",
        zero_table_handle,
        zero_memory,
    );
    assert_eq!(zero_arg_call[0], 1);
    assert_eq!(zero_arg_call[1], 2);
    assert_eq!(zero_arg_call[2], 1);
    assert_eq!(zero_arg_call[3], 0);
    assert_eq!(zero_arg_call[4], 3);
    assert_eq!(zero_arg_call[10], 1);

    let (generic_call, table_memory) = parse_body_with_table(
        b"%u8; :caller<> -> word { 7 :helper; };",
        helper_table_handle,
        table_memory,
    );
    assert_eq!(generic_call[0], 1);
    assert_eq!(generic_call[1], 1);
    assert_eq!(generic_call[2], 1);
    assert_eq!(generic_call[3], 4);
    assert_eq!(generic_call[4], 2);
    assert_eq!(generic_call[10], 1);
    let (wrong_argument, table_memory) = parse_body_with_table(
        b"%u8; :caller<> -> word { true :helper; };",
        helper_table_handle,
        table_memory,
    );
    assert_eq!(wrong_argument[0], 0);
    let (unknown_table_call, table_memory) = parse_body_with_table(
        b"%u8; :caller<> -> word { 7 :missing; };",
        helper_table_handle,
        table_memory,
    );
    assert_eq!(unknown_table_call[0], 0);
    let (branch_table_call, table_memory) = parse_body_with_table(
        b"%u8; :caller<a:bool> -> word { a ?{ 7 :helper; }:{ 8 :helper; } };",
        helper_table_handle,
        table_memory,
    );
    assert_eq!(branch_table_call[0], 1);
    assert_eq!(branch_table_call[2], 1);
    assert_eq!(branch_table_call[10], 1);
    let (repeat_table_call, table_memory) = parse_body_with_table(
        b"%u8; :caller<> -> void { 2 #{ 7 :helper :drop; } };",
        helper_table_handle,
        table_memory,
    );
    assert_eq!(repeat_table_call[0], 1);
    assert_eq!(repeat_table_call[2], 0);
    let (snapshot_table_call, mut table_memory) = parse_body_with_table(
        b"%u8; :caller<> -> word { @{ 7 :helper; }; };",
        helper_table_handle,
        table_memory,
    );
    assert_eq!(snapshot_table_call[0], 1);
    assert_eq!(snapshot_table_call[2], 1);
    assert_eq!(snapshot_table_call[10], 1);

    let definition_source = table_memory
        .alloc(b"%u8; :caller<> -> word { 7 :helper; };".to_vec())
        .unwrap();
    let definition_result = run_function_with_memory(
        &program,
        "parse_function_definition_with_table",
        &[
            Value::Bytes(definition_source.raw()),
            Value::Array(helper_table_handle),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &table_memory.snapshot(),
    );
    assert_eq!(definition_result.error, None);
    let Value::Array(definition_array) = definition_result.values[0] else {
        panic!("call-table definition must return an array");
    };
    let definition_memory = RegionStore::from_snapshot(
        definition_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let definition = definition_memory
        .as_slice(TypedHandle::<u8>::from_raw(definition_array))
        .unwrap();
    assert_eq!(definition[0], 1);
    assert_eq!(definition[4], 1);
    assert_eq!(definition[8], 1);
    assert_eq!(definition[9], 1);
    assert_eq!(definition[10], 4);
    assert_eq!(definition[15], 0);

    let inferred_table_result = run_function_with_memory(
        &program,
        "call_table_new",
        &[Value::Word(1)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &table_memory.snapshot(),
    );
    assert_eq!(inferred_table_result.error, None);
    let Value::Array(inferred_table_handle) = inferred_table_result.values[0] else {
        panic!("inferred call table constructor must return an array");
    };
    let mut inferred_memory = RegionStore::from_snapshot(
        inferred_table_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let predicate_source = inferred_memory
        .alloc(b"%u8; :predicate<x:bool> -> bool { x; };".to_vec())
        .unwrap();
    let predicate_definition_result = run_function_with_memory(
        &program,
        "parse_function_definition",
        &[Value::Bytes(predicate_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &inferred_memory.snapshot(),
    );
    assert_eq!(predicate_definition_result.error, None);
    let Value::Array(predicate_definition_handle) = predicate_definition_result.values[0] else {
        panic!("inferred definition must return an array");
    };
    inferred_memory = RegionStore::from_snapshot(
        predicate_definition_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let inferred_table = run_function_with_memory(
        &program,
        "call_table_put_definition",
        &[
            Value::Array(inferred_table_handle),
            Value::Word(0),
            Value::Bytes(predicate_source.raw()),
            Value::Array(predicate_definition_handle),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &inferred_memory.snapshot(),
    );
    assert_eq!(inferred_table.error, None);
    let Value::Array(inferred_table_handle) = inferred_table.values[0] else {
        panic!("definition insertion must return an array");
    };
    inferred_memory = RegionStore::from_snapshot(
        inferred_table.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let inferred_caller_source = inferred_memory
        .alloc(b"%u8; :caller<> -> bool { true :predicate; };".to_vec())
        .unwrap();
    let inferred_caller = run_function_with_memory(
        &program,
        "parse_function_definition_with_table",
        &[
            Value::Bytes(inferred_caller_source.raw()),
            Value::Array(inferred_table_handle),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &inferred_memory.snapshot(),
    );
    assert_eq!(inferred_caller.error, None);
    let Value::Array(inferred_caller_handle) = inferred_caller.values[0] else {
        panic!("inferred caller must return an array");
    };
    let inferred_caller_memory = RegionStore::from_snapshot(
        inferred_caller.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let inferred_caller_definition = inferred_caller_memory
        .as_slice(TypedHandle::<u8>::from_raw(inferred_caller_handle))
        .unwrap();
    assert_eq!(inferred_caller_definition[0], 1);
    assert_eq!(inferred_caller_definition[4], 2);
    assert_eq!(inferred_caller_definition[8], 1);
    assert_eq!(inferred_caller_definition[9], 1);
    assert_eq!(inferred_caller_definition[10], 0);

    let bool_table_result = run_function_with_memory(
        &program,
        "call_table_new",
        &[Value::Word(1)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &table_memory.snapshot(),
    );
    assert_eq!(bool_table_result.error, None);
    let Value::Array(bool_table_handle) = bool_table_result.values[0] else {
        panic!("bool call table constructor must return an array");
    };
    let mut bool_memory = RegionStore::from_snapshot(
        bool_table_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let predicate_name = bool_memory.alloc(b":predicate".to_vec()).unwrap();
    let bool_table = run_function_with_memory(
        &program,
        "call_table_put_source",
        &[
            Value::Array(bool_table_handle),
            Value::Word(0),
            Value::Bytes(predicate_name.raw()),
            Value::Word(1),
            Value::Word(2),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &bool_memory.snapshot(),
    );
    assert_eq!(bool_table.error, None);
    let Value::Array(bool_table_handle) = bool_table.values[0] else {
        panic!("bool call table insertion must return an array");
    };
    bool_memory = RegionStore::from_snapshot(
        bool_table.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let (bool_call, bool_memory) = parse_body_with_table(
        b"%u8; :caller<> -> bool { 7 :predicate; };",
        bool_table_handle,
        bool_memory,
    );
    assert_eq!(bool_call[0], 1);
    assert_eq!(bool_call[2], 1);
    assert_eq!(bool_call[10], 2);
    let (bool_wrong_argument, _bool_memory) = parse_body_with_table(
        b"%u8; :caller<> -> bool { true :predicate; };",
        bool_table_handle,
        bool_memory,
    );
    assert_eq!(bool_wrong_argument[0], 0);

    let parse_definition = |source: &[u8]| -> Vec<u8> {
        let mut definition_store = RegionStore::new(RegionId(0));
        let definition_handle = definition_store.alloc(source.to_vec()).unwrap();
        let definition_result = run_function_with_memory(
            &program,
            "parse_function_definition",
            &[Value::Bytes(definition_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &definition_store.snapshot(),
        );
        assert_eq!(
            definition_result.error, None,
            "definition source={source:?}"
        );
        let Value::Array(definition_array) = definition_result.values[0] else {
            panic!("function parser must return a contract descriptor");
        };
        let definition_memory = RegionStore::from_snapshot(
            definition_result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        definition_memory
            .as_slice(TypedHandle::<u8>::from_raw(definition_array))
            .unwrap()
            .to_vec()
    };
    assert_eq!(
        parse_definition(b"%u8; :choose<a:bool> -> void { a ?{ 1; }:{ 2; } !; };").as_slice(),
        &[1, 6, 6, 1, 3, 12, 25, 27, 1, 0, 2, 5, 255, 0, 1, 0]
    );

    assert_eq!(
        parse_definition(b"%u8; :sum<a b>{ a b +; };").as_slice(),
        &[1, 6, 3, 2, 0, 9, 14, 16, 2, 1, 0, 3, 255, 0, 0, 0]
    );
    assert_eq!(
        parse_definition(b"%u8; :step<a:word> -> word { a 1 ~3; };").as_slice(),
        &[1, 6, 4, 1, 1, 12, 17, 19, 2, 1, 1, 3, 255, 1, 0, 0]
    );
    assert_eq!(
        parse_definition(b"%u8; :is_zero<x:word> -> bool { x 0 =; };"),
        vec![1, 6, 7, 1, 2, 12, 17, 19, 2, 1, 0, 3, 255, 0, 0, 0]
    );
    let dynamic_definition = parse_definition(b"%u8; :step<x:word> -> word [dynamic] { x 1 +; };");
    assert_eq!(dynamic_definition[0], 1);
    assert_eq!(dynamic_definition[10], 0);
    assert_eq!(dynamic_definition[15], 1);
    assert_eq!(parse_definition(b"%u8; :wrong_bool<> -> bool { 1; }")[0], 0);
    assert_eq!(
        parse_definition(b"%u8; :wrong_word<> -> word { true; }")[0],
        0
    );
    assert_eq!(
        parse_definition(b"%u8; :sink<a:word> -> void { a 1 ~3 !; };").as_slice(),
        &[1, 6, 4, 1, 3, 12, 18, 20, 2, 0, 3, 4, 255, 1, 1, 0]
    );
    assert_eq!(
        parse_definition(b"%u8; :bad<a:word> -> word { a 1 ~3 !; };")[0],
        0
    );

    let literal = run_function(
        &program,
        "literal_node",
        &[Value::Word(7)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(literal.error, None);
    assert_eq!(
        literal.values,
        vec![Value::Record {
            schema: 1,
            fields: [1, 7, 0, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let binary = run_function(
        &program,
        "binary_node",
        &[Value::Word(19), Value::Word(23)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(binary.error, None);
    assert_eq!(
        binary.values,
        vec![Value::Record {
            schema: 1,
            fields: [2, 0, 19, 23, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let mut ast_store = RegionStore::new(RegionId(0));
    let ast_source = ast_store.alloc(b"19 23 +;".to_vec()).unwrap();
    let ast = run_function_with_memory(
        &program,
        "parse_first_number",
        &[Value::Bytes(ast_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &ast_store.snapshot(),
    );
    assert_eq!(ast.error, None);
    assert_eq!(
        ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [1, 19, 0, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let mut add_store = RegionStore::new(RegionId(0));
    let add_handle = add_store.alloc(b"19 23 +;".to_vec()).unwrap();
    let add_ast = run_function_with_memory(
        &program,
        "parse_add",
        &[Value::Bytes(add_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(add_ast.error, None);
    assert_eq!(
        add_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [2, 0, 19, 23, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let state_handle = add_store.alloc(b"19 23 ~;".to_vec()).unwrap();
    let state_ast = run_function_with_memory(
        &program,
        "parse_state_add",
        &[Value::Bytes(state_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(state_ast.error, None);
    assert_eq!(
        state_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [3, 0, 19, 23, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let snapshot_handle = add_store.alloc(b"@{ 19 23 ~; }".to_vec()).unwrap();
    let snapshot_ast = run_function_with_memory(
        &program,
        "parse_snapshot_state",
        &[Value::Bytes(snapshot_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(snapshot_ast.error, None);
    assert_eq!(
        snapshot_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [5, 0, 19, 23, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let nested_snapshot_handle = add_store.alloc(b"@{ @{ 19 23 ~; } }".to_vec()).unwrap();
    let nested_snapshot_ast = run_function_with_memory(
        &program,
        "parse_nested_snapshot_state",
        &[Value::Bytes(nested_snapshot_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(nested_snapshot_ast.error, None);
    assert_eq!(
        nested_snapshot_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [12, 0, 19, 23, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let invalid_nested_snapshot_handle = add_store.alloc(b"@{ @{ 19 23 +; } }".to_vec()).unwrap();
    let invalid_nested_snapshot = run_function_with_memory(
        &program,
        "parse_nested_snapshot_state",
        &[Value::Bytes(invalid_nested_snapshot_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(invalid_nested_snapshot.error, None);
    assert_eq!(
        invalid_nested_snapshot.values,
        vec![Value::Record {
            schema: 1,
            fields: [0; 8],
            len: 4,
        }]
    );

    let branch_handle = add_store
        .alloc(b"1 2 = ?{ 7 !; }:{ 9 !; };".to_vec())
        .unwrap();
    let branch_ast = run_function_with_memory(
        &program,
        "parse_branch",
        &[Value::Bytes(branch_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(branch_ast.error, None);
    assert_eq!(
        branch_ast.values,
        vec![Value::Record {
            schema: 2,
            fields: [6, 1, 2, 7, 9, 0, 0, 0],
            len: 5,
        }]
    );

    let repeat_handle = add_store.alloc(b"3 #{ 7 !; }".to_vec()).unwrap();
    let repeat_ast = run_function_with_memory(
        &program,
        "parse_repeat",
        &[Value::Bytes(repeat_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(repeat_ast.error, None);
    assert_eq!(
        repeat_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [7, 3, 7, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let local_handle = add_store.alloc(b"[x::19]; 20 -> x; x !;".to_vec()).unwrap();
    let local_ast = run_function_with_memory(
        &program,
        "parse_local",
        &[Value::Bytes(local_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(local_ast.error, None);
    assert_eq!(
        local_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [8, 19, 20, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let call_handle = add_store.alloc(b":helper;".to_vec()).unwrap();
    let call_ast = run_function_with_memory(
        &program,
        "parse_call",
        &[Value::Bytes(call_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(call_ast.error, None);
    assert_eq!(
        call_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [9, 0, 0, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let call_arg_handle = add_store.alloc(b"41 :helper;".to_vec()).unwrap();
    let call_arg_ast = run_function_with_memory(
        &program,
        "parse_call_arg",
        &[Value::Bytes(call_arg_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(call_arg_ast.error, None);
    assert_eq!(
        call_arg_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [10, 41, 0, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let function_handle = add_store
        .alloc(b":inc<x:word> -> word { x 1 +; };".to_vec())
        .unwrap();
    let function_ast = run_function_with_memory(
        &program,
        "parse_function_add",
        &[Value::Bytes(function_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(function_ast.error, None);
    assert_eq!(
        function_ast.values,
        vec![Value::Record {
            schema: 1,
            fields: [11, 1, 1, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let double_handle = add_store
        .alloc(b":double<x:word> -> word { x 2 +; };".to_vec())
        .unwrap();
    let double_symbol = run_function_with_memory(
        &program,
        "parse_function_add_symbol",
        &[Value::Bytes(double_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(double_symbol.error, None);
    assert_eq!(
        double_symbol.values,
        vec![Value::Record {
            schema: 1,
            fields: [11, 2, 1, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let symbol_call_handle = add_store.alloc(b"7 :double;".to_vec()).unwrap();
    let symbol_call = run_function_with_memory(
        &program,
        "parse_call_arg_symbol",
        &[Value::Bytes(symbol_call_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(symbol_call.error, None);
    assert_eq!(
        symbol_call.values,
        vec![Value::Record {
            schema: 1,
            fields: [10, 7, 1, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let unknown_symbol_handle = add_store.alloc(b"7 :unknown;".to_vec()).unwrap();
    let unknown_symbol = run_function_with_memory(
        &program,
        "parse_call_arg_symbol",
        &[Value::Bytes(unknown_symbol_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(unknown_symbol.error, None);
    assert_eq!(
        unknown_symbol.values,
        vec![Value::Record {
            schema: 1,
            fields: [0, 0, 0, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );

    let sequence_handle = add_store.alloc(b"19 !; 23 !;".to_vec()).unwrap();
    let sequence_result = run_function_with_memory(
        &program,
        "parse_output_sequence",
        &[Value::Bytes(sequence_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(sequence_result.error, None);
    let Value::Array(sequence_array) = sequence_result.values[0] else {
        panic!("sequence parser must return a typed array");
    };
    let sequence_memory = RegionStore::from_snapshot(
        sequence_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let sequence_values = sequence_memory
        .as_slice(TypedHandle::<u8>::from_raw(sequence_array))
        .unwrap();
    assert_eq!(&sequence_values[..6], &[1, 4, 1, 19, 1, 23]);

    let calc_handle = add_store.alloc(b"19 23 + !; 7 8 + !;".to_vec()).unwrap();
    let calc_result = run_function_with_memory(
        &program,
        "parse_add_output_sequence",
        &[Value::Bytes(calc_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(calc_result.error, None);
    let Value::Array(calc_array) = calc_result.values[0] else {
        panic!("add-output parser must return a typed array");
    };
    let calc_memory = RegionStore::from_snapshot(
        calc_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let calc_values = calc_memory
        .as_slice(TypedHandle::<u8>::from_raw(calc_array))
        .unwrap();
    assert_eq!(&calc_values[..10], &[1, 2, 3, 19, 23, 0, 3, 7, 8, 0]);

    let state_handle = add_store.alloc(b"19 23 ~ !; 19 23 ~ !;".to_vec()).unwrap();
    let state_result = run_function_with_memory(
        &program,
        "parse_state_output_sequence",
        &[Value::Bytes(state_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(state_result.error, None);
    let Value::Array(state_array) = state_result.values[0] else {
        panic!("state-output parser must return a typed array");
    };
    let state_memory = RegionStore::from_snapshot(
        state_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_values = state_memory
        .as_slice(TypedHandle::<u8>::from_raw(state_array))
        .unwrap();
    assert_eq!(&state_values[..10], &[1, 2, 2, 19, 23, 0, 2, 19, 23, 0]);

    let call_sequence_handle = add_store
        .alloc(b"41 :helper !; 5 :helper !;".to_vec())
        .unwrap();
    let call_sequence_result = run_function_with_memory(
        &program,
        "parse_call_output_sequence",
        &[Value::Bytes(call_sequence_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(call_sequence_result.error, None);
    let Value::Array(call_sequence_array) = call_sequence_result.values[0] else {
        panic!("call-output parser must return a typed array");
    };
    let call_sequence_memory = RegionStore::from_snapshot(
        call_sequence_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let call_sequence_values = call_sequence_memory
        .as_slice(TypedHandle::<u8>::from_raw(call_sequence_array))
        .unwrap();
    assert_eq!(
        &call_sequence_values[..10],
        &[1, 2, 10, 41, 0, 0, 10, 5, 0, 0]
    );

    let named_payload_handle = add_store
        .alloc(b":adder<x:word> -> word { x 7 +; };".to_vec())
        .unwrap();
    let named_payload_result = run_function_with_memory(
        &program,
        "symbol_payload_after_colon",
        &[Value::Bytes(named_payload_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(named_payload_result.error, None);
    let Value::Array(named_payload_array) = named_payload_result.values[0] else {
        panic!("symbol payload parser must return a typed array");
    };
    let named_payload_memory = RegionStore::from_snapshot(
        named_payload_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        &named_payload_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_payload_array))
            .unwrap()[..7],
        &[1, 5, 97, 100, 100, 101, 114]
    );

    let source_function_list_handle = add_store
        .alloc(
            b"%u8; :adder<x:word> -> word { x 7 +; }; :twice<x:word> -> word { x 2 +; }; :triple<x:word> -> word { x 3 +; }; 9 :triple;".to_vec(),
        )
        .unwrap();
    let source_function_list_result = run_function_with_memory(
        &program,
        "parse_named_function_list_source",
        &[Value::Bytes(source_function_list_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(source_function_list_result.error, None);
    let Value::Array(source_function_list_array) = source_function_list_result.values[0] else {
        panic!("source function-list parser must return a typed array");
    };
    let source_function_list_memory = RegionStore::from_snapshot(
        source_function_list_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let source_function_list_values = source_function_list_memory
        .as_slice(TypedHandle::<u8>::from_raw(source_function_list_array))
        .unwrap();
    assert_eq!(source_function_list_values[0], 1);
    assert_eq!(source_function_list_values[1], 3);
    assert_eq!(source_function_list_values[2], 4);
    assert_eq!(source_function_list_values[3], 5);
    assert_eq!(&source_function_list_values[4..9], b"adder");
    assert_eq!(source_function_list_values[36], 7);
    assert_eq!(source_function_list_values[37], 5);
    assert_eq!(&source_function_list_values[38..43], b"twice");
    assert_eq!(source_function_list_values[70], 2);
    assert_eq!(source_function_list_values[71], 6);
    assert_eq!(&source_function_list_values[72..78], b"triple");
    assert_eq!(source_function_list_values[104], 3);

    let fourth_function_handle = add_store
        .alloc(
            b"%u8; :one<x:word> -> word { x 1 +; }; :two<x:word> -> word { x 2 +; }; :three<x:word> -> word { x 3 +; }; :four<x:word> -> word { x 4 +; };".to_vec(),
        )
        .unwrap();
    let fourth_function_result = run_function_with_memory(
        &program,
        "parse_named_function_list_source",
        &[Value::Bytes(fourth_function_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(fourth_function_result.error, None);
    let Value::Array(fourth_function_array) = fourth_function_result.values[0] else {
        panic!("bounded function-list parser must return a typed array on rejection");
    };
    let fourth_function_memory = RegionStore::from_snapshot(
        fourth_function_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        fourth_function_memory
            .as_slice(TypedHandle::<u8>::from_raw(fourth_function_array))
            .unwrap()[0],
        0
    );

    let state_function_list_handle = add_store
        .alloc(
            b"%u8; :state_add<x:word> -> word { x 7 ~; }; :state_twice<x:word> -> word { x 2 ~; };"
                .to_vec(),
        )
        .unwrap();
    let state_function_list_result = run_function_with_memory(
        &program,
        "parse_named_function_list_source",
        &[Value::Bytes(state_function_list_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(state_function_list_result.error, None);
    let Value::Array(state_function_list_array) = state_function_list_result.values[0] else {
        panic!("state function-list parser must return a typed array");
    };
    let state_function_list_memory = RegionStore::from_snapshot(
        state_function_list_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_function_list_values = state_function_list_memory
        .as_slice(TypedHandle::<u8>::from_raw(state_function_list_array))
        .unwrap();
    assert_eq!(&state_function_list_values[..3], &[1, 2, 6]);
    assert_eq!(state_function_list_values[3], 9);
    assert_eq!(&state_function_list_values[4..13], b"state_add");
    assert_eq!(state_function_list_values[36], 7);
    assert_eq!(state_function_list_values[37], 11);
    assert_eq!(&state_function_list_values[38..49], b"state_twice");
    assert_eq!(state_function_list_values[70], 2);

    let invalid_calc_handle = add_store.alloc(b"19 23 - !;".to_vec()).unwrap();
    let invalid_calc_result = run_function_with_memory(
        &program,
        "parse_add_output_sequence",
        &[Value::Bytes(invalid_calc_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(invalid_calc_result.error, None);
    let Value::Array(invalid_calc_array) = invalid_calc_result.values[0] else {
        panic!("invalid add-output parser must return a typed array");
    };
    let invalid_calc_memory = RegionStore::from_snapshot(
        invalid_calc_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let invalid_calc_values = invalid_calc_memory
        .as_slice(TypedHandle::<u8>::from_raw(invalid_calc_array))
        .unwrap();
    assert_eq!(&invalid_calc_values[..2], &[0, 0]);

    let invalid_handle = add_store.alloc(b"19 23 -;".to_vec()).unwrap();
    let invalid_add = run_function_with_memory(
        &program,
        "parse_add",
        &[Value::Bytes(invalid_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(invalid_add.error, None);
    assert_eq!(
        invalid_add.values,
        vec![Value::Record {
            schema: 1,
            fields: [0, 0, 0, 0, 0, 0, 0, 0],
            len: 4,
        }]
    );
}

#[test]
fn self_host_parser_extracts_function_spans_and_slices_source() {
    let program = compile_path(std::path::Path::new("compiler-self/parser.jud"))
        .expect("self-host span parser must compile through import graph");

    let prefix = b"%u8; @{ :not_a_definition; }; ";
    let first = b":add<a:word b:word> -> word { a b +; };";
    let second = b":step<x:word> -> word [dynamic] { @{ x 1 ~0; }; };";
    let suffix = b":add;";
    let mut source = Vec::new();
    source.extend_from_slice(prefix);
    source.extend_from_slice(first);
    source.extend_from_slice(second);
    source.extend_from_slice(suffix);

    let mut store = RegionStore::new(RegionId(0));
    let source_handle = store.alloc(source.clone()).unwrap();
    let spans_result = run_function_with_memory(
        &program,
        "parse_function_spans",
        &[Value::Bytes(source_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(spans_result.error, None);
    let Value::Array(spans_array) = spans_result.values[0] else {
        panic!("span parser must return a typed array");
    };
    let spans_memory = RegionStore::from_snapshot(
        spans_result.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let spans = spans_memory
        .as_slice(TypedHandle::<u8>::from_raw(spans_array))
        .unwrap()
        .to_vec();
    assert_eq!(
        &spans[..6],
        &[
            1,
            2,
            prefix.len() as u8,
            first.len() as u8,
            (prefix.len() + first.len()) as u8,
            second.len() as u8,
        ]
    );
    assert_eq!(&spans[6..], &[0, 0]);

    let slice = |start: u8, length: u8| -> Vec<u8> {
        let result = run_function_with_memory(
            &program,
            "bytes_slice",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Word(start),
                Value::Word(length),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &spans_result.memory,
        );
        assert_eq!(result.error, None);
        let Value::Bytes(handle) = result.values[0] else {
            panic!("bytes_slice must return a bytes handle");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(handle))
            .unwrap()
            .to_vec()
    };

    assert_eq!(slice(spans[2], spans[3]), first);
    assert_eq!(slice(spans[4], spans[5]), second);
    assert!(slice(255, 1).is_empty());

    let definitions_result = run_function_with_memory(
        &program,
        "parse_function_span_definitions",
        &[Value::Bytes(source_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(definitions_result.error, None);
    let Value::Array(definitions_array) = definitions_result.values[0] else {
        panic!("span definition parser must return a typed array");
    };
    let definitions_memory = RegionStore::from_snapshot(
        definitions_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let definitions = definitions_memory
        .as_slice(TypedHandle::<u8>::from_raw(definitions_array))
        .unwrap();
    assert_eq!(&definitions[..2], &[1, 2]);
    assert_eq!(&definitions[2..5], &[1, 6, 3]);
    assert_eq!(definitions[2 + 3], 2);
    assert_eq!(definitions[2 + 4], 1);
    assert_eq!(definitions[2 + 15], 0);
    assert_eq!(&definitions[18..21], &[1, 6, 4]);
    assert_eq!(definitions[18 + 3], 1);
    assert_eq!(definitions[18 + 4], 1);
    assert_eq!(definitions[18 + 15], 1);
}

#[test]
fn self_host_ir_kernel_preserves_context_tokens_and_effects() {
    let program = compile_path(std::path::Path::new("compiler-self/ir.jud"))
        .expect("self-host IR kernel must compile through parser and lexer imports");

    let mut store = RegionStore::new(RegionId(0));
    let source = store.alloc(b"19 23 +;".to_vec()).unwrap();
    let literal = run_function_with_memory(
        &program,
        "lower_first_number",
        &[Value::Bytes(source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(literal.error, None);
    assert_eq!(
        literal.values,
        vec![Value::Record {
            schema: 3,
            fields: [1, 1, 19, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );

    let mut add_store = RegionStore::new(RegionId(0));
    let add_handle = add_store.alloc(b"19 23 +;".to_vec()).unwrap();
    let lowered_add = run_function_with_memory(
        &program,
        "lower_add_source",
        &[Value::Bytes(add_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(lowered_add.error, None);
    assert_eq!(
        lowered_add.values,
        vec![Value::Record {
            schema: 3,
            fields: [3, 1, 19, 23, 0, 0, 0, 0],
            len: 8,
        }]
    );
    let lowered_value = run_function_with_memory(
        &program,
        "lower_add_value",
        &[Value::Bytes(add_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &add_store.snapshot(),
    );
    assert_eq!(lowered_value.error, None);
    assert_eq!(lowered_value.values, vec![Value::Word(42)]);

    let mut state_store = RegionStore::new(RegionId(0));
    let state_handle = state_store.alloc(b"19 23 ~;".to_vec()).unwrap();
    let lowered_state = run_function_with_memory(
        &program,
        "lower_state_source",
        &[Value::Bytes(state_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &state_store.snapshot(),
    );
    assert_eq!(lowered_state.error, None);
    assert_eq!(
        lowered_state.values,
        vec![Value::Record {
            schema: 3,
            fields: [2, 1, 19, 23, 0, 1, 3, 0],
            len: 8,
        }]
    );

    let mut snapshot_store = RegionStore::new(RegionId(0));
    let snapshot_handle = snapshot_store.alloc(b"@{ 19 23 ~; }".to_vec()).unwrap();
    let lowered_snapshot = run_function_with_memory(
        &program,
        "lower_snapshot_source",
        &[Value::Bytes(snapshot_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &snapshot_store.snapshot(),
    );
    assert_eq!(lowered_snapshot.error, None);
    assert_eq!(
        lowered_snapshot.values,
        vec![Value::Record {
            schema: 3,
            fields: [4, 1, 19, 23, 0, 1, 3, 0],
            len: 8,
        }]
    );

    let nested_snapshot_handle = snapshot_store
        .alloc(b"@{ @{ 19 23 ~; } }".to_vec())
        .unwrap();
    let lowered_nested_snapshot = run_function_with_memory(
        &program,
        "lower_nested_snapshot_source",
        &[Value::Bytes(nested_snapshot_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &snapshot_store.snapshot(),
    );
    assert_eq!(lowered_nested_snapshot.error, None);
    assert_eq!(
        lowered_nested_snapshot.values,
        vec![Value::Record {
            schema: 3,
            fields: [12, 1, 19, 23, 0, 1, 3, 0],
            len: 8,
        }]
    );

    let mut branch_store = RegionStore::new(RegionId(0));

    let call_handle = branch_store.alloc(b":helper;".to_vec()).unwrap();
    let lowered_call = run_function_with_memory(
        &program,
        "lower_call_source",
        &[Value::Bytes(call_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(lowered_call.error, None);
    assert_eq!(
        lowered_call.values,
        vec![Value::Record {
            schema: 3,
            fields: [9, 0, 0, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );

    let sequence_handle = branch_store.alloc(b"19 !; 23 !;".to_vec()).unwrap();
    let sequence_result = run_function_with_memory(
        &program,
        "lower_output_sequence",
        &[Value::Bytes(sequence_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(sequence_result.error, None);
    let Value::Array(sequence_array) = sequence_result.values[0] else {
        panic!("sequence IR lowering must return a typed array");
    };
    let sequence_memory = RegionStore::from_snapshot(
        sequence_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        &sequence_memory
            .as_slice(TypedHandle::<u8>::from_raw(sequence_array))
            .unwrap()[..6],
        &[1, 4, 1, 19, 1, 23]
    );

    let calc_handle = branch_store.alloc(b"19 23 + !; 7 8 + !;".to_vec()).unwrap();
    let calc_result = run_function_with_memory(
        &program,
        "lower_add_output_sequence",
        &[Value::Bytes(calc_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(calc_result.error, None);
    let Value::Array(calc_array) = calc_result.values[0] else {
        panic!("add-output IR lowering must return a typed array");
    };
    let calc_memory = RegionStore::from_snapshot(
        calc_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        &calc_memory
            .as_slice(TypedHandle::<u8>::from_raw(calc_array))
            .unwrap()[..10],
        &[1, 2, 3, 19, 23, 0, 3, 7, 8, 0]
    );

    let state_handle = branch_store
        .alloc(b"19 23 ~ !; 19 23 ~ !;".to_vec())
        .unwrap();
    let state_result = run_function_with_memory(
        &program,
        "lower_state_output_sequence",
        &[Value::Bytes(state_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(state_result.error, None);
    let Value::Array(state_array) = state_result.values[0] else {
        panic!("state-output IR lowering must return a typed array");
    };
    let state_memory = RegionStore::from_snapshot(
        state_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        &state_memory
            .as_slice(TypedHandle::<u8>::from_raw(state_array))
            .unwrap()[..10],
        &[1, 2, 2, 19, 23, 0, 2, 19, 23, 0]
    );

    let function_handle = branch_store
        .alloc(b":inc<x:word> -> word { x 1 +; };".to_vec())
        .unwrap();
    let lowered_function = run_function_with_memory(
        &program,
        "lower_function_add_source",
        &[Value::Bytes(function_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(lowered_function.error, None);
    assert_eq!(
        lowered_function.values,
        vec![Value::Record {
            schema: 3,
            fields: [11, 1, 1, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );

    let call_arg_handle = branch_store.alloc(b"41 :helper;".to_vec()).unwrap();
    let lowered_call_arg = run_function_with_memory(
        &program,
        "lower_call_arg_source",
        &[Value::Bytes(call_arg_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(lowered_call_arg.error, None);
    assert_eq!(
        lowered_call_arg.values,
        vec![Value::Record {
            schema: 3,
            fields: [10, 41, 0, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );

    let named_function_handle = branch_store
        .alloc(b":adder<x:word> -> word { x 7 +; };".to_vec())
        .unwrap();
    let named_call_handle = branch_store.alloc(b"9 :adder;".to_vec()).unwrap();
    let named_mismatch_handle = branch_store.alloc(b"9 :other;".to_vec()).unwrap();
    let named_function = run_function_with_memory(
        &program,
        "lower_named_function_source",
        &[Value::Bytes(named_function_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(named_function.error, None);
    let Value::Array(named_function_array) = named_function.values[0] else {
        panic!("named function lowering must return a typed array");
    };
    let named_call = run_function_with_memory(
        &program,
        "lower_named_call_source",
        &[Value::Bytes(named_call_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &named_function.memory,
    );
    assert_eq!(named_call.error, None);
    let Value::Array(named_call_array) = named_call.values[0] else {
        panic!("named call lowering must return a typed array");
    };
    let named_memory = RegionStore::from_snapshot(
        named_call.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        &named_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_function_array))
            .unwrap()[..7],
        &[1, 5, 97, 100, 100, 101, 114]
    );
    assert_eq!(
        &named_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_call_array))
            .unwrap()[..7],
        &[1, 5, 97, 100, 100, 101, 114]
    );
    assert_eq!(
        named_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_function_array))
            .unwrap()[34],
        7
    );
    assert_eq!(
        named_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_call_array))
            .unwrap()[34],
        9
    );

    let named_link = run_function_with_memory(
        &program,
        "link_named_function_call",
        &[
            Value::Array(named_function_array),
            Value::Array(named_call_array),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &named_call.memory,
    );
    assert_eq!(named_link.error, None);
    let Value::Array(named_plan_array) = named_link.values[0] else {
        panic!("named function link must return a typed plan");
    };
    let named_plan_memory = RegionStore::from_snapshot(
        named_link.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        &named_plan_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_plan_array))
            .unwrap()[..4],
        &[1, 7, 9, 5]
    );

    let named_mismatch = run_function_with_memory(
        &program,
        "lower_named_call_source",
        &[Value::Bytes(named_mismatch_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &named_call.memory,
    );
    assert_eq!(named_mismatch.error, None);
    let Value::Array(named_mismatch_array) = named_mismatch.values[0] else {
        panic!("mismatch call lowering must return a typed array");
    };
    let mismatch_link = run_function_with_memory(
        &program,
        "link_named_function_call",
        &[
            Value::Array(named_function_array),
            Value::Array(named_mismatch_array),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &named_mismatch.memory,
    );
    assert_eq!(mismatch_link.error, None);
    let Value::Array(mismatch_plan_array) = mismatch_link.values[0] else {
        panic!("mismatch link must return a typed plan");
    };
    let mismatch_plan_memory = RegionStore::from_snapshot(
        mismatch_link.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        mismatch_plan_memory
            .as_slice(TypedHandle::<u8>::from_raw(mismatch_plan_array))
            .unwrap()[0],
        0
    );

    let inc_symbol_handle = branch_store
        .alloc(b":inc<x:word> -> word { x 1 +; };".to_vec())
        .unwrap();
    let double_symbol_handle = branch_store
        .alloc(b":double<x:word> -> word { x 2 +; };".to_vec())
        .unwrap();
    let symbol_call_handle = branch_store.alloc(b"7 :double;".to_vec()).unwrap();
    let lowered_inc_symbol = run_function_with_memory(
        &program,
        "lower_function_add_symbol_source",
        &[Value::Bytes(inc_symbol_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    let lowered_double_symbol = run_function_with_memory(
        &program,
        "lower_function_add_symbol_source",
        &[Value::Bytes(double_symbol_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    let lowered_symbol_call = run_function_with_memory(
        &program,
        "lower_call_arg_symbol_source",
        &[Value::Bytes(symbol_call_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(lowered_inc_symbol.error, None);
    assert_eq!(lowered_double_symbol.error, None);
    assert_eq!(lowered_symbol_call.error, None);
    assert_eq!(
        lowered_inc_symbol.values,
        vec![Value::Record {
            schema: 3,
            fields: [11, 1, 0, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );
    assert_eq!(
        lowered_double_symbol.values,
        vec![Value::Record {
            schema: 3,
            fields: [11, 2, 1, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );
    assert_eq!(
        lowered_symbol_call.values,
        vec![Value::Record {
            schema: 3,
            fields: [10, 7, 1, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );

    let linked_table = run_function(
        &program,
        "link_function_table",
        &[
            lowered_inc_symbol.values[0].clone(),
            lowered_double_symbol.values[0].clone(),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(linked_table.error, None);
    let Value::Array(linked_table_handle) = linked_table.values[0] else {
        panic!("function table link must return a typed array");
    };
    let linked_table_memory = RegionStore::from_snapshot(
        linked_table.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        linked_table_memory
            .as_slice(TypedHandle::<u8>::from_raw(linked_table_handle))
            .unwrap(),
        &[1, 2, 1, 2]
    );

    let linked_table_call = run_function_with_memory(
        &program,
        "link_function_table_call",
        &[
            Value::Array(linked_table_handle),
            lowered_symbol_call.values[0].clone(),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &linked_table.memory,
    );
    assert_eq!(linked_table_call.error, None);
    let Value::Array(linked_plan_handle) = linked_table_call.values[0] else {
        panic!("function table call link must return a typed plan");
    };
    let linked_plan_memory = RegionStore::from_snapshot(
        linked_table_call.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        linked_plan_memory
            .as_slice(TypedHandle::<u8>::from_raw(linked_plan_handle))
            .unwrap(),
        &[1, 7, 1, 1, 2]
    );

    let linked = run_function(
        &program,
        "link_function_call",
        &[
            lowered_function.values[0].clone(),
            lowered_call_arg.values[0].clone(),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(linked.error, None);
    let Value::Array(linked_plan) = linked.values[0] else {
        panic!("function-call link must return a typed plan array");
    };
    let linked_memory = RegionStore::from_snapshot(
        linked.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        linked_memory
            .as_slice(TypedHandle::<u8>::from_raw(linked_plan))
            .unwrap(),
        &[1, 1, 41, 0]
    );

    let list_first_source = branch_store
        .alloc(b":adder<x:word> -> word { x 7 +; };".to_vec())
        .unwrap();
    let list_second_source = branch_store
        .alloc(b":twice<x:word> -> word { x 2 +; };".to_vec())
        .unwrap();
    let list_third_source = branch_store
        .alloc(b":triple<x:word> -> word { x 3 +; };".to_vec())
        .unwrap();
    let list_call_source = branch_store.alloc(b"9 :twice;".to_vec()).unwrap();
    let list_first = run_function_with_memory(
        &program,
        "lower_named_function_source",
        &[Value::Bytes(list_first_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    let Value::Array(list_first_array) = list_first.values[0] else {
        panic!("list first function lowering must return an array");
    };
    let list_second = run_function_with_memory(
        &program,
        "lower_named_function_source",
        &[Value::Bytes(list_second_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list_first.memory,
    );
    let Value::Array(list_second_array) = list_second.values[0] else {
        panic!("list second function lowering must return an array");
    };
    let list_third = run_function_with_memory(
        &program,
        "lower_named_function_source",
        &[Value::Bytes(list_third_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list_second.memory,
    );
    let Value::Array(list_third_array) = list_third.values[0] else {
        panic!("list third function lowering must return an array");
    };
    let list_call = run_function_with_memory(
        &program,
        "lower_named_call_source",
        &[Value::Bytes(list_call_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list_third.memory,
    );
    let Value::Array(list_call_array) = list_call.values[0] else {
        panic!("list call lowering must return an array");
    };

    let list_created = run_function_with_memory(
        &program,
        "named_function_list_new",
        &[Value::Word(3)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list_call.memory,
    );
    assert_eq!(list_created.error, None);
    let Value::Array(list_handle) = list_created.values[0] else {
        panic!("function-list constructor must return an array");
    };
    let list_created_memory = RegionStore::from_snapshot(
        list_created.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        list_created_memory
            .as_slice(TypedHandle::<u8>::from_raw(list_handle))
            .unwrap()
            .len(),
        104
    );

    let list0 = run_function_with_memory(
        &program,
        "named_function_list_put",
        &[
            Value::Array(list_handle),
            Value::Word(0),
            Value::Array(list_first_array),
            Value::Word(7),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list_created.memory,
    );
    assert_eq!(list0.error, None);
    let list1 = run_function_with_memory(
        &program,
        "named_function_list_put",
        &[
            Value::Array(list_handle),
            Value::Word(1),
            Value::Array(list_second_array),
            Value::Word(2),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list0.memory,
    );
    assert_eq!(list1.error, None);
    let list2 = run_function_with_memory(
        &program,
        "named_function_list_put",
        &[
            Value::Array(list_handle),
            Value::Word(2),
            Value::Array(list_third_array),
            Value::Word(3),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list1.memory,
    );
    assert_eq!(list2.error, None);
    let list_link = run_function_with_memory(
        &program,
        "link_named_function_list_call",
        &[Value::Array(list_handle), Value::Array(list_call_array)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &list2.memory,
    );
    assert_eq!(list_link.error, None);
    let Value::Array(list_plan_handle) = list_link.values[0] else {
        panic!("function-list link must return an array");
    };
    let list_plan_memory = RegionStore::from_snapshot(
        list_link.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        list_plan_memory
            .as_slice(TypedHandle::<u8>::from_raw(list_plan_handle))
            .unwrap()[..3],
        [1, 1, 2]
    );

    let call_sequence_handle = branch_store
        .alloc(b"41 :helper !; 5 :helper !;".to_vec())
        .unwrap();
    let call_sequence_result = run_function_with_memory(
        &program,
        "lower_call_output_sequence",
        &[Value::Bytes(call_sequence_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(call_sequence_result.error, None);
    let Value::Array(call_sequence_array) = call_sequence_result.values[0] else {
        panic!("call-output IR lowering must return a typed array");
    };
    let call_sequence_memory = RegionStore::from_snapshot(
        call_sequence_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        &call_sequence_memory
            .as_slice(TypedHandle::<u8>::from_raw(call_sequence_array))
            .unwrap()[..10],
        &[1, 2, 10, 41, 0, 0, 10, 5, 0, 0]
    );

    let local_handle = branch_store
        .alloc(b"[x::19]; 20 -> x; x !;".to_vec())
        .unwrap();
    let lowered_local = run_function_with_memory(
        &program,
        "lower_local_source",
        &[Value::Bytes(local_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(lowered_local.error, None);
    assert_eq!(
        lowered_local.values,
        vec![Value::Record {
            schema: 3,
            fields: [8, 19, 20, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );

    let repeat_handle = branch_store.alloc(b"3 #{ 7 !; }".to_vec()).unwrap();
    let lowered_repeat = run_function_with_memory(
        &program,
        "lower_repeat_source",
        &[Value::Bytes(repeat_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(lowered_repeat.error, None);
    assert_eq!(
        lowered_repeat.values,
        vec![Value::Record {
            schema: 3,
            fields: [7, 3, 7, 0, 0, 0, 0, 0],
            len: 8,
        }]
    );

    let branch_handle = branch_store
        .alloc(b"1 2 = ?{ 7 !; }:{ 9 !; };".to_vec())
        .unwrap();
    let lowered_branch = run_function_with_memory(
        &program,
        "lower_branch_source",
        &[Value::Bytes(branch_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &branch_store.snapshot(),
    );
    assert_eq!(lowered_branch.error, None);
    assert_eq!(
        lowered_branch.values,
        vec![Value::Record {
            schema: 4,
            fields: [5, 1, 2, 7, 9, 0, 0, 0],
            len: 7,
        }]
    );

    let first = Value::Record {
        schema: 3,
        fields: [2, 1, 19, 23, 7, 8, 3, 4],
        len: 8,
    };
    let second = Value::Record {
        schema: 3,
        fields: [2, 1, 1, 2, 8, 9, 3, 5],
        len: 8,
    };
    let chain = run_function(
        &program,
        "verify_context_chain",
        &[first.clone(), second.clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(chain.error, None);
    assert_eq!(chain.values, vec![Value::Bool(true)]);

    let broken = run_function(
        &program,
        "verify_context_chain",
        &[first.clone(), first.clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(broken.error, None);
    assert_eq!(broken.values, vec![Value::Bool(false)]);

    let effect = run_function(
        &program,
        "effect_is_state",
        &[first.clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(effect.error, None);
    assert_eq!(effect.values, vec![Value::Bool(true)]);

    let copied = run_function(
        &program,
        "copy_ir",
        &[first.clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(copied.error, None);
    assert_eq!(copied.values, vec![first]);

    let literal_a = Value::Record {
        schema: 3,
        fields: [1, 1, 19, 0, 0, 0, 0, 4],
        len: 8,
    };
    let literal_b = Value::Record {
        schema: 3,
        fields: [1, 2, 23, 0, 0, 0, 0, 5],
        len: 8,
    };
    let folded = run_function(
        &program,
        "fold_pure_literal_add",
        &[literal_a.clone(), literal_b.clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(folded.error, None);
    assert_eq!(
        folded.values,
        vec![Value::Record {
            schema: 3,
            fields: [1, 1, 42, 0, 0, 0, 0, 4],
            len: 8,
        }]
    );

    let state_right = Value::Record {
        schema: 3,
        fields: [2, 2, 23, 0, 0, 0, 0, 6],
        len: 8,
    };
    let not_folded = run_function(
        &program,
        "fold_pure_literal_add",
        &[literal_a.clone(), state_right],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(not_folded.error, None);
    assert_eq!(not_folded.values, vec![literal_a.clone()]);

    let malformed_literal = Value::Record {
        schema: 3,
        fields: [1, 1, 19, 0, 0, 0, 4, 0],
        len: 8,
    };
    let malformed_fold = run_function(
        &program,
        "fold_pure_literal_add",
        &[malformed_literal.clone(), literal_b],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(malformed_fold.error, None);
    assert_eq!(malformed_fold.values, vec![malformed_literal]);
}

#[test]
fn self_host_optimizer_folds_verified_flat_ir_pair() {
    let program = compile_path(std::path::Path::new("compiler-self/optimizer.jud"))
        .expect("self-host optimizer must compile through the IR import");
    let literal = run_function(
        &program,
        "make_literal_pair",
        &[Value::Word(0)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(literal.error, None);
    let Value::Array(literal_handle) = literal.values[0] else {
        panic!("literal pair must return a typed array");
    };
    let folded = run_function_with_memory(
        &program,
        "optimize_flat_pair",
        &[Value::Array(literal_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &literal.memory,
    );
    assert_eq!(folded.error, None);
    let Value::Array(folded_handle) = folded.values[0] else {
        panic!("optimizer must return a typed array");
    };
    let folded_memory = RegionStore::from_snapshot(
        folded.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        folded_memory
            .as_slice(TypedHandle::<u8>::from_raw(folded_handle))
            .unwrap(),
        &[1, 1, 8, 1, 1, 42, 0, 0, 0, 0, 4]
    );
    let folded_check = run_function_with_memory(
        &program,
        "verify_ir_sequence",
        &[Value::Array(folded_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &folded.memory,
    );
    assert_eq!(folded_check.error, None);
    assert_eq!(folded_check.values, vec![Value::Bool(true)]);

    let state = run_function_with_memory(
        &program,
        "make_state_pair",
        &[Value::Word(0)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &folded.memory,
    );
    assert_eq!(state.error, None);
    let Value::Array(state_handle) = state.values[0] else {
        panic!("state pair must return a typed array");
    };
    let state_optimized = run_function_with_memory(
        &program,
        "optimize_flat_pair",
        &[Value::Array(state_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &state.memory,
    );
    assert_eq!(state_optimized.error, None);
    let Value::Array(state_optimized_handle) = state_optimized.values[0] else {
        panic!("state optimizer result must be a typed array");
    };
    let state_memory = RegionStore::from_snapshot(
        state_optimized.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        state_memory
            .as_slice(TypedHandle::<u8>::from_raw(state_optimized_handle))
            .unwrap(),
        &[1, 2, 8, 2, 1, 7, 23, 0, 1, 3, 6, 2, 2, 9, 11, 1, 2, 3, 7,]
    );
}

#[test]
fn self_host_ir_verifier_rejects_bad_tokens_and_effects() {
    let program = compile_path(std::path::Path::new("compiler-self/ir.jud"))
        .expect("self-host IR verifier must compile");
    let verify = |name: &str, args: &[Value]| -> bool {
        let result = run_function(&program, name, args, 0, 0, DEFAULT_FUEL, TraceLevel::Full);
        assert_eq!(result.error, None, "verifier call {name}");
        match result.values.as_slice() {
            [Value::Bool(value)] => *value,
            other => panic!("verifier returned unexpected value: {other:?}"),
        }
    };
    let ir = |fields: [u8; 8]| Value::Record {
        schema: 3,
        fields,
        len: 8,
    };

    let literal = ir([1, 1, 19, 0, 0, 0, 0, 0]);
    let state = ir([2, 1, 19, 23, 0, 1, 3, 0]);
    let pure_after_state = ir([1, 2, 7, 0, 1, 1, 0, 1]);
    assert!(verify("verify_ir_instruction", &[literal.clone()]));
    assert!(verify("verify_ir_instruction", &[state.clone()]));
    assert!(verify("verify_ir_pair", &[literal.clone(), state.clone()]));
    assert!(verify("verify_ir_pair", &[state.clone(), pure_after_state]));
    assert!(!verify("verify_ir_pair", &[state.clone(), literal.clone()]));

    let pure = ir([1, 2, 7, 0, 0, 0, 0, 2]);
    let phi = Value::Record {
        schema: 5,
        fields: [3, 1, 2, 1, 0, 2, 0, 8],
        len: 8,
    };
    assert!(verify("verify_phi", &[phi.clone()]));
    assert!(verify(
        "verify_context_phi",
        &[state.clone(), pure.clone(), phi.clone()]
    ));
    let shared_phi = Value::Record {
        schema: 5,
        fields: [4, 1, 2, 0, 0, 0, 0, 9],
        len: 8,
    };
    assert!(verify(
        "verify_context_phi",
        &[pure.clone(), literal.clone(), shared_phi]
    ));
    let selected_path_phi = Value::Record {
        schema: 5,
        fields: [3, 1, 2, 1, 0, 1, 0, 8],
        len: 8,
    };
    assert!(!verify(
        "verify_context_phi",
        &[state.clone(), pure.clone(), selected_path_phi]
    ));
    let mismatched_phi = Value::Record {
        schema: 5,
        fields: [3, 1, 2, 2, 0, 3, 0, 8],
        len: 8,
    };
    assert!(!verify(
        "verify_context_phi",
        &[state.clone(), pure.clone(), mismatched_phi]
    ));

    let invalid_state = ir([2, 1, 19, 23, 0, 0, 0, 0]);
    let overflowing_state = ir([2, 1, 19, 23, 255, 0, 3, 0]);
    let unknown_opcode = ir([99, 1, 0, 0, 0, 0, 0, 0]);
    let unknown_effect = ir([1, 1, 19, 0, 0, 0, 4, 0]);
    let invalid_trap_effect = ir([1, 1, 19, 0, 0, 0, 8, 0]);
    let valid_division_effect = ir([16, 1, 19, 2, 0, 0, 8, 0]);
    assert!(!verify("verify_ir_instruction", &[invalid_state]));
    assert!(!verify("verify_ir_instruction", &[overflowing_state]));
    assert!(!verify("verify_ir_instruction", &[unknown_opcode]));
    assert!(!verify("verify_ir_instruction", &[unknown_effect]));
    assert!(!verify("verify_ir_instruction", &[invalid_trap_effect]));
    assert!(verify("verify_ir_instruction", &[valid_division_effect]));
}

#[test]
fn self_host_sequence_source_lowers_to_verified_ir() {
    let program = compile_path(std::path::Path::new("compiler-self/ir.jud"))
        .expect("self-host sequence IR lowering must compile");
    let mut store = RegionStore::new(RegionId(0));
    let source = store
        .alloc(b"%u8; :mix<x:word> -> word { x 1 ~ 2 +; };".to_vec())
        .unwrap();
    let first = run_function_with_memory(
        &program,
        "lower_named_sequence_clause_source",
        &[
            Value::Bytes(source.raw()),
            Value::Word(0),
            Value::Word(0),
            Value::Word(0),
            Value::Word(42),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(first.error, None);
    assert_eq!(
        first.values,
        vec![Value::Record {
            schema: 3,
            fields: [2, 1, 0, 1, 0, 1, 3, 42],
            len: 8,
        }]
    );

    let second = run_function_with_memory(
        &program,
        "lower_named_sequence_clause_source",
        &[
            Value::Bytes(source.raw()),
            Value::Word(0),
            Value::Word(1),
            Value::Word(1),
            Value::Word(43),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &first.memory,
    );
    assert_eq!(second.error, None);
    assert_eq!(
        second.values,
        vec![Value::Record {
            schema: 3,
            fields: [3, 1, 0, 2, 1, 1, 0, 43],
            len: 8,
        }]
    );

    let pair = run_function(
        &program,
        "verify_ir_pair",
        &[first.values[0].clone(), second.values[0].clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(pair.error, None);
    assert_eq!(pair.values, vec![Value::Bool(true)]);

    let invalid_clause = run_function_with_memory(
        &program,
        "lower_named_sequence_clause_source",
        &[
            Value::Bytes(source.raw()),
            Value::Word(0),
            Value::Word(2),
            Value::Word(1),
            Value::Word(44),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &second.memory,
    );
    assert_eq!(invalid_clause.error, None);
    let invalid_check = run_function(
        &program,
        "verify_ir_instruction",
        &[invalid_clause.values[0].clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(invalid_check.error, None);
    assert_eq!(invalid_check.values, vec![Value::Bool(false)]);

    let overflow = run_function_with_memory(
        &program,
        "lower_named_sequence_clause_source",
        &[
            Value::Bytes(source.raw()),
            Value::Word(0),
            Value::Word(0),
            Value::Word(254),
            Value::Word(45),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &second.memory,
    );
    assert_eq!(overflow.error, None);
    let overflow_check = run_function(
        &program,
        "verify_ir_instruction",
        &[overflow.values[0].clone()],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(overflow_check.error, None);
    assert_eq!(overflow_check.values, vec![Value::Bool(false)]);
}

#[test]
fn self_host_sequence_array_lowers_and_verifies_context_chain() {
    let program = compile_path(std::path::Path::new("compiler-self/ir.jud"))
        .expect("self-host sequence IR array lowering must compile");
    let mut store = RegionStore::new(RegionId(0));
    let source = store
        .alloc(b"%u8; :mix<x:word> -> word { x 1 ~ 2 +; };".to_vec())
        .unwrap();
    let lowered = run_function_with_memory(
        &program,
        "lower_named_sequence_ir_source",
        &[
            Value::Bytes(source.raw()),
            Value::Word(0),
            Value::Word(0),
            Value::Word(42),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(lowered.error, None);
    let Value::Array(sequence_handle) = lowered.values[0] else {
        panic!("sequence IR lowering must return a typed array");
    };
    let sequence_memory = RegionStore::from_snapshot(
        lowered.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        sequence_memory
            .as_slice(TypedHandle::<u8>::from_raw(sequence_handle))
            .unwrap(),
        &[1, 2, 8, 2, 1, 0, 1, 0, 1, 3, 42, 3, 1, 0, 2, 1, 1, 0, 42,]
    );

    let checked = run_function_with_memory(
        &program,
        "verify_ir_sequence",
        &[Value::Array(sequence_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &lowered.memory,
    );
    assert_eq!(checked.error, None);
    assert_eq!(checked.values, vec![Value::Bool(true)]);

    let invalid_slot = run_function_with_memory(
        &program,
        "lower_named_sequence_ir_source",
        &[
            Value::Bytes(source.raw()),
            Value::Word(1),
            Value::Word(0),
            Value::Word(42),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &lowered.memory,
    );
    assert_eq!(invalid_slot.error, None);
    let Value::Array(invalid_handle) = invalid_slot.values[0] else {
        panic!("invalid sequence lowering must return an array");
    };
    let invalid_check = run_function_with_memory(
        &program,
        "verify_ir_sequence",
        &[Value::Array(invalid_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &invalid_slot.memory,
    );
    assert_eq!(invalid_check.error, None);
    assert_eq!(invalid_check.values, vec![Value::Bool(false)]);
}

#[test]
fn self_host_linear_function_source_lowers_typed_ir() {
    let program = compile_path(std::path::Path::new("compiler-self/ir.jud"))
        .expect("self-host linear function lowering must compile");
    let mut store = RegionStore::new(RegionId(0));
    let source = store
        .alloc(b"%u8; :mix<x:word> -> word { x 1 ~ 2 +; };".to_vec())
        .unwrap();
    let lowered = run_function_with_memory(
        &program,
        "lower_linear_function_source",
        &[Value::Bytes(source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(lowered.error, None);
    let Value::Array(sequence_handle) = lowered.values[0] else {
        panic!("linear lowering must return a typed array");
    };
    let sequence_memory = RegionStore::from_snapshot(
        lowered.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let sequence = sequence_memory
        .as_slice(TypedHandle::<u8>::from_raw(sequence_handle))
        .unwrap();
    assert_eq!(&sequence[..3], &[1, 5, 8]);
    assert_eq!(sequence.len(), 43);
    assert_eq!(&sequence[3..11], &[5, 0, 0, 0, 0, 0, 0, 13]);
    assert_eq!(&sequence[11..19], &[1, 1, 1, 0, 0, 0, 0, 14]);
    assert_eq!(&sequence[19..27], &[2, 2, 0, 1, 0, 1, 3, 15]);
    assert_eq!(&sequence[27..35], &[1, 3, 2, 0, 1, 1, 0, 16]);
    assert_eq!(&sequence[35..43], &[3, 4, 2, 3, 1, 1, 0, 17]);

    let checked = run_function_with_memory(
        &program,
        "verify_ir_sequence",
        &[Value::Array(sequence_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &lowered.memory,
    );
    assert_eq!(checked.error, None);
    assert_eq!(checked.values, vec![Value::Bool(true)]);

    let lower_checked = |source_bytes: &[u8]| -> Vec<u8> {
        let mut local_store = RegionStore::new(RegionId(0));
        let handle = local_store.alloc(source_bytes.to_vec()).unwrap();
        let lowered = run_function_with_memory(
            &program,
            "lower_linear_function_source",
            &[Value::Bytes(handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &local_store.snapshot(),
        );
        assert_eq!(lowered.error, None, "source={source_bytes:?}");
        let Value::Array(array_handle) = lowered.values[0] else {
            panic!("linear lowering must return an array");
        };
        let checked = run_function_with_memory(
            &program,
            "verify_ir_sequence",
            &[Value::Array(array_handle)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &lowered.memory,
        );
        assert_eq!(checked.error, None, "verifier source={source_bytes:?}");
        assert_eq!(
            checked.values,
            vec![Value::Bool(true)],
            "source={source_bytes:?}"
        );
        let memory = RegionStore::from_snapshot(
            lowered.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(array_handle))
            .unwrap()
            .to_vec()
    };

    let arithmetic = lower_checked(b"%u8; :arith<a:word> -> word { a 5 - 2 *; };");
    assert_eq!(arithmetic[1], 5);
    assert_eq!(
        [
            arithmetic[3],
            arithmetic[11],
            arithmetic[19],
            arithmetic[27],
            arithmetic[35]
        ],
        [5, 1, 14, 1, 15]
    );

    let division = lower_checked(b"%u8; :divi<a:word> -> word { a 2 /; };");
    assert_eq!(&division[..3], &[1, 3, 8]);
    assert_eq!(division[19], 16);
    assert_eq!(division[25], 8);

    let comparison = lower_checked(b"%u8; :cmp<a:word> -> bool { a 0 =; };");
    assert_eq!(&comparison[..3], &[1, 3, 8]);
    assert_eq!(comparison[19], 18);

    let boolean = lower_checked(b"%u8; :logic<a:bool> -> bool { a :not; };");
    assert_eq!(&boolean[..3], &[1, 2, 8]);
    assert_eq!(boolean[11], 24);

    let stack_ops = lower_checked(b"%u8; :stack<a:word> -> word { a :dup :drop; };");
    assert_eq!(&stack_ops[..3], &[1, 1, 8]);
    assert_eq!(stack_ops[3], 5);

    let bool_source = store
        .alloc(b"%u8; :truth<a:bool> -> bool { a; };".to_vec())
        .unwrap();
    let bool_lowered = run_function_with_memory(
        &program,
        "lower_linear_function_source",
        &[Value::Bytes(bool_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(bool_lowered.error, None);
    let Value::Array(bool_handle) = bool_lowered.values[0] else {
        panic!("bool lowering must return a typed array");
    };
    let bool_memory = RegionStore::from_snapshot(
        bool_lowered.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        bool_memory
            .as_slice(TypedHandle::<u8>::from_raw(bool_handle))
            .unwrap()
            .get(0..11),
        Some(&[1, 1, 8, 5, 0, 0, 0, 0, 0, 0, 13][..])
    );

    let bad_source = store
        .alloc(b"%u8; :bad<a:word> -> word { a 1 + !; };".to_vec())
        .unwrap();
    let bad_lowered = run_function_with_memory(
        &program,
        "lower_linear_function_source",
        &[Value::Bytes(bad_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(bad_lowered.error, None);
    let Value::Array(bad_handle) = bad_lowered.values[0] else {
        panic!("unsupported lowering must still return an array");
    };
    let bad_check = run_function_with_memory(
        &program,
        "verify_ir_sequence",
        &[Value::Array(bad_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &bad_lowered.memory,
    );
    assert_eq!(bad_check.error, None);
    assert_eq!(bad_check.values, vec![Value::Bool(false)]);
}

#[test]
fn self_host_codegen_emits_checked_x86_bytes() {
    let program = compile_source(include_str!("../compiler-self/codegen.jud"))
        .expect("self-host codegen slice must compile");
    let result = run_function(
        &program,
        "emit_return_const",
        &[Value::Word(42)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(result.error, None);
    let Value::Bytes(handle) = result.values[0] else {
        panic!("codegen must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        memory
            .as_slice(TypedHandle::<u8>::from_raw(handle))
            .unwrap(),
        &[0xb8, 42, 0, 0, 0, 0xc3]
    );
    assert_eq!(memory.active_objects(), 1);
    assert!(result.events.len() > 0);

    let emit_binary = |opcode: u8| {
        let result = run_function(
            &program,
            "emit_word_binary",
            &[Value::Word(opcode)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
        );
        assert_eq!(result.error, None, "binary opcode={opcode}");
        let Value::Bytes(handle) = result.values[0] else {
            panic!("binary codegen must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(handle))
            .unwrap()
            .to_vec()
    };
    assert_eq!(
        emit_binary(3),
        vec![137, 248, 137, 241, 1, 200, 37, 255, 0, 0, 0, 195]
    );
    assert_eq!(
        emit_binary(14),
        vec![137, 248, 137, 241, 41, 200, 37, 255, 0, 0, 0, 195]
    );
    assert_eq!(
        emit_binary(15),
        vec![137, 248, 137, 241, 15, 175, 193, 37, 255, 0, 0, 0, 195]
    );

    let ir = Value::Record {
        schema: 3,
        fields: [3, 1, 0, 1, 0, 0, 0, 7],
        len: 8,
    };
    let ir_result = run_function(
        &program,
        "emit_word_ir",
        &[ir],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(ir_result.error, None);
    let Value::Bytes(ir_handle) = ir_result.values[0] else {
        panic!("IR codegen must return bytes");
    };
    let ir_memory = RegionStore::from_snapshot(
        ir_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        ir_memory
            .as_slice(TypedHandle::<u8>::from_raw(ir_handle))
            .unwrap(),
        &[137, 248, 137, 241, 1, 200, 37, 255, 0, 0, 0, 195]
    );

    let invalid_ir = Value::Record {
        schema: 3,
        fields: [3, 1, 0, 1, 0, 1, 0, 8],
        len: 8,
    };
    let invalid_result = run_function(
        &program,
        "emit_word_ir",
        &[invalid_ir],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(invalid_result.error, None);
    let Value::Bytes(invalid_handle) = invalid_result.values[0] else {
        panic!("invalid IR codegen must return typed bytes");
    };
    let invalid_memory = RegionStore::from_snapshot(
        invalid_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(invalid_memory
        .as_slice(TypedHandle::<u8>::from_raw(invalid_handle))
        .unwrap()
        .is_empty());

    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("compiler facade must import the self-host codegen module");
    let facade_result = run_function(
        &facade,
        "compile_word_binary",
        &[Value::Word(3)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(facade_result.error, None);
    let Value::Bytes(facade_handle) = facade_result.values[0] else {
        panic!("compiler facade codegen must return bytes");
    };
    let facade_memory = RegionStore::from_snapshot(
        facade_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        facade_memory
            .as_slice(TypedHandle::<u8>::from_raw(facade_handle))
            .unwrap(),
        &[137, 248, 137, 241, 1, 200, 37, 255, 0, 0, 0, 195]
    );
}

#[test]
fn self_host_state_codegen_emits_context_abi_bytes() {
    let program = compile_source(include_str!("../compiler-self/codegen.jud"))
        .expect("self-host state codegen slice must compile");
    let expected_zero = vec![
        0x49, 0x83, 0xfb, 0xff, 0x0f, 0x84, 0x2a, 0, 0, 0, 0x31, 0xd2, 0x89, 0xf8, 1, 0xf0, 0x44,
        1, 0xd0, 0x25, 0xff, 0, 0, 0, 0x45, 0x89, 0xd0, 0x45, 1, 0xd2, 0x45, 1, 0xd2, 0x45, 1,
        0xc2, 0x41, 0x83, 0xc2, 1, 0x41, 0x81, 0xe2, 0xff, 0, 0, 0, 0x49, 0x83, 0xc3, 1, 0xc3,
        0xb8, 1, 0x30, 0, 0, 0xba, 1, 0, 0, 0, 0xc3,
    ];
    let expected_one = vec![
        0x49, 0x83, 0xfb, 0xff, 0x0f, 0x84, 0x3b, 0, 0, 0, 0x31, 0xd2, 0x89, 0xf8, 0x44, 0x31,
        0xd6, 0x45, 0x89, 0xd0, 0x41, 0x83, 0xe0, 7, 0x44, 0x89, 0xc1, 0x40, 0xd2, 0xc6, 0x40,
        0x0f, 0xb6, 0xf6, 0x31, 0xf0, 0x25, 0xff, 0, 0, 0, 0x45, 0x89, 0xd0, 0x45, 1, 0xd2, 0x45,
        1, 0xd2, 0x45, 1, 0xc2, 0x41, 0x83, 0xc2, 1, 0x41, 0x81, 0xe2, 0xff, 0, 0, 0, 0x49, 0x83,
        0xc3, 1, 0xc3, 0xb8, 1, 0x30, 0, 0, 0xba, 1, 0, 0, 0, 0xc3,
    ];
    let expected_two = vec![
        0x49, 0x83, 0xfb, 0xff, 0x0f, 0x84, 0x35, 0, 0, 0, 0x31, 0xd2, 0x89, 0xf8, 1, 0xf0, 0x45,
        0x89, 0xd0, 0x45, 1, 0xc0, 0x41, 0x83, 0xc0, 1, 0x41, 0x0f, 0xaf, 0xc0, 0x25, 0xff, 0, 0,
        0, 0x45, 0x89, 0xd0, 0x45, 1, 0xd2, 0x45, 1, 0xd2, 0x45, 1, 0xc2, 0x41, 0x83, 0xc2, 1,
        0x41, 0x81, 0xe2, 0xff, 0, 0, 0, 0x49, 0x83, 0xc3, 1, 0xc3, 0xb8, 1, 0x30, 0, 0, 0xba, 1,
        0, 0, 0, 0xc3,
    ];
    let expected_three = vec![
        0x49, 0x83, 0xfb, 0xff, 0x0f, 0x84, 0xac, 0, 0, 0, 0x31, 0xd2, 0x45, 0x89, 0xd0, 0x41,
        0x83, 0xe0, 3, 0x45, 0x85, 0xc0, 0x0f, 0x84, 0x34, 0, 0, 0, 0x41, 0x83, 0xf8, 1, 0x0f,
        0x84, 0x3b, 0, 0, 0, 0x41, 0x83, 0xf8, 2, 0x0f, 0x84, 0x53, 0, 0, 0, 0x89, 0xf8, 1, 0xf0,
        0x45, 0x89, 0xd0, 0x41, 0x83, 0xe0, 7, 0x44, 0x89, 0xc1, 0xd2, 0xc0, 0x0f, 0xb6, 0xc0,
        0x44, 0x31, 0xd0, 0x25, 0xff, 0, 0, 0, 0xe9, 0x4a, 0, 0, 0, 0x89, 0xf8, 1, 0xf0, 0x44, 1,
        0xd0, 0x25, 0xff, 0, 0, 0, 0xe9, 0x39, 0, 0, 0, 0x89, 0xf8, 0x44, 0x31, 0xd6, 0x45, 0x89,
        0xd0, 0x41, 0x83, 0xe0, 7, 0x44, 0x89, 0xc1, 0x40, 0xd2, 0xc6, 0x40, 0x0f, 0xb6, 0xf6,
        0x31, 0xf0, 0x25, 0xff, 0, 0, 0, 0xe9, 0x17, 0, 0, 0, 0x89, 0xf8, 1, 0xf0, 0x45, 0x89,
        0xd0, 0x45, 1, 0xc0, 0x41, 0x83, 0xc0, 1, 0x41, 0x0f, 0xaf, 0xc0, 0x25, 0xff, 0, 0, 0,
        0x45, 0x89, 0xd0, 0x45, 1, 0xd2, 0x45, 1, 0xd2, 0x45, 1, 0xc2, 0x41, 0x83, 0xc2, 1, 0x41,
        0x81, 0xe2, 0xff, 0, 0, 0, 0x49, 0x83, 0xc3, 1, 0xc3, 0xb8, 1, 0x30, 0, 0, 0xba, 1, 0, 0,
        0, 0xc3,
    ];

    let emit_variant = |variant: u8| {
        let result = run_function(
            &program,
            "emit_word_state",
            &[Value::Word(variant)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
        );
        assert_eq!(result.error, None, "variant={variant}");
        let Value::Bytes(handle) = result.values[0] else {
            panic!("state codegen must return typed bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(handle))
            .unwrap()
            .to_vec()
    };

    assert_eq!(emit_variant(0), expected_zero);
    assert_eq!(emit_variant(1), expected_one);
    assert_eq!(emit_variant(2), expected_two);
    assert_eq!(emit_variant(3), expected_three);
    assert!(emit_variant(4).is_empty());

    let state_ir = Value::Record {
        schema: 3,
        fields: [13, 3, 0, 1, 0, 1, 3, 7],
        len: 8,
    };
    let ir_result = run_function(
        &program,
        "emit_word_ir",
        &[state_ir],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(ir_result.error, None);
    let Value::Bytes(ir_handle) = ir_result.values[0] else {
        panic!("state IR codegen must return typed bytes");
    };
    let ir_memory = RegionStore::from_snapshot(
        ir_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        ir_memory
            .as_slice(TypedHandle::<u8>::from_raw(ir_handle))
            .unwrap(),
        expected_three.as_slice()
    );

    let unsupported_ir = Value::Record {
        schema: 3,
        fields: [13, 4, 0, 1, 0, 1, 3, 7],
        len: 8,
    };
    let unsupported_result = run_function(
        &program,
        "emit_word_ir",
        &[unsupported_ir],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(unsupported_result.error, None);
    let Value::Bytes(unsupported_handle) = unsupported_result.values[0] else {
        panic!("unsupported state IR result must still be typed bytes");
    };
    let unsupported_memory = RegionStore::from_snapshot(
        unsupported_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(unsupported_memory
        .as_slice(TypedHandle::<u8>::from_raw(unsupported_handle))
        .unwrap()
        .is_empty());
}

#[test]
fn self_host_typed_ir_symbol_object_facade_is_fail_closed() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import typed IR, codegen, and object modules");
    let valid_ir = Value::Record {
        schema: 3,
        fields: [3, 1, 0, 1, 0, 0, 0, 7],
        len: 8,
    };
    let result = run_function(
        &facade,
        "compile_word_ir_symbol_object",
        &[valid_ir],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(result.error, None);
    let Value::Bytes(handle) = result.values[0] else {
        panic!("typed IR object facade must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let object = memory
        .as_slice(TypedHandle::<u8>::from_raw(handle))
        .unwrap()
        .to_vec();
    assert_eq!(object.len(), 632);
    assert_eq!(&object[..4], b"\x7fELF");
    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let text_header = section_headers + 64;
    let text_offset = u64::from_le_bytes(
        object[text_header + 24..text_header + 32]
            .try_into()
            .unwrap(),
    ) as usize;
    let text_size = u64::from_le_bytes(
        object[text_header + 32..text_header + 40]
            .try_into()
            .unwrap(),
    ) as usize;
    assert_eq!(text_offset, 64);
    assert_eq!(text_size, 12);
    assert_eq!(
        &object[text_offset..text_offset + text_size],
        &[137, 248, 137, 241, 1, 200, 37, 255, 0, 0, 0, 195]
    );

    let state_code_result = run_function(
        &facade,
        "compile_word_ir",
        &[Value::Record {
            schema: 3,
            fields: [13, 3, 0, 1, 0, 1, 3, 7],
            len: 8,
        }],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(state_code_result.error, None);
    let Value::Bytes(state_code_handle) = state_code_result.values[0] else {
        panic!("state IR facade must return typed code bytes");
    };
    let state_code_memory = RegionStore::from_snapshot(
        state_code_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_code = state_code_memory
        .as_slice(TypedHandle::<u8>::from_raw(state_code_handle))
        .unwrap()
        .to_vec();
    assert_eq!(state_code.len(), 193);

    let state_object_result = run_function(
        &facade,
        "compile_word_ir_symbol_object",
        &[Value::Record {
            schema: 3,
            fields: [13, 3, 0, 1, 0, 1, 3, 7],
            len: 8,
        }],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(state_object_result.error, None);
    let Value::Bytes(state_object_handle) = state_object_result.values[0] else {
        panic!("state IR facade must return a wide ELF object");
    };
    let state_object_memory = RegionStore::from_snapshot(
        state_object_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_object = state_object_memory
        .as_slice(TypedHandle::<u8>::from_raw(state_object_handle))
        .unwrap()
        .to_vec();
    assert_eq!(state_object.len(), 768);
    assert_eq!(&state_object[..4], b"\x7fELF");
    let state_shoff = u64::from_le_bytes(state_object[40..48].try_into().unwrap()) as usize;
    assert_eq!(state_shoff, 448);
    let state_text_header = state_shoff + 64;
    let state_text_offset = u64::from_le_bytes(
        state_object[state_text_header + 24..state_text_header + 32]
            .try_into()
            .unwrap(),
    ) as usize;
    let state_text_size = u64::from_le_bytes(
        state_object[state_text_header + 32..state_text_header + 40]
            .try_into()
            .unwrap(),
    ) as usize;
    assert_eq!(state_text_offset, 64);
    assert_eq!(state_text_size, state_code.len());
    assert_eq!(
        &state_object[state_text_offset..state_text_offset + state_text_size],
        state_code.as_slice()
    );

    let state_path = std::env::temp_dir().join(format!(
        "judecca-self-host-state-wide-{}.o",
        std::process::id()
    ));
    std::fs::write(&state_path, &state_object).unwrap();
    let readelf = std::process::Command::new("readelf")
        .args(["-h", "-S", state_path.to_str().unwrap()])
        .output()
        .expect("readelf must be available on the Linux target");
    let _ = std::fs::remove_file(&state_path);
    assert!(readelf.status.success());
    let readelf_output = String::from_utf8_lossy(&readelf.stdout);
    assert!(readelf_output.contains("REL (Relocatable file)"));
    assert!(readelf_output.contains(".text"));
    assert!(readelf_output.contains(".symtab"));

    let invalid_ir = Value::Record {
        schema: 3,
        fields: [3, 1, 0, 1, 0, 1, 0, 8],
        len: 8,
    };
    let invalid = run_function(
        &facade,
        "compile_word_ir_symbol_object",
        &[invalid_ir],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(invalid.error, None);
    let Value::Bytes(invalid_handle) = invalid.values[0] else {
        panic!("invalid typed IR object result must still be typed bytes");
    };
    let invalid_memory = RegionStore::from_snapshot(
        invalid.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(invalid_memory
        .as_slice(TypedHandle::<u8>::from_raw(invalid_handle))
        .unwrap()
        .is_empty());
}

#[test]
fn self_host_state_source_reaches_native_symbol_object() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host source-to-native facade must compile");

    for variant in 0u8..=3 {
        let source = if variant == 0 {
            b"%u8; :state<a:word b:word> -> word { a b ~; };".to_vec()
        } else {
            format!("%u8; :state<a:word b:word> -> word {{ a b ~{variant}; }};").into_bytes()
        };
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source).unwrap();
        let result = run_function_with_memory(
            &facade,
            "compile_word_state_source_symbol_object",
            &[Value::Bytes(source_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "variant={variant}");
        let Value::Bytes(object_handle) = result.values[0] else {
            panic!("source-to-native state facade must return typed bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let object = memory
            .as_slice(TypedHandle::<u8>::from_raw(object_handle))
            .unwrap()
            .to_vec();
        assert_eq!(&object[..4], b"\x7fELF", "variant={variant}");

        let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
        let text_header = section_headers + 64;
        let text_offset = u64::from_le_bytes(
            object[text_header + 24..text_header + 32]
                .try_into()
                .unwrap(),
        ) as usize;
        let text_size = u64::from_le_bytes(
            object[text_header + 32..text_header + 40]
                .try_into()
                .unwrap(),
        ) as usize;
        assert!(text_offset + text_size <= object.len());
        assert_eq!(
            object.len(),
            if text_size > 128 { 768 } else { 632 },
            "variant={variant}"
        );

        let fields = if variant == 0 {
            [2, 2, 0, 1, 0, 1, 3, 7]
        } else {
            [13, variant, 0, 1, 0, 1, 3, 7]
        };
        let raw = run_function(
            &facade,
            "compile_word_ir",
            &[Value::Record {
                schema: 3,
                fields,
                len: 8,
            }],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
        );
        assert_eq!(raw.error, None, "variant={variant}");
        let Value::Bytes(raw_handle) = raw.values[0] else {
            panic!("state IR must return raw native bytes");
        };
        let raw_memory = RegionStore::from_snapshot(
            raw.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let code = raw_memory
            .as_slice(TypedHandle::<u8>::from_raw(raw_handle))
            .unwrap();
        assert_eq!(text_size, code.len(), "variant={variant}");
        assert_eq!(
            &object[text_offset..text_offset + text_size],
            code,
            "variant={variant}"
        );
    }

    for source in [
        b"%u8; :bad<a:word> -> word { a 1 ~; };".as_slice(),
        b"%u8; :bad<a:word b:word> -> word { a b +; };".as_slice(),
        b"%u8; :bad<a:word b:word> -> word [dynamic] { a b ~; };".as_slice(),
        b"%u8; :one<a:word b:word> -> word { a b ~; }; :two<a:word b:word> -> word { a b ~; };"
            .as_slice(),
    ] {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &facade,
            "compile_word_state_source_symbol_object",
            &[Value::Bytes(source_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "rejected source={source:?}");
        let Value::Bytes(object_handle) = result.values[0] else {
            panic!("rejected source must still return typed bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        assert!(
            memory
                .as_slice(TypedHandle::<u8>::from_raw(object_handle))
                .unwrap()
                .is_empty(),
            "source must be rejected without publishing an object: {source:?}"
        );
    }
}

#[test]
fn self_host_binary_source_reaches_native_symbol_object() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host binary source-to-native facade must compile");

    for (operator, opcode) in [("+", 3u8), ("-", 14u8), ("*", 15u8)] {
        let source =
            format!("%u8; :binary<a:word b:word> -> word {{ a b {operator}; }};").into_bytes();
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source).unwrap();
        let result = run_function_with_memory(
            &facade,
            "compile_word_binary_source_symbol_object",
            &[Value::Bytes(source_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "operator={operator}");
        let Value::Bytes(object_handle) = result.values[0] else {
            panic!("binary source facade must return typed bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let object = memory
            .as_slice(TypedHandle::<u8>::from_raw(object_handle))
            .unwrap()
            .to_vec();
        assert!(!object.is_empty(), "operator={operator}");
        assert_eq!(&object[..4], b"\x7fELF", "operator={operator}");

        let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
        let text_header = section_headers + 64;
        let text_offset = u64::from_le_bytes(
            object[text_header + 24..text_header + 32]
                .try_into()
                .unwrap(),
        ) as usize;
        let text_size = u64::from_le_bytes(
            object[text_header + 32..text_header + 40]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(object.len(), 632, "operator={operator}");

        let raw = run_function(
            &facade,
            "compile_word_ir",
            &[Value::Record {
                schema: 3,
                fields: [opcode, 2, 0, 1, 0, 0, 0, 7],
                len: 8,
            }],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
        );
        assert_eq!(raw.error, None, "operator={operator}");
        let Value::Bytes(raw_handle) = raw.values[0] else {
            panic!("binary IR must return raw native bytes");
        };
        let raw_memory = RegionStore::from_snapshot(
            raw.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let code = raw_memory
            .as_slice(TypedHandle::<u8>::from_raw(raw_handle))
            .unwrap();
        assert_eq!(text_size, code.len(), "operator={operator}");
        assert_eq!(
            &object[text_offset..text_offset + text_size],
            code,
            "operator={operator}"
        );
    }

    for source in [
        b"%u8; :bad<a:word b:word> -> word { a b ~; };".as_slice(),
        b"%u8; :bad<a:word> -> word { a 1 +; };".as_slice(),
        b"%u8; :bad<a:word b:word> -> word [dynamic] { a b +; };".as_slice(),
    ] {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &facade,
            "compile_word_binary_source_symbol_object",
            &[Value::Bytes(source_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "rejected source={source:?}");
        let Value::Bytes(object_handle) = result.values[0] else {
            panic!("rejected binary source must still return typed bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        assert!(
            memory
                .as_slice(TypedHandle::<u8>::from_raw(object_handle))
                .unwrap()
                .is_empty(),
            "binary source must be rejected without publication: {source:?}"
        );
    }
}

#[test]
fn self_host_object_facade_emits_minimal_elf64_et_rel() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import the object writer");
    let result = run_function(
        &facade,
        "compile_word_binary_object",
        &[Value::Word(3)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(result.error, None);
    let Value::Bytes(handle) = result.values[0] else {
        panic!("object facade must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let object = memory
        .as_slice(TypedHandle::<u8>::from_raw(handle))
        .unwrap()
        .to_vec();

    assert_eq!(&object[..4], b"\x7fELF");
    assert_eq!(object[4], 2);
    assert_eq!(object[5], 1);
    assert_eq!(u16::from_le_bytes(object[16..18].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(object[18..20].try_into().unwrap()), 62);
    assert_eq!(u16::from_le_bytes(object[60..62].try_into().unwrap()), 2);
    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let text_header = section_headers + 64;
    let text_offset = u64::from_le_bytes(
        object[text_header + 24..text_header + 32]
            .try_into()
            .unwrap(),
    ) as usize;
    let text_size = u64::from_le_bytes(
        object[text_header + 32..text_header + 40]
            .try_into()
            .unwrap(),
    ) as usize;
    assert_eq!(text_offset, 64);
    assert_eq!(text_size, 12);
    assert_eq!(
        &object[text_offset..text_offset + text_size],
        &[137, 248, 137, 241, 1, 200, 37, 255, 0, 0, 0, 195]
    );

    let path =
        std::env::temp_dir().join(format!("judecca-self-host-object-{}.o", std::process::id()));
    std::fs::write(&path, &object).unwrap();
    let readelf = std::process::Command::new("readelf")
        .args(["-h", path.to_str().unwrap()])
        .output()
        .expect("readelf must be available on the Linux target");
    let _ = std::fs::remove_file(&path);
    assert!(readelf.status.success());
    let header = String::from_utf8_lossy(&readelf.stdout);
    assert!(header.contains("REL (Relocatable file)"));
    assert!(header.contains("Advanced Micro Devices X86-64"));
}

#[test]
fn self_host_symbol_object_facade_emits_named_elf64_sections() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import the wide object writer");
    let result = run_function(
        &facade,
        "compile_word_binary_symbol_object",
        &[Value::Word(3)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(result.error, None);
    let Value::Bytes(handle) = result.values[0] else {
        panic!("wide object facade must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let object = memory
        .as_slice(TypedHandle::<u8>::from_raw(handle))
        .unwrap()
        .to_vec();

    assert_eq!(object.len(), 632);
    assert_eq!(&object[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes(object[16..18].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(object[18..20].try_into().unwrap()), 62);
    assert_eq!(u16::from_le_bytes(object[60..62].try_into().unwrap()), 5);
    assert_eq!(u16::from_le_bytes(object[62..64].try_into().unwrap()), 2);

    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let text_header = section_headers + 64;
    let shstr_header = section_headers + 2 * 64;
    let str_header = section_headers + 3 * 64;
    let symtab_header = section_headers + 4 * 64;
    assert_eq!(
        u64::from_le_bytes(
            object[text_header + 24..text_header + 32]
                .try_into()
                .unwrap()
        ),
        64
    );
    assert_eq!(
        u64::from_le_bytes(
            object[text_header + 32..text_header + 40]
                .try_into()
                .unwrap()
        ),
        12
    );
    assert_eq!(
        u64::from_le_bytes(
            object[shstr_header + 24..shstr_header + 32]
                .try_into()
                .unwrap()
        ),
        192
    );
    assert_eq!(
        u64::from_le_bytes(
            object[shstr_header + 32..shstr_header + 40]
                .try_into()
                .unwrap()
        ),
        33
    );
    assert_eq!(
        u64::from_le_bytes(object[str_header + 24..str_header + 32].try_into().unwrap()),
        232
    );
    assert_eq!(
        u64::from_le_bytes(
            object[symtab_header + 24..symtab_header + 32]
                .try_into()
                .unwrap()
        ),
        240
    );
    assert_eq!(
        u64::from_le_bytes(
            object[symtab_header + 32..symtab_header + 40]
                .try_into()
                .unwrap()
        ),
        72
    );

    let symtab = 240usize;
    assert_eq!(object[symtab + 28], 3);
    assert_eq!(
        u16::from_le_bytes(object[symtab + 30..symtab + 32].try_into().unwrap()),
        1
    );
    assert_eq!(
        u32::from_le_bytes(object[symtab + 48..symtab + 52].try_into().unwrap()),
        1
    );
    assert_eq!(object[symtab + 52], 18);
    assert_eq!(
        u16::from_le_bytes(object[symtab + 54..symtab + 56].try_into().unwrap()),
        1
    );
    assert_eq!(
        u64::from_le_bytes(object[symtab + 64..symtab + 72].try_into().unwrap()),
        12
    );

    let path = std::env::temp_dir().join(format!(
        "judecca-self-host-symbol-object-{}.o",
        std::process::id()
    ));
    std::fs::write(&path, &object).unwrap();
    let readelf = std::process::Command::new("readelf")
        .args(["-S", "-s", path.to_str().unwrap()])
        .output()
        .expect("readelf must be available on the Linux target");
    let _ = std::fs::remove_file(&path);
    assert!(readelf.status.success());
    let report = String::from_utf8_lossy(&readelf.stdout);
    assert!(report.contains(".text"));
    assert!(report.contains(".shstrtab"));
    assert!(report.contains(".strtab"));
    assert!(report.contains(".symtab"));
    assert!(report.contains("main"));
}

#[test]
fn self_host_relocation_object_facade_emits_plt32_fixture() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import the relocation writer");
    let result = run_function(
        &facade,
        "compile_external_call_object",
        &[],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(result.error, None);
    let Value::Bytes(handle) = result.values[0] else {
        panic!("relocation facade must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let object = memory
        .as_slice(TypedHandle::<u8>::from_raw(handle))
        .unwrap()
        .to_vec();

    assert_eq!(object.len(), 760);
    assert_eq!(&object[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes(object[16..18].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(object[18..20].try_into().unwrap()), 62);
    assert_eq!(u16::from_le_bytes(object[60..62].try_into().unwrap()), 6);
    assert_eq!(u16::from_le_bytes(object[62..64].try_into().unwrap()), 3);

    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let text_header = section_headers + 64;
    let rela_header = section_headers + 2 * 64;
    let symtab_header = section_headers + 5 * 64;
    assert_eq!(
        u64::from_le_bytes(
            object[text_header + 24..text_header + 32]
                .try_into()
                .unwrap()
        ),
        64
    );
    assert_eq!(
        u64::from_le_bytes(
            object[text_header + 32..text_header + 40]
                .try_into()
                .unwrap()
        ),
        5
    );
    assert_eq!(
        u32::from_le_bytes(object[rela_header + 4..rela_header + 8].try_into().unwrap()),
        4
    );
    assert_eq!(
        u64::from_le_bytes(
            object[rela_header + 24..rela_header + 32]
                .try_into()
                .unwrap()
        ),
        192
    );
    assert_eq!(
        u64::from_le_bytes(
            object[rela_header + 32..rela_header + 40]
                .try_into()
                .unwrap()
        ),
        24
    );
    assert_eq!(
        u32::from_le_bytes(
            object[rela_header + 40..rela_header + 44]
                .try_into()
                .unwrap()
        ),
        5
    );
    assert_eq!(
        u32::from_le_bytes(
            object[rela_header + 44..rela_header + 48]
                .try_into()
                .unwrap()
        ),
        1
    );
    assert_eq!(u64::from_le_bytes(object[192..200].try_into().unwrap()), 0);
    assert_eq!(
        u64::from_le_bytes(object[200..208].try_into().unwrap()),
        (3u64 << 32) | 4
    );
    assert_eq!(
        u64::from_le_bytes(object[208..216].try_into().unwrap()),
        u64::MAX - 3
    );
    assert_eq!(
        u64::from_le_bytes(
            object[symtab_header + 24..symtab_header + 32]
                .try_into()
                .unwrap()
        ),
        280
    );
    assert_eq!(
        u64::from_le_bytes(
            object[symtab_header + 32..symtab_header + 40]
                .try_into()
                .unwrap()
        ),
        96
    );

    let helper_symbol = 280 + 72;
    assert_eq!(
        u32::from_le_bytes(object[helper_symbol..helper_symbol + 4].try_into().unwrap()),
        6
    );
    assert_eq!(object[helper_symbol + 4], 16);
    assert_eq!(
        u16::from_le_bytes(
            object[helper_symbol + 6..helper_symbol + 8]
                .try_into()
                .unwrap()
        ),
        0
    );

    let path = std::env::temp_dir().join(format!(
        "judecca-self-host-relocation-object-{}.o",
        std::process::id()
    ));
    std::fs::write(&path, &object).unwrap();
    let readelf = std::process::Command::new("readelf")
        .args(["-r", "-S", "-s", path.to_str().unwrap()])
        .output()
        .expect("readelf must be available on the Linux target");
    let _ = std::fs::remove_file(&path);
    assert!(readelf.status.success());
    let report = String::from_utf8_lossy(&readelf.stdout);
    assert!(report.contains(".rela.text"));
    assert!(report.contains("helper"));
    assert!(report.contains("R_X86_64_PLT32"));
}

#[test]
fn self_host_codegen_object_facade_emits_relocation() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import codegen and object modules");
    let result = run_function(
        &facade,
        "compile_external_call_codegen_object",
        &[],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(result.error, None);
    let Value::Bytes(object_handle) = result.values[0] else {
        panic!("codegen object facade must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let object = memory
        .as_slice(TypedHandle::<u8>::from_raw(object_handle))
        .unwrap()
        .to_vec();

    assert_eq!(object.len(), 760);
    assert_eq!(&object[64..70], &[232, 0, 0, 0, 0, 195]);
    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let rela_header = section_headers + 2 * 64;
    assert_eq!(
        u64::from_le_bytes(
            object[rela_header + 32..rela_header + 40]
                .try_into()
                .unwrap()
        ),
        24
    );
    assert_eq!(u64::from_le_bytes(object[192..200].try_into().unwrap()), 0);
    assert_eq!(
        u64::from_le_bytes(object[200..208].try_into().unwrap()),
        (3u64 << 32) | 4
    );
    assert_eq!(
        u64::from_le_bytes(object[208..216].try_into().unwrap()),
        u64::MAX - 3
    );
}

#[test]
fn self_host_relocation_facade_validates_input_code() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import the input relocation writer");
    let code = vec![232, 0, 0, 0, 0, 195];
    let mut store = RegionStore::new(RegionId(0));
    let code_handle = store.alloc(code.clone()).unwrap();
    let result = run_function_with_memory(
        &facade,
        "compile_external_call_object_from_code",
        &[Value::Bytes(code_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(result.error, None);
    let Value::Bytes(object_handle) = result.values[0] else {
        panic!("input relocation facade must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let object = memory
        .as_slice(TypedHandle::<u8>::from_raw(object_handle))
        .unwrap()
        .to_vec();
    assert_eq!(object.len(), 760);
    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let text_header = section_headers + 64;
    assert_eq!(
        u64::from_le_bytes(
            object[text_header + 32..text_header + 40]
                .try_into()
                .unwrap()
        ),
        code.len() as u64
    );
    assert_eq!(&object[64..64 + code.len()], code.as_slice());

    let invalid_code = vec![232, 1, 0, 0, 0];
    let mut invalid_store = RegionStore::new(RegionId(0));
    let invalid_handle = invalid_store.alloc(invalid_code).unwrap();
    let invalid_result = run_function_with_memory(
        &facade,
        "compile_external_call_object_from_code",
        &[Value::Bytes(invalid_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &invalid_store.snapshot(),
    );
    assert_eq!(invalid_result.error, None);
    let Value::Bytes(empty_handle) = invalid_result.values[0] else {
        panic!("invalid input must return a typed empty object");
    };
    let invalid_memory = RegionStore::from_snapshot(
        invalid_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(invalid_memory
        .as_slice(TypedHandle::<u8>::from_raw(empty_handle))
        .unwrap()
        .is_empty());
}

#[test]
fn self_host_relocation_facade_emits_multiple_plt32_entries() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import the relocation table writer");
    let code = vec![
        232, 0, 0, 0, 0, 232, 0, 0, 0, 0, 232, 0, 0, 0, 0, 232, 0, 0, 0, 0,
    ];
    let mut store = RegionStore::new(RegionId(0));
    let code_handle = store.alloc(code.clone()).unwrap();
    let result = run_function_with_memory(
        &facade,
        "compile_external_call_object_from_code",
        &[Value::Bytes(code_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(result.error, None);
    let Value::Bytes(object_handle) = result.values[0] else {
        panic!("multi-relocation facade must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let object = memory
        .as_slice(TypedHandle::<u8>::from_raw(object_handle))
        .unwrap()
        .to_vec();

    assert_eq!(object.len(), 832);
    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let text_header = section_headers + 64;
    let rela_header = section_headers + 2 * 64;
    assert_eq!(
        u64::from_le_bytes(
            object[text_header + 32..text_header + 40]
                .try_into()
                .unwrap()
        ),
        code.len() as u64
    );
    assert_eq!(&object[64..64 + code.len()], code.as_slice());
    assert_eq!(
        u64::from_le_bytes(
            object[rela_header + 32..rela_header + 40]
                .try_into()
                .unwrap()
        ),
        96
    );
    for (entry, offset) in [(192usize, 0u64), (216, 5), (240, 10), (264, 15)] {
        assert_eq!(
            u64::from_le_bytes(object[entry..entry + 8].try_into().unwrap()),
            offset
        );
        assert_eq!(
            u64::from_le_bytes(object[entry + 8..entry + 16].try_into().unwrap()),
            (3u64 << 32) | 4
        );
        assert_eq!(
            u64::from_le_bytes(object[entry + 16..entry + 24].try_into().unwrap()),
            u64::MAX - 3
        );
    }

    let path = std::env::temp_dir().join(format!(
        "judecca-self-host-multi-relocation-object-{}.o",
        std::process::id()
    ));
    std::fs::write(&path, &object).unwrap();
    let readelf = std::process::Command::new("readelf")
        .args(["-r", "-S", "-s", path.to_str().unwrap()])
        .output()
        .expect("readelf must be available on the Linux target");
    let _ = std::fs::remove_file(&path);
    assert!(readelf.status.success());
    let report = String::from_utf8_lossy(&readelf.stdout);
    assert!(report.contains(".rela.text"));
    assert!(report.matches("R_X86_64_PLT32").count() >= 2);
}

#[test]
fn self_host_bytecode_emitter_round_trips_through_loader() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("self-host bytecode pipeline must compile through imports");
    let result = run_function(
        &program,
        "emit_main_const",
        &[Value::Word(42)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(result.error, None);
    let Value::Bytes(handle) = result.values[0] else {
        panic!("bytecode emitter must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let bytes = memory
        .as_slice(TypedHandle::<u8>::from_raw(handle))
        .unwrap()
        .to_vec();
    assert_eq!(bytes.len(), 39);
    assert_eq!(&bytes[..4], b"JBC0");

    let decoded = deserialize_bytecode(&bytes).expect("self-host JBC0 must load");
    assert_eq!(decoded.word_width, 8);
    assert_eq!(decoded.functions.len(), 0);
    assert_eq!(decoded.main.len(), 2);
    let run = run_bytecode(&decoded, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run.error, None);
    assert_eq!(run.output, vec![42]);

    let mut corrupted = bytes;
    corrupted[29] = 43;
    assert_eq!(deserialize_bytecode(&corrupted).unwrap_err().code, "E5001");

    let mut source_store = RegionStore::new(RegionId(0));
    let source_handle = source_store.alloc(b"19 23 +;".to_vec()).unwrap();
    let pipeline = run_function_with_memory(
        &program,
        "emit_main_from_source",
        &[Value::Bytes(source_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(pipeline.error, None);
    let Value::Bytes(pipeline_handle) = pipeline.values[0] else {
        panic!("source pipeline must return typed bytecode");
    };
    let pipeline_memory = RegionStore::from_snapshot(
        pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        pipeline_memory.as_slice(source_handle).unwrap(),
        b"19 23 +;"
    );
    let pipeline_bytes = pipeline_memory
        .as_slice(TypedHandle::<u8>::from_raw(pipeline_handle))
        .unwrap();
    let pipeline_program = deserialize_bytecode(pipeline_bytes).unwrap();
    let pipeline_run = run_bytecode(&pipeline_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(pipeline_run.error, None);
    assert_eq!(pipeline_run.output, vec![19]);

    let add_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_add",
        &[Value::Bytes(source_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(add_pipeline.error, None);
    let Value::Bytes(add_pipeline_handle) = add_pipeline.values[0] else {
        panic!("source add pipeline must return typed bytecode");
    };
    let add_pipeline_memory = RegionStore::from_snapshot(
        add_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let add_pipeline_program = deserialize_bytecode(
        add_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(add_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        add_pipeline_program.main,
        vec![
            Instr::PushWord(19),
            Instr::PushWord(23),
            Instr::Binary("+".to_owned()),
            Instr::Output,
        ]
    );
    let add_pipeline_run = run_bytecode(&add_pipeline_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(add_pipeline_run.error, None);
    assert_eq!(add_pipeline_run.output, vec![42]);

    let state_handle = source_store.alloc(b"19 23 ~;".to_vec()).unwrap();
    let state_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_state",
        &[Value::Bytes(state_handle.raw())],
        7,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(state_pipeline.error, None);
    let Value::Bytes(state_pipeline_handle) = state_pipeline.values[0] else {
        panic!("source state pipeline must return typed bytecode");
    };
    let state_pipeline_memory = RegionStore::from_snapshot(
        state_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_pipeline_program = deserialize_bytecode(
        state_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(state_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        state_pipeline_program.main,
        vec![
            Instr::PushWord(19),
            Instr::PushWord(23),
            Instr::State,
            Instr::Output,
        ]
    );
    let state_pipeline_run =
        run_bytecode(&state_pipeline_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_pipeline_run.error, None);
    assert_eq!(state_pipeline_run.output, vec![49]);
    assert_eq!(state_pipeline_run.state, 36);
    assert_eq!(state_pipeline_run.epoch, 1);

    let call_handle = source_store.alloc(b":helper;".to_vec()).unwrap();
    let call_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_call",
        &[Value::Bytes(call_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(call_pipeline.error, None);
    let Value::Bytes(call_pipeline_handle) = call_pipeline.values[0] else {
        panic!("source call pipeline must return typed bytecode");
    };
    let call_pipeline_memory = RegionStore::from_snapshot(
        call_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let call_pipeline_program = deserialize_bytecode(
        call_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(call_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(call_pipeline_program.functions.len(), 1);
    assert_eq!(call_pipeline_program.functions[0].name, "helper");
    assert_eq!(
        call_pipeline_program.functions[0].code,
        vec![Instr::PushWord(42)]
    );
    assert_eq!(
        call_pipeline_program.main,
        vec![Instr::Call(0), Instr::Output]
    );
    let call_pipeline_run =
        run_bytecode(&call_pipeline_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(call_pipeline_run.error, None);
    assert_eq!(call_pipeline_run.output, vec![42]);

    let sequence_handle = source_store.alloc(b"19 !; 23 !;".to_vec()).unwrap();
    let sequence_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_sequence",
        &[Value::Bytes(sequence_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(sequence_pipeline.error, None);
    let Value::Bytes(sequence_pipeline_handle) = sequence_pipeline.values[0] else {
        panic!("source sequence pipeline must return typed bytecode");
    };
    let sequence_pipeline_memory = RegionStore::from_snapshot(
        sequence_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let sequence_pipeline_program = deserialize_bytecode(
        sequence_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(sequence_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        sequence_pipeline_program.main,
        vec![
            Instr::PushWord(19),
            Instr::Output,
            Instr::PushWord(23),
            Instr::Output,
        ]
    );
    let sequence_pipeline_run = run_bytecode(
        &sequence_pipeline_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(sequence_pipeline_run.error, None);
    assert_eq!(sequence_pipeline_run.output, vec![19, 23]);

    let calc_handle = source_store.alloc(b"19 23 + !; 7 8 + !;".to_vec()).unwrap();
    let calc_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_add_output_sequence",
        &[Value::Bytes(calc_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(calc_pipeline.error, None);
    let Value::Bytes(calc_pipeline_handle) = calc_pipeline.values[0] else {
        panic!("source add-output pipeline must return typed bytecode");
    };
    let calc_pipeline_memory = RegionStore::from_snapshot(
        calc_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let calc_pipeline_program = deserialize_bytecode(
        calc_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(calc_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        calc_pipeline_program.main,
        vec![
            Instr::PushWord(19),
            Instr::PushWord(23),
            Instr::Binary("+".to_string()),
            Instr::Output,
            Instr::PushWord(7),
            Instr::PushWord(8),
            Instr::Binary("+".to_string()),
            Instr::Output,
        ]
    );
    let calc_pipeline_run =
        run_bytecode(&calc_pipeline_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(calc_pipeline_run.error, None);
    assert_eq!(calc_pipeline_run.output, vec![42, 15]);

    let state_handle = source_store
        .alloc(b"19 23 ~ !; 19 23 ~ !;".to_vec())
        .unwrap();
    let state_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_state_output_sequence",
        &[Value::Bytes(state_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(state_pipeline.error, None);
    let Value::Bytes(state_pipeline_handle) = state_pipeline.values[0] else {
        panic!("source state-output pipeline must return typed bytecode");
    };
    let state_pipeline_memory = RegionStore::from_snapshot(
        state_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_pipeline_program = deserialize_bytecode(
        state_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(state_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        state_pipeline_program.main,
        vec![
            Instr::PushWord(19),
            Instr::PushWord(23),
            Instr::State,
            Instr::Output,
            Instr::PushWord(19),
            Instr::PushWord(23),
            Instr::State,
            Instr::Output,
        ]
    );
    let state_pipeline_run =
        run_bytecode(&state_pipeline_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_pipeline_run.error, None);
    assert_eq!(state_pipeline_run.output, vec![49, 78]);
    assert_eq!(state_pipeline_run.state, 181);
    assert_eq!(state_pipeline_run.epoch, 2);

    let function_handle = source_store
        .alloc(b":inc<x:word> -> word { x 1 +; };".to_vec())
        .unwrap();
    let function_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_function_add",
        &[Value::Bytes(function_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(function_pipeline.error, None);
    let Value::Bytes(function_pipeline_handle) = function_pipeline.values[0] else {
        panic!("source function pipeline must return typed bytecode");
    };
    let function_pipeline_memory = RegionStore::from_snapshot(
        function_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let function_pipeline_program = deserialize_bytecode(
        function_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(function_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(function_pipeline_program.functions[0].name, "inc");
    assert_eq!(
        function_pipeline_program.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(1),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        function_pipeline_program.main,
        vec![Instr::PushWord(41), Instr::Call(0), Instr::Output]
    );
    let function_pipeline_run = run_bytecode(
        &function_pipeline_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(function_pipeline_run.error, None);
    assert_eq!(function_pipeline_run.output, vec![42]);

    let call_arg_handle = source_store.alloc(b"41 :helper;".to_vec()).unwrap();
    let call_arg_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_call_arg",
        &[Value::Bytes(call_arg_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(call_arg_pipeline.error, None);
    let Value::Bytes(call_arg_pipeline_handle) = call_arg_pipeline.values[0] else {
        panic!("source argument-call pipeline must return typed bytecode");
    };
    let call_arg_pipeline_memory = RegionStore::from_snapshot(
        call_arg_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let call_arg_pipeline_program = deserialize_bytecode(
        call_arg_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(call_arg_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        call_arg_pipeline_program.functions[0].params,
        vec![ValueType::Word]
    );
    assert_eq!(
        call_arg_pipeline_program.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(1),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        call_arg_pipeline_program.main,
        vec![Instr::PushWord(41), Instr::Call(0), Instr::Output]
    );
    let call_arg_pipeline_run = run_bytecode(
        &call_arg_pipeline_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(call_arg_pipeline_run.error, None);
    assert_eq!(call_arg_pipeline_run.output, vec![42]);

    let composed_function_handle = source_store
        .alloc(b":inc<x:word> -> word { x 1 +; };".to_vec())
        .unwrap();
    let composed_call_handle = source_store.alloc(b"41 :inc;".to_vec()).unwrap();
    let composed_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_function_call",
        &[
            Value::Bytes(composed_function_handle.raw()),
            Value::Bytes(composed_call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(composed_pipeline.error, None);
    let Value::Bytes(composed_pipeline_handle) = composed_pipeline.values[0] else {
        panic!("function-call composition must return typed bytecode");
    };
    let composed_pipeline_memory = RegionStore::from_snapshot(
        composed_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let composed_pipeline_program = deserialize_bytecode(
        composed_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(composed_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        composed_pipeline_program.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(1),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        composed_pipeline_program.main,
        vec![Instr::PushWord(41), Instr::Call(0), Instr::Output]
    );
    let composed_pipeline_run = run_bytecode(
        &composed_pipeline_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(composed_pipeline_run.error, None);
    assert_eq!(composed_pipeline_run.output, vec![42]);

    let call_sequence_handle = source_store
        .alloc(b"41 :helper !; 5 :helper !;".to_vec())
        .unwrap();
    let call_sequence_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_call_sequence",
        &[Value::Bytes(call_sequence_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(call_sequence_pipeline.error, None);
    let Value::Bytes(call_sequence_pipeline_handle) = call_sequence_pipeline.values[0] else {
        panic!("source call sequence must return typed bytecode");
    };
    let call_sequence_pipeline_memory = RegionStore::from_snapshot(
        call_sequence_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let call_sequence_program = deserialize_bytecode(
        call_sequence_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(call_sequence_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        call_sequence_program.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(1),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        call_sequence_program.main,
        vec![
            Instr::PushWord(41),
            Instr::Call(0),
            Instr::Output,
            Instr::PushWord(5),
            Instr::Call(0),
            Instr::Output,
        ]
    );
    let call_sequence_run =
        run_bytecode(&call_sequence_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(call_sequence_run.error, None);
    assert_eq!(call_sequence_run.output, vec![42, 6]);

    let inc_source_handle = source_store
        .alloc(b":inc<x:word> -> word { x 1 +; };".to_vec())
        .unwrap();
    let double_source_handle = source_store
        .alloc(b":double<x:word> -> word { x 2 +; };".to_vec())
        .unwrap();
    let double_call_handle = source_store.alloc(b"7 :double;".to_vec()).unwrap();
    let multi_function_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_two_function_call",
        &[
            Value::Bytes(inc_source_handle.raw()),
            Value::Bytes(double_source_handle.raw()),
            Value::Bytes(double_call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(multi_function_pipeline.error, None);
    let Value::Bytes(multi_function_bytecode_handle) = multi_function_pipeline.values[0] else {
        panic!("two-function symbol pipeline must return typed bytecode");
    };
    let multi_function_memory = RegionStore::from_snapshot(
        multi_function_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let multi_function_program = deserialize_bytecode(
        multi_function_memory
            .as_slice(TypedHandle::<u8>::from_raw(multi_function_bytecode_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(multi_function_program.functions.len(), 2);
    assert_eq!(multi_function_program.functions[0].name, "inc");
    assert_eq!(multi_function_program.functions[1].name, "double");
    assert_eq!(
        multi_function_program.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(1),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        multi_function_program.functions[1].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(2),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        multi_function_program.main,
        vec![Instr::PushWord(7), Instr::Call(1), Instr::Output]
    );
    let multi_function_run =
        run_bytecode(&multi_function_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(multi_function_run.error, None);
    assert_eq!(multi_function_run.output, vec![9]);

    let named_function_source_handle = source_store
        .alloc(b":adder<x:word> -> word { x 7 +; };".to_vec())
        .unwrap();
    let named_call_source_handle = source_store.alloc(b"9 :adder;".to_vec()).unwrap();
    let named_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_named_function_call",
        &[
            Value::Bytes(named_function_source_handle.raw()),
            Value::Bytes(named_call_source_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(named_pipeline.error, None);
    let Value::Bytes(named_bytecode_handle) = named_pipeline.values[0] else {
        panic!("named function pipeline must return typed bytecode");
    };
    let named_pipeline_memory = RegionStore::from_snapshot(
        named_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let named_program = deserialize_bytecode(
        named_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_bytecode_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(named_program.functions.len(), 1);
    assert_eq!(named_program.functions[0].name, "adder");
    assert_eq!(
        named_program.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(7),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        named_program.main,
        vec![Instr::PushWord(9), Instr::Call(0), Instr::Output]
    );
    let named_run = run_bytecode(&named_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(named_run.error, None);
    assert_eq!(named_run.output, vec![16]);

    let named_first_source_handle = source_store
        .alloc(b":adder<x:word> -> word { x 7 +; };".to_vec())
        .unwrap();
    let named_second_source_handle = source_store
        .alloc(b":twice<x:word> -> word { x 2 +; };".to_vec())
        .unwrap();
    let named_twice_call_handle = source_store.alloc(b"9 :twice;".to_vec()).unwrap();
    let named_two_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_two_named_function_call",
        &[
            Value::Bytes(named_first_source_handle.raw()),
            Value::Bytes(named_second_source_handle.raw()),
            Value::Bytes(named_twice_call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(named_two_pipeline.error, None);
    let Value::Bytes(named_two_bytecode_handle) = named_two_pipeline.values[0] else {
        panic!("two named function pipeline must return typed bytecode");
    };
    let named_two_memory = RegionStore::from_snapshot(
        named_two_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let named_two_program = deserialize_bytecode(
        named_two_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_two_bytecode_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(named_two_program.functions.len(), 2);
    assert_eq!(named_two_program.functions[0].name, "adder");
    assert_eq!(named_two_program.functions[1].name, "twice");
    assert_eq!(
        named_two_program.main,
        vec![Instr::PushWord(9), Instr::Call(1), Instr::Output]
    );
    let named_two_run = run_bytecode(&named_two_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(named_two_run.error, None);
    assert_eq!(named_two_run.output, vec![11]);

    let named_third_source_handle = source_store
        .alloc(b":triple<x:word> -> word { x 3 +; };".to_vec())
        .unwrap();
    let named_triple_call_handle = source_store.alloc(b"9 :triple;".to_vec()).unwrap();
    let named_three_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_three_named_function_call",
        &[
            Value::Bytes(named_first_source_handle.raw()),
            Value::Bytes(named_second_source_handle.raw()),
            Value::Bytes(named_third_source_handle.raw()),
            Value::Bytes(named_triple_call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(named_three_pipeline.error, None);
    let Value::Bytes(named_three_bytecode_handle) = named_three_pipeline.values[0] else {
        panic!("three named function pipeline must return typed bytecode");
    };
    let named_three_memory = RegionStore::from_snapshot(
        named_three_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let named_three_program = deserialize_bytecode(
        named_three_memory
            .as_slice(TypedHandle::<u8>::from_raw(named_three_bytecode_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(named_three_program.functions.len(), 3);
    assert_eq!(named_three_program.functions[0].name, "adder");
    assert_eq!(named_three_program.functions[1].name, "twice");
    assert_eq!(named_three_program.functions[2].name, "triple");
    assert_eq!(
        named_three_program.main,
        vec![Instr::PushWord(9), Instr::Call(2), Instr::Output]
    );
    let named_three_run = run_bytecode(&named_three_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(named_three_run.error, None);
    assert_eq!(named_three_run.output, vec![12]);

    let source_function_list_pipeline_handle = source_store
        .alloc(
            b"%u8; :adder<x:word> -> word { x 7 +; }; :twice<x:word> -> word { x 2 +; }; :triple<x:word> -> word { x 3 +; }; 9 :triple;".to_vec(),
        )
        .unwrap();
    let source_function_list_call_handle = source_store.alloc(b"9 :triple;".to_vec()).unwrap();
    let source_function_list_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_source_function_list",
        &[
            Value::Bytes(source_function_list_pipeline_handle.raw()),
            Value::Bytes(source_function_list_call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(source_function_list_pipeline.error, None);
    let Value::Bytes(source_function_list_bytecode_handle) =
        source_function_list_pipeline.values[0]
    else {
        panic!("source function-list pipeline must return typed bytecode");
    };
    let source_function_list_pipeline_memory = RegionStore::from_snapshot(
        source_function_list_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let source_function_list_program = deserialize_bytecode(
        source_function_list_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(
                source_function_list_bytecode_handle,
            ))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(source_function_list_program.functions.len(), 3);
    assert_eq!(
        source_function_list_program
            .functions
            .iter()
            .map(|function| function.name.as_str())
            .collect::<Vec<_>>(),
        vec!["adder", "twice", "triple"]
    );
    assert_eq!(
        source_function_list_program.main,
        vec![Instr::PushWord(9), Instr::Call(2), Instr::Output]
    );
    let source_function_list_run = run_bytecode(
        &source_function_list_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(source_function_list_run.error, None);
    assert_eq!(source_function_list_run.output, vec![12]);

    let source_state_function_list_handle = source_store
        .alloc(
            b"%u8; :state_add<x:word> -> word { x 7 ~; }; :state_twice<x:word> -> word { x 2 ~; };"
                .to_vec(),
        )
        .unwrap();
    let source_state_function_list_call_handle =
        source_store.alloc(b"19 :state_twice;".to_vec()).unwrap();
    let source_state_function_list_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_source_function_list",
        &[
            Value::Bytes(source_state_function_list_handle.raw()),
            Value::Bytes(source_state_function_list_call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(source_state_function_list_pipeline.error, None);
    let Value::Bytes(source_state_function_list_bytecode_handle) =
        source_state_function_list_pipeline.values[0]
    else {
        panic!("source state function-list pipeline must return typed bytecode");
    };
    let source_state_function_list_memory = RegionStore::from_snapshot(
        source_state_function_list_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let source_state_function_list_program = deserialize_bytecode(
        source_state_function_list_memory
            .as_slice(TypedHandle::<u8>::from_raw(
                source_state_function_list_bytecode_handle,
            ))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(source_state_function_list_program.functions.len(), 2);
    assert_eq!(
        source_state_function_list_program.functions[1].code,
        vec![Instr::Load(0), Instr::PushWord(2), Instr::State]
    );
    assert_eq!(
        source_state_function_list_program.functions[1].effects.0,
        0x403
    );
    assert_eq!(
        source_state_function_list_program.main,
        vec![Instr::PushWord(19), Instr::Call(1), Instr::Output]
    );
    let source_state_function_list_run = run_bytecode(
        &source_state_function_list_program,
        7,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(source_state_function_list_run.error, None);
    assert_eq!(source_state_function_list_run.output, vec![28]);
    assert_eq!(source_state_function_list_run.state, 36);
    assert_eq!(source_state_function_list_run.epoch, 1);

    let local_handle = source_store
        .alloc(b"[x::19]; 20 -> x; x !;".to_vec())
        .unwrap();
    let local_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_local",
        &[Value::Bytes(local_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(local_pipeline.error, None);
    let Value::Bytes(local_pipeline_handle) = local_pipeline.values[0] else {
        panic!("source local pipeline must return typed bytecode");
    };
    let local_pipeline_memory = RegionStore::from_snapshot(
        local_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let local_pipeline_program = deserialize_bytecode(
        local_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(local_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        local_pipeline_program.main,
        vec![
            Instr::PushWord(19),
            Instr::Store(0),
            Instr::PushWord(20),
            Instr::Store(0),
            Instr::Load(0),
            Instr::Output,
        ]
    );
    let local_pipeline_run =
        run_bytecode(&local_pipeline_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(local_pipeline_run.error, None);
    assert_eq!(local_pipeline_run.output, vec![20]);

    let repeat_handle = source_store.alloc(b"3 #{ 7 !; }".to_vec()).unwrap();
    let repeat_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_repeat",
        &[Value::Bytes(repeat_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(repeat_pipeline.error, None);
    let Value::Bytes(repeat_pipeline_handle) = repeat_pipeline.values[0] else {
        panic!("source repeat pipeline must return typed bytecode");
    };
    let repeat_pipeline_memory = RegionStore::from_snapshot(
        repeat_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let repeat_pipeline_program = deserialize_bytecode(
        repeat_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(repeat_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        repeat_pipeline_program.main,
        vec![Instr::Repeat {
            count: 3,
            body: vec![Instr::PushWord(7), Instr::Output],
        }]
    );
    let repeat_pipeline_run = run_bytecode(
        &repeat_pipeline_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(repeat_pipeline_run.error, None);
    assert_eq!(repeat_pipeline_run.output, vec![7, 7, 7]);

    let branch_handle = source_store
        .alloc(b"1 1 = ?{ 7 !; }:{ 9 !; };".to_vec())
        .unwrap();
    let branch_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_branch",
        &[Value::Bytes(branch_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(branch_pipeline.error, None);
    let Value::Bytes(branch_pipeline_handle) = branch_pipeline.values[0] else {
        panic!("source branch pipeline must return typed bytecode");
    };
    let branch_pipeline_memory = RegionStore::from_snapshot(
        branch_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let branch_pipeline_program = deserialize_bytecode(
        branch_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(branch_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        branch_pipeline_program.main,
        vec![
            Instr::PushWord(1),
            Instr::PushWord(1),
            Instr::Compare("=".to_string()),
            Instr::Branch {
                then_code: vec![Instr::PushWord(7), Instr::Output],
                else_code: vec![Instr::PushWord(9), Instr::Output],
            },
        ]
    );
    let branch_pipeline_run = run_bytecode(
        &branch_pipeline_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(branch_pipeline_run.error, None);
    assert_eq!(branch_pipeline_run.output, vec![7]);
    assert_eq!(branch_pipeline_run.state, 0);
    assert_eq!(branch_pipeline_run.epoch, 0);

    let false_branch_handle = source_store
        .alloc(b"1 2 = ?{ 7 !; }:{ 9 !; };".to_vec())
        .unwrap();
    let false_branch_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_branch",
        &[Value::Bytes(false_branch_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(false_branch_pipeline.error, None);
    let Value::Bytes(false_branch_pipeline_handle) = false_branch_pipeline.values[0] else {
        panic!("source false branch pipeline must return typed bytecode");
    };
    let false_branch_pipeline_memory = RegionStore::from_snapshot(
        false_branch_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let false_branch_pipeline_program = deserialize_bytecode(
        false_branch_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(false_branch_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    let false_branch_pipeline_run = run_bytecode(
        &false_branch_pipeline_program,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(false_branch_pipeline_run.error, None);
    assert_eq!(false_branch_pipeline_run.output, vec![9]);

    let snapshot_handle = source_store.alloc(b"@{ 19 23 ~; }".to_vec()).unwrap();
    let snapshot_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_snapshot",
        &[Value::Bytes(snapshot_handle.raw())],
        7,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(snapshot_pipeline.error, None);
    let Value::Bytes(snapshot_pipeline_handle) = snapshot_pipeline.values[0] else {
        panic!("source snapshot pipeline must return typed bytecode");
    };
    let snapshot_pipeline_memory = RegionStore::from_snapshot(
        snapshot_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let snapshot_pipeline_program = deserialize_bytecode(
        snapshot_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(snapshot_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        snapshot_pipeline_program.main,
        vec![
            Instr::Snapshot(vec![Instr::PushWord(19), Instr::PushWord(23), Instr::State,]),
            Instr::Output,
        ]
    );
    let snapshot_pipeline_run = run_bytecode(
        &snapshot_pipeline_program,
        7,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(snapshot_pipeline_run.error, None);
    assert_eq!(snapshot_pipeline_run.output, vec![49]);
    assert_eq!(snapshot_pipeline_run.state, 36);
    assert_eq!(snapshot_pipeline_run.epoch, 1);

    let nested_snapshot_handle = source_store.alloc(b"@{ @{ 19 23 ~; } }".to_vec()).unwrap();
    let nested_snapshot_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_nested_snapshot",
        &[Value::Bytes(nested_snapshot_handle.raw())],
        7,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &source_store.snapshot(),
    );
    assert_eq!(nested_snapshot_pipeline.error, None);
    let Value::Bytes(nested_snapshot_pipeline_handle) = nested_snapshot_pipeline.values[0] else {
        panic!("source nested snapshot pipeline must return typed bytecode");
    };
    let nested_snapshot_pipeline_memory = RegionStore::from_snapshot(
        nested_snapshot_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let nested_snapshot_pipeline_program = deserialize_bytecode(
        nested_snapshot_pipeline_memory
            .as_slice(TypedHandle::<u8>::from_raw(nested_snapshot_pipeline_handle))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        nested_snapshot_pipeline_program.main,
        vec![
            Instr::Snapshot(vec![Instr::Snapshot(vec![
                Instr::PushWord(19),
                Instr::PushWord(23),
                Instr::State,
            ])]),
            Instr::Output,
        ]
    );
    let nested_snapshot_pipeline_run = run_bytecode(
        &nested_snapshot_pipeline_program,
        7,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(nested_snapshot_pipeline_run.error, None);
    assert_eq!(nested_snapshot_pipeline_run.output, vec![49]);
    assert_eq!(nested_snapshot_pipeline_run.state, 36);
    assert_eq!(nested_snapshot_pipeline_run.epoch, 1);
}

#[test]
fn self_host_state_variants_round_trip_through_jbc0_vm() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("self-host state-variant emitter must compile through imports");

    for (variant, expected) in [(0u8, 49u8), (1, 27u8), (2, 118), (3, 18)] {
        let source = format!("19 23 ~{variant};");
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.into_bytes()).unwrap();
        let arguments = [Value::Bytes(source_handle.raw()), Value::Word(variant)];

        let lowered = run_function_with_memory(
            &program,
            "lower_state_variant_source",
            &arguments,
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(lowered.error, None, "variant={variant}");
        assert_eq!(
            lowered.values,
            vec![Value::Record {
                schema: 3,
                fields: [13, variant, 19, 23, 0, 1, 3, 0],
                len: 8,
            }],
            "variant={variant}"
        );

        let emitted = run_function_with_memory(
            &program,
            "emit_main_from_state_variant",
            &arguments,
            7,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(emitted.error, None, "variant={variant}");
        let Value::Bytes(bytecode_handle) = emitted.values[0] else {
            panic!("state variant emitter must return typed bytecode");
        };
        let memory = RegionStore::from_snapshot(
            emitted.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let bytecode = deserialize_bytecode(
            memory
                .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
                .unwrap(),
        )
        .unwrap();
        let state_instruction = if variant == 0 {
            Instr::State
        } else {
            Instr::StateOp(variant)
        };
        assert_eq!(
            bytecode.main,
            vec![
                Instr::PushWord(19),
                Instr::PushWord(23),
                state_instruction,
                Instr::Output,
            ],
            "variant={variant}"
        );

        let result = run_bytecode(&bytecode, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(result.error, None, "variant={variant}");
        assert_eq!(result.output, vec![expected], "variant={variant}");
        assert_eq!((result.state, result.epoch), (36, 1), "variant={variant}");
    }
}

#[test]
fn self_host_named_sequence_body_round_trips_typed_effects_and_order() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("self-host sequence emitter must compile through imports");
    let source = b"%u8; :chain<x:word> -> word { x 2 + 3 +; }; :mix<x:word> -> word [dynamic] { x 1 ~ 2 +; }; :one<x:word> -> word { x 4 +; };";
    let call_source = b"7 :mix;";
    let mut store = RegionStore::new(RegionId(0));
    let source_handle = store.alloc(source.to_vec()).unwrap();
    let call_handle = store.alloc(call_source.to_vec()).unwrap();

    let parsed = run_function_with_memory(
        &program,
        "parse_named_function_sequence_source",
        &[Value::Bytes(source_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(parsed.error, None);
    let Value::Array(parsed_handle) = parsed.values[0] else {
        panic!("sequence parser must return a typed descriptor array");
    };
    let parsed_memory = RegionStore::from_snapshot(
        parsed.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let descriptor = parsed_memory
        .as_slice(TypedHandle::<u8>::from_raw(parsed_handle))
        .unwrap();
    assert_eq!(descriptor.len(), 123);
    assert_eq!(&descriptor[..3], &[1, 3, 8]);
    assert_eq!(&descriptor[3..9], &[5, b'c', b'h', b'a', b'i', b'n']);
    assert_eq!(&descriptor[36..42], &[2, 4, 2, 4, 3, 0]);
    assert_eq!(&descriptor[43..47], &[3, b'm', b'i', b'x']);
    assert_eq!(&descriptor[76..83], &[2, 6, 1, 4, 2, 1, 1]);
    assert_eq!(&descriptor[83..87], &[3, b'o', b'n', b'e']);
    assert_eq!(descriptor[42], 0);
    assert_eq!(descriptor[82], 1);
    assert_eq!(&descriptor[116..123], &[1, 4, 4, 0, 0, 0, 0]);

    let pipeline = run_function_with_memory(
        &program,
        "emit_main_from_source_function_sequence",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Bytes(call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &parsed.memory,
    );
    assert_eq!(pipeline.error, None);
    let Value::Bytes(bytecode_handle) = pipeline.values[0] else {
        panic!("sequence emitter must return typed bytecode");
    };
    let pipeline_memory = RegionStore::from_snapshot(
        pipeline.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let descriptor_bytes = pipeline_memory
        .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
        .unwrap();
    let decoded = deserialize_bytecode(descriptor_bytes).unwrap();
    assert_eq!(decoded.functions.len(), 3);
    assert!(!decoded.functions[0].dynamic);
    assert!(decoded.functions[1].dynamic);
    assert!(!decoded.functions[2].dynamic);
    assert_eq!(
        decoded.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(2),
            Instr::Binary("+".to_owned()),
            Instr::PushWord(3),
            Instr::Binary("+".to_owned()),
        ]
    );
    assert_eq!(
        decoded.functions[1].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(1),
            Instr::State,
            Instr::PushWord(2),
            Instr::Binary("+".to_owned()),
        ]
    );
    assert_eq!(decoded.functions[0].effects.0, 0);
    assert_eq!(decoded.functions[1].effects.0, 0x403);
    assert_eq!(
        decoded.main,
        vec![Instr::PushWord(7), Instr::Call(1), Instr::Output]
    );

    let run = run_bytecode(&decoded, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run.error, None);
    assert_eq!(run.output, vec![17]);
    assert_eq!(run.state, 36);
    assert_eq!(run.epoch, 1);

    let ir_pipeline = run_function_with_memory(
        &program,
        "emit_main_from_source_function_sequence_ir",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Bytes(call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &pipeline.memory,
    );
    assert_eq!(ir_pipeline.error, None);
    let Value::Bytes(ir_bytecode_handle) = ir_pipeline.values[0] else {
        panic!("IR-backed sequence emitter must return typed bytecode");
    };
    let ir_memory = RegionStore::from_snapshot(
        ir_pipeline.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let ir_bytes = ir_memory
        .as_slice(TypedHandle::<u8>::from_raw(ir_bytecode_handle))
        .unwrap();
    assert_eq!(ir_bytes, descriptor_bytes);
    let ir_decoded = deserialize_bytecode(ir_bytes).unwrap();
    assert_eq!(ir_decoded.functions.len(), decoded.functions.len());
    assert_eq!(ir_decoded.main, decoded.main);
    for (ir_function, descriptor_function) in
        ir_decoded.functions.iter().zip(decoded.functions.iter())
    {
        assert_eq!(ir_function.code, descriptor_function.code);
        assert_eq!(ir_function.effects, descriptor_function.effects);
        assert_eq!(ir_function.dynamic, descriptor_function.dynamic);
    }
    let ir_run = run_bytecode(&ir_decoded, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(ir_run.error, None);
    assert_eq!(ir_run.output, run.output);
    assert_eq!((ir_run.state, ir_run.epoch), (run.state, run.epoch));

    let parse_valid_flag = |candidate: &[u8]| {
        let mut candidate_store = RegionStore::from_snapshot(
            pipeline.memory.clone(),
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let candidate_handle = candidate_store.alloc(candidate.to_vec()).unwrap();
        let parsed = run_function_with_memory(
            &program,
            "parse_named_function_sequence_source",
            &[Value::Bytes(candidate_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &candidate_store.snapshot(),
        );
        assert_eq!(parsed.error, None);
        let Value::Array(parsed_handle) = parsed.values[0] else {
            panic!("sequence parser must return a descriptor array");
        };
        let parsed_memory = RegionStore::from_snapshot(
            parsed.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        parsed_memory
            .as_slice(TypedHandle::<u8>::from_raw(parsed_handle))
            .unwrap()[0]
    };

    for invalid_source in [
        b"%u8; :too_long<x:word> -> word { x 1 + 2 + 3 +; };".as_slice(),
        b"%u8; :wrong_param<x:bool> -> word { x 1 +; };".as_slice(),
        b"%u8; :wrong_return<x:word> -> bool { x 1 +; };".as_slice(),
        b"%u8; :wrong_name<y:word> -> word { x 1 +; };".as_slice(),
        b"%u8; :garbage<anything> -> nonsense [dynamic] { x 1 +; };".as_slice(),
    ] {
        assert_eq!(parse_valid_flag(invalid_source), 0);
    }
}

#[test]
fn self_host_named_sequence_rejects_artifacts_larger_than_u8_offsets() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("self-host sequence emitter must compile through imports");
    let source = b"%u8; :abcdefghijklmnopqrstu<x:word> -> word { x 1 + 2 +; }; :bcdefghijklmnopqrstuv<x:word> -> word { x 3 + 4 +; }; :cdefghijklmnopqrstuvw<x:word> -> word { x 5 + 6 +; };";
    let call_source = b"7 :abcdefghijklmnopqrstu;";
    assert!(source.len() < 256);

    let mut store = RegionStore::new(RegionId(0));
    let source_handle = store.alloc(source.to_vec()).unwrap();
    let call_handle = store.alloc(call_source.to_vec()).unwrap();
    let result = run_function_with_memory(
        &program,
        "emit_main_from_source_function_sequence",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Bytes(call_handle.raw()),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(result.error, None);
    let Value::Bytes(bytecode_handle) = result.values[0] else {
        panic!("sequence emitter must return bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn self_host_linear_ir_emits_jbc0_main() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("generic self-host JBC0 emitter must compile");

    let emit = |source: &[u8]| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_linear_function_source",
            &[Value::Bytes(source_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("generic emitter must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let add_bytes = emit(b"%u8; :closed<> -> word { 7 8 +; };");
    let add = deserialize_bytecode(&add_bytes).expect("closed linear add must be valid JBC0");
    assert!(add.functions.is_empty());
    assert_eq!(
        add.main,
        vec![
            Instr::PushWord(7),
            Instr::PushWord(8),
            Instr::Binary("+".to_owned()),
            Instr::Output,
        ]
    );
    let add_run = run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(add_run.error, None);
    assert_eq!(add_run.output, vec![15]);

    let state = deserialize_bytecode(&emit(b"%u8; :closed<> -> word { 7 8 ~; };"))
        .expect("closed linear state operation must be valid JBC0");
    assert_eq!(
        state.main,
        vec![
            Instr::PushWord(7),
            Instr::PushWord(8),
            Instr::State,
            Instr::Output,
        ]
    );
    let state_run = run_bytecode(&state, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_run.error, None);
    assert_eq!(state_run.output, vec![22]);
    assert_eq!((state_run.state, state_run.epoch), (36, 1));

    let inc = deserialize_bytecode(&emit(b"%u8; :closed<> -> word { 7 :inc; };"))
        .expect("closed linear inc must be valid JBC0");
    assert_eq!(
        inc.main,
        vec![
            Instr::PushWord(7),
            Instr::PushWord(1),
            Instr::Binary("+".to_owned()),
            Instr::Output,
        ]
    );
    let inc_run = run_bytecode(&inc, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(inc_run.error, None);
    assert_eq!(inc_run.output, vec![8]);

    assert!(
        emit(b"%u8; :closed<> -> bool { true; };").is_empty(),
        "bool results are rejected at the word-only main output boundary"
    );
    let variant = deserialize_bytecode(&emit(b"%u8; :closed<> -> word { 19 23 ~1; };"))
        .expect("generic closed state variant must be valid JBC0");
    assert_eq!(
        variant.main,
        vec![
            Instr::PushWord(19),
            Instr::PushWord(23),
            Instr::StateOp(1),
            Instr::Output,
        ]
    );
    let variant_run = run_bytecode(&variant, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(variant_run.error, None);
    assert_eq!(variant_run.output, vec![27]);
    assert_eq!((variant_run.state, variant_run.epoch), (36, 1));
    assert!(
        emit(b"%u8; :open<x:word> -> word { x 1 +; };").is_empty(),
        "parameter loads remain outside the closed-main bridge"
    );
}

#[test]
fn self_host_linear_parameter_ir_emits_function_table_jbc0() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("generic parameterized self-host emitter must compile");

    let emit = |source: &[u8], argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_linear_parameter_function_source",
            &[Value::Bytes(source_handle.raw()), Value::Word(argument)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("parameterized emitter must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let add_bytes = emit(b"%u8; :add<x:word> -> word { x 5 +; };", 7);
    let add = deserialize_bytecode(&add_bytes).expect("parameterized add must be valid JBC0");
    assert_eq!(add.functions.len(), 1);
    assert_eq!(add.functions[0].name, "add");
    assert_eq!(add.functions[0].params, vec![ValueType::Word]);
    assert_eq!(add.functions[0].returns, vec![ValueType::Word]);
    assert_eq!(add.functions[0].effects.0, 0);
    assert_eq!(
        add.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(5),
            Instr::Binary("+".to_owned()),
        ]
    );
    assert_eq!(
        add.main,
        vec![Instr::PushWord(7), Instr::Call(0), Instr::Output]
    );
    let add_run = run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(add_run.error, None);
    assert_eq!(add_run.output, vec![12]);

    let state = deserialize_bytecode(&emit(b"%u8; :step<x:word> -> word { x 1 ~; };", 7))
        .expect("parameterized state function must be valid JBC0");
    assert_eq!(state.functions[0].effects.0, 0x403);
    assert_eq!(
        state.functions[0].code,
        vec![Instr::Load(0), Instr::PushWord(1), Instr::State]
    );
    let state_run = run_bytecode(&state, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_run.error, None);
    assert_eq!(state_run.output, vec![15]);
    assert_eq!((state_run.state, state_run.epoch), (36, 1));

    let division = deserialize_bytecode(&emit(b"%u8; :quot<x:word> -> word { x 2 /; };", 7))
        .expect("parameterized may-trap function must be valid JBC0");
    assert_eq!(division.functions[0].effects.0, 0x400);
    let division_run = run_bytecode(&division, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(division_run.error, None);
    assert_eq!(division_run.output, vec![3]);

    let truth_bytes = emit(b"%u8; :truth<x:bool> -> bool { x; };", 1);
    let truth = deserialize_bytecode(&truth_bytes).expect("bool identity must be valid JBC0");
    assert_eq!(truth.functions[0].params, vec![ValueType::Bool]);
    assert_eq!(truth.functions[0].returns, vec![ValueType::Bool]);
    assert_eq!(truth.functions[0].code, vec![Instr::Load(0)]);
    assert_eq!(
        truth.main,
        vec![
            Instr::PushBool(true),
            Instr::Call(0),
            Instr::Branch {
                then_code: vec![Instr::PushWord(1), Instr::Output],
                else_code: vec![Instr::PushWord(0), Instr::Output],
            },
        ]
    );
    let truth_run = run_bytecode(&truth, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(truth_run.error, None);
    assert_eq!(truth_run.output, vec![1]);

    let truth_false = deserialize_bytecode(&emit(b"%u8; :truth<x:bool> -> bool { x; };", 0))
        .expect("false bool identity must be valid JBC0");
    let truth_false_run = run_bytecode(&truth_false, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(truth_false_run.error, None);
    assert_eq!(truth_false_run.output, vec![0]);

    let is_zero = deserialize_bytecode(&emit(b"%u8; :is_zero<x:word> -> bool { x 0 =; };", 0))
        .expect("word-to-bool comparison must be valid JBC0");
    assert_eq!(is_zero.functions[0].params, vec![ValueType::Word]);
    assert_eq!(is_zero.functions[0].returns, vec![ValueType::Bool]);
    let is_zero_run = run_bytecode(&is_zero, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(is_zero_run.error, None);
    assert_eq!(is_zero_run.output, vec![1]);

    let nonzero = deserialize_bytecode(&emit(b"%u8; :is_zero<x:word> -> bool { x 0 =; };", 7))
        .expect("nonzero comparison must be valid JBC0");
    let nonzero_run = run_bytecode(&nonzero, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(nonzero_run.error, None);
    assert_eq!(nonzero_run.output, vec![0]);

    let variant = deserialize_bytecode(&emit(b"%u8; :variant<x:word> -> word { x 1 ~1; };", 7))
        .expect("parameterized state variant must be valid JBC0");
    assert_eq!(
        variant.functions[0].code,
        vec![Instr::Load(0), Instr::PushWord(1), Instr::StateOp(1)]
    );
    let variant_run = run_bytecode(&variant, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(variant_run.error, None);
    assert_eq!(variant_run.output, vec![4]);
    assert_eq!((variant_run.state, variant_run.epoch), (36, 1));
}

#[test]
fn self_host_linear_two_parameter_function_emits_jbc0() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("two-parameter self-host emitter must compile");

    let emit = |source: &[u8], first: u8, second: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_linear_two_parameter_function_source",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Word(first),
                Value::Word(second),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("two-parameter emitter must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let add_bytes = emit(b"%u8; :add<a:word b:word> -> word { a b +; };", 7, 8);
    let add = deserialize_bytecode(&add_bytes).expect("two-word add must be valid JBC0");
    assert_eq!(add.functions.len(), 1);
    assert_eq!(add.functions[0].name, "add");
    assert_eq!(
        add.functions[0].params,
        vec![ValueType::Word, ValueType::Word]
    );
    assert_eq!(add.functions[0].returns, vec![ValueType::Word]);
    assert_eq!(
        add.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::Load(1),
            Instr::Binary("+".to_owned())
        ]
    );
    assert_eq!(
        add.main,
        vec![
            Instr::PushWord(7),
            Instr::PushWord(8),
            Instr::Call(0),
            Instr::Output,
        ]
    );
    let add_run = run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(add_run.error, None);
    assert_eq!(add_run.output, vec![15]);

    let state = deserialize_bytecode(&emit(
        b"%u8; :step<a:word b:word> -> word { a b ~; };",
        7,
        8,
    ))
    .expect("two-parameter state function must be valid JBC0");
    assert_eq!(
        state.functions[0].code,
        vec![Instr::Load(0), Instr::Load(1), Instr::State,]
    );
    let state_run = run_bytecode(&state, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_run.error, None);
    assert_eq!(state_run.output, vec![22]);
    assert_eq!((state_run.state, state_run.epoch), (36, 1));

    let predicate = deserialize_bytecode(&emit(
        b"%u8; :same<a:word b:word> -> bool { a b =; };",
        9,
        9,
    ))
    .expect("two-parameter bool function must be valid JBC0");
    assert_eq!(predicate.functions[0].returns, vec![ValueType::Bool]);
    assert_eq!(
        predicate.main,
        vec![
            Instr::PushWord(9),
            Instr::PushWord(9),
            Instr::Call(0),
            Instr::Branch {
                then_code: vec![Instr::PushWord(1), Instr::Output],
                else_code: vec![Instr::PushWord(0), Instr::Output],
            },
        ]
    );
    let predicate_run = run_bytecode(&predicate, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(predicate_run.error, None);
    assert_eq!(predicate_run.output, vec![1]);

    let dynamic = deserialize_bytecode(&emit(
        b"%u8; :dynamic_add<a:word b:word> -> word [dynamic] { a b +; };",
        4,
        5,
    ))
    .expect("two-parameter dynamic function must be valid JBC0");
    assert!(dynamic.functions[0].dynamic);
    assert_eq!(
        run_bytecode(&dynamic, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![9]
    );
}

#[test]
fn self_host_linear_parameter_function_table_emits_three_slots() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("three-function self-host emitter must compile");

    let emit = |slot: u8, argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let first = store
            .alloc(b"%u8; :add<x:word> -> word { x 5 +; };".to_vec())
            .unwrap();
        let second = store
            .alloc(b"%u8; :truth<x:bool> -> bool { x; };".to_vec())
            .unwrap();
        let third = store
            .alloc(b"%u8; :is_zero<x:word> -> bool { x 0 =; };".to_vec())
            .unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_three_linear_parameter_function_sources",
            &[
                Value::Bytes(first.raw()),
                Value::Bytes(second.raw()),
                Value::Bytes(third.raw()),
                Value::Word(slot),
                Value::Word(argument),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "slot={slot} argument={argument}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("three-function emitter must return typed bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let add = deserialize_bytecode(&emit(0, 7)).expect("word slot must be valid JBC0");
    assert_eq!(
        add.functions
            .iter()
            .map(|function| function.name.as_str())
            .collect::<Vec<_>>(),
        vec!["add", "truth", "is_zero"]
    );
    assert_eq!(add.functions[0].params, vec![ValueType::Word]);
    assert_eq!(add.functions[0].returns, vec![ValueType::Word]);
    assert_eq!(add.functions[1].params, vec![ValueType::Bool]);
    assert_eq!(add.functions[1].returns, vec![ValueType::Bool]);
    assert_eq!(add.functions[2].params, vec![ValueType::Word]);
    assert_eq!(add.functions[2].returns, vec![ValueType::Bool]);
    assert_eq!(
        add.main,
        vec![Instr::PushWord(7), Instr::Call(0), Instr::Output]
    );
    let add_run = run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(add_run.error, None);
    assert_eq!(add_run.output, vec![12]);

    let truth = deserialize_bytecode(&emit(1, 1)).expect("bool slot must be valid JBC0");
    assert_eq!(
        truth.main,
        vec![
            Instr::PushBool(true),
            Instr::Call(1),
            Instr::Branch {
                then_code: vec![Instr::PushWord(1), Instr::Output],
                else_code: vec![Instr::PushWord(0), Instr::Output],
            },
        ]
    );
    let truth_run = run_bytecode(&truth, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(truth_run.error, None);
    assert_eq!(truth_run.output, vec![1]);

    let predicate = deserialize_bytecode(&emit(2, 0)).expect("comparison slot must be valid JBC0");
    assert_eq!(predicate.main[0], Instr::PushWord(0));
    assert_eq!(predicate.main[1], Instr::Call(2));
    let predicate_run = run_bytecode(&predicate, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(predicate_run.error, None);
    assert_eq!(predicate_run.output, vec![1]);

    assert!(emit(3, 0).is_empty(), "out-of-range slots must fail closed");
    assert!(
        emit(1, 2).is_empty(),
        "bool arguments outside 0/1 must fail closed"
    );
}

#[test]
fn self_host_source_spans_emit_three_typed_functions() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("source-span multi-function emitter must compile");
    let source = b"%u8; @{ :not_a_function; }; :add<x:word> -> word { x 5 +; }; :truth<x:bool> -> bool [dynamic] { x; }; :is_zero<x:word> -> bool { x 0 =; };";

    let emit = |slot: u8, argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_source_span_parameter_functions",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Word(slot),
                Value::Word(argument),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "slot={slot} argument={argument}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("source-span emitter must return typed bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let add = deserialize_bytecode(&emit(0, 7)).expect("source-span add must be valid JBC0");
    assert_eq!(
        add.functions
            .iter()
            .map(|function| function.name.as_str())
            .collect::<Vec<_>>(),
        vec!["add", "truth", "is_zero"]
    );
    assert!(add.functions[1].dynamic);
    let add_run = run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(add_run.error, None);
    assert_eq!(add_run.output, vec![12]);

    let truth = deserialize_bytecode(&emit(1, 1)).expect("source-span bool must be valid JBC0");
    let truth_run = run_bytecode(&truth, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(truth_run.error, None);
    assert_eq!(truth_run.output, vec![1]);

    let predicate =
        deserialize_bytecode(&emit(2, 0)).expect("source-span predicate must be valid JBC0");
    let predicate_run = run_bytecode(&predicate, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(predicate_run.error, None);
    assert_eq!(predicate_run.output, vec![1]);

    let mut invalid_store = RegionStore::new(RegionId(0));
    let invalid_source = invalid_store
        .alloc(b"%u8; :only<x:word> -> word { x;".to_vec())
        .unwrap();
    let invalid = run_function_with_memory(
        &program,
        "emit_main_from_source_span_parameter_functions",
        &[
            Value::Bytes(invalid_source.raw()),
            Value::Word(0),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &invalid_store.snapshot(),
    );
    assert_eq!(invalid.error, None);
    let Value::Bytes(invalid_bytes) = invalid.values[0] else {
        panic!("invalid source-span emission must still return bytes");
    };
    let invalid_memory = RegionStore::from_snapshot(
        invalid.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(invalid_memory
        .as_slice(TypedHandle::<u8>::from_raw(invalid_bytes))
        .unwrap()
        .is_empty());
}

#[test]
fn self_host_source_spans_dispatch_one_and_two_function_layouts() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("source-span arity dispatcher must compile");

    let emit = |source: &[u8], slot: u8, argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_source_span_parameter_functions",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Word(slot),
                Value::Word(argument),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?} slot={slot}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("source-span dispatcher must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let one_source = b"%u8; :inc<x:word> -> word { x 1 +; };";
    let one = deserialize_bytecode(&emit(one_source, 0, 41))
        .expect("one-function source span artifact must load");
    assert_eq!(one.functions.len(), 1);
    assert_eq!(
        run_bytecode(&one, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![42]
    );
    assert!(emit(one_source, 1, 41).is_empty());

    let two_source = b"%u8; :add<x:word> -> word { x 5 +; }; :zero<x:word> -> bool { x 0 =; };";
    let add = deserialize_bytecode(&emit(two_source, 0, 7))
        .expect("two-function word artifact must load");
    assert_eq!(add.functions.len(), 2);
    assert_eq!(
        run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![12]
    );
    let zero = deserialize_bytecode(&emit(two_source, 1, 0))
        .expect("two-function bool artifact must load");
    assert_eq!(
        run_bytecode(&zero, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![1]
    );
    assert!(emit(two_source, 2, 0).is_empty());
}

#[test]
fn self_host_source_spans_link_call_name_to_unique_slot() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("source-span name linker must compile");

    let emit = |source: &[u8], call: &[u8], argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let call_handle = store.alloc(call.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_source_span_named_parameter_functions",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Bytes(call_handle.raw()),
                Value::Word(argument),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?} call={call:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("source-span name linker must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let source = b"%u8; :is_zero<x:word> -> bool { x 0 =; }; :add<x:word> -> word { x 5 +; }; :truth<x:bool> -> bool { x; };";
    let add = deserialize_bytecode(&emit(source, b":add;", 7))
        .expect("name-linked add artifact must load");
    assert_eq!(
        add.functions
            .iter()
            .map(|function| function.name.as_str())
            .collect::<Vec<_>>(),
        vec!["is_zero", "add", "truth"]
    );
    assert_eq!(
        add.main,
        vec![Instr::PushWord(7), Instr::Call(1), Instr::Output]
    );
    assert_eq!(
        run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![12]
    );

    let truth = deserialize_bytecode(&emit(source, b":truth;", 1))
        .expect("name-linked bool artifact must load");
    assert_eq!(
        truth.main,
        vec![
            Instr::PushBool(true),
            Instr::Call(2),
            Instr::Branch {
                then_code: vec![Instr::PushWord(1), Instr::Output],
                else_code: vec![Instr::PushWord(0), Instr::Output],
            },
        ]
    );
    assert_eq!(
        run_bytecode(&truth, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![1]
    );

    assert!(emit(source, b":missing;", 7).is_empty());
    assert!(emit(source, b"add;", 7).is_empty());

    let duplicate = b"%u8; :add<x:word> -> word { x 1 +; }; :add<x:word> -> word { x 2 +; };";
    assert!(
        emit(duplicate, b":add;", 7).is_empty(),
        "duplicate names must not resolve to the first slot"
    );
}

#[test]
fn self_host_compiler_facade_emits_mixed_source_table() {
    let program = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must compile through imports");
    let source = b"%u8; :one<x:word> -> word { x 1 +; }; :mix<a:word b:word> -> word { a b ~; };";
    let mut store = RegionStore::new(RegionId(0));
    let source_handle = store.alloc(source.to_vec()).unwrap();
    let call_handle = store.alloc(b":mix;".to_vec()).unwrap();
    let result = run_function_with_memory(
        &program,
        "compile_wide_source_table",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Bytes(call_handle.raw()),
            Value::Word(5),
            Value::Word(7),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(result.error, None);
    let Value::Bytes(bytecode_handle) = result.values[0] else {
        panic!("self-host compiler facade must return bytecode");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let artifact = memory
        .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
        .unwrap();
    let compiled = deserialize_bytecode(artifact).expect("facade artifact must load");
    assert_eq!(compiled.functions.len(), 2);
    assert_eq!(compiled.functions[0].name, "one");
    assert_eq!(compiled.functions[1].name, "mix");
    assert_eq!(
        compiled.main,
        vec![
            Instr::PushWord(5),
            Instr::PushWord(7),
            Instr::Call(1),
            Instr::Output
        ]
    );
    let run = run_bytecode(&compiled, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run.error, None);
    assert_eq!(run.output, vec![12]);
    assert_eq!(run.state, 1);
    assert_eq!(run.epoch, 1);
}

#[test]
fn self_host_compiler_facade_emits_typed_function() {
    let program = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must compile typed entry");
    let source = b"%u8; :step<x:word> -> word { x 2 +; };";
    let mut store = RegionStore::new(RegionId(0));
    let source_handle = store.alloc(source.to_vec()).unwrap();
    let result = run_function_with_memory(
        &program,
        "compile_typed_function",
        &[Value::Bytes(source_handle.raw()), Value::Word(40)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(result.error, None);
    let Value::Bytes(bytecode_handle) = result.values[0] else {
        panic!("typed compiler facade must return bytecode");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let artifact = memory
        .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
        .unwrap()
        .to_vec();
    let compiled = deserialize_bytecode(&artifact).expect("typed facade artifact must load");
    assert_eq!(compiled.functions.len(), 1);
    assert_eq!(compiled.functions[0].name, "step");
    assert_eq!(
        run_bytecode(&compiled, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![42]
    );
}

#[test]
fn self_host_compiler_facade_runs_typed_ir_optimizer() {
    let optimizer = compile_path(std::path::Path::new("compiler-self/optimizer.jud"))
        .expect("self-host optimizer fixture must compile");
    let literal = run_function(
        &optimizer,
        "make_literal_pair",
        &[Value::Word(0)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
    );
    assert_eq!(literal.error, None);
    let Value::Array(literal_handle) = literal.values[0] else {
        panic!("optimizer fixture must return an IR array");
    };

    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import optimizer");
    let folded = run_function_with_memory(
        &facade,
        "compile_typed_ir_sequence",
        &[Value::Array(literal_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &literal.memory,
    );
    assert_eq!(folded.error, None);
    let Value::Array(folded_handle) = folded.values[0] else {
        panic!("compiler facade optimizer must return an IR array");
    };
    let folded_memory = RegionStore::from_snapshot(
        folded.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        folded_memory
            .as_slice(TypedHandle::<u8>::from_raw(folded_handle))
            .unwrap(),
        &[1, 1, 8, 1, 1, 42, 0, 0, 0, 0, 4]
    );

    let state = run_function_with_memory(
        &optimizer,
        "make_state_pair",
        &[Value::Word(0)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &folded.memory,
    );
    assert_eq!(state.error, None);
    let Value::Array(state_handle) = state.values[0] else {
        panic!("optimizer fixture must return a state IR array");
    };
    let preserved = run_function_with_memory(
        &facade,
        "compile_typed_ir_sequence",
        &[Value::Array(state_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &state.memory,
    );
    assert_eq!(preserved.error, None);
    let Value::Array(preserved_handle) = preserved.values[0] else {
        panic!("compiler facade optimizer must return the state IR array");
    };
    let preserved_memory = RegionStore::from_snapshot(
        preserved.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        preserved_memory
            .as_slice(TypedHandle::<u8>::from_raw(preserved_handle))
            .unwrap(),
        &[1, 2, 8, 2, 1, 7, 23, 0, 1, 3, 6, 2, 2, 9, 11, 1, 2, 3, 7,]
    );
}

#[test]
fn self_host_compiler_facade_runs_typed_parse_and_ir_pipeline() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import parser and IR");
    let mut store = RegionStore::new(RegionId(0));
    let valid_source = store
        .alloc(b"%u8; :step<x:word> -> word [dynamic] { x 1 +; };".to_vec())
        .unwrap();
    let invalid_source = store
        .alloc(b"%u8; :bad<x:word> -> word { x 1 + !; };".to_vec())
        .unwrap();

    let contract = run_function_with_memory(
        &facade,
        "check_typed_function_contract",
        &[Value::Bytes(valid_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(contract.error, None);
    let Value::Array(contract_handle) = contract.values[0] else {
        panic!("compiler facade contract must return an array");
    };
    let contract_memory = RegionStore::from_snapshot(
        contract.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let contract_bytes = contract_memory
        .as_slice(TypedHandle::<u8>::from_raw(contract_handle))
        .unwrap();
    assert_eq!(contract_bytes[0], 1);
    assert_eq!(contract_bytes[10], 0);
    assert_eq!(contract_bytes[15], 1);

    let lowered = run_function_with_memory(
        &facade,
        "lower_typed_function_ir",
        &[Value::Bytes(valid_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &contract.memory,
    );
    assert_eq!(lowered.error, None);
    let Value::Array(sequence_handle) = lowered.values[0] else {
        panic!("compiler facade IR lowerer must return an array");
    };
    let sequence_memory = RegionStore::from_snapshot(
        lowered.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let sequence = sequence_memory
        .as_slice(TypedHandle::<u8>::from_raw(sequence_handle))
        .unwrap();
    assert_eq!(&sequence[..3], &[1, 3, 8]);

    let verified = run_function_with_memory(
        &facade,
        "verify_ir_sequence",
        &[Value::Array(sequence_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &lowered.memory,
    );
    assert_eq!(verified.error, None);
    assert_eq!(verified.values, vec![Value::Bool(true)]);

    let invalid_contract = run_function_with_memory(
        &facade,
        "check_typed_function_contract",
        &[Value::Bytes(invalid_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &lowered.memory,
    );
    assert_eq!(invalid_contract.error, None);
    let Value::Array(invalid_contract_handle) = invalid_contract.values[0] else {
        panic!("invalid contract must still return a descriptor");
    };
    let invalid_contract_memory = RegionStore::from_snapshot(
        invalid_contract.memory.clone(),
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert_eq!(
        invalid_contract_memory
            .as_slice(TypedHandle::<u8>::from_raw(invalid_contract_handle))
            .unwrap()[0],
        0
    );

    let invalid_lowered = run_function_with_memory(
        &facade,
        "lower_typed_function_ir",
        &[Value::Bytes(invalid_source.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &invalid_contract.memory,
    );
    assert_eq!(invalid_lowered.error, None);
    let Value::Array(invalid_sequence_handle) = invalid_lowered.values[0] else {
        panic!("invalid source lowerer must return an array");
    };
    let invalid_verified = run_function_with_memory(
        &facade,
        "verify_ir_sequence",
        &[Value::Array(invalid_sequence_handle)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &invalid_lowered.memory,
    );
    assert_eq!(invalid_verified.error, None);
    assert_eq!(invalid_verified.values, vec![Value::Bool(false)]);
}

#[test]
fn self_host_compiler_facade_emits_optimized_typed_ir_jbc0() {
    let facade = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must import optimized IR writer");

    let emit = |source: &[u8]| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &facade,
            "compile_optimized_closed_function",
            &[Value::Bytes(source_handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("optimized compiler facade must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let add = deserialize_bytecode(&emit(b"%u8; :closed<> -> word { 7 8 +; };"))
        .expect("optimized pure add must load");
    assert_eq!(add.main, vec![Instr::PushWord(15), Instr::Output]);
    let add_run = run_bytecode(&add, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(add_run.error, None);
    assert_eq!(add_run.output, vec![15]);

    let state = deserialize_bytecode(&emit(b"%u8; :closed<> -> word { 7 8 ~; };"))
        .expect("state sequence must retain a valid JBC0");
    assert_eq!(
        state.main,
        vec![
            Instr::PushWord(7),
            Instr::PushWord(8),
            Instr::State,
            Instr::Output,
        ]
    );
    let state_run = run_bytecode(&state, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_run.error, None);
    assert_eq!(state_run.output, vec![22]);
    assert_eq!((state_run.state, state_run.epoch), (36, 1));

    assert!(
        emit(b"%u8; :closed<> -> bool { true; };").is_empty(),
        "word-only JBC0 boundary must reject bool output"
    );
}

#[test]
fn self_host_compiler_facade_links_direct_call_body() {
    let program = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must compile through imports");
    let source = b"%u8; :inc1<x:word> -> word { x 1 +; }; :outer<x:word> -> word { x :inc1; };";
    let mut store = RegionStore::new(RegionId(0));
    let source_handle = store.alloc(source.to_vec()).unwrap();
    let call_handle = store.alloc(b":outer;".to_vec()).unwrap();
    let result = run_function_with_memory(
        &program,
        "compile_wide_source_table",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Bytes(call_handle.raw()),
            Value::Word(7),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(result.error, None);
    let Value::Bytes(bytecode_handle) = result.values[0] else {
        panic!("self-host compiler facade must return bytecode");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let artifact = memory
        .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
        .unwrap();
    let compiled = deserialize_bytecode(artifact).expect("direct-call artifact must load");
    assert_eq!(compiled.functions.len(), 2);
    assert_eq!(
        compiled.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(1),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        compiled.functions[1].code,
        vec![Instr::Load(0), Instr::Call(0)]
    );
    assert_eq!(
        compiled.main,
        vec![Instr::PushWord(7), Instr::Call(1), Instr::Output]
    );
    let run = run_bytecode(&compiled, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run.error, None);
    assert_eq!(run.output, vec![8]);
    assert_eq!(run.state, 0);
    assert_eq!(run.epoch, 0);

    let state_source =
        b"%u8; :state1<x:word> -> word { x 1 ~; }; :outer<x:word> -> word { x :state1; };";
    let mut state_store = RegionStore::new(RegionId(0));
    let state_source_handle = state_store.alloc(state_source.to_vec()).unwrap();
    let state_call_handle = state_store.alloc(b":outer;".to_vec()).unwrap();
    let state_result = run_function_with_memory(
        &program,
        "compile_wide_source_table",
        &[
            Value::Bytes(state_source_handle.raw()),
            Value::Bytes(state_call_handle.raw()),
            Value::Word(19),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
        &state_store.snapshot(),
    );
    assert_eq!(state_result.error, None);
    let Value::Bytes(state_bytecode_handle) = state_result.values[0] else {
        panic!("state direct call must return typed bytes");
    };
    let state_memory = RegionStore::from_snapshot(
        state_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_artifact = state_memory
        .as_slice(TypedHandle::<u8>::from_raw(state_bytecode_handle))
        .unwrap();
    let state_compiled =
        deserialize_bytecode(state_artifact).expect("state direct-call artifact must load");
    assert_eq!(state_compiled.functions.len(), 2);
    assert_eq!(
        state_compiled.functions[1].code,
        vec![Instr::Load(0), Instr::Call(0)]
    );
    assert_eq!(state_compiled.functions[0].effects.0, 0x403);
    assert_eq!(state_compiled.functions[1].effects.0, 0x403);
    let state_run = run_bytecode(&state_compiled, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_run.error, None);
    assert_eq!(state_run.output, vec![27]);
    assert_eq!(state_run.state, 36);
    assert_eq!(state_run.epoch, 1);

    let two_source = b"%u8; :sum2<a:word b:word> -> word { a b +; }; :outer<a:word b:word> -> word { a b :sum2; };";
    let mut two_store = RegionStore::new(RegionId(0));
    let two_source_handle = two_store.alloc(two_source.to_vec()).unwrap();
    let two_call_handle = two_store.alloc(b":outer;".to_vec()).unwrap();
    let two_result = run_function_with_memory(
        &program,
        "compile_wide_source_table",
        &[
            Value::Bytes(two_source_handle.raw()),
            Value::Bytes(two_call_handle.raw()),
            Value::Word(5),
            Value::Word(7),
        ],
        0,
        0,
        DEFAULT_FUEL * 4,
        TraceLevel::Off,
        &two_store.snapshot(),
    );
    assert_eq!(two_result.error, None);
    let Value::Bytes(two_bytecode_handle) = two_result.values[0] else {
        panic!("two-argument direct call must return typed bytes");
    };
    let two_memory = RegionStore::from_snapshot(
        two_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let two_compiled = deserialize_bytecode(
        two_memory
            .as_slice(TypedHandle::<u8>::from_raw(two_bytecode_handle))
            .unwrap(),
    )
    .expect("two-argument direct-call artifact must load");
    assert_eq!(
        two_compiled.functions[1].code,
        vec![Instr::Load(0), Instr::Load(1), Instr::Call(0)]
    );
    assert_eq!(
        two_compiled.main,
        vec![
            Instr::PushWord(5),
            Instr::PushWord(7),
            Instr::Call(1),
            Instr::Output
        ]
    );
    let two_run = run_bytecode(&two_compiled, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(two_run.error, None);
    assert_eq!(two_run.output, vec![12]);
    assert_eq!(two_run.state, 0);
    assert_eq!(two_run.epoch, 0);

    let trap_source =
        b"%u8; :div2<x:word> -> word { x 2 /; }; :outer<x:word> -> word { x :div2; };";
    let mut trap_store = RegionStore::new(RegionId(0));
    let trap_source_handle = trap_store.alloc(trap_source.to_vec()).unwrap();
    let trap_call_handle = trap_store.alloc(b":outer;".to_vec()).unwrap();
    let trap_result = run_function_with_memory(
        &program,
        "compile_wide_source_table",
        &[
            Value::Bytes(trap_source_handle.raw()),
            Value::Bytes(trap_call_handle.raw()),
            Value::Word(8),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL * 4,
        TraceLevel::Off,
        &trap_store.snapshot(),
    );
    assert_eq!(trap_result.error, None);
    let Value::Bytes(trap_bytecode_handle) = trap_result.values[0] else {
        panic!("may-trap direct call must return typed bytes");
    };
    let trap_memory = RegionStore::from_snapshot(
        trap_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let trap_compiled = deserialize_bytecode(
        trap_memory
            .as_slice(TypedHandle::<u8>::from_raw(trap_bytecode_handle))
            .unwrap(),
    )
    .expect("may-trap direct-call artifact must load");
    assert_eq!(trap_compiled.functions[0].effects.0, 0x400);
    assert_eq!(trap_compiled.functions[1].effects.0, 0x400);
    let trap_run = run_bytecode(&trap_compiled, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(trap_run.error, None);
    assert_eq!(trap_run.output, vec![4]);

    let bool_source =
        b"%u8; :not1<x:bool> -> bool { x :not; }; :outer<x:bool> -> bool { x :not1; };";
    let mut bool_store = RegionStore::new(RegionId(0));
    let bool_source_handle = bool_store.alloc(bool_source.to_vec()).unwrap();
    let bool_call_handle = bool_store.alloc(b":outer;".to_vec()).unwrap();
    let bool_result = run_function_with_memory(
        &program,
        "compile_wide_source_table",
        &[
            Value::Bytes(bool_source_handle.raw()),
            Value::Bytes(bool_call_handle.raw()),
            Value::Word(1),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL * 4,
        TraceLevel::Off,
        &bool_store.snapshot(),
    );
    assert_eq!(bool_result.error, None);
    let Value::Bytes(bool_bytecode_handle) = bool_result.values[0] else {
        panic!("bool direct call must return typed bytes");
    };
    let bool_memory = RegionStore::from_snapshot(
        bool_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let bool_compiled = deserialize_bytecode(
        bool_memory
            .as_slice(TypedHandle::<u8>::from_raw(bool_bytecode_handle))
            .unwrap(),
    )
    .expect("bool direct-call artifact must load");
    assert_eq!(
        bool_compiled.functions[1].code,
        vec![Instr::Load(0), Instr::Call(0)]
    );
    assert_eq!(
        bool_compiled.main,
        vec![
            Instr::PushBool(true),
            Instr::Call(1),
            Instr::Branch {
                then_code: vec![Instr::PushWord(1), Instr::Output],
                else_code: vec![Instr::PushWord(0), Instr::Output],
            },
        ]
    );
    let bool_run = run_bytecode(&bool_compiled, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(bool_run.error, None);
    assert_eq!(bool_run.output, vec![0]);

    let bad_source = b"%u8; :outer<x:word> -> word { x :missing; };";
    let mut bad_store = RegionStore::new(RegionId(0));
    let bad_source_handle = bad_store.alloc(bad_source.to_vec()).unwrap();
    let bad_call_handle = bad_store.alloc(b":outer;".to_vec()).unwrap();
    let bad_result = run_function_with_memory(
        &program,
        "compile_wide_source_table",
        &[
            Value::Bytes(bad_source_handle.raw()),
            Value::Bytes(bad_call_handle.raw()),
            Value::Word(7),
            Value::Word(0),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
        &bad_store.snapshot(),
    );
    assert_eq!(bad_result.error, None);
    let Value::Bytes(bad_bytecode_handle) = bad_result.values[0] else {
        panic!("unknown direct call must still return typed bytes");
    };
    let bad_memory = RegionStore::from_snapshot(
        bad_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(bad_memory
        .as_slice(TypedHandle::<u8>::from_raw(bad_bytecode_handle))
        .unwrap()
        .is_empty());
}

#[test]
fn self_host_dynamic_rule_builder_emits_verified_typed_ir() {
    let program = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must expose dynamic candidate builder");

    let build = |rule: u8, constant: u8| -> (Vec<u8>, Vec<Value>) {
        let store = RegionStore::new(RegionId(0));
        let result = run_function_with_memory(
            &program,
            "compile_dynamic_rule_candidate",
            &[Value::Word(rule), Value::Word(constant)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "rule={rule} constant={constant}");
        let Value::Array(candidate_handle) = result.values[0] else {
            panic!("dynamic candidate builder must return a typed array");
        };
        let memory = RegionStore::from_snapshot(
            result.memory.clone(),
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let candidate = memory
            .as_slice(TypedHandle::<u8>::from_raw(candidate_handle))
            .unwrap()
            .to_vec();
        let checked = run_function_with_memory(
            &program,
            "verify_ir_sequence",
            &[Value::Array(candidate_handle)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &result.memory,
        );
        assert_eq!(checked.error, None, "candidate verifier rule={rule}");
        (candidate, checked.values)
    };

    let (pure, pure_check) = build(0, 7);
    assert_eq!(
        pure,
        vec![1, 3, 8, 5, 0, 0, 0, 0, 0, 0, 1, 1, 1, 7, 0, 0, 0, 0, 2, 3, 2, 0, 1, 0, 0, 0, 3,]
    );
    assert_eq!(pure_check, vec![Value::Bool(true)]);

    let (state, state_check) = build(1, 7);
    assert_eq!(
        state,
        vec![1, 3, 8, 5, 0, 0, 0, 0, 0, 0, 1, 1, 1, 7, 0, 0, 0, 0, 2, 2, 2, 0, 1, 0, 1, 3, 3,]
    );
    assert_eq!(state_check, vec![Value::Bool(true)]);

    for (rule, variant) in [(2u8, 1u8), (3u8, 2u8), (4u8, 3u8)] {
        let (candidate, check) = build(rule, 7);
        assert_eq!(candidate[0..3], [1, 3, 8]);
        assert_eq!(
            candidate[19..27].to_vec(),
            vec![13, variant, 0, 1, 0, 1, 3, 3]
        );
        assert_eq!(check, vec![Value::Bool(true)]);
    }

    let (unsupported, unsupported_check) = build(5, 7);
    assert_eq!(unsupported, vec![0, 0, 8]);
    assert_eq!(unsupported_check, vec![Value::Bool(false)]);
}

#[test]
fn self_host_dynamic_ir_candidate_emits_dynamic_jbc0_artifact() {
    let program = compile_path(std::path::Path::new("compiler-self/compiler.jud"))
        .expect("self-host compiler facade must expose dynamic artifact emission");
    let source = b"%u8; :step<x:word> -> word [dynamic] { x 99 +; };";
    let mut store = RegionStore::new(RegionId(0));
    let source_handle = store.alloc(source.to_vec()).unwrap();
    let bool_source = b"%u8; :truth<x:bool> -> bool [dynamic] { x :not; };";
    let mut bool_store = RegionStore::new(RegionId(0));
    let bool_source_handle = bool_store.alloc(bool_source.to_vec()).unwrap();

    let pure_candidate = run_function_with_memory(
        &program,
        "compile_dynamic_rule_candidate",
        &[Value::Word(0), Value::Word(7)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &store.snapshot(),
    );
    assert_eq!(pure_candidate.error, None);
    let Value::Array(pure_handle) = pure_candidate.values[0] else {
        panic!("pure candidate must be a typed array");
    };
    let pure_artifact = run_function_with_memory(
        &program,
        "compile_dynamic_candidate_artifact",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Array(pure_handle),
            Value::Word(5),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &pure_candidate.memory,
    );
    assert_eq!(pure_artifact.error, None);
    let Value::Bytes(pure_bytes_handle) = pure_artifact.values[0] else {
        panic!("pure candidate artifact must be typed bytes");
    };
    let pure_memory = RegionStore::from_snapshot(
        pure_artifact.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let pure_bytes = pure_memory
        .as_slice(TypedHandle::<u8>::from_raw(pure_bytes_handle))
        .unwrap()
        .to_vec();
    let pure_program =
        deserialize_bytecode(&pure_bytes).expect("pure dynamic candidate artifact must load");
    assert!(pure_program.functions[0].dynamic);
    assert_eq!(
        pure_program.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(7),
            Instr::Binary("+".to_string()),
        ]
    );
    assert_eq!(
        run_bytecode(&pure_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![12],
        "artifact body must use candidate IR constant, not source body constant"
    );

    let base_program = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();
    let mut artifact_runtime = DynamicRuntime::new(base_program, 0, 0).unwrap();
    let artifact_candidate = artifact_runtime
        .code_build_from_bytes("step", &pure_bytes)
        .expect("self-host JBC0 bytes must become a runtime candidate");
    let mut corrupted_pure_bytes = pure_bytes.clone();
    let last = corrupted_pure_bytes.len() - 1;
    corrupted_pure_bytes[last] ^= 1;
    let corrupted_error = artifact_runtime
        .code_build_from_bytes("step", &corrupted_pure_bytes)
        .unwrap_err();
    assert_eq!(corrupted_error.code, "E5001");

    let artifact_approved = artifact_runtime
        .code_validate(&artifact_candidate, DynamicPolicy::default())
        .unwrap();
    artifact_runtime
        .code_activate("step", 0, artifact_approved)
        .unwrap();
    let next_live_call = artifact_runtime.code_call_live("step", &[5], DEFAULT_FUEL);
    assert_eq!(next_live_call.error, None);
    assert_eq!(next_live_call.values, vec![12]);
    assert_eq!((next_live_call.state, next_live_call.epoch), (0, 0));

    let bool_candidate = run_function_with_memory(
        &program,
        "compile_dynamic_bool_rule_candidate",
        &[Value::Word(0)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &bool_store.snapshot(),
    );
    assert_eq!(bool_candidate.error, None);
    let Value::Array(bool_handle) = bool_candidate.values[0] else {
        panic!("bool candidate must be a typed array");
    };
    let bool_artifact = run_function_with_memory(
        &program,
        "compile_dynamic_candidate_artifact",
        &[
            Value::Bytes(bool_source_handle.raw()),
            Value::Array(bool_handle),
            Value::Word(1),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &bool_candidate.memory,
    );
    assert_eq!(bool_artifact.error, None);
    let Value::Bytes(bool_bytes_handle) = bool_artifact.values[0] else {
        panic!("bool candidate artifact must be typed bytes");
    };
    let bool_memory = RegionStore::from_snapshot(
        bool_artifact.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let bool_program = deserialize_bytecode(
        bool_memory
            .as_slice(TypedHandle::<u8>::from_raw(bool_bytes_handle))
            .unwrap(),
    )
    .expect("bool dynamic candidate artifact must load");
    assert!(bool_program.functions[0].dynamic);
    assert_eq!(bool_program.functions[0].params, vec![ValueType::Bool]);
    assert_eq!(bool_program.functions[0].returns, vec![ValueType::Bool]);
    assert_eq!(
        bool_program.functions[0].code,
        vec![Instr::Load(0), Instr::BoolNot]
    );
    assert_eq!(
        run_bytecode(&bool_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![0]
    );

    let invalid_bool_candidate = run_function_with_memory(
        &program,
        "compile_dynamic_bool_rule_candidate",
        &[Value::Word(1)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &bool_candidate.memory,
    );
    assert_eq!(invalid_bool_candidate.error, None);
    let Value::Array(invalid_bool_handle) = invalid_bool_candidate.values[0] else {
        panic!("invalid bool candidate must be a typed array");
    };
    let invalid_bool_artifact = run_function_with_memory(
        &program,
        "compile_dynamic_candidate_artifact",
        &[
            Value::Bytes(bool_source_handle.raw()),
            Value::Array(invalid_bool_handle),
            Value::Word(1),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &invalid_bool_candidate.memory,
    );
    assert_eq!(invalid_bool_artifact.error, None);
    let Value::Bytes(invalid_bool_bytes_handle) = invalid_bool_artifact.values[0] else {
        panic!("invalid bool artifact must still be typed bytes");
    };
    let invalid_bool_memory = RegionStore::from_snapshot(
        invalid_bool_artifact.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(invalid_bool_memory
        .as_slice(TypedHandle::<u8>::from_raw(invalid_bool_bytes_handle))
        .unwrap()
        .is_empty());

    let state_candidate = run_function_with_memory(
        &program,
        "compile_dynamic_rule_candidate",
        &[Value::Word(1), Value::Word(7)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &pure_candidate.memory,
    );
    assert_eq!(state_candidate.error, None);
    let Value::Array(state_handle) = state_candidate.values[0] else {
        panic!("state candidate must be a typed array");
    };
    let state_artifact = run_function_with_memory(
        &program,
        "compile_dynamic_candidate_artifact",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Array(state_handle),
            Value::Word(19),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &state_candidate.memory,
    );
    assert_eq!(state_artifact.error, None);
    let Value::Bytes(state_bytes_handle) = state_artifact.values[0] else {
        panic!("state candidate artifact must be typed bytes");
    };
    let state_memory = RegionStore::from_snapshot(
        state_artifact.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let state_program = deserialize_bytecode(
        state_memory
            .as_slice(TypedHandle::<u8>::from_raw(state_bytes_handle))
            .unwrap(),
    )
    .expect("state dynamic candidate artifact must load");
    assert_eq!(state_program.functions[0].effects.0, 0x403);
    assert_eq!(
        state_program.functions[0].code,
        vec![Instr::Load(0), Instr::PushWord(7), Instr::State]
    );
    let state_run = run_bytecode(&state_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(state_run.error, None);
    assert_eq!(state_run.output, vec![33]);
    assert_eq!((state_run.state, state_run.epoch), (36, 1));

    let variant_candidate = run_function_with_memory(
        &program,
        "compile_dynamic_rule_candidate",
        &[Value::Word(2), Value::Word(23)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &state_candidate.memory,
    );
    assert_eq!(variant_candidate.error, None);
    let Value::Array(variant_handle) = variant_candidate.values[0] else {
        panic!("state variant candidate must be a typed array");
    };
    let variant_artifact = run_function_with_memory(
        &program,
        "compile_dynamic_candidate_artifact",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Array(variant_handle),
            Value::Word(19),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &variant_candidate.memory,
    );
    assert_eq!(variant_artifact.error, None);
    let Value::Bytes(variant_bytes_handle) = variant_artifact.values[0] else {
        panic!("state variant artifact must be typed bytes");
    };
    let variant_memory = RegionStore::from_snapshot(
        variant_artifact.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let variant_program = deserialize_bytecode(
        variant_memory
            .as_slice(TypedHandle::<u8>::from_raw(variant_bytes_handle))
            .unwrap(),
    )
    .expect("state variant dynamic candidate artifact must load");
    assert_eq!(
        variant_program.functions[0].code,
        vec![Instr::Load(0), Instr::PushWord(23), Instr::StateOp(1)]
    );
    let variant_run = run_bytecode(&variant_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(variant_run.error, None);
    assert_eq!(variant_run.output, vec![27]);
    assert_eq!((variant_run.state, variant_run.epoch), (36, 1));

    let invalid_candidate = run_function_with_memory(
        &program,
        "compile_dynamic_rule_candidate",
        &[Value::Word(5), Value::Word(7)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &state_candidate.memory,
    );
    assert_eq!(invalid_candidate.error, None);
    let Value::Array(invalid_handle) = invalid_candidate.values[0] else {
        panic!("invalid candidate must still return a typed array");
    };
    let invalid_artifact = run_function_with_memory(
        &program,
        "compile_dynamic_candidate_artifact",
        &[
            Value::Bytes(source_handle.raw()),
            Value::Array(invalid_handle),
            Value::Word(5),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &invalid_candidate.memory,
    );
    assert_eq!(invalid_artifact.error, None);
    let Value::Bytes(invalid_bytes_handle) = invalid_artifact.values[0] else {
        panic!("invalid candidate artifact must still return typed bytes");
    };
    let invalid_memory = RegionStore::from_snapshot(
        invalid_artifact.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(invalid_memory
        .as_slice(TypedHandle::<u8>::from_raw(invalid_bytes_handle))
        .unwrap()
        .is_empty());
}

#[test]
fn self_host_wide_source_spans_emit_and_link_four_functions() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("wide source-span emitter must compile");

    let source = b"%u8; :one<x:word> -> word { x 1 +; }; :two<x:word> -> word { x 2 +; }; :three<x:word> -> word { x 3 +; }; :four<x:word> -> word { x 4 +; };";

    // Exercise the parser's full eight-slot span table separately from the
    // byte-oriented emitter, whose complete JBC0 artifact has a 255-byte cap.
    let eight_source = b"%u8; :a<x:word>->word{x 1+;};:b<x:word>->word{x 2+;};:c<x:word>->word{x 3+;};:d<x:word>->word{x 4+;};:e<x:word>->word{x 5+;};:f<x:word>->word{x 6+;};:g<x:word>->word{x 7+;};:h<x:word>->word{x 8+;};";
    let mut parser_store = RegionStore::new(RegionId(0));
    let eight_handle = parser_store.alloc(eight_source.to_vec()).unwrap();
    let eight_result = run_function_with_memory(
        &program,
        "parse_function_spans_wide",
        &[Value::Bytes(eight_handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &parser_store.snapshot(),
    );
    assert_eq!(eight_result.error, None);
    let Value::Array(eight_spans_handle) = eight_result.values[0] else {
        panic!("wide span parser must return its bounded span table");
    };
    let eight_memory = RegionStore::from_snapshot(
        eight_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let eight_spans = eight_memory
        .as_slice(TypedHandle::<u8>::from_raw(eight_spans_handle))
        .unwrap();
    assert_eq!(&eight_spans[..2], &[1, 8]);
    for slot in 0..8 {
        let base = 2 + slot * 2;
        assert!(eight_spans[base] < eight_source.len() as u8);
        assert!(eight_spans[base + 1] > 0);
    }

    let emit = |call: &[u8], argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let call_handle = store.alloc(call.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_source_span_wide_named_parameter_functions",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Bytes(call_handle.raw()),
                Value::Word(argument),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "call={call:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("wide source-span emitter must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let four =
        deserialize_bytecode(&emit(b":four;", 7)).expect("four-function JBC0 table must load");
    assert_eq!(four.functions.len(), 4);
    assert_eq!(four.functions[3].name, "four");
    assert_eq!(
        four.main,
        vec![Instr::PushWord(7), Instr::Call(3), Instr::Output]
    );
    assert_eq!(
        run_bytecode(&four, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![11]
    );

    let one = deserialize_bytecode(&emit(b":one;", 7))
        .expect("wide name linker must select the first function");
    assert_eq!(
        one.main,
        vec![Instr::PushWord(7), Instr::Call(0), Instr::Output]
    );
    assert_eq!(
        run_bytecode(&one, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![8]
    );
    assert!(emit(b":missing;", 7).is_empty());

    let two_parameter_source =
        b"%u8; :add<a:word b:word> -> word { a b +; }; :mix<a:word b:word> -> word { a b ~; };";
    let mut two_parameter_store = RegionStore::new(RegionId(0));
    let two_parameter_source_handle = two_parameter_store
        .alloc(two_parameter_source.to_vec())
        .unwrap();
    let two_parameter_call_handle = two_parameter_store.alloc(b":mix;".to_vec()).unwrap();
    let two_parameter_result = run_function_with_memory(
        &program,
        "emit_main_from_source_span_wide_named_two_parameter_functions",
        &[
            Value::Bytes(two_parameter_source_handle.raw()),
            Value::Bytes(two_parameter_call_handle.raw()),
            Value::Word(5),
            Value::Word(7),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &two_parameter_store.snapshot(),
    );
    assert_eq!(two_parameter_result.error, None);
    let Value::Bytes(two_parameter_bytes) = two_parameter_result.values[0] else {
        panic!("wide two-parameter linker must return typed bytecode");
    };
    let two_parameter_memory = RegionStore::from_snapshot(
        two_parameter_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    let two_parameter_program = deserialize_bytecode(
        two_parameter_memory
            .as_slice(TypedHandle::<u8>::from_raw(two_parameter_bytes))
            .unwrap(),
    )
    .expect("wide two-parameter JBC0 table must load");
    assert_eq!(two_parameter_program.functions.len(), 2);
    assert_eq!(two_parameter_program.functions[0].name, "add");
    assert_eq!(two_parameter_program.functions[1].name, "mix");
    assert_eq!(
        two_parameter_program.main,
        vec![
            Instr::PushWord(5),
            Instr::PushWord(7),
            Instr::Call(1),
            Instr::Output
        ]
    );
    let two_parameter_run =
        run_bytecode(&two_parameter_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(two_parameter_run.error, None);
    assert_eq!(two_parameter_run.output, vec![12]);
    assert_eq!(two_parameter_run.state, 1);
    assert_eq!(two_parameter_run.epoch, 1);

    let mixed_source =
        b"%u8; :one<x:word> -> word { x 1 +; }; :mix<a:word b:word> -> word { a b ~; };";
    let emit_mixed = |call: &[u8], first: u8, second: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(mixed_source.to_vec()).unwrap();
        let call_handle = store.alloc(call.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_source_span_wide_named_functions",
            &[
                Value::Bytes(source_handle.raw()),
                Value::Bytes(call_handle.raw()),
                Value::Word(first),
                Value::Word(second),
            ],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "mixed call={call:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("mixed wide linker must return typed bytecode");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };
    let mixed_one_bytes = emit_mixed(b":one;", 7, 99);
    let mixed_one =
        deserialize_bytecode(&mixed_one_bytes).expect("mixed one-parameter source must load");
    assert_eq!(mixed_one.functions.len(), 2);
    assert_eq!(
        mixed_one.main,
        vec![Instr::PushWord(7), Instr::Call(0), Instr::Output]
    );
    assert_eq!(
        run_bytecode(&mixed_one, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![8]
    );
    let mixed_two = deserialize_bytecode(&emit_mixed(b":mix;", 5, 7))
        .expect("mixed two-parameter source must load");
    assert_eq!(
        mixed_two.main,
        vec![
            Instr::PushWord(5),
            Instr::PushWord(7),
            Instr::Call(1),
            Instr::Output
        ]
    );
    let mixed_two_run = run_bytecode(&mixed_two, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(mixed_two_run.error, None);
    assert_eq!(mixed_two_run.output, vec![12]);
    assert_eq!(mixed_two_run.state, 1);
    assert_eq!(mixed_two_run.epoch, 1);

    let duplicate = b"%u8; :one<x:word> -> word { x 1 +; }; :two<x:word> -> word { x 2 +; }; :one<x:word> -> word { x 3 +; }; :four<x:word> -> word { x 4 +; };";
    let mut duplicate_store = RegionStore::new(RegionId(0));
    let duplicate_source = duplicate_store.alloc(duplicate.to_vec()).unwrap();
    let duplicate_call = duplicate_store.alloc(b":one;".to_vec()).unwrap();
    let duplicate_result = run_function_with_memory(
        &program,
        "emit_main_from_source_span_wide_named_parameter_functions",
        &[
            Value::Bytes(duplicate_source.raw()),
            Value::Bytes(duplicate_call.raw()),
            Value::Word(7),
        ],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Full,
        &duplicate_store.snapshot(),
    );
    assert_eq!(duplicate_result.error, None);
    let Value::Bytes(duplicate_bytes) = duplicate_result.values[0] else {
        panic!("duplicate wide link must return bytes");
    };
    let duplicate_memory = RegionStore::from_snapshot(
        duplicate_result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    assert!(duplicate_memory
        .as_slice(TypedHandle::<u8>::from_raw(duplicate_bytes))
        .unwrap()
        .is_empty());
}

#[test]
fn self_host_linear_control_function_emits_typed_branch() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("typed-control self-host emitter must compile");

    let emit = |source: &[u8], argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_linear_control_function_source",
            &[Value::Bytes(source_handle.raw()), Value::Word(argument)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(
            result.error, None,
            "source={:?} argument={argument}",
            source
        );
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("typed-control emitter must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let choose_bytes = emit(b"%u8; :choose<x:bool> -> word { x ?{ 7; }:{ 9; }; };", 1);
    let choose =
        deserialize_bytecode(&choose_bytes).expect("bool-condition branch must be valid JBC0");
    assert_eq!(choose.functions[0].params, vec![ValueType::Bool]);
    assert_eq!(choose.functions[0].returns, vec![ValueType::Word]);
    assert_eq!(
        choose.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::Branch {
                then_code: vec![Instr::PushWord(7)],
                else_code: vec![Instr::PushWord(9)],
            },
        ]
    );
    assert_eq!(
        choose.main,
        vec![Instr::PushBool(true), Instr::Call(0), Instr::Output]
    );
    let choose_true = run_bytecode(&choose, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(choose_true.error, None);
    assert_eq!(choose_true.output, vec![7]);

    let choose_false = deserialize_bytecode(&emit(
        b"%u8; :choose<x:bool> -> word { x ?{ 7; }:{ 9; }; };",
        0,
    ))
    .expect("false bool-condition branch must be valid JBC0");
    let choose_false_run = run_bytecode(&choose_false, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(choose_false_run.error, None);
    assert_eq!(choose_false_run.output, vec![9]);

    let predicate = deserialize_bytecode(&emit(
        b"%u8; :is_zero<x:word> -> bool { x 0 = ?{ true; }:{ false; }; };",
        0,
    ))
    .expect("word comparison branch must be valid JBC0");
    assert_eq!(predicate.functions[0].params, vec![ValueType::Word]);
    assert_eq!(predicate.functions[0].returns, vec![ValueType::Bool]);
    assert_eq!(
        predicate.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::PushWord(0),
            Instr::Compare("=".to_owned()),
            Instr::Branch {
                then_code: vec![Instr::PushBool(true)],
                else_code: vec![Instr::PushBool(false)],
            },
        ]
    );
    let predicate_true = run_bytecode(&predicate, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(predicate_true.error, None);
    assert_eq!(predicate_true.output, vec![1]);

    let predicate_false = deserialize_bytecode(&emit(
        b"%u8; :is_zero<x:word> -> bool { x 0 = ?{ true; }:{ false; }; };",
        7,
    ))
    .expect("false comparison branch must be valid JBC0");
    let predicate_false_run = run_bytecode(&predicate_false, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(predicate_false_run.error, None);
    assert_eq!(predicate_false_run.output, vec![0]);

    assert!(
        emit(b"%u8; :choose<x:bool> -> word { x ?{ 7; }:{ 9; }; };", 2).is_empty(),
        "bool arguments outside 0/1 must fail closed"
    );
    assert!(
        emit(b"%u8; :literal<> -> word { true ?{ 7; }:{ 9; }; };", 0).is_empty(),
        "unsupported literal conditions must fail closed"
    );
}

#[test]
fn self_host_linear_repeat_function_emits_typed_repeat() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("typed-repeat self-host emitter must compile");

    let emit = |source: &[u8], argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_linear_repeat_function_source",
            &[Value::Bytes(source_handle.raw()), Value::Word(argument)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(
            result.error, None,
            "source={:?} argument={argument}",
            source
        );
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("typed-repeat emitter must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let repeated = deserialize_bytecode(&emit(
        b"%u8; :sum_loop<x:word> -> word { x 3 #{ 1 +; } };",
        7,
    ))
    .expect("typed repeat must be valid JBC0");
    assert_eq!(repeated.functions[0].params, vec![ValueType::Word]);
    assert_eq!(repeated.functions[0].returns, vec![ValueType::Word]);
    assert_eq!(
        repeated.functions[0].code,
        vec![
            Instr::Load(0),
            Instr::Repeat {
                count: 3,
                body: vec![Instr::PushWord(1), Instr::Binary("+".to_owned())],
            },
        ]
    );
    assert_eq!(
        repeated.main,
        vec![Instr::PushWord(7), Instr::Call(0), Instr::Output]
    );
    let repeated_run = run_bytecode(&repeated, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(repeated_run.error, None);
    assert_eq!(repeated_run.output, vec![10]);

    let zero = deserialize_bytecode(&emit(
        b"%u8; :sum_loop<x:word> -> word { x 0 #{ 1 +; } };",
        7,
    ))
    .expect("zero-count typed repeat must be valid JBC0");
    let zero_run = run_bytecode(&zero, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(zero_run.error, None);
    assert_eq!(zero_run.output, vec![7]);

    assert!(
        emit(b"%u8; :bad<x:word> -> word { x 3 #{ 1; } };", 7).is_empty(),
        "repeat bodies that do not preserve stack shape must fail closed"
    );
    assert!(
        emit(b"%u8; :bad<x:word> -> word { x 3 #{ true +; } };", 7).is_empty(),
        "repeat bodies with a type mismatch must fail closed"
    );
}

#[test]
fn self_host_linear_snapshot_function_emits_typed_snapshot() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("typed-snapshot self-host emitter must compile");

    let emit = |source: &[u8], argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_linear_snapshot_function_source",
            &[Value::Bytes(source_handle.raw()), Value::Word(argument)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("typed-snapshot emitter must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let snapshot = deserialize_bytecode(&emit(
        b"%u8; :stable<x:word> -> word { @{ x 23 ~; }; };",
        19,
    ))
    .expect("typed snapshot must be valid JBC0");
    assert_eq!(snapshot.functions.len(), 1);
    assert_eq!(snapshot.functions[0].params, vec![ValueType::Word]);
    assert_eq!(snapshot.functions[0].returns, vec![ValueType::Word]);
    assert_eq!(snapshot.functions[0].effects.0, 0x1403);
    assert!(snapshot.functions[0].opens_snapshot);
    assert_eq!(
        snapshot.functions[0].code,
        vec![Instr::Snapshot(vec![
            Instr::Load(0),
            Instr::PushWord(23),
            Instr::State,
        ])]
    );
    assert_eq!(
        snapshot.main,
        vec![Instr::PushWord(19), Instr::Call(0), Instr::Output]
    );
    let snapshot_run = run_bytecode(&snapshot, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(snapshot_run.error, None);
    assert_eq!(snapshot_run.output, vec![49]);
    assert_eq!((snapshot_run.state, snapshot_run.epoch), (36, 1));

    let snapshot_variant = deserialize_bytecode(&emit(
        b"%u8; :stable<x:word> -> word { @{ x 23 ~1; }; };",
        19,
    ))
    .expect("snapshot state variant must be valid JBC0");
    assert_eq!(
        snapshot_variant.functions[0].code,
        vec![Instr::Snapshot(vec![
            Instr::Load(0),
            Instr::PushWord(23),
            Instr::StateOp(1),
        ])]
    );
    let snapshot_variant_run = run_bytecode(&snapshot_variant, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(snapshot_variant_run.error, None);
    assert_eq!(snapshot_variant_run.output, vec![27]);
    assert_eq!(
        (snapshot_variant_run.state, snapshot_variant_run.epoch),
        (36, 1)
    );

    let nested_snapshot = deserialize_bytecode(&emit(
        b"%u8; :stable<x:word> -> word { @{ @{ x 23 ~; }; }; };",
        19,
    ))
    .expect("one-level nested typed snapshot must be valid JBC0");
    assert_eq!(nested_snapshot.functions[0].effects.0, 0x1403);
    assert!(nested_snapshot.functions[0].opens_snapshot);
    assert_eq!(
        nested_snapshot.functions[0].code,
        vec![Instr::Snapshot(vec![Instr::Snapshot(vec![
            Instr::Load(0),
            Instr::PushWord(23),
            Instr::State,
        ])])]
    );
    let nested_snapshot_run = run_bytecode(&nested_snapshot, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(nested_snapshot_run.error, None);
    assert_eq!(nested_snapshot_run.output, vec![49]);
    assert_eq!(
        (nested_snapshot_run.state, nested_snapshot_run.epoch),
        (36, 1)
    );

    let nested_snapshot_variant = deserialize_bytecode(&emit(
        b"%u8; :stable<x:word> -> word { @{ @{ x 23 ~1; }; }; };",
        19,
    ))
    .expect("nested snapshot state variant must be valid JBC0");
    assert_eq!(
        nested_snapshot_variant.functions[0].code,
        vec![Instr::Snapshot(vec![Instr::Snapshot(vec![
            Instr::Load(0),
            Instr::PushWord(23),
            Instr::StateOp(1),
        ])])]
    );
    let nested_snapshot_variant_run = run_bytecode(
        &nested_snapshot_variant,
        7,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    assert_eq!(nested_snapshot_variant_run.error, None);
    assert_eq!(nested_snapshot_variant_run.output, vec![27]);
    assert_eq!(
        (
            nested_snapshot_variant_run.state,
            nested_snapshot_variant_run.epoch
        ),
        (36, 1)
    );

    assert!(
        emit(b"%u8; :bad<x:word> -> word { @{ x !; }; };", 19).is_empty(),
        "snapshot output must fail the typed effect boundary"
    );
    assert!(
        emit(b"%u8; :bad<x:word> -> word { x 23 ~; };", 19).is_empty(),
        "non-snapshot body must not enter the snapshot bridge"
    );
}

#[test]
fn self_host_typed_parameter_dispatch_selects_structured_bridge() {
    let program = compile_path(std::path::Path::new("compiler-self/bytecode.jud"))
        .expect("unified typed dispatch self-host emitter must compile");

    let emit = |source: &[u8], argument: u8| -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let source_handle = store.alloc(source.to_vec()).unwrap();
        let result = run_function_with_memory(
            &program,
            "emit_main_from_typed_parameter_function_source",
            &[Value::Bytes(source_handle.raw()), Value::Word(argument)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Full,
            &store.snapshot(),
        );
        assert_eq!(result.error, None, "source={source:?}");
        let Value::Bytes(bytecode_handle) = result.values[0] else {
            panic!("unified typed dispatch must return bytes");
        };
        let memory = RegionStore::from_snapshot(
            result.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            judecca::MAX_LOGICAL_HEAP,
        )
        .unwrap();
        memory
            .as_slice(TypedHandle::<u8>::from_raw(bytecode_handle))
            .unwrap()
            .to_vec()
    };

    let flat = deserialize_bytecode(&emit(
        b"%u8; :flat<x:word> -> word [dynamic] { x 1 +; };",
        5,
    ))
    .expect("flat candidate must dispatch");
    assert!(flat.functions[0].dynamic);
    assert_eq!(
        run_bytecode(&flat, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![6]
    );

    let branch = deserialize_bytecode(&emit(
        b"%u8; :choose<x:bool> -> word { x ?{ 7; }:{ 9; }; };",
        1,
    ))
    .expect("branch candidate must dispatch");
    assert_eq!(
        run_bytecode(&branch, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![7]
    );

    let repeat = deserialize_bytecode(&emit(b"%u8; :loop<x:word> -> word { x 2 #{ 1 +; } };", 5))
        .expect("repeat candidate must dispatch");
    assert_eq!(
        run_bytecode(&repeat, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
        vec![7]
    );

    let snapshot = deserialize_bytecode(&emit(
        b"%u8; :stateful<x:word> -> word { @{ x 1 ~; }; };",
        5,
    ))
    .expect("snapshot candidate must dispatch");
    let snapshot_run = run_bytecode(&snapshot, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(snapshot_run.error, None);
    assert_eq!(snapshot_run.output, vec![13]);
    assert_eq!((snapshot_run.state, snapshot_run.epoch), (36, 1));

    assert!(
        emit(b"%u8; :bad<x:word> -> word { x 1; };", 5).is_empty(),
        "all rejecting candidates must return empty bytes"
    );
}
