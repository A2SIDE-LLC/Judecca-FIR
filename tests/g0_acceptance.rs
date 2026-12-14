use judecca::{compile_source, format_program, parse, Effects, TraceLevel, DEFAULT_FUEL};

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
    let error = match compile_source(source) {
        Ok(program) => {
            panic!("golden invalid source unexpectedly compiled: {source:?} -> {program:?}")
        }
        Err(error) => error,
    };
    assert!(
        error.span.is_some(),
        "invalid source did not retain an origin span: {source:?} -> {error}"
    );
}

#[test]
fn g0_01_spec_golden_corpus_has_twenty_valid_and_twenty_invalid_cases() {
    let valid = vec![
        "%u8; 1 2 + !;",
        "%u8; true ?{ 1 !; }:{ 2 !; };",
        "%u8; 3 #{ 1 1 + :drop; };",
        "%u8; [x::19]; x !;",
        "%u8; [x::19]; 23 -> x; x !;",
        "%u8; @{ 1 2 ~ 0 0 ~ - } !;",
        "%u8; 1 2 ~1 !; 3 4 ~2 !; 5 6 ~3 !;",
        "%u8; :f<x:word> -> word { x 1 +; }; 2 :f !;",
        "%u8; :f<x:word> -> bool { x 0 =; };",
        "%u8; :f<x:u16> -> u16 { x 1 :u16_from_word :u16_add; };",
        include_str!("../examples/bytes.jud"),
        include_str!("../examples/array.jud"),
        include_str!("../examples/utf8.jud"),
        include_str!("../examples/result.jud"),
        include_str!("../examples/record.jud"),
        include_str!("../examples/record_schema.jud"),
        include_str!("../examples/recursion.jud"),
        "%u8; :inc<x:word> -> word { x 1 +; }; :step<x:word> -> word [dynamic] { x :inc; };",
        "%u8; // hex and comments\n0xff 1 & !;",
        "%u8; :a<x:word> -> word { x 1 +; }; :b<x:word> -> word { x :a 1 +; }; 2 :b !;",
    ];
    assert_eq!(valid.len(), 20);
    for source in valid {
        assert_valid(source);
    }

    let invalid = vec![
        "%u8; 0x;",
        "%u8; 1 2",
        "%u8; true 1 +;",
        "%u8; :f<x:word> -> word { x;",
        "%u8; :f<x:word> -> bool { x; };",
        "%u8; :f<x:word> -> word { missing; };",
        "%u8; :f<x:word> -> word { x :missing; };",
        "%u8; @{ @{ 1; }; };",
        "%u8; [x::1]; @{ 2 -> x; };",
        "%u8; true ?{ 1; }:{ true; };",
        "%u8; ?{ 1; }:{ 2; };",
        "%u8; 2 #{ 1; 2; };",
        "%u8; [x::1 2];",
        "%u8; 1 -> missing;",
        "%u8; :f<x:word> -> word { x; }; :f !;",
        "%u8; :f<x:word> -> word { x; }; true :f;",
        "%u8; record Bad { ok:bool; };",
        "%u8; :f<x:word> -> word { x; }; :f<x:word> -> word { x; };",
        "%u8; 1 :u16_from_word !;",
        "%u8; 1 :bytes_len;",
    ];
    assert_eq!(invalid.len(), 20);
    for source in invalid {
        assert_invalid(source);
    }
}

#[test]
fn g0_02_independent_math_model_covers_u8_state_and_affine_composition() {
    fn transition(state: u8) -> u8 {
        state.wrapping_mul(5).wrapping_add(1)
    }
    fn rotl(value: u8, count: u8) -> u8 {
        value.rotate_left(u32::from(count % 8))
    }
    fn rotr(value: u8, count: u8) -> u8 {
        value.rotate_right(u32::from(count % 8))
    }
    fn forward(variant: u8, a: u8, b: u8, state: u8) -> u8 {
        let k = state % 8;
        match variant {
            0 => a.wrapping_add(b).wrapping_add(state),
            1 => a ^ rotl(b ^ state, k),
            2 => a
                .wrapping_add(b)
                .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
            3 if state % 4 == 0 => forward(0, a, b, state),
            3 if state % 4 == 1 => forward(1, a, b, state),
            3 if state % 4 == 2 => forward(2, a, b, state),
            3 => rotl(a.wrapping_add(b), k) ^ state,
            _ => unreachable!(),
        }
    }
    fn inverse(variant: u8, output: u8, b: u8, state: u8, inverse_factor: u8) -> u8 {
        let k = state % 8;
        match variant {
            0 => output.wrapping_sub(b).wrapping_sub(state),
            1 => output ^ rotl(b ^ state, k),
            2 => output.wrapping_mul(inverse_factor).wrapping_sub(b),
            3 if state % 4 == 0 => inverse(0, output, b, state, inverse_factor),
            3 if state % 4 == 1 => inverse(1, output, b, state, inverse_factor),
            3 if state % 4 == 2 => inverse(2, output, b, state, inverse_factor),
            3 => rotr(output ^ state, k).wrapping_sub(b),
            _ => unreachable!(),
        }
    }

    let inverse_factors = (0..=u8::MAX)
        .map(|state| {
            let factor = state.wrapping_mul(2).wrapping_add(1);
            (0..=u8::MAX)
                .find(|candidate| factor.wrapping_mul(*candidate) == 1)
                .unwrap()
        })
        .collect::<Vec<_>>();

    for a in 0..=u8::MAX {
        for b in 0..=u8::MAX {
            for state in 0..=u8::MAX {
                for variant in 0..=3 {
                    let output = forward(variant, a, b, state);
                    assert_eq!(
                        inverse(variant, output, b, state, inverse_factors[state as usize]),
                        a
                    );
                }
                assert_eq!(
                    a.wrapping_add(b),
                    a.wrapping_add(b).wrapping_add(state).wrapping_sub(state)
                );
            }
        }
    }

    fn affine_after(count: u8) -> (u8, u8) {
        let mut a = 1u8;
        let mut b = 0u8;
        for _ in 0..count {
            b = a.wrapping_mul(0).wrapping_add(b);
            a = a.wrapping_mul(5);
            b = b.wrapping_mul(5).wrapping_add(1);
        }
        (a, b)
    }
    for count in 0..=u8::MAX {
        let (a, b) = affine_after(count);
        for initial in 0..=u8::MAX {
            let mut actual = initial;
            for _ in 0..count {
                actual = transition(actual);
            }
            assert_eq!(actual, a.wrapping_mul(initial).wrapping_add(b));
        }
    }
}

#[test]
fn g0_03_effect_and_ir_contract_has_required_tokens_and_validates() {
    let effects = include_str!("../spec/effects.md");
    for token in [
        "ctx.read",
        "ctx.advance",
        "mem.read",
        "mem.write",
        "may_trap",
        "may_diverge",
        "opens_snapshot",
        "effect",
        "token",
    ] {
        assert!(
            effects.contains(token),
            "missing effect contract token {token}"
        );
    }

    let semantics = include_str!("../spec/semantics.md");
    for token in ["snapshot", "source origin", "epoch", "E3001", "E6001"] {
        assert!(
            semantics.contains(token),
            "missing semantic contract token {token}"
        );
    }

    let program = compile_source("%u8; :f<x:word> -> word { x 1 ~; };").unwrap();
    program.validate().unwrap();
    let effects = program.functions[0].effects.0;
    assert_ne!(effects & (Effects::CTX_READ | Effects::CTX_ADVANCE).0, 0);
    assert_ne!(effects & Effects::MAY_TRAP.0, 0);
}

#[test]
fn g0_04_benchmark_manifest_is_present_and_versioned() {
    let manifest = include_str!("../benchmarks/manifest.json");
    assert!(manifest.contains("\"schema\": 1"));
    assert!(manifest.contains("\"warmup\""));
    assert!(manifest.contains("\"iterations\""));
    assert!(manifest.contains("\"benchmarks\""));
    assert!(manifest.contains("\"engine\": \"vm\""));
    assert!(manifest.contains("\"engine\": \"native\""));

    let source = compile_source("%u8; 1 2 + !;").unwrap();
    let run = judecca::run_bytecode(&source, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_eq!(run.error, None);
    assert_eq!(run.output, vec![3]);
}
