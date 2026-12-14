use std::path::PathBuf;

use judecca::fir_forge::{
    seal_fir_dual_ghost_with_seed, strip_vs_layer, try_unseal_fir_dual_ghost_with_seed,
    FIR_FORGE_EPOCH_BIAS, FIR_FORGE_ID, FIR_FORGE_ISA_SEED, FIR_FORGE_SEED, FIR_FORGE_STATE_BIAS,
};
use judecca::memory::{RegionId, RegionStore, TypedHandle, DEFAULT_MAX_OBJECTS};
use judecca::{
    compile_path, run_function_with_memory, BytecodeProgram, TraceLevel, Value, MAX_LOGICAL_HEAP,
};

fn load_selfhost_forge() -> BytecodeProgram {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("compiler-self/fir_forge_self.jud");
    compile_path(&path).expect("compile compiler-self/fir_forge_self.jud")
}

fn read_bytes_result(res: judecca::FunctionRunResult, fn_name: &str) -> Vec<u8> {
    assert!(res.error.is_none(), "{fn_name} VM error: {:?}", res.error);
    let out_raw = match res.values.first() {
        Some(Value::Bytes(raw)) => *raw,
        other => panic!("{fn_name} unexpected return value: {other:?}"),
    };
    let mem = RegionStore::from_snapshot(res.memory, DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP)
        .expect("restore VM memory");
    mem.as_slice(TypedHandle::<u8>::from_raw(out_raw))
        .expect("read output bytes")
        .to_vec()
}

fn call_derive_identity(prog: &BytecodeProgram, seed: &[u8]) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let seed_h = store.alloc(seed.to_vec()).expect("alloc seed");
    let res = run_function_with_memory(
        prog,
        "fir_forge_derive_identity",
        &[Value::Bytes(seed_h.raw())],
        0,
        0,
        50_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    read_bytes_result(res, "fir_forge_derive_identity")
}

fn call_seal_vs(
    prog: &BytecodeProgram,
    real: &[u8],
    decoy: &[u8],
    seed: &[u8],
    nonce: u64,
) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let real_h = store.alloc(real.to_vec()).expect("alloc real");
    let decoy_h = store.alloc(decoy.to_vec()).expect("alloc decoy");
    let seed_h = store.alloc(seed.to_vec()).expect("alloc seed");
    let res = run_function_with_memory(
        prog,
        "fir_forge_seal_vs",
        &[
            Value::Bytes(real_h.raw()),
            Value::Bytes(decoy_h.raw()),
            Value::Bytes(seed_h.raw()),
            Value::U64(nonce),
        ],
        0,
        0,
        200_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    read_bytes_result(res, "fir_forge_seal_vs")
}

fn call_unseal_vs(prog: &BytecodeProgram, sealed: &[u8], seed: &[u8]) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let sealed_h = store.alloc(sealed.to_vec()).expect("alloc sealed");
    let seed_h = store.alloc(seed.to_vec()).expect("alloc seed");
    let res = run_function_with_memory(
        prog,
        "fir_forge_unseal_vs",
        &[Value::Bytes(sealed_h.raw()), Value::Bytes(seed_h.raw())],
        0,
        0,
        200_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    read_bytes_result(res, "fir_forge_unseal_vs")
}

fn call_cli_route(prog: &BytecodeProgram, cmd: &str) -> u8 {
    let mut store = RegionStore::new(RegionId(0));
    let cmd_h = store.alloc(cmd.as_bytes().to_vec()).expect("alloc cmd");
    let res = run_function_with_memory(
        prog,
        "fir_cli_route",
        &[Value::Bytes(cmd_h.raw())],
        0,
        0,
        10_000_000,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert!(res.error.is_none(), "fir_cli_route VM error: {:?}", res.error);
    match res.values.first() {
        Some(Value::Word(w)) => *w,
        other => panic!("fir_cli_route unexpected return value: {other:?}"),
    }
}

#[test]
fn selfhost_forge_identity_matches_build_rs_bit_for_bit() {
    let prog = load_selfhost_forge();

    let packed = call_derive_identity(&prog, &FIR_FORGE_SEED);
    assert_eq!(packed.len(), 21, "expected 21-byte packed forge identity");

    let forge_id_u32 = u32::from_le_bytes(packed[0..4].try_into().unwrap());
    let state_bias = packed[4];
    let epoch_bias = u64::from_le_bytes(packed[5..13].try_into().unwrap());
    let isa_seed = u64::from_le_bytes(packed[13..21].try_into().unwrap());

    assert_eq!(format!("FIRF-{forge_id_u32:08X}"), FIR_FORGE_ID);
    assert_eq!(state_bias, FIR_FORGE_STATE_BIAS);
    assert_eq!(epoch_bias, FIR_FORGE_EPOCH_BIAS);
    assert_eq!(isa_seed, FIR_FORGE_ISA_SEED);

    // Invalid seed length returns empty buffer.
    let bad = call_derive_identity(&prog, &[0u8; 16]);
    assert!(bad.is_empty());
}

#[test]
fn selfhost_forge_cross_compatibility_with_rust_fir_forge() {
    let prog = load_selfhost_forge();

    let seed_a = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x42,
    ];
    let seed_b = [0x5au8; 32];

    // Multi-block payload (> 32 bytes, non-multiple of 16) to cover full CTR + MAC64 paths.
    let real_src = "%u8;\n:secret<x:word> -> word { x 3 * 7 +; };\n:main 19 :secret !;\n";
    let decoy_src = "%u8;\n:main 13 !;\n";

    // 1. Pure JUDECCA seal -> Rust unseal & JUDECCA unseal
    let nonce: u64 = 0x1122_3344_5566_7788;
    let sealed_by_jud = call_seal_vs(
        &prog,
        real_src.as_bytes(),
        decoy_src.as_bytes(),
        &seed_a,
        nonce,
    );
    let sealed_by_jud_str =
        String::from_utf8(sealed_by_jud.clone()).expect("JUDECCA sealed output must be valid UTF-8");

    assert_eq!(strip_vs_layer(&sealed_by_jud_str), decoy_src);
    assert_eq!(
        try_unseal_fir_dual_ghost_with_seed(&sealed_by_jud_str, &seed_a).as_deref(),
        Some(real_src),
        "Rust fir_forge must unseal pure-JUDECCA sealed .j9"
    );
    assert_eq!(
        try_unseal_fir_dual_ghost_with_seed(&sealed_by_jud_str, &seed_b),
        None,
        "Rust fir_forge must reject wrong builder seed"
    );

    let unsealed_jud_a = call_unseal_vs(&prog, &sealed_by_jud, &seed_a);
    assert_eq!(unsealed_jud_a, real_src.as_bytes());
    let unsealed_jud_b = call_unseal_vs(&prog, &sealed_by_jud, &seed_b);
    assert_eq!(
        unsealed_jud_b,
        decoy_src.as_bytes(),
        "Builder B seed must silently fall back to decoy"
    );

    // 2. Rust seal -> Pure JUDECCA unseal
    let sealed_by_rust = seal_fir_dual_ghost_with_seed(real_src, decoy_src, &seed_a);
    let unsealed_from_rust_a = call_unseal_vs(&prog, sealed_by_rust.as_bytes(), &seed_a);
    assert_eq!(
        unsealed_from_rust_a,
        real_src.as_bytes(),
        "Pure-JUDECCA unseal must decrypt Rust-sealed .j9"
    );
    let unsealed_from_rust_b = call_unseal_vs(&prog, sealed_by_rust.as_bytes(), &seed_b);
    assert_eq!(
        unsealed_from_rust_b,
        decoy_src.as_bytes(),
        "Pure-JUDECCA unseal with Builder B seed must silently return decoy"
    );

    // 3. Tampered VS payload -> silently falls back to decoy
    let mut tampered = sealed_by_rust.as_bytes().to_vec();
    let marker = [0xe2u8, 0x81, 0xa0];
    let first_marker = tampered
        .windows(3)
        .position(|w| w == marker)
        .expect("find first VS marker");
    let nibble_byte_pos = first_marker + 3 + 2; // third byte of first VS nibble (0x80..0x8f)
    tampered[nibble_byte_pos] ^= 0x01;
    let unsealed_tampered = call_unseal_vs(&prog, &tampered, &seed_a);
    assert_eq!(
        unsealed_tampered,
        decoy_src.as_bytes(),
        "Tampered VS payload must silently return decoy"
    );

    // 4. Hand-typed decoy (no VS markers) -> returns decoy unchanged
    let hand_typed = call_unseal_vs(&prog, decoy_src.as_bytes(), &seed_a);
    assert_eq!(hand_typed, decoy_src.as_bytes());

    // 5. Decoy without trailing newline
    let decoy_no_nl = "%u8; :main 9 !;";
    let sealed_no_nl = call_seal_vs(
        &prog,
        real_src.as_bytes(),
        decoy_no_nl.as_bytes(),
        &seed_a,
        0x9988_7766_5544_3322,
    );
    let sealed_no_nl_str = String::from_utf8(sealed_no_nl.clone()).expect("valid UTF-8");
    assert_eq!(strip_vs_layer(&sealed_no_nl_str), decoy_no_nl);
    assert_eq!(
        try_unseal_fir_dual_ghost_with_seed(&sealed_no_nl_str, &seed_a).as_deref(),
        Some(real_src)
    );
    assert_eq!(
        call_unseal_vs(&prog, &sealed_no_nl, &seed_b),
        decoy_no_nl.as_bytes()
    );
}

#[test]
fn selfhost_cli_router_dispatches_all_eight_commands() {
    let prog = load_selfhost_forge();

    let expected = [
        ("run", 1u8),
        ("check", 2u8),
        ("build", 3u8),
        ("transpile", 4u8),
        ("forge-info", 5u8),
        ("forge-seal", 6u8),
        ("fir-keygen", 7u8),
        ("fir-lease", 8u8),
    ];

    for (cmd, id) in expected {
        assert_eq!(
            call_cli_route(&prog, cmd),
            id,
            "unexpected command id for {cmd}"
        );
    }

    for unknown in ["", "unknown", "runs", "forge-infox", "fir-key", "RUN"] {
        assert_eq!(
            call_cli_route(&prog, unknown),
            0,
            "expected unknown id 0 for {unknown:?}"
        );
    }
}
