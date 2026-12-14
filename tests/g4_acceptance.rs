//! Long-form native differential acceptance corpus for G4-04.
//!
//! The test is ignored for ordinary unit-test runs because the plan requires
//! 100,000 generated programs x 16 initial states. The G4 runner invokes it
//! explicitly with `--ignored` and fixes JUDECCA_G4_COUNT to the full value.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::collections::HashSet;

use judecca::{
    compile_source,
    memory::RegionSnapshot,
    native_engine::{execute_scalar_function_vm, NativeCodeCache, NativeProgramArtifact},
    DEFAULT_FUEL,
};

const REQUIRED_PROGRAMS: u32 = 100_000;
const INITIAL_STATES: [u8; 16] = [
    0, 1, 2, 3, 7, 15, 31, 63, 95, 127, 159, 191, 223, 239, 247, 255,
];

fn generated_source(seed: u32) -> String {
    // An odd multiplier is bijective modulo 2^32, so the four bytes below
    // encode the seed without the 256-case period of per-byte affine formulas.
    let mixed = seed.wrapping_mul(0x9e37_79b9).wrapping_add(0x7f4a_7c15);
    let a = (mixed & 0xff) as u8;
    let b = ((mixed >> 8) & 0xff) as u8;
    let c = ((mixed >> 16) & 0xff) as u8;
    let d = ((mixed >> 24) & 0xff) as u8;
    match seed % 8 {
        0 => format!("%u8; :calc<x:word> -> word {{ x {a} + {b} ^ {c} * {d} |; }};"),
        1 => format!("%u8; :calc<x:word> -> word {{ x {a} - {b} & {c} + {d} ^; }};"),
        2 => format!("%u8; :calc<x:word> -> word {{ x {a} > ?{{ {b}; }}:{{ {c}; }}; }};"),
        3 => format!("%u8; :calc<x:word> -> word {{ x {a} = ?{{ {b}; }}:{{ x {c} +; }}; }};"),
        4 => format!("%u8; :calc<x:word> -> word {{ x {a} ~0 {b} + {c} ^ {d} -; }};"),
        5 => format!("%u8; :calc<x:word> -> word {{ x {a} ~1 {b} + {c} ^ {d} -; }};"),
        6 => format!("%u8; :calc<x:word> -> word {{ x {a} ~2 {b} + {c} ^ {d} -; }};"),
        _ => format!("%u8; :calc<x:word> -> word {{ @{{ x {a} ~; }} {b} + {c} ^ {d} -; }};"),
    }
}

#[test]
#[ignore = "G4-04 formal 100,000-program x 16-state corpus"]
fn g4_04_native_differential_100k_programs_x16_states() {
    let requested = std::env::var("JUDECCA_G4_COUNT")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(REQUIRED_PROGRAMS);
    assert_eq!(
        requested, REQUIRED_PROGRAMS,
        "formal G4-04 must execute the full required corpus"
    );

    let empty = RegionSnapshot::empty(judecca::memory::RegionId(0));
    let mut cache = NativeCodeCache::new(64 * 1024 * 1024);
    let mut digests = HashSet::with_capacity(requested as usize);
    let mut comparisons = 0u64;

    for seed in 0..requested {
        let source = generated_source(seed);
        let program = compile_source(&source).unwrap_or_else(|error| {
            panic!("G4-04 generated program seed={seed} failed to compile: {error}")
        });
        assert!(
            digests.insert(program.digest),
            "G4-04 canonical digest collision at seed={seed}"
        );
        let artifact = NativeProgramArtifact::prepare_for_entry(&program, "calc")
            .unwrap_or_else(|error| panic!("G4-04 native artifact seed={seed}: {error}"));
        let input = (seed.wrapping_mul(37).wrapping_add(11) & 0xff) as u64;

        for state in INITIAL_STATES {
            let vm = execute_scalar_function_vm(
                &program,
                "calc",
                &[input],
                state,
                0,
                DEFAULT_FUEL,
                &empty,
            )
            .unwrap_or_else(|error| panic!("G4-04 VM seed={seed} state={state}: {error}"));
            let native = cache
                .execute_artifact_scalar_function(&artifact, "calc", &[input], state, 0, &empty)
                .unwrap_or_else(|error| panic!("G4-04 native seed={seed} state={state}: {error}"));

            assert_eq!(native.value, vm.value, "value seed={seed} state={state}");
            assert_eq!(native.state, vm.state, "state seed={seed} state={state}");
            assert_eq!(native.epoch, vm.epoch, "epoch seed={seed} state={state}");
            assert_eq!(native.memory, vm.memory, "memory seed={seed} state={state}");
            assert_eq!(native.output, vm.output, "output seed={seed} state={state}");
            comparisons += 1;
        }
    }

    assert_eq!(digests.len(), requested as usize);
    assert_eq!(
        comparisons,
        u64::from(requested) * INITIAL_STATES.len() as u64
    );
    let stats = cache.stats();
    assert!(stats.misses >= u64::from(requested));
    assert_eq!(stats.hits + stats.misses, comparisons);
    println!(
        "G4-04 PASS programs={} states_per_program={} comparisons={} unique_digests={} cache_misses={} cache_hits={}",
        requested,
        INITIAL_STATES.len(),
        comparisons,
        digests.len(),
        stats.misses,
        stats.hits
    );
}
