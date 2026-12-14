//! Differential tests for the general self-host code generator.
//!
//! `compile_linear_function_symbol_object` (compiler-self/compiler.jud) lowers a
//! straight-line JUDECCA function through the self-host typed IR and the
//! whole-sequence x86-64 emitter into an ELF relocatable object. These tests
//! link that object into a small C driver with the system toolchain, execute it
//! over an input grid, and compare every observation with the reference VM.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use judecca::memory::{RegionId, RegionStore, TypedHandle};
use judecca::{
    compile_path, compile_source, run_function, run_function_with_memory, BytecodeProgram,
    TraceLevel, Value, DEFAULT_FUEL,
};

const WORD_SAMPLES: [u8; 13] = [0, 1, 2, 3, 7, 15, 16, 100, 127, 128, 200, 254, 255];
// Six division/remainder guards push the emitted .text past 255 bytes.
const LONG_SOURCE: &str =
    "%u8; :f<a:word b:word c:word> -> word { a b / c % a b % c / + a b * c - * a c / b % -; };";
const SMALL_WORD_SAMPLES: [u8; 5] = [0, 1, 128, 200, 255];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Param {
    Word,
    Bool,
}

fn facade() -> &'static BytecodeProgram {
    static FACADE: OnceLock<BytecodeProgram> = OnceLock::new();
    FACADE.get_or_init(|| {
        compile_path(Path::new("compiler-self/compiler.jud"))
            .expect("self-host compiler facade must compile")
    })
}

fn self_host_bytes(facade: &BytecodeProgram, entry: &str, source: &str) -> Vec<u8> {
    self_host_bytes_with_fuel(facade, entry, source, DEFAULT_FUEL)
}

/// Same as `self_host_bytes`, with an explicit VM budget for compiling large
/// sources with the self-host compiler running on the reference VM.
fn self_host_bytes_with_fuel(facade: &BytecodeProgram, entry: &str, source: &str, fuel: u64) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(source.as_bytes().to_vec()).unwrap();
    let result = run_function_with_memory(
        facade,
        entry,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        fuel,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert_eq!(result.error, None, "{entry} must not trap for {source:?}");
    let Value::Bytes(output) = result.values[0] else {
        panic!("{entry} must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    memory
        .as_slice(TypedHandle::<u8>::from_raw(output))
        .unwrap()
        .to_vec()
}

fn argument_grid(params: &[Param]) -> Vec<Vec<u8>> {
    let samples: &[u8] = if params.len() <= 2 {
        &WORD_SAMPLES
    } else {
        &SMALL_WORD_SAMPLES
    };
    let mut grid = vec![Vec::new()];
    for param in params {
        let choices: Vec<u8> = match param {
            Param::Word => samples.to_vec(),
            Param::Bool => vec![0, 1],
        };
        grid = grid
            .into_iter()
            .flat_map(|prefix| {
                choices.iter().map(move |choice| {
                    let mut next = prefix.clone();
                    next.push(*choice);
                    next
                })
            })
            .collect();
    }
    grid
}

/// Expected native observation (RAX, RDX) according to the reference VM.
fn vm_observation(program: &BytecodeProgram, params: &[Param], args: &[u8]) -> (u64, u64) {
    let values: Vec<Value> = params
        .iter()
        .zip(args)
        .map(|(param, arg)| match param {
            Param::Word => Value::Word(*arg),
            Param::Bool => Value::Bool(*arg != 0),
        })
        .collect();
    let result = run_function(
        program,
        "f",
        &values,
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    match result.error {
        None => match result.values.as_slice() {
            [Value::Word(word)] => (u64::from(*word), 0),
            [Value::Bool(flag)] => (u64::from(*flag), 0),
            other => panic!("unexpected VM result {other:?}"),
        },
        Some(error) => {
            assert_eq!(error.code, "E3001", "only arithmetic traps are expected");
            (0x3001, 1)
        }
    }
}

fn work_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("self_host_codegen").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Link the self-host object into a C driver and return (RAX, RDX) per input.
/// High garbage bits are OR-ed into every argument register so the generated
/// code must mask to the u8 word width itself.
fn native_observations(name: &str, object: &[u8], grid: &[Vec<u8>]) -> Vec<(u64, u64)> {
    let dir = work_dir(name);
    let object_path = dir.join("f.o");
    std::fs::write(&object_path, object).unwrap();
    let renamed = Command::new("objcopy")
        .arg("--redefine-sym")
        .arg("main=judecca_f")
        .arg(&object_path)
        .status()
        .expect("objcopy must be available");
    assert!(renamed.success());

    let mut rows = String::new();
    for args in grid {
        let mut cells: Vec<String> = args
            .iter()
            .map(|arg| format!("0x{:x}ULL", 0xa5a5_a500u64 | u64::from(*arg)))
            .collect();
        cells.resize(6, "0xdeadbeefULL".to_owned());
        rows.push_str(&format!("{{{}}},\n", cells.join(",")));
    }
    let driver = format!(
        "#include <stdio.h>\n#include <stdint.h>\n\
         typedef struct {{ uint64_t rax, rdx; }} R;\n\
         extern R judecca_f(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);\n\
         static const uint64_t cases[][6] = {{\n{rows}}};\n\
         int main(void) {{\n\
           for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {{\n\
             const uint64_t *a = cases[i];\n\
             R r = judecca_f(a[0], a[1], a[2], a[3], a[4], a[5]);\n\
             printf(\"%llu %llu\\n\", (unsigned long long)r.rax, (unsigned long long)r.rdx);\n\
           }}\n\
           return 0;\n\
         }}\n"
    );
    let driver_path = dir.join("driver.c");
    std::fs::write(&driver_path, driver).unwrap();
    let binary = dir.join("driver");
    let built = Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&driver_path)
        .arg(&object_path)
        .output()
        .expect("cc must be available");
    assert!(
        built.status.success(),
        "link failed: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "native driver crashed for {name}");
    String::from_utf8(run.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let mut parts = line.split(' ').map(|part| part.parse::<u64>().unwrap());
            (parts.next().unwrap(), parts.next().unwrap())
        })
        .collect()
}

fn check_case(facade: &BytecodeProgram, name: &str, params: &[Param], source: &str) {
    assert!(source.len() <= 255, "{name}: self-host sources are bounded");
    let object = self_host_bytes(facade, "compile_linear_function_symbol_object", source);
    assert!(!object.is_empty(), "{name}: source must be accepted: {source}");
    assert_eq!(&object[..4], b"\x7fELF", "{name}");

    let program = compile_source(source).expect("reference source must compile");
    let grid = argument_grid(params);
    let native = native_observations(name, &object, &grid);
    assert_eq!(native.len(), grid.len(), "{name}");
    for (args, observed) in grid.iter().zip(native) {
        let expected = vm_observation(&program, params, args);
        assert_eq!(observed, expected, "{name}: args={args:?} source={source}");
    }
}

#[test]
fn self_host_general_codegen_matches_vm_on_straight_line_functions() {
    use Param::{Bool, Word};
    let facade = facade();
    let cases: &[(&str, &[Param], &str)] = &[
        ("arith", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b + 3 * b -; };"),
        ("div", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b /; };"),
        ("rem", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b %; };"),
        ("eq", &[Word, Word], "%u8; :f<a:word b:word> -> bool { a b =; };"),
        ("ne", &[Word, Word], "%u8; :f<a:word b:word> -> bool { a b !=; };"),
        ("lt", &[Word, Word], "%u8; :f<a:word b:word> -> bool { a b <; };"),
        ("le", &[Word, Word], "%u8; :f<a:word b:word> -> bool { a b <=; };"),
        ("gt", &[Word, Word], "%u8; :f<a:word b:word> -> bool { a b >; };"),
        ("ge", &[Word, Word], "%u8; :f<a:word b:word> -> bool { a b >=; };"),
        (
            "stack",
            &[Word, Word, Word],
            "%u8; :f<a:word b:word c:word> -> word { a b * c - a :dup + %; };",
        ),
        ("swap", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b :swap - 5 /; };"),
        ("drop", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b :drop 200 +; };"),
        (
            "bools",
            &[Bool, Bool],
            "%u8; :f<p:bool q:bool> -> bool { p q :and p :not q :or :or; };",
        ),
        (
            "mixed",
            &[Word, Bool, Word],
            "%u8; :f<a:word p:bool b:word> -> bool { a b < p :and b 0 = :or; };",
        ),
        (
            "six",
            &[Word, Word, Word, Word, Word, Word],
            "%u8; :f<a:word b:word c:word d:word e:word g:word> -> word { a b + c * d - e / g %; };",
        ),
        ("constant", &[], "%u8; :f<> -> word { 200 100 + 7 %; };"),
        ("long", &[Word, Word, Word], LONG_SOURCE),
    ];
    for (name, params, source) in cases {
        check_case(&facade, name, params, source);
    }
}

#[test]
fn self_host_general_codegen_rejects_unsupported_shapes() {
    let facade = facade();
    for source in [
        // dynamic slots are published through the runtime policy instead
        "%u8; :f<a:word b:word> -> word [dynamic] { a b +; };",
        // a trailing declaration is not part of a single-function unit
        "%u8; :f<a:word> -> word { a 1 +; }; :g<a:word> -> word { a; };",
        // void results have no return value to publish
        "%u8; :f<a:word> { a :drop; };",
        // type errors are rejected by the typed lowering
        "%u8; :f<a:word p:bool> -> word { a p +; };",
    ] {
        let object = self_host_bytes(&facade, "compile_linear_function_symbol_object", source);
        assert!(object.is_empty(), "must reject without publishing: {source}");
    }
}

#[test]
fn self_host_general_codegen_object_is_well_formed() {
    let facade = facade();
    let source = LONG_SOURCE;
    let object = self_host_bytes(&facade, "compile_linear_function_symbol_object", source);
    let code = self_host_bytes(&facade, "compile_linear_function_native", source);
    assert!(code.len() > 255, "this case must exercise the >255-byte text path");

    let section_headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    assert_eq!(section_headers % 8, 0);
    assert_eq!(object.len(), section_headers + 5 * 64);
    let text_header = section_headers + 64;
    let text_offset =
        u64::from_le_bytes(object[text_header + 24..text_header + 32].try_into().unwrap()) as usize;
    let text_size =
        u64::from_le_bytes(object[text_header + 32..text_header + 40].try_into().unwrap()) as usize;
    assert_eq!(text_offset, 64);
    assert_eq!(&object[text_offset..text_offset + text_size], code.as_slice());

    let dir = work_dir("well_formed");
    let path = dir.join("f.o");
    std::fs::write(&path, &object).unwrap();
    let readelf = Command::new("readelf")
        .args(["-h", "-S", "-s"])
        .arg(&path)
        .output()
        .expect("readelf must be available");
    assert!(readelf.status.success());
    let report = String::from_utf8_lossy(&readelf.stdout);
    assert!(report.contains("REL (Relocatable file)"), "{report}");
    assert!(report.contains("FUNC    GLOBAL DEFAULT    1 main"), "{report}");
    assert!(
        !String::from_utf8_lossy(&readelf.stderr).contains("Warning"),
        "{}",
        String::from_utf8_lossy(&readelf.stderr)
    );
}

fn self_host_words(facade: &BytecodeProgram, entry: &str, source: &str) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(source.as_bytes().to_vec()).unwrap();
    let result = run_function_with_memory(
        facade,
        entry,
        &[Value::Bytes(handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert_eq!(result.error, None, "{entry} must not trap for {source:?}");
    let Value::Array(output) = result.values[0] else {
        panic!("{entry} must return a typed array");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    memory
        .as_slice(TypedHandle::<u8>::from_raw(output))
        .unwrap()
        .to_vec()
}

/// (opcode, result, lhs, rhs) of every record in a with-return IR sequence,
/// plus the trailing return value id.
fn ir_records(sequence: &[u8]) -> (Vec<(u8, u8, u8, u8)>, u8) {
    assert!(sequence.len() >= 4, "sequence must not be rejected");
    assert_eq!((sequence[0], sequence[2]), (1, 8));
    let count = sequence[1] as usize;
    assert_eq!(sequence.len(), count * 8 + 4);
    let records = (0..count)
        .map(|index| {
            let base = 3 + index * 8;
            let record = &sequence[base..base + 8];
            // control-flow records never touch the context or effect bits
            assert_eq!(record[4], record[5]);
            assert_eq!(record[6], 0);
            (record[0], record[1], record[2], record[3])
        })
        .collect();
    (records, sequence[count * 8 + 3])
}

#[test]
fn self_host_branch_lowering_emits_structured_records() {
    let facade = facade();
    let entry = "lower_linear_function_source_with_return";

    // v0=a v1=b v2=a<b; BRANCH v2; then v3=a; ELSE; else v4=b; PHI v5=(v3,v4); END
    let (records, returned) = ir_records(&self_host_words(
        &facade,
        entry,
        "%u8; :f<a:word b:word> -> word { a b < ?{ a; }:{ b; }; };",
    ));
    assert_eq!(
        records,
        vec![
            (5, 0, 0, 0),
            (5, 1, 1, 0),
            (20, 2, 0, 1),
            (40, 0, 2, 0),
            (5, 3, 0, 0),
            (41, 0, 0, 0),
            (5, 4, 1, 0),
            (42, 5, 3, 4),
            (43, 0, 0, 0),
        ]
    );
    assert_eq!(returned, 5);

    // Arms may consume values from below the condition; an unchanged slot
    // needs no PHI and a branch can be followed by more operations.
    let (records, returned) = ir_records(&self_host_words(
        &facade,
        entry,
        "%u8; :f<a:word p:bool> -> word { a p ?{ 1 +; }:{ 2 *; } 3 +; };",
    ));
    let opcodes: Vec<u8> = records.iter().map(|record| record.0).collect();
    assert_eq!(opcodes, vec![5, 5, 40, 1, 3, 41, 1, 15, 42, 43, 1, 3]);
    assert_eq!(records[8], (42, 6, 3, 5));
    assert_eq!(returned, records[11].1);

    // Nested branches close inner-first.
    let (records, _) = ir_records(&self_host_words(
        &facade,
        entry,
        "%u8; :f<p:bool q:bool> -> word { p ?{ q ?{ 1; }:{ 2; }; }:{ 3; }; };",
    ));
    let opcodes: Vec<u8> = records.iter().map(|record| record.0).collect();
    assert_eq!(opcodes, vec![5, 40, 5, 40, 1, 41, 1, 42, 43, 41, 1, 42, 43]);

    for rejected in [
        // the else arm is mandatory in JUDECCA
        "%u8; :f<a:word p:bool> -> word { a p ?{ 1 +; }; };",
        // both arms must leave the same stack types
        "%u8; :f<a:word p:bool> -> word { p ?{ a; }:{ true; }; };",
        // the condition must be bool
        "%u8; :f<a:word> -> word { a ?{ 1; }:{ 2; }; };",
    ] {
        assert!(
            self_host_words(&facade, entry, rejected).is_empty(),
            "must reject: {rejected}"
        );
    }

    // The plain entry point keeps rejecting control flow, so the existing
    // verifier and JBC0 bridges never see the new record kinds.
    assert!(self_host_words(
        &facade,
        "lower_linear_function_source",
        "%u8; :f<a:word b:word> -> word { a b < ?{ a; }:{ b; }; };",
    )
    .is_empty());
}

#[test]
fn self_host_general_codegen_matches_vm_on_branch_functions() {
    use Param::{Bool, Word};
    let facade = facade();
    let cases: &[(&str, &[Param], &str)] = &[
        (
            "branch_select",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { a b < ?{ a; }:{ b; }; };",
        ),
        (
            "branch_after_op",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { a b < ?{ a 2 +; }:{ b 3 *; } 5 +; };",
        ),
        (
            "branch_consume_below",
            &[Word, Bool],
            "%u8; :f<a:word p:bool> -> word { a p ?{ 1 +; }:{ 2 *; } 3 +; };",
        ),
        (
            "branch_multi_phi",
            &[Word, Word, Bool],
            "%u8; :f<a:word b:word p:bool> -> word { a b p ?{ :swap; }:{ 1 +; } -; };",
        ),
        (
            "branch_no_phi",
            &[Word, Bool],
            "%u8; :f<a:word p:bool> -> word { a p ?{ 1 :drop; }:{ 2 :drop; } 7 +; };",
        ),
        (
            "branch_nested_2",
            &[Bool, Bool, Word],
            "%u8; :f<p:bool q:bool a:word> -> word { p ?{ q ?{ a 1 +; }:{ a 2 +; }; }:{ a 3 +; }; };",
        ),
        (
            "branch_nested_4",
            &[Bool, Bool, Bool, Bool],
            "%u8; :f<a:bool b:bool c:bool d:bool> -> word { a ?{ b ?{ c ?{ d ?{ 1; }:{ 2; }; }:{ 3; }; }:{ 4; }; }:{ 5; }; };",
        ),
        (
            "branch_div_guard",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { b 0 = ?{ a; }:{ a b /; }; };",
        ),
        (
            "branch_div_trap",
            &[Bool, Word, Word],
            "%u8; :f<p:bool a:word b:word> -> word { p ?{ a b /; }:{ a b +; }; };",
        ),
    ];
    for (name, params, source) in cases {
        check_case(&facade, name, params, source);
    }
}

fn emit_raw_ir(facade: &BytecodeProgram, records: &[(u8, u8, u8, u8)], return_id: u8, param_count: u8) -> Vec<u8> {
    let mut seq = Vec::with_capacity(records.len() * 8 + 4);
    seq.push(1);
    seq.push(records.len() as u8);
    seq.push(8);
    for &(op, res, lhs, rhs) in records {
        seq.extend_from_slice(&[op, res, lhs, rhs, 0, 0, 0, 0]);
    }
    seq.push(return_id);

    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(seq).unwrap();
    let result = run_function_with_memory(
        facade,
        "emit_linear_function_native",
        &[Value::Array(handle.raw()), Value::Word(param_count)],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert_eq!(result.error, None, "emit_linear_function_native must not trap");
    let Value::Bytes(output) = result.values[0] else {
        panic!("emit_linear_function_native must return typed bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    memory
        .as_slice(TypedHandle::<u8>::from_raw(output))
        .unwrap()
        .to_vec()
}

#[test]
fn self_host_branch_codegen_rejects_out_of_scope_and_malformed_ir() {
    let facade = facade();
    // 1. else arm reads a value (v1) defined in then arm
    let else_reads_then = vec![
        (6, 0, 1, 0),   // v0 = true
        (40, 0, 0, 0),  // BRANCH v0
        (1, 1, 10, 0),  // then: v1 = 10
        (41, 0, 0, 0),  // ELSE
        (3, 2, 1, 1),   // else: v2 = v1 + v1 (ILLEGAL: v1 from then!)
        (42, 3, 1, 2),  // PHI v3 = (v1, v2)
        (43, 0, 0, 0),  // END
    ];
    assert!(emit_raw_ir(&facade, &else_reads_then, 3, 0).is_empty());

    // 2. code after END returns a value (v1) defined in then arm without PHI
    let post_reads_then = vec![
        (6, 0, 1, 0),   // v0 = true
        (40, 0, 0, 0),  // BRANCH v0
        (1, 1, 10, 0),  // then: v1 = 10
        (41, 0, 0, 0),  // ELSE
        (1, 2, 20, 0),  // else: v2 = 20
        (43, 0, 0, 0),  // END (no PHI)
    ];
    assert!(emit_raw_ir(&facade, &post_reads_then, 1, 0).is_empty());

    // 3. PHI swaps arm visibility (lhs from else, rhs from then)
    let phi_wrong_arm = vec![
        (6, 0, 1, 0),
        (40, 0, 0, 0),
        (1, 1, 10, 0),
        (41, 0, 0, 0),
        (1, 2, 20, 0),
        (42, 3, 2, 1),  // ILLEGAL: lhs=v2 (else), rhs=v1 (then)
        (43, 0, 0, 0),
    ];
    assert!(emit_raw_ir(&facade, &phi_wrong_arm, 3, 0).is_empty());

    // 4. missing ELSE before END
    let missing_else = vec![
        (6, 0, 1, 0),
        (40, 0, 0, 0),
        (1, 1, 10, 0),
        (43, 0, 0, 0),
    ];
    assert!(emit_raw_ir(&facade, &missing_else, 0, 0).is_empty());

    // 5. unclosed BRANCH
    let unclosed = vec![
        (6, 0, 1, 0),
        (40, 0, 0, 0),
        (1, 1, 10, 0),
        (41, 0, 0, 0),
        (1, 2, 20, 0),
    ];
    assert!(emit_raw_ir(&facade, &unclosed, 0, 0).is_empty());
}

#[test]
fn self_host_repeat_lowering_emits_structured_records() {
    let facade = facade();
    let entry = "lower_linear_function_source_with_return";

    // v0=a; REPEAT 5; LOOP_PHI v1=v0; v2=1; v3=v1+v2; LOOP_NEXT v1<-v3; REPEAT_END; return=v1
    let (records, returned) = ir_records(&self_host_words(
        facade,
        entry,
        "%u8; :f<a:word> -> word { a 5 #{ 1 +; }; };",
    ));
    assert_eq!(
        records,
        vec![
            (5, 0, 0, 0),
            (44, 0, 5, 0),
            (45, 1, 0, 0),
            (1, 2, 1, 0),
            (3, 3, 1, 2),
            (46, 0, 1, 3),
            (47, 0, 0, 0),
        ]
    );
    assert_eq!(returned, 1);

    for rejected in [
        // repeat body must preserve stack depth
        "%u8; :f<a:word> -> word { a 3 #{ 1; }; };",
        // repeat body must preserve stack types
        "%u8; :f<a:word> -> word { a 3 #{ :drop true; }; };",
        // repeat count must be a literal
        "%u8; :f<a:word b:word> -> word { a b #{ 1 +; }; };",
    ] {
        assert!(
            self_host_words(facade, entry, rejected).is_empty(),
            "must reject: {rejected}"
        );
    }

    // Plain entry point keeps rejecting repeats.
    assert!(self_host_words(
        facade,
        "lower_linear_function_source",
        "%u8; :f<a:word> -> word { a 5 #{ 1 +; }; };",
    )
    .is_empty());
}

#[test]
fn self_host_general_codegen_matches_vm_on_repeat_functions() {
    use Param::{Bool, Word};
    let facade = facade();
    let cases: &[(&str, &[Param], &str)] = &[
        (
            "repeat_add",
            &[Word],
            "%u8; :f<a:word> -> word { a 5 #{ 1 +; }; };",
        ),
        (
            "repeat_zero",
            &[Word],
            "%u8; :f<a:word> -> word { a 0 #{ 1 +; }; };",
        ),
        (
            "repeat_zero_no_trap",
            &[Word],
            "%u8; :f<a:word> -> word { a 0 #{ 0 /; }; };",
        ),
        (
            "repeat_swap_odd",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { a b 3 #{ :swap; } -; };",
        ),
        (
            "repeat_swap_even",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { a b 4 #{ :swap; } -; };",
        ),
        (
            "repeat_dup_preserve",
            &[Word],
            "%u8; :f<a:word> -> word { a :dup 4 #{ 3 +; } +; };",
        ),
        (
            "repeat_empty",
            &[Word],
            "%u8; :f<a:word> -> word { a 5 #{ }; };",
        ),
        (
            "repeat_nested",
            &[Word],
            "%u8; :f<a:word> -> word { a 3 #{ 4 #{ 1 +; }; }; };",
        ),
        (
            "repeat_with_branch",
            &[Word],
            "%u8; :f<a:word> -> word { a 5 #{ :dup 10 < ?{ 3 +; }:{ 1 -; }; }; };",
        ),
        (
            "branch_with_repeat",
            &[Word, Bool],
            "%u8; :f<a:word p:bool> -> word { a p ?{ 4 #{ 2 +; }; }:{ 3 #{ 1 -; }; }; };",
        ),
        (
            "repeat_div_trap",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { a 3 #{ b /; }; };",
        ),
    ];
    for (name, params, source) in cases {
        check_case(facade, name, params, source);
    }
}

#[test]
fn self_host_repeat_codegen_rejects_malformed_ir() {
    let facade = facade();
    // 1. LOOP_NEXT targeting a non-LOOP_PHI value (v0)
    let bad_target = vec![
        (1, 0, 10, 0),
        (44, 0, 3, 0),
        (45, 1, 0, 0),
        (1, 2, 1, 0),
        (46, 0, 0, 2),
        (47, 0, 0, 0),
    ];
    assert!(emit_raw_ir(facade, &bad_target, 1, 0).is_empty());

    // 2. Return value defined inside repeat body (v2) leaks past REPEAT_END
    let body_leak = vec![
        (1, 0, 10, 0),
        (44, 0, 3, 0),
        (45, 1, 0, 0),
        (1, 2, 1, 0),
        (47, 0, 0, 0),
    ];
    assert!(emit_raw_ir(facade, &body_leak, 2, 0).is_empty());

    // 3. Unclosed REPEAT
    let unclosed = vec![
        (1, 0, 10, 0),
        (44, 0, 3, 0),
        (45, 1, 0, 0),
    ];
    assert!(emit_raw_ir(facade, &unclosed, 1, 0).is_empty());

    // 4. LOOP_PHI after body instruction
    let late_phi = vec![
        (1, 0, 10, 0),
        (44, 0, 3, 0),
        (1, 1, 1, 0),
        (45, 2, 0, 0),
        (47, 0, 0, 0),
    ];
    assert!(emit_raw_ir(facade, &late_phi, 0, 0).is_empty());
}

#[test]
fn self_host_local_lowering_emits_structured_records() {
    let facade = facade();
    let entry = "lower_linear_function_source_with_return";

    // v0=a; v1=1; v2=v0+v1; LOCAL_STORE slot0<-v2; v3=LOCAL_LOAD slot0; v4=2; v5=v3*v4; LOCAL_STORE slot0<-v5; v6=LOCAL_LOAD slot0
    let (records, returned) = ir_records(&self_host_words(
        facade,
        entry,
        "%u8; :f<a:word> -> word { [x::a 1 +]; x 2 * -> x; x; };",
    ));
    assert_eq!(
        records,
        vec![
            (5, 0, 0, 0),
            (1, 1, 1, 0),
            (3, 2, 0, 1),
            (48, 0, 0, 2),
            (49, 3, 0, 0),
            (1, 4, 2, 0),
            (15, 5, 3, 4),
            (48, 0, 0, 5),
            (49, 6, 0, 0),
        ]
    );
    assert_eq!(returned, 6);

    for rejected in [
        // unknown local store
        "%u8; :f<a:word> -> word { a -> x; a; };",
        // duplicate local declaration
        "%u8; :f<a:word> -> word { [x::a]; [x::1]; x; };",
        // shadowing parameter
        "%u8; :f<a:word> -> word { [a::1]; a; };",
        // store type mismatch (bool into word local)
        "%u8; :f<a:word> -> word { [x::a]; true -> x; x; };",
        // branch-arm local cannot escape
        "%u8; :f<a:word p:bool> -> word { p ?{ [x::a]; }:{ 0 :drop; }; x; };",
        // repeat-body local cannot escape
        "%u8; :f<a:word> -> word { 2 #{ [x::a]; }; x; };",
    ] {
        assert!(
            self_host_words(facade, entry, rejected).is_empty(),
            "must reject: {rejected}"
        );
    }

    // Plain entry point keeps rejecting locals.
    assert!(self_host_words(
        facade,
        "lower_linear_function_source",
        "%u8; :f<a:word> -> word { [x::a]; x; };",
    )
    .is_empty());
}

#[test]
fn self_host_general_codegen_matches_vm_on_local_functions() {
    use Param::{Bool, Word};
    let facade = facade();
    let cases: &[(&str, &[Param], &str)] = &[
        (
            "local_basic",
            &[Word],
            "%u8; :f<a:word> -> word { [x::a 1 +]; x 2 * -> x; x; };",
        ),
        (
            "local_bool",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { [flag::a b <]; flag ?{ a; }:{ b; }; };",
        ),
        (
            "local_multi",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { [x::a]; [y::b]; x y + -> x; x y -; };",
        ),
        (
            "local_branch_mutate",
            &[Word, Bool],
            "%u8; :f<a:word p:bool> -> word { [x::a]; p ?{ x 10 + -> x; }:{ x 3 - -> x; }; x; };",
        ),
        (
            "local_repeat_accum",
            &[Word],
            "%u8; :f<a:word> -> word { [acc::a]; 5 #{ acc 3 + -> acc; }; acc; };",
        ),
        (
            "local_branch_scoped",
            &[Word, Bool],
            "%u8; :f<a:word p:bool> -> word { p ?{ [t::a 1 +]; t; }:{ [t::a 2 +]; t; }; };",
        ),
        (
            "local_init_branch",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { [m::a b < ?{ a; }:{ b; }]; m 1 +; };",
        ),
    ];
    for (name, params, source) in cases {
        check_case(facade, name, params, source);
    }
}

#[test]
fn self_host_local_codegen_rejects_uninitialized_and_escaped_locals() {
    let facade = facade();
    // 1. LOCAL_LOAD from uninitialized slot 0
    let uninit = vec![(49, 0, 0, 0)];
    assert!(emit_raw_ir(facade, &uninit, 0, 0).is_empty());

    // 2. LOCAL_STORE inside then arm, LOCAL_LOAD after END
    let branch_leak = vec![
        (6, 0, 1, 0),
        (40, 0, 0, 0),
        (1, 1, 7, 0),
        (48, 0, 0, 1),
        (41, 0, 0, 0),
        (43, 0, 0, 0),
        (49, 2, 0, 0),
    ];
    assert!(emit_raw_ir(facade, &branch_leak, 2, 0).is_empty());

    // 3. LOCAL_STORE inside repeat body, LOCAL_LOAD after REPEAT_END
    let repeat_leak = vec![
        (44, 0, 2, 0),
        (1, 0, 7, 0),
        (48, 0, 0, 0),
        (47, 0, 0, 0),
        (49, 1, 0, 0),
    ];
    assert!(emit_raw_ir(facade, &repeat_leak, 1, 0).is_empty());

    // 4. LOCAL_STORE to out-of-range slot 8
    let oob_slot = vec![(1, 0, 5, 0), (48, 0, 8, 0)];
    assert!(emit_raw_ir(facade, &oob_slot, 0, 0).is_empty());
}

/// Expected native state observation (RAX, RDX, R10_state, R11_epoch) from VM.
fn vm_state_observation(
    program: &BytecodeProgram,
    params: &[Param],
    args: &[u8],
    initial_state: u8,
    initial_epoch: u64,
) -> (u64, u64, u64, u64) {
    let values: Vec<Value> = params
        .iter()
        .zip(args)
        .map(|(param, arg)| match param {
            Param::Word => Value::Word(*arg),
            Param::Bool => Value::Bool(*arg != 0),
        })
        .collect();
    let result = run_function(
        program,
        "f",
        &values,
        initial_state,
        initial_epoch,
        DEFAULT_FUEL,
        TraceLevel::Off,
    );
    match result.error {
        None => match result.values.as_slice() {
            [Value::Word(word)] => (
                u64::from(*word),
                0,
                u64::from(result.state),
                result.epoch,
            ),
            [Value::Bool(flag)] => (
                u64::from(*flag),
                0,
                u64::from(result.state),
                result.epoch,
            ),
            other => panic!("unexpected VM result {other:?}"),
        },
        Some(error) => {
            assert_eq!(error.code, "E3001", "only arithmetic traps are expected");
            (0x3001, 1, u64::from(result.state), result.epoch)
        }
    }
}

fn native_state_observations(
    name: &str,
    object: &[u8],
    cases: &[(Vec<u8>, u8, u64)],
) -> Vec<(u64, u64, u64, u64)> {
    let dir = work_dir(name);
    let object_path = dir.join("f.o");
    std::fs::write(&object_path, object).unwrap();
    let renamed = Command::new("objcopy")
        .arg("--redefine-sym")
        .arg("main=judecca_f")
        .arg(&object_path)
        .status()
        .expect("objcopy must be available");
    assert!(renamed.success());

    let mut rows = String::new();
    for (args, init_state, init_epoch) in cases {
        let mut cells: Vec<String> = args
            .iter()
            .map(|arg| format!("0x{:x}ULL", 0xa5a5_a500u64 | u64::from(*arg)))
            .collect();
        cells.resize(6, "0xdeadbeefULL".to_owned());
        rows.push_str(&format!(
            "{{{{{}}}, {}ULL, {}ULL}},\n",
            cells.join(","),
            init_state,
            init_epoch
        ));
    }
    let driver = format!(
        "#include <stdio.h>\n#include <stdint.h>\n\
         extern void judecca_f(void);\n\
         typedef struct {{ uint64_t a[6]; uint64_t st; uint64_t ep; }} Case;\n\
         static const Case cases[] = {{\n{rows}}};\n\
         int main(void) {{\n\
           for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {{\n\
             register uint64_t rdi __asm__(\"rdi\") = cases[i].a[0];\n\
             register uint64_t rsi __asm__(\"rsi\") = cases[i].a[1];\n\
             register uint64_t rdx __asm__(\"rdx\") = cases[i].a[2];\n\
             register uint64_t rcx __asm__(\"rcx\") = cases[i].a[3];\n\
             register uint64_t r8  __asm__(\"r8\")  = cases[i].a[4];\n\
             register uint64_t r9  __asm__(\"r9\")  = cases[i].a[5];\n\
             register uint64_t r10 __asm__(\"r10\") = cases[i].st;\n\
             register uint64_t r11 __asm__(\"r11\") = cases[i].ep;\n\
             uint64_t rax;\n\
             __asm__ volatile (\n\
               \"call judecca_f\"\n\
               : \"=a\"(rax), \"+d\"(rdx), \"+r\"(r10), \"+r\"(r11),\n\
                 \"+D\"(rdi), \"+S\"(rsi), \"+c\"(rcx), \"+r\"(r8), \"+r\"(r9)\n\
               :\n\
               : \"memory\", \"cc\"\n\
             );\n\
             printf(\"%llu %llu %llu %llu\\n\",\n\
               (unsigned long long)rax, (unsigned long long)rdx,\n\
               (unsigned long long)r10, (unsigned long long)r11);\n\
           }}\n\
           return 0;\n\
         }}\n"
    );
    let driver_path = dir.join("driver.c");
    std::fs::write(&driver_path, driver).unwrap();
    let binary = dir.join("driver");
    let built = Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&driver_path)
        .arg(&object_path)
        .output()
        .expect("cc must be available");
    assert!(
        built.status.success(),
        "link failed: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "native driver crashed for {name}");
    String::from_utf8(run.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let mut parts = line.split(' ').map(|part| part.parse::<u64>().unwrap());
            (
                parts.next().unwrap(),
                parts.next().unwrap(),
                parts.next().unwrap(),
                parts.next().unwrap(),
            )
        })
        .collect()
}

fn check_state_case(facade: &BytecodeProgram, name: &str, params: &[Param], source: &str) {
    assert!(source.len() <= 255, "{name}: self-host sources are bounded");
    let object = self_host_bytes(facade, "compile_linear_function_symbol_object", source);
    assert!(!object.is_empty(), "{name}: source must be accepted: {source}");
    assert_eq!(&object[..4], b"\x7fELF", "{name}");

    let program = compile_source(source).expect("reference source must compile");
    let arg_samples: Vec<Vec<u8>> = match params {
        [Param::Word, Param::Word] => vec![
            vec![0, 0],
            vec![1, 2],
            vec![17, 42],
            vec![128, 200],
            vec![255, 255],
        ],
        [Param::Word, Param::Word, Param::Word] => vec![
            vec![1, 2, 3],
            vec![50, 100, 200],
            vec![255, 128, 7],
        ],
        [Param::Bool, Param::Word, Param::Word] => vec![
            vec![0, 10, 20],
            vec![1, 10, 20],
            vec![0, 200, 100],
            vec![1, 200, 100],
        ],
        _ => argument_grid(params),
    };
    let contexts: &[(u8, u64)] = &[
        (0, 0),
        (1, 5),
        (2, 10),
        (3, 15),
        (7, 100),
        (128, 42),
        (255, 999),
        (11, u64::MAX),
    ];
    let mut cases = Vec::new();
    for args in &arg_samples {
        for &(st, ep) in contexts {
            cases.push((args.clone(), st, ep));
        }
    }
    let native = native_state_observations(name, &object, &cases);
    assert_eq!(native.len(), cases.len(), "{name}");
    for ((args, st, ep), observed) in cases.iter().zip(native) {
        let expected = vm_state_observation(&program, params, args, *st, *ep);
        assert_eq!(
            observed, expected,
            "{name}: args={args:?} state={st} epoch={ep} source={source}"
        );
    }
}

#[test]
fn self_host_general_codegen_matches_vm_on_state_and_snapshot_functions() {
    use Param::{Bool, Word};
    let facade = facade();
    let cases: &[(&str, &[Param], &str)] = &[
        ("state_v0_alias", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b ~; };"),
        ("state_v0", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b ~0; };"),
        ("state_v1", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b ~1; };"),
        ("state_v2", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b ~2; };"),
        ("state_v3", &[Word, Word], "%u8; :f<a:word b:word> -> word { a b ~3; };"),
        (
            "state_chain",
            &[Word, Word, Word],
            "%u8; :f<a:word b:word c:word> -> word { a b ~ c ~1; };",
        ),
        (
            "snapshot_shared",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { @{ a b ~ a b ~1 +; }; };",
        ),
        (
            "snapshot_nested",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { @{ @{ a b ~2; }; }; };",
        ),
        (
            "snapshot_pure_body",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { @{ a b +; }; };",
        ),
        (
            "state_in_branch",
            &[Bool, Word, Word],
            "%u8; :f<p:bool a:word b:word> -> word { p ?{ a b ~; }:{ a b +; }; };",
        ),
        (
            "state_in_repeat",
            &[Word, Word],
            "%u8; :f<a:word b:word> -> word { a 3 #{ b ~; }; };",
        ),
    ];
    for (name, params, source) in cases {
        check_state_case(facade, name, params, source);
    }

    // Mutating an outer local inside a snapshot must be rejected fail-closed.
    assert!(self_host_bytes(
        facade,
        "compile_linear_function_symbol_object",
        "%u8; :f<a:word> -> word { [x::a]; @{ 1 -> x; }; x; };",
    )
    .is_empty());
}

fn check_program_case(facade: &BytecodeProgram, name: &str, params: &[Param], source: &str) {
    assert!(source.len() <= 255, "{name}: self-host sources are bounded");
    let object = self_host_bytes(facade, "compile_program_symbol_object", source);
    assert!(!object.is_empty(), "{name}: program must be accepted: {source}");
    assert_eq!(&object[..4], b"\x7fELF", "{name}");

    let program = compile_source(source).expect("reference program must compile");
    let grid = argument_grid(params);
    let native = native_observations(name, &object, &grid);
    assert_eq!(native.len(), grid.len(), "{name}");
    for (args, observed) in grid.iter().zip(native) {
        let expected = vm_observation(&program, params, args);
        assert_eq!(observed, expected, "{name}: args={args:?} source={source}");
    }
}

fn check_program_state_case(facade: &BytecodeProgram, name: &str, params: &[Param], source: &str) {
    assert!(source.len() <= 255, "{name}: self-host sources are bounded");
    let object = self_host_bytes(facade, "compile_program_symbol_object", source);
    assert!(!object.is_empty(), "{name}: program must be accepted: {source}");
    assert_eq!(&object[..4], b"\x7fELF", "{name}");

    let program = compile_source(source).expect("reference program must compile");
    let arg_samples = vec![vec![0, 0], vec![1, 2], vec![17, 42], vec![200, 100], vec![255, 255]];
    let contexts: &[(u8, u64)] = &[(0, 0), (3, 10), (128, 42), (255, 999), (5, u64::MAX)];
    let mut cases = Vec::new();
    for args in &arg_samples {
        for &(st, ep) in contexts {
            cases.push((args.clone(), st, ep));
        }
    }
    let native = native_state_observations(name, &object, &cases);
    assert_eq!(native.len(), cases.len(), "{name}");
    for ((args, st, ep), observed) in cases.iter().zip(native) {
        let expected = vm_state_observation(&program, params, args, *st, *ep);
        assert_eq!(
            observed, expected,
            "{name}: args={args:?} state={st} epoch={ep} source={source}"
        );
    }
}

#[test]
fn self_host_program_codegen_matches_vm_on_function_calls() {
    use Param::{Bool, Word};
    let facade = facade();
    let cases: &[(&str, &[Param], &str)] = &[
        (
            "call_zero_arg",
            &[Word],
            "%u8; :k<> -> word { 42; }; :f<a:word> -> word { a :k +; };",
        ),
        (
            "call_one_arg",
            &[Word],
            "%u8; :dbl<x:word> -> word { x 2 *; }; :f<a:word> -> word { a :dbl 1 +; };",
        ),
        (
            "call_two_arg",
            &[Word, Word],
            "%u8; :mix<x:word y:word> -> word { x 3 * y -; }; :f<a:word b:word> -> word { a b :mix b +; };",
        ),
        (
            "call_bool_ret",
            &[Word, Word],
            "%u8; :lt<x:word y:word> -> bool { x y <; }; :f<a:word b:word> -> word { a b :lt ?{ a; }:{ b; }; };",
        ),
        (
            "call_chain_three",
            &[Word],
            "%u8; :add1<x:word> -> word { x 1 +; }; :dbl<x:word> -> word { x 2 *; }; :f<a:word> -> word { a :add1 :dbl :add1; };",
        ),
        (
            "call_nested",
            &[Word],
            "%u8; :h<x:word> -> word { x 5 +; }; :g<x:word> -> word { x :h 2 *; }; :f<a:word> -> word { a :g 1 -; };",
        ),
        (
            "call_in_branch_repeat",
            &[Word, Bool],
            "%u8; :step<x:word> -> word { x 3 +; }; :f<a:word p:bool> -> word { a p ?{ 4 #{ :step; }; }:{ :step; }; };",
        ),
        (
            "call_div_trap_propagate",
            &[Word, Word],
            "%u8; :div<x:word y:word> -> word { x y /; }; :f<a:word b:word> -> word { a b :div 1 +; };",
        ),
    ];
    for (name, params, source) in cases {
        check_program_case(facade, name, params, source);
    }

    check_program_state_case(
        facade,
        "call_stateful_callee",
        &[Word, Word],
        "%u8; :bump<x:word y:word> -> word { x y ~; }; :f<a:word b:word> -> word { a b :bump b ~1; };",
    );
}

#[test]
fn self_host_program_codegen_rejects_invalid_calls() {
    let facade = facade();
    for rejected in [
        // unknown callee
        "%u8; :f<a:word> -> word { a :missing; };",
        // duplicate declaration name
        "%u8; :g<x:word> -> word { x; }; :g<x:word> -> word { x; };",
        // argument type mismatch
        "%u8; :g<x:word> -> word { x 1 +; }; :f<p:bool> -> word { p :g; };",
        // stateful callee inside snapshot
        "%u8; :bump<x:word> -> word { x 1 ~; }; :f<a:word> -> word { @{ a :bump; }; };",
    ] {
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject: {rejected}"
        );
    }

    // Single-function emitter (callee_count == 0) rejects raw CALL records.
    let raw_call = vec![(1, 0, 5, 0), (58, 0, 0, 0), (59, 1, 0, 1)];
    assert!(emit_raw_ir(facade, &raw_call, 1, 0).is_empty());
}

fn check_wide_program_with_grid(
    facade: &BytecodeProgram,
    name: &str,
    params: &[Param],
    source: &str,
    grid: &[Vec<u8>],
) {
    let object = self_host_bytes(facade, "compile_program_symbol_object", source);
    assert!(!object.is_empty(), "{name}: wide program must be accepted");
    assert_eq!(&object[..4], b"\x7fELF", "{name}");

    let program = compile_source(source).expect("reference program must compile");
    let native = native_observations(name, &object, grid);
    assert_eq!(native.len(), grid.len(), "{name}");
    for (args, observed) in grid.iter().zip(native) {
        let expected = vm_observation(&program, params, args);
        assert_eq!(observed, expected, "{name}: args={args:?}");
    }
}

#[test]
fn self_host_wide_limits_and_builtin_reservation_match_vm() {
    use Param::{Bool, Word};
    let facade = facade();

    // 1. Source > 255 bytes AND IR records > 255 (140 additions -> ~282 IR records).
    let mut long_expr = String::from("%u8;\n// Wide source and >255 IR records test\n:f<a:word b:word> -> word {\n    a");
    for i in 1..=140u8 {
        long_expr.push_str(&format!(" {} +", (i % 7) + 1));
    }
    long_expr.push_str(" b ^;\n};");
    assert!(long_expr.len() > 600, "source must exceed 255 bytes");
    let grid_2: Vec<Vec<u8>> = vec![
        vec![0, 0],
        vec![1, 2],
        vec![42, 99],
        vec![200, 128],
        vec![255, 255],
    ];
    check_wide_program_with_grid(facade, "wide_ir_over_255", &[Word, Word], &long_expr, &grid_2);

    // 2. Multi-function linker with 18 functions (> 16) and > 255-byte source.
    let mut many_fns = String::from("%u8;\n");
    for i in 0..17u8 {
        if i == 0 {
            many_fns.push_str(":f0<x:word> -> word { x 1 +; };\n");
        } else {
            many_fns.push_str(&format!(
                ":f{i}<x:word> -> word {{ x :f{} {} +; }};\n",
                i - 1,
                (i % 5) + 1
            ));
        }
    }
    many_fns.push_str(":f<a:word> -> word { a :f16 :f0; };\n");
    assert!(many_fns.len() > 500, "18-function source must exceed 255 bytes");
    let grid_1: Vec<Vec<u8>> = vec![vec![0], vec![1], vec![17], vec![128], vec![255]];
    check_wide_program_with_grid(facade, "wide_18_functions", &[Word], &many_fns, &grid_1);

    // 3. 6 parameters (all System V integer arg registers: rdi..r9), both entry and callee.
    let six_param_src = "%u8;\n\
        :combine6<p0:word p1:word p2:word p3:word p4:word p5:bool> -> word {\n\
            p5 ?{ p0 p1 + p2 ^ p3 p4 - +; }:{ p0 p2 + p1 p3 ^ + p4 +; };\n\
        };\n\
        :f<a:word b:word c:word d:word e:word f:bool> -> word {\n\
            a b c d e f :combine6 e b c d a f :not :combine6 +;\n\
        };";
    let grid_6: Vec<Vec<u8>> = vec![
        vec![0, 0, 0, 0, 0, 0],
        vec![0, 0, 0, 0, 0, 1],
        vec![1, 2, 3, 4, 5, 0],
        vec![1, 2, 3, 4, 5, 1],
        vec![10, 20, 30, 40, 50, 0],
        vec![10, 20, 30, 40, 50, 1],
        vec![255, 128, 64, 32, 16, 0],
        vec![255, 128, 64, 32, 16, 1],
        vec![200, 100, 50, 25, 12, 1],
    ];
    check_wide_program_with_grid(
        facade,
        "wide_six_params",
        &[Word, Word, Word, Word, Word, Bool],
        six_param_src,
        &grid_6,
    );

    // 4. Bitwise ops (&, |, ^, <<, >>) including shift >= 8 trap E3001.
    let bitwise_src = "%u8; :f<a:word b:word> -> word { a b & a b | ^ a b 7 & << + a b >> ^; };";
    let bw_grid: Vec<Vec<u8>> = vec![
        vec![0, 0],
        vec![0xAA, 1],
        vec![0xF0, 3],
        vec![0x55, 7],
        vec![0x55, 8],   // shift trap E3001
        vec![255, 200],  // shift trap E3001
    ];
    check_wide_program_with_grid(facade, "wide_bitwise_shift", &[Word, Word], bitwise_src, &bw_grid);

    // 5. Legacy :inc / :double are normal user functions (not reserved builtins);
    //    real builtins (:dup, :drop, :swap, :not, :and, :or) are reserved.
    let inc_double_src = "%u8;\n\
        :inc<x:word> -> word { x 3 +; };\n\
        :double<x:word> -> word { x 2 *; };\n\
        :f<a:word> -> word { a :inc :double; };";
    check_wide_program_with_grid(facade, "wide_user_inc_double", &[Word], inc_double_src, &grid_1);

    for rejected in [
        // undefined :inc / :double must be rejected (no legacy implicit builtin in native pipeline)
        "%u8; :f<a:word> -> word { a :inc; };",
        "%u8; :f<a:word> -> word { a :double; };",
        // user redefinition of reserved builtins must be rejected
        "%u8; :dup<x:word> -> word { x; }; :f<a:word> -> word { a :dup; };",
        "%u8; :drop<x:word> -> word { x; }; :f<a:word> -> word { a :drop; };",
        "%u8; :swap<a:word b:word> -> word { a; }; :f<a:word> -> word { a a :swap; };",
        "%u8; :not<p:bool> -> bool { p; }; :f<p:bool> -> bool { p :not; };",
        "%u8; :and<a:bool b:bool> -> bool { a; }; :f<p:bool> -> bool { p p :and; };",
        "%u8; :or<a:bool b:bool> -> bool { a; }; :f<p:bool> -> bool { p p :or; };",
    ] {
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject reserved/undefined builtin case: {rejected}"
        );
    }
}

fn check_fixed_program_case(
    facade: &BytecodeProgram,
    name: &str,
    source: &str,
    cases: &[Vec<Value>],
) {
    let object = self_host_bytes(facade, "compile_program_symbol_object", source);
    assert!(!object.is_empty(), "{name}: fixed-width program must be accepted: {source}");
    assert_eq!(&object[..4], b"\x7fELF", "{name}");

    let dir = work_dir(name);
    let object_path = dir.join("f.o");
    std::fs::write(&object_path, &object).unwrap();
    let renamed = Command::new("objcopy")
        .arg("--redefine-sym")
        .arg("main=judecca_f")
        .arg(&object_path)
        .status()
        .expect("objcopy must be available");
    assert!(renamed.success());

    let mut rows = String::new();
    for args in cases {
        let mut cells: Vec<String> = args
            .iter()
            .map(|v| {
                let raw = match v {
                    Value::Word(x) => 0xa5a5_a500u64 | u64::from(*x),
                    Value::Bool(b) => 0xa5a5_a500u64 | u64::from(*b),
                    Value::U16(x) => 0xa5a5_a5a5_0000_0000u64 | u64::from(*x),
                    Value::U32(x) => 0xa5a5_a5a5_0000_0000u64 | u64::from(*x),
                    Value::U64(x) => *x,
                    other => panic!("unsupported fixed test arg {other:?}"),
                };
                format!("0x{raw:x}ULL")
            })
            .collect();
        cells.resize(6, "0xdeadbeefULL".to_owned());
        rows.push_str(&format!("{{{}}},\n", cells.join(",")));
    }
    let driver = format!(
        "#include <stdio.h>\n#include <stdint.h>\n\
         typedef struct {{ uint64_t rax, rdx; }} R;\n\
         extern R judecca_f(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);\n\
         static const uint64_t cases[][6] = {{\n{rows}}};\n\
         int main(void) {{\n\
           for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {{\n\
             const uint64_t *a = cases[i];\n\
             R r = judecca_f(a[0], a[1], a[2], a[3], a[4], a[5]);\n\
             printf(\"%llu %llu\\n\", (unsigned long long)r.rax, (unsigned long long)r.rdx);\n\
           }}\n\
           return 0;\n\
         }}\n"
    );
    let driver_path = dir.join("driver.c");
    std::fs::write(&driver_path, driver).unwrap();
    let binary = dir.join("driver");
    let built = Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&driver_path)
        .arg(&object_path)
        .output()
        .expect("cc must be available");
    assert!(built.status.success(), "link failed: {}", String::from_utf8_lossy(&built.stderr));
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "native driver crashed for {name}");
    let native: Vec<(u64, u64)> = String::from_utf8(run.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let mut parts = line.split(' ').map(|part| part.parse::<u64>().unwrap());
            (parts.next().unwrap(), parts.next().unwrap())
        })
        .collect();
    assert_eq!(native.len(), cases.len(), "{name}");

    let program = compile_source(source).expect("reference program must compile");
    for (args, observed) in cases.iter().zip(native) {
        let vm = run_function(&program, "f", args, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let expected = match vm.error {
            None => match vm.values.as_slice() {
                [Value::Word(x)] => (u64::from(*x), 0),
                [Value::Bool(b)] => (u64::from(*b), 0),
                [Value::U16(x)] => (u64::from(*x), 0),
                [Value::U32(x)] => (u64::from(*x), 0),
                [Value::U64(x)] => (*x, 0),
                other => panic!("unexpected VM result {other:?}"),
            },
            Some(err) => {
                assert_eq!(err.code, "E3001", "expected E3001 trap for {name}");
                (0x3001, 1)
            }
        };
        assert_eq!(observed, expected, "{name}: args={args:?}");
    }
}

#[test]
fn self_host_fixed_width_u16_u32_u64_match_vm() {
    let facade = facade();

    // u16 arithmetic, bitwise, shift, div/rem traps, compare, conversions
    let u16_arith = "%u8; :f<a:u16 b:u16> -> u16 { a b :u16_add a b :u16_sub :u16_xor a b :u16_mul :u16_add a b :u16_and :u16_or; };";
    let u16_pairs: Vec<Vec<Value>> = [0u16, 1, 255, 256, 32768, 65535]
        .iter()
        .flat_map(|&a| [0u16, 1, 7, 256, 65535].iter().map(move |&b| vec![Value::U16(a), Value::U16(b)]))
        .collect();
    check_fixed_program_case(facade, "u16_arith", u16_arith, &u16_pairs);

    let u16_div_sh = "%u8; :f<a:u16 b:u16 s:u16> -> u16 { a b :u16_div a b :u16_rem :u16_add s :u16_shl s :u16_shr; };";
    check_fixed_program_case(
        facade,
        "u16_div_sh",
        u16_div_sh,
        &[
            vec![Value::U16(50000), Value::U16(300), Value::U16(3)],
            vec![Value::U16(65535), Value::U16(257), Value::U16(15)],
            vec![Value::U16(100), Value::U16(0), Value::U16(1)],     // div 0 trap
            vec![Value::U16(100), Value::U16(7), Value::U16(16)],    // shift >= 16 trap
        ],
    );

    let u16_cmp_conv = "%u8;\n\
        :f<a:u16 b:u16 w:word> -> word {\n\
            [wb::w :u16_from_word];\n\
            a b :u16_lt ?{ a wb :u16_add; }:{ a b :u16_ge ?{ b; }:{ a b :u16_eq ?{ wb; }:{ a; }; }; } :u16_to_word;\n\
        };";
    check_fixed_program_case(
        facade,
        "u16_cmp_conv",
        u16_cmp_conv,
        &[
            vec![Value::U16(10), Value::U16(20), Value::Word(5)],
            vec![Value::U16(200), Value::U16(300), Value::Word(100)], // 300 > 255 -> u16_to_word E3001
            vec![Value::U16(500), Value::U16(42), Value::Word(1)],
            vec![Value::U16(500), Value::U16(500), Value::Word(1)],   // 500 > 255 -> E3001
        ],
    );

    // u32 arithmetic, div/rem/shift traps, compare, conversions, multi-fn call
    let u32_src = "%u8;\n\
        :mix32<x:u32 y:u32> -> u32 { x y :u32_add x y :u32_mul :u32_xor x y :u32_sub :u32_add; };\n\
        :f<a:u32 b:u32 s:u32> -> u32 {\n\
            a b :u32_lt ?{ a b :mix32 s :u32_shl; }:{ a b :u32_div s :u32_shr; };\n\
        };";
    check_fixed_program_case(
        facade,
        "u32_ops",
        u32_src,
        &[
            vec![Value::U32(10), Value::U32(20), Value::U32(4)],
            vec![Value::U32(0xFFFF_FFF0), Value::U32(0xFFFF_FFFF), Value::U32(31)],
            vec![Value::U32(1_000_000), Value::U32(333), Value::U32(5)],
            vec![Value::U32(100), Value::U32(0), Value::U32(1)],      // div 0 trap
            vec![Value::U32(10), Value::U32(20), Value::U32(32)],     // shift >= 32 trap
        ],
    );

    let u32_conv = "%u8; :f<a:u32 w:word> -> word { a w :u32_from_word :u32_add :u32_to_word; };";
    check_fixed_program_case(
        facade,
        "u32_conv",
        u32_conv,
        &[
            vec![Value::U32(100), Value::Word(55)],
            vec![Value::U32(200), Value::Word(55)],
            vec![Value::U32(200), Value::Word(56)],          // 256 -> E3001
            vec![Value::U32(0x1000_0000), Value::Word(0)],   // >255 -> E3001
        ],
    );

    // u64 arithmetic, div/rem/shift traps, compare, conversions
    let u64_src = "%u8;\n\
        :f<a:u64 b:u64 s:u64> -> u64 {\n\
            a b :u64_gt ?{ a b :u64_div a b :u64_rem :u64_xor s :u64_shr; }:{ a b :u64_mul a b :u64_sub :u64_add s :u64_shl; };\n\
        };";
    check_fixed_program_case(
        facade,
        "u64_ops",
        u64_src,
        &[
            vec![Value::U64(0x1234_5678_9ABC_DEF0), Value::U64(0x1_0001), Value::U64(7)],
            vec![Value::U64(100), Value::U64(u64::MAX), Value::U64(63)],
            vec![Value::U64(u64::MAX), Value::U64(u64::MAX), Value::U64(0)],
            vec![Value::U64(100), Value::U64(0), Value::U64(1)],      // div 0 trap
            vec![Value::U64(10), Value::U64(20), Value::U64(64)],     // shift >= 64 trap
        ],
    );

    let u64_conv = "%u8; :f<a:u64 w:word> -> word { a w :u64_from_word :u64_add :u64_to_word; };";
    check_fixed_program_case(
        facade,
        "u64_conv",
        u64_conv,
        &[
            vec![Value::U64(250), Value::Word(5)],
            vec![Value::U64(250), Value::Word(6)],                     // 256 -> E3001
            vec![Value::U64(0x8000_0000_0000_0000), Value::Word(0)],   // high-bit > 255 -> E3001
        ],
    );

    // Type mismatch and reserved fixed-width builtin redefinition must be rejected.
    for rejected in [
        "%u8; :f<a:u16 b:u32> -> u16 { a b :u16_add; };",
        "%u8; :f<a:word> -> word { a :u16_to_word; };",
        "%u8; :f<a:u16> -> u16 { a 1 +; };",
        "%u8; :u16_add<a:u16 b:u16> -> u16 { a; }; :f<a:u16> -> u16 { a a :u16_add; };",
    ] {
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject invalid fixed-width case: {rejected}"
        );
    }
}

fn resolve_native_runtime_symbol(name: &str) -> u64 {
    use judecca::native_runtime::*;
    let addr = match name {
        "judecca_native_last_error" => judecca_native_last_error as *const () as usize,
        "judecca_native_output" => judecca_native_output as *const () as usize,
        "judecca_native_bytes_new" => judecca_native_bytes_new as *const () as usize,
        "judecca_native_bytes_len" => judecca_native_bytes_len as *const () as usize,
        "judecca_native_bytes_len_u16" => judecca_native_bytes_len_u16 as *const () as usize,
        "judecca_native_bytes_get" => judecca_native_bytes_get as *const () as usize,
        "judecca_native_bytes_set" => judecca_native_bytes_set as *const () as usize,
        "judecca_native_bytes_free" => judecca_native_bytes_free as *const () as usize,
        "judecca_native_array_new" => judecca_native_array_new as *const () as usize,
        "judecca_native_array_len" => judecca_native_array_len as *const () as usize,
        "judecca_native_array_get" => judecca_native_array_get as *const () as usize,
        "judecca_native_array_set" => judecca_native_array_set as *const () as usize,
        "judecca_native_array_free" => judecca_native_array_free as *const () as usize,
        "judecca_native_array_u16_new" => judecca_native_array_u16_new as *const () as usize,
        "judecca_native_array_u16_len" => judecca_native_array_u16_len as *const () as usize,
        "judecca_native_array_u16_get" => judecca_native_array_u16_get as *const () as usize,
        "judecca_native_array_u16_set" => judecca_native_array_u16_set as *const () as usize,
        "judecca_native_array_u16_free" => judecca_native_array_u16_free as *const () as usize,
        "judecca_native_array_u32_new" => judecca_native_array_u32_new as *const () as usize,
        "judecca_native_array_u32_len" => judecca_native_array_u32_len as *const () as usize,
        "judecca_native_array_u32_get" => judecca_native_array_u32_get as *const () as usize,
        "judecca_native_array_u32_set" => judecca_native_array_u32_set as *const () as usize,
        "judecca_native_array_u32_free" => judecca_native_array_u32_free as *const () as usize,
        "judecca_native_array_u64_new" => judecca_native_array_u64_new as *const () as usize,
        "judecca_native_array_u64_len" => judecca_native_array_u64_len as *const () as usize,
        "judecca_native_array_u64_get" => judecca_native_array_u64_get as *const () as usize,
        "judecca_native_array_u64_set" => judecca_native_array_u64_set as *const () as usize,
        "judecca_native_array_u64_free" => judecca_native_array_u64_free as *const () as usize,
        "judecca_native_u16_to_bytes" => judecca_native_u16_to_bytes as *const () as usize,
        "judecca_native_u32_to_bytes" => judecca_native_u32_to_bytes as *const () as usize,
        "judecca_native_u64_to_bytes" => judecca_native_u64_to_bytes as *const () as usize,
        "judecca_native_u16_from_bytes" => judecca_native_u16_from_bytes as *const () as usize,
        "judecca_native_u32_from_bytes" => judecca_native_u32_from_bytes as *const () as usize,
        "judecca_native_u64_from_bytes" => judecca_native_u64_from_bytes as *const () as usize,
        "judecca_native_utf8_valid" => judecca_native_utf8_valid as *const () as usize,
        "judecca_native_utf8_from_bytes" => judecca_native_utf8_from_bytes as *const () as usize,
        "judecca_native_utf8_len" => judecca_native_utf8_len as *const () as usize,
        "judecca_native_utf8_byte_len" => judecca_native_utf8_byte_len as *const () as usize,
        "judecca_native_utf8_to_bytes" => judecca_native_utf8_to_bytes as *const () as usize,
        "judecca_native_utf8_free" => judecca_native_utf8_free as *const () as usize,
        other => panic!("unexpected external symbol in ELF object: {other}"),
    };
    addr as u64
}

fn run_relocated_elf_with_memory(
    object: &[u8],
    args: &[u64; 6],
    ctx: &mut judecca::native_runtime::NativeMemoryContext,
) -> (u64, u64) {
    assert_eq!(&object[..4], b"\x7fELF");
    let shoff = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(object[60..62].try_into().unwrap()) as usize;
    let sec_range = |idx: usize| -> (usize, usize) {
        let h = shoff + idx * 64;
        let off = u64::from_le_bytes(object[h + 24..h + 32].try_into().unwrap()) as usize;
        let sz = u64::from_le_bytes(object[h + 32..h + 40].try_into().unwrap()) as usize;
        (off, sz)
    };
    let (text_off, text_sz) = sec_range(1);
    let (str_off, str_sz) = sec_range(3);
    let (sym_off, sym_sz) = sec_range(4);
    let strtab = &object[str_off..str_off + str_sz];

    let mut relocs: Vec<(usize, u64)> = Vec::new();
    if shnum >= 6 {
        let (rela_off, rela_sz) = sec_range(5);
        for i in 0..(rela_sz / 24) {
            let e = rela_off + i * 24;
            let r_offset = u64::from_le_bytes(object[e..e + 8].try_into().unwrap()) as usize;
            let r_info = u64::from_le_bytes(object[e + 8..e + 16].try_into().unwrap());
            let r_type = (r_info & 0xffff_ffff) as u32;
            let sym_idx = (r_info >> 32) as usize;
            assert_eq!(r_type, 4, "expected R_X86_64_PLT32");
            assert!(sym_idx * 24 + 24 <= sym_sz);
            let st_name =
                u32::from_le_bytes(object[sym_off + sym_idx * 24..sym_off + sym_idx * 24 + 4].try_into().unwrap())
                    as usize;
            let end = strtab[st_name..].iter().position(|&b| b == 0).unwrap();
            let sym_name = std::str::from_utf8(&strtab[st_name..st_name + end]).unwrap();
            relocs.push((r_offset, resolve_native_runtime_symbol(sym_name)));
        }
    }

    // Allocate RWX page: [.text][pad to 16][12-byte trampolines...]
    let tramp_base = (text_sz + 15) & !15;
    let total_sz = ((tramp_base + relocs.len() * 12 + 4095) / 4096) * 4096;
    extern "C" {
        fn mmap(
            addr: *mut std::ffi::c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut std::ffi::c_void;
        fn munmap(addr: *mut std::ffi::c_void, len: usize) -> i32;
    }
    const PROT_RWX: i32 = 1 | 2 | 4;
    const MAP_PRIVATE_ANON: i32 = 0x02 | 0x20;
    let mem = unsafe { mmap(std::ptr::null_mut(), total_sz, PROT_RWX, MAP_PRIVATE_ANON, -1, 0) };
    assert!(!mem.is_null() && mem as isize != -1, "mmap failed");

    let buf = unsafe { std::slice::from_raw_parts_mut(mem as *mut u8, total_sz) };
    buf[..text_sz].copy_from_slice(&object[text_off..text_off + text_sz]);
    for (i, &(r_offset, target_addr)) in relocs.iter().enumerate() {
        let t_off = tramp_base + i * 12;
        // mov rax, imm64; jmp rax
        buf[t_off] = 0x48;
        buf[t_off + 1] = 0xb8;
        buf[t_off + 2..t_off + 10].copy_from_slice(&target_addr.to_le_bytes());
        buf[t_off + 10] = 0xff;
        buf[t_off + 11] = 0xe0;
        let rel32 = (t_off as i64 - (r_offset as i64 + 4)) as i32;
        buf[r_offset..r_offset + 4].copy_from_slice(&rel32.to_le_bytes());
    }

    let entry = mem as usize;
    let ctx_ptr = ctx as *mut judecca::native_runtime::NativeMemoryContext as u64;
    let out_rax: u64;
    let out_rdx: u64;
    unsafe {
        std::arch::asm!(
            "push r12",
            "sub rsp, 8",
            "mov r12, {ctx}",
            "call rax",
            "add rsp, 8",
            "pop r12",
            ctx = in(reg) ctx_ptr,
            inout("rax") entry as u64 => out_rax,
            inout("rdi") args[0] => _,
            inout("rsi") args[1] => _,
            inout("rdx") args[2] => out_rdx,
            inout("rcx") args[3] => _,
            inout("r8") args[4] => _,
            inout("r9") args[5] => _,
            inout("r10") 0u64 => _,
            inout("r11") 0u64 => _,
            clobber_abi("C"),
        );
        munmap(mem, total_sz);
    }
    (out_rax, out_rdx)
}

fn check_memory_program_case(
    facade: &BytecodeProgram,
    name: &str,
    source: &str,
    cases: &[Vec<Value>],
) {
    let object = self_host_bytes(facade, "compile_program_symbol_object", source);
    assert!(!object.is_empty(), "{name}: memory program must be accepted: {source}");

    // Verify ELF object structure with readelf once per case.
    let dir = work_dir(name);
    let obj_path = dir.join("f.o");
    std::fs::write(&obj_path, &object).unwrap();
    let readelf = Command::new("readelf")
        .args(["-h", "-S", "-s", "-r"])
        .arg(&obj_path)
        .output()
        .expect("readelf must be available");
    assert!(readelf.status.success(), "{name}: readelf failed");
    assert!(
        !String::from_utf8_lossy(&readelf.stderr).contains("Warning"),
        "{name}: readelf warning: {}",
        String::from_utf8_lossy(&readelf.stderr)
    );

    let program = compile_source(source).expect("reference program must compile");
    for args in cases {
        let mut raw_args = [0u64; 6];
        for (i, v) in args.iter().enumerate() {
            raw_args[i] = match v {
                Value::Word(x) => u64::from(*x),
                Value::Bool(b) => u64::from(*b),
                Value::U16(x) => u64::from(*x),
                Value::U32(x) => u64::from(*x),
                Value::U64(x) => *x,
                other => panic!("unsupported arg {other:?}"),
            };
        }
        let mut ctx = judecca::native_runtime::NativeMemoryContext::new();
        let (rax, rdx) = run_relocated_elf_with_memory(&object, &raw_args, &mut ctx);
        let native_out = ctx.output_snapshot();

        let empty_store = RegionStore::new(RegionId(0));
        let vm = run_function_with_memory(
            &program,
            "f",
            args,
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &empty_store.snapshot(),
        );
        let expected = match &vm.error {
            None => match vm.values.as_slice() {
                [Value::Word(x)] => (u64::from(*x), 0),
                [Value::Bool(b)] => (u64::from(*b), 0),
                [Value::U16(x)] => (u64::from(*x), 0),
                [Value::U32(x)] => (u64::from(*x), 0),
                [Value::U64(x)] => (*x, 0),
                other => panic!("unexpected VM result {other:?}"),
            },
            Some(err) => {
                let code = match err.code.as_str() {
                    "E3001" => 0x3001,
                    "E3101" => 0x3101,
                    "E6001" => 0x6001,
                    other => panic!("unexpected VM error code {other} for {name}"),
                };
                (code, 1)
            }
        };
        assert_eq!((rax, rdx), expected, "{name}: args={args:?}");
        if rdx == 0 {
            assert_eq!(native_out, vm.output, "{name}: output mismatch for args={args:?}");
        }
    }
}

#[test]
fn self_host_memory_bytes_and_arrays_match_vm() {
    let facade = facade();

    // 1. bytes: new, set, get, len, free + bounds trap
    let bytes_src = "%u8;\n\
        :f<n:word idx:word val:word> -> word {\n\
            [b::n :bytes_new];\n\
            b idx val :bytes_set;\n\
            [got::b idx :bytes_get];\n\
            [l::b :bytes_len];\n\
            b :bytes_free;\n\
            got l +;\n\
        };";
    check_memory_program_case(
        facade,
        "mem_bytes_basic",
        bytes_src,
        &[
            vec![Value::Word(4), Value::Word(0), Value::Word(42)],
            vec![Value::Word(16), Value::Word(15), Value::Word(200)],
            vec![Value::Word(4), Value::Word(4), Value::Word(1)],   // OOB trap E3101
            vec![Value::Word(0), Value::Word(0), Value::Word(1)],   // OOB trap E3101
        ],
    );

    // 2. bytes_u16 (>255-byte allocation, u16 indexing & len)
    let bytes_u16_src = "%u8;\n\
        :f<n:u16 idx:u16 val:word> -> u16 {\n\
            [b::n :bytes_new_u16];\n\
            b idx val :bytes_set_u16;\n\
            [got::b idx :bytes_get_u16 :u16_from_word];\n\
            [l::b :bytes_len_u16];\n\
            b :bytes_free;\n\
            got l :u16_add;\n\
        };";
    check_memory_program_case(
        facade,
        "mem_bytes_u16",
        bytes_u16_src,
        &[
            vec![Value::U16(300), Value::U16(299), Value::Word(77)],
            vec![Value::U16(1024), Value::U16(512), Value::Word(13)],
            vec![Value::U16(300), Value::U16(300), Value::Word(1)], // OOB E3101
        ],
    );

    // 3. array (word), array_u16, array_u32, array_u64 + passing handles across functions
    let array_all_src = "%u8;\n\
        :sum_arr<a:array i:word j:word> -> word { a i :array_get a j :array_get +; };\n\
        :f<x:word y:u16 z:u32 w:u64> -> u64 {\n\
            [a::4 :array_new];\n\
            a 0 x :array_set;\n\
            a 1 x 3 + :array_set;\n\
            [s0::a 0 1 :sum_arr :u64_from_word];\n\
            a :array_free;\n\
            [a16::3 :array_u16_new];\n\
            a16 2 y :array_u16_set;\n\
            [v16::a16 2 :array_u16_get];\n\
            [l16::a16 :array_u16_len];\n\
            a16 :array_u16_free;\n\
            [a32::3 :array_u32_new];\n\
            a32 1 z :array_u32_set;\n\
            [v32::a32 1 :array_u32_get];\n\
            a32 :array_u32_free;\n\
            [a64::2 :array_u64_new];\n\
            a64 0 w :array_u64_set;\n\
            [v64::a64 0 :array_u64_get];\n\
            a64 :array_u64_free;\n\
            s0 v64 :u64_add l16 :u64_from_word :u64_add;\n\
        };";
    check_memory_program_case(
        facade,
        "mem_typed_arrays",
        array_all_src,
        &[
            vec![Value::Word(10), Value::U16(500), Value::U32(100_000), Value::U64(0x1234_5678_9ABC)],
            vec![Value::Word(250), Value::U16(65535), Value::U32(u32::MAX), Value::U64(u64::MAX)],
        ],
    );

    // 4. Lifetime & bounds traps: use-after-free, double-free, and array OOB -> E3101
    let uaf_src = "%u8; :f<x:word> -> word { [b::4 :bytes_new]; b 0 x :bytes_set; b :bytes_free; b 0 :bytes_get; };";
    check_memory_program_case(facade, "mem_use_after_free", uaf_src, &[vec![Value::Word(9)]]);

    let arr_oob_src = "%u8;\n\
        :f<n:word idx:word val:word> -> word {\n\
            [a::n :array_new];\n\
            a idx val :array_set;\n\
            [got::a idx :array_get];\n\
            a :array_free;\n\
            got;\n\
        };";
    check_memory_program_case(
        facade,
        "mem_array_bounds",
        arr_oob_src,
        &[
            vec![Value::Word(4), Value::Word(0), Value::Word(77)],
            vec![Value::Word(4), Value::Word(3), Value::Word(255)],
            vec![Value::Word(4), Value::Word(4), Value::Word(1)],   // array_set OOB E3101
            vec![Value::Word(0), Value::Word(0), Value::Word(1)],   // empty array OOB E3101
        ],
    );

    let arr_uaf_src = "%u8; :f<x:word> -> word { [a::4 :array_new]; a 0 x :array_set; a :array_free; a 0 :array_get; };";
    check_memory_program_case(facade, "mem_array_use_after_free", arr_uaf_src, &[vec![Value::Word(9)]]);

    let dfree_src = "%u8; :f<x:word> -> word { [a::2 :array_new]; a :array_free; a :array_free; x; };";
    check_memory_program_case(facade, "mem_double_free", dfree_src, &[vec![Value::Word(9)]]);

    // 5. Snapshot allows read (bytes_get/len), rejects mutation (bytes_new/set/free)
    let snap_read_src = "%u8; :f<x:word> -> word { [b::4 :bytes_new]; b 1 x :bytes_set; [r::@{ b 1 :bytes_get b :bytes_len +; }]; b :bytes_free; r; };";
    check_memory_program_case(facade, "mem_snap_read", snap_read_src, &[vec![Value::Word(42)]]);

    for rejected in [
        "%u8; :f<x:word> -> word { @{ [b::4 :bytes_new]; b :bytes_free; x; }; };",
        "%u8; :f<x:word> -> word { [b::4 :bytes_new]; @{ b 0 x :bytes_set; }; b :bytes_free; x; };",
        "%u8; :f<x:word> -> word { [b::4 :bytes_new]; @{ b :bytes_free; }; x; };",
        "%u8; :bytes_new<n:word> -> word { n; }; :f<n:word> -> word { n :bytes_new; };",
    ] {
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject invalid memory case: {rejected}"
        );
    }
}

#[test]
fn self_host_records_and_output_match_vm() {
    let facade = facade();

    // 1. Anonymous 2-field record: make, first, second, with_first, with_second, get (+ OOB trap E3001)
    let anon_rec_src = "%u8;\n\
        :bump_pair<p:record d:word> -> record {\n\
            p p :record_first d + :record_with_first\n\
            p :record_second d 2 * + :record_with_second;\n\
        };\n\
        :f<a:word b:word idx:word> -> word {\n\
            [p::a b :record_make];\n\
            [q::p 3 :bump_pair];\n\
            q idx :record_get;\n\
        };";
    check_memory_program_case(
        facade,
        "rec_anon_pair",
        anon_rec_src,
        &[
            vec![Value::Word(10), Value::Word(20), Value::Word(0)],
            vec![Value::Word(10), Value::Word(20), Value::Word(1)],
            vec![Value::Word(254), Value::Word(252), Value::Word(0)],
            vec![Value::Word(254), Value::Word(252), Value::Word(1)],
            vec![Value::Word(10), Value::Word(20), Value::Word(2)],   // E3001 OOB
            vec![Value::Word(10), Value::Word(20), Value::Word(255)], // E3001 OOB
        ],
    );

    // 2. Named record schema (3 fields + 8 fields, passed/returned across functions, with_* mutation)
    let named_rec_src = "%u8;\n\
        record Point { x:word; y:word; z:word; };\n\
        record IR8 { a:word; b:word; c:word; d:word; e:word; f:word; g:word; h:word; };\n\
        :shift_pt<p:Point dx:word> -> Point {\n\
            p p :Point_x dx + :Point_with_x;\n\
        };\n\
        :f<x:word y:word z:word> -> word {\n\
            [p::x y z :Point_make 5 :shift_pt];\n\
            [r::x y z 1 2 3 4 5 :IR8_make];\n\
            [r2::r p :Point_x :IR8_with_h];\n\
            p :Point_x p :Point_y + p :Point_z + r2 :IR8_h ^ r2 :IR8_g +;\n\
        };";
    check_memory_program_case(
        facade,
        "rec_named_schemas",
        named_rec_src,
        &[
            vec![Value::Word(0), Value::Word(0), Value::Word(0)],
            vec![Value::Word(7), Value::Word(11), Value::Word(19)],
            vec![Value::Word(253), Value::Word(128), Value::Word(255)],
        ],
    );

    // 3. Output ('!') in straight-line, branch, repeat, and callee
    let out_src = "%u8;\n\
        :emit2<a:word b:word> -> word { a !; b !; a b +; };\n\
        :f<n:word base:word flag:bool> -> word {\n\
            [cur::base];\n\
            flag ?{ cur 1 + !; }:{ cur 2 + !; };\n\
            4 #{\n\
                cur !;\n\
                cur n + -> cur;\n\
            };\n\
            cur base :emit2;\n\
        };";
    check_memory_program_case(
        facade,
        "output_ops",
        out_src,
        &[
            vec![Value::Word(1), Value::Word(65), Value::Bool(true)],
            vec![Value::Word(3), Value::Word(10), Value::Bool(false)],
            vec![Value::Word(100), Value::Word(200), Value::Bool(true)],
        ],
    );

    // 4. Rejections: '!' inside snapshot, schema mismatch, redefining record builtins
    for rejected in [
        "%u8; :f<x:word> -> word { @{ x !; }; x; };",
        "%u8; record A { x:word; }; record B { x:word; }; :g<a:A> -> word { a :A_x; }; :f<x:word> -> word { x :B_make :g; };",
        "%u8; :record_make<a:word b:word> -> word { a; }; :f<a:word> -> word { a a :record_make; };",
        "%u8; record P { x:word; }; :P_make<x:word> -> word { x; }; :f<x:word> -> word { x :P_make; };",
    ] {
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject invalid record/output case: {rejected}"
        );
    }
}

#[test]
fn self_host_bootstrap_prep_compiles_lexer_kernel_and_matches_vm() {
    let facade = facade();
    let lexer_full = std::fs::read_to_string("compiler-self/lexer.jud")
        .expect("compiler-self/lexer.jud must exist");

    // Extract the first 5 functions (is_digit..count_digits) verbatim from compiler-self/lexer.jud.
    let marker = "// Per-byte token classes";
    let kernel_src = lexer_full
        .split(marker)
        .next()
        .expect("lexer kernel marker must exist");
    assert!(kernel_src.len() > 1000, "real self-host lexer kernel slice");

    // Compile the real self-host source file slice with the self-host native compiler!
    let object = self_host_bytes(facade, "compile_program_symbol_object", kernel_src);
    assert!(
        !object.is_empty(),
        "self-host compiler must compile compiler-self/lexer.jud kernel slice"
    );
    assert_eq!(&object[..4], b"\x7fELF");

    // Verify with readelf (no warnings).
    let dir = work_dir("bootstrap_lexer_kernel");
    let obj_path = dir.join("lexer_kernel.o");
    std::fs::write(&obj_path, &object).unwrap();
    let readelf = Command::new("readelf")
        .args(["-h", "-S", "-s", "-r"])
        .arg(&obj_path)
        .output()
        .expect("readelf must be available");
    assert!(readelf.status.success());
    assert!(
        !String::from_utf8_lossy(&readelf.stderr).contains("Warning"),
        "readelf warning: {}",
        String::from_utf8_lossy(&readelf.stderr)
    );

    // Execute the self-host-compiled `count_digits` (entry function) and compare with VM!
    let program = compile_source(kernel_src).expect("reference VM must compile lexer kernel");
    for sample in [
        b"" as &[u8],
        b"abc",
        b"%u8; :f<a:word> -> word { a 123 + 45 *; };",
        b"0123456789 9876543210",
    ] {
        let mut store = RegionStore::new(RegionId(0));
        let handle = store.alloc(sample.to_vec()).unwrap();
        let snap = store.snapshot();

        let mut ctx = judecca::native_runtime::NativeMemoryContext::from_snapshot(snap.clone())
            .expect("native memory context from snapshot");
        let raw_handle =
            ((u64::from(handle.raw().generation) << 32) | u64::from(handle.raw().object)) as u64;
        let (rax, rdx) =
            run_relocated_elf_with_memory(&object, &[raw_handle, 0, 0, 0, 0, 0], &mut ctx);

        let vm = run_function_with_memory(
            &program,
            "count_digits",
            &[Value::Bytes(handle.raw())],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &snap,
        );
        assert_eq!(vm.error, None);
        let Value::Word(expected) = vm.values[0] else {
            panic!("count_digits must return word");
        };
        assert_eq!((rax, rdx), (u64::from(expected), 0), "sample={sample:?}");
    }
}

/// Write `modules` (name, source) as `<name>.jud` files and pack the same bytes
/// into the self-host bundle format (module 0 = root).
fn write_module_bundle(dir_name: &str, modules: &[(&str, &str)]) -> (PathBuf, Vec<u8>) {
    let dir = work_dir(dir_name);
    let mut bundle = vec![modules.len() as u8];
    for (name, source) in modules {
        std::fs::write(dir.join(format!("{name}.jud")), source).unwrap();
        bundle.push(name.len() as u8);
        bundle.extend_from_slice(name.as_bytes());
        bundle.extend_from_slice(&(source.len() as u16).to_le_bytes());
        bundle.extend_from_slice(source.as_bytes());
    }
    (dir.join(format!("{}.jud", modules[0].0)), bundle)
}

fn self_host_bundle_object(facade: &BytecodeProgram, bundle: &[u8]) -> Vec<u8> {
    let mut store = RegionStore::new(RegionId(0));
    let handle = store.alloc(bundle.to_vec()).unwrap();
    let result = run_function_with_memory(
        facade,
        "compile_bundle_symbol_object",
        &[Value::Bytes(handle.raw())],
        0,
        0,
        DEFAULT_FUEL,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert_eq!(result.error, None, "bundle compile must not trap");
    let Value::Bytes(output) = result.values[0] else {
        panic!("compile_bundle_symbol_object must return bytes");
    };
    let memory = RegionStore::from_snapshot(
        result.memory,
        judecca::memory::DEFAULT_MAX_OBJECTS,
        judecca::MAX_LOGICAL_HEAP,
    )
    .unwrap();
    memory
        .as_slice(TypedHandle::<u8>::from_raw(output))
        .unwrap()
        .to_vec()
}

#[test]
fn self_host_bundle_import_loader_matches_vm() {
    let facade = facade();

    // Diamond import graph: root -> {util, math}, util -> math. Bundle order is
    // deliberately not topological; the reference loader reads the same files.
    let math = "%u8;\n// math module\n:inc<x:word> -> word { x 1 +; };\n:twice<x:word> -> word { x x +; };\n";
    let util = "%u8;\nimport math;\n\n:bump<x:word d:word> -> word { x :inc d +; };\n";
    let root = "%u8;\nimport util;\nimport math;\n\n:f<a:word b:word> -> word { a b :bump :twice a :inc ^; };\n";
    let (root_path, bundle) =
        write_module_bundle("bundle_diamond", &[("main", root), ("util", util), ("math", math)]);
    let object = self_host_bundle_object(facade, &bundle);
    assert!(!object.is_empty(), "diamond bundle must link and compile");
    assert_eq!(&object[..4], b"\x7fELF");
    let program = compile_path(&root_path).expect("reference loader must accept the same files");
    let params = [Param::Word, Param::Word];
    let grid = argument_grid(&params);
    let native = native_observations("bundle_diamond_native", &object, &grid);
    assert_eq!(native.len(), grid.len());
    for (args, observed) in grid.iter().zip(native) {
        assert_eq!(observed, vm_observation(&program, &params, args), "args={args:?}");
    }

    // Records declared in an imported module are visible to the root, as in
    // the reference loader's merged record table.
    let geo = "%u8;\nrecord Pt { x:word; y:word; };\n:pt_sum<p:Pt> -> word { p :Pt_x p :Pt_y +; };\n";
    let root2 = "%u8;\nimport geo;\n:f<a:word b:word> -> word { a b :Pt_make :pt_sum 3 *; };\n";
    let (root2_path, bundle2) = write_module_bundle("bundle_record", &[("main", root2), ("geo", geo)]);
    let object2 = self_host_bundle_object(facade, &bundle2);
    assert!(!object2.is_empty(), "record bundle must link and compile");
    let program2 = compile_path(&root2_path).unwrap();
    for args in [[0u8, 0], [1, 2], [100, 27], [255, 255]] {
        let mut ctx = judecca::native_runtime::NativeMemoryContext::new();
        let observed = run_relocated_elf_with_memory(
            &object2,
            &[u64::from(args[0]), u64::from(args[1]), 0, 0, 0, 0],
            &mut ctx,
        );
        assert_eq!(observed, vm_observation(&program2, &params, &args), "record args={args:?}");
    }

    // Rejections: every graph the reference loader rejects is also rejected.
    let ok_leaf = "%u8;\n:g<x:word> -> word { x; };\n";
    let rejected: [(&str, Vec<(&str, &str)>); 5] = [
        ("bundle_missing", vec![("main", "%u8;\nimport nowhere;\n:f<a:word b:word> -> word { a; };\n")]),
        (
            "bundle_cycle",
            vec![
                ("main", "%u8;\nimport a;\n:f<a:word b:word> -> word { a; };\n"),
                ("a", "%u8;\nimport b;\n:ga<x:word> -> word { x; };\n"),
                ("b", "%u8;\nimport a;\n:gb<x:word> -> word { x; };\n"),
            ],
        ),
        (
            "bundle_dup_import",
            vec![
                ("main", "%u8;\nimport leaf;\nimport leaf;\n:f<a:word b:word> -> word { a :g; };\n"),
                ("leaf", ok_leaf),
            ],
        ),
        ("bundle_self", vec![("main", "%u8;\nimport main;\n:f<a:word b:word> -> word { a; };\n")]),
        (
            "bundle_dup_fn",
            vec![
                ("main", "%u8;\nimport leaf;\n:g<x:word> -> word { x; };\n:f<a:word b:word> -> word { a :g; };\n"),
                ("leaf", ok_leaf),
            ],
        ),
    ];
    for (name, modules) in &rejected {
        let (path, bundle) = write_module_bundle(name, modules);
        assert!(compile_path(&path).is_err(), "{name}: reference loader must reject");
        assert!(
            self_host_bundle_object(facade, &bundle).is_empty(),
            "{name}: self-host loader must reject"
        );
    }

    // Host-level malformed bundles (no reference equivalent): a module the
    // root never imports, duplicate module names, and a truncated bundle.
    let (_, unreached) = write_module_bundle(
        "bundle_unreached",
        &[("main", "%u8;\n:f<a:word b:word> -> word { a; };\n"), ("leaf", ok_leaf)],
    );
    assert!(self_host_bundle_object(facade, &unreached).is_empty());
    let (_, dup_names) = write_module_bundle(
        "bundle_dup_names",
        &[("main", "%u8;\nimport leaf;\n:f<a:word b:word> -> word { a :g; };\n"), ("leaf", ok_leaf), ("leaf", ok_leaf)],
    );
    assert!(self_host_bundle_object(facade, &dup_names).is_empty());
    let truncated = &bundle[..bundle.len() - 1];
    assert!(self_host_bundle_object(facade, truncated).is_empty());
}

#[test]
fn self_host_void_functions_match_vm() {
    let facade = facade();
    // Functions without a return value: output side effects, early branches,
    // repeats, void-calls-void chains, and buffer mutation through a handle.
    let src = "%u8;\n\
        :emit_pair<a:word b:word> { a !; b !; };\n\
        :emit_if<x:word> { x 100 > ?{ x !; }:{ x 1 + :drop; }; };\n\
        :emit_run<x:word n:word> { [c::x]; 3 #{ c n :emit_pair; c 1 + -> c; }; x :emit_if; };\n\
        :fill<b:bytes v:word> { b 0 v :bytes_set; b 1 v 1 + :bytes_set; };\n\
        :f<x:word n:word> -> word {\n\
            x n :emit_run;\n\
            [b::2 :bytes_new];\n\
            b x :fill;\n\
            [r::b 0 :bytes_get b 1 :bytes_get +];\n\
            b :bytes_free;\n\
            r;\n\
        };";
    check_memory_program_case(
        facade,
        "void_fns",
        src,
        &[
            vec![Value::Word(0), Value::Word(0)],
            vec![Value::Word(7), Value::Word(9)],
            vec![Value::Word(101), Value::Word(3)],
            vec![Value::Word(254), Value::Word(255)],
            vec![Value::Word(255), Value::Word(1)],
        ],
    );

    // A void entry function has no value to hand back through the native
    // (RAX, RDX) ABI, so the self-host object path rejects it even though the
    // reference language accepts it.
    let void_entry = "%u8; :f<x:word> { x !; };";
    assert!(compile_source(void_entry).is_ok());
    assert!(self_host_bytes(facade, "compile_program_symbol_object", void_entry).is_empty());
    // Using a void call as a value, or a void body that leaves a value, is
    // rejected by both compilers.
    for rejected in [
        "%u8; :g<x:word> { x !; }; :f<x:word> -> word { x :g; };",
        "%u8; :g<x:word> { x; }; :f<x:word> -> word { x :g; x; };",
    ] {
        assert!(compile_source(rejected).is_err(), "reference must reject: {rejected}");
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject: {rejected}"
        );
    }
}

#[test]
fn self_host_stack_arguments_seven_to_twelve_match_vm() {
    let facade = facade();
    // 7..12 parameters: the 7th and later travel on the System V stack.
    // Odd and even stack-argument counts (16-byte padding), mixed word/bool
    // types, a stack-argument callee calling another one, and order checks
    // (every position is weighted differently so swaps are visible).
    let src = "%u8;\n\
        :g7<a:word b:word c:word d:word e:word f:word g:word> -> word { a b 2 * + c 3 * + d 4 * + e 5 * + f 6 * + g 7 * +; };\n\
        :g8<a:word b:word c:word d:word e:word f:word g:word h:bool> -> word { h ?{ a b c d e f g :g7; }:{ g a -; }; };\n\
        :g12<a:word b:word c:word d:word e:word f:word g:word h:word i:word j:word k:word l:word> -> word {\n\
            a b c d e f g :g7 h 11 * + i 13 * + j 17 * + k 19 * + l 23 * ^;\n\
        };\n\
        :f<x:word y:word t:bool> -> word {\n\
            [p::x y 1 2 3 4 5 t :g8];\n\
            [q::y x 9 8 7 6 5 4 3 2 1 x :g12];\n\
            p q +;\n\
        };";
    let params = [Param::Word, Param::Word, Param::Bool];
    let grid = argument_grid(&params);
    check_wide_program_with_grid(facade, "stack_args", &params, src, &grid);

    // C ABI conformance: the self-host object's 9-parameter entry is called by
    // a C compiler, which passes the 7th..9th arguments on the stack.
    let entry_src = "%u8;\n\
        :f<a:word b:word c:word d:word e:word f:word g:word h:word i:word> -> word {\n\
            a b - c * d + e ^ f - g 3 * + h 5 * - i 7 * ^;\n\
        };";
    let object = self_host_bytes(facade, "compile_program_symbol_object", entry_src);
    assert!(!object.is_empty(), "9-parameter entry must be accepted");
    let program = compile_source(entry_src).unwrap();
    let dir = work_dir("stack_args_c_abi");
    let object_path = dir.join("f.o");
    std::fs::write(&object_path, &object).unwrap();
    assert!(Command::new("objcopy")
        .args(["--redefine-sym", "main=judecca_f"])
        .arg(&object_path)
        .status()
        .unwrap()
        .success());
    let cases: Vec<[u8; 9]> = vec![
        [0, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 2, 3, 4, 5, 6, 7, 8, 9],
        [255, 254, 253, 252, 251, 250, 249, 248, 247],
        [9, 200, 3, 77, 128, 5, 66, 31, 250],
        [17, 0, 255, 1, 0, 99, 0, 1, 128],
    ];
    let rows: String = cases
        .iter()
        .map(|c| {
            let cells: Vec<String> =
                c.iter().map(|v| format!("0x{:x}ULL", 0xa5a5_a500u64 | u64::from(*v))).collect();
            format!("{{{}}},\n", cells.join(","))
        })
        .collect();
    let driver = format!(
        "#include <stdio.h>\n#include <stdint.h>\n\
         typedef struct {{ uint64_t rax, rdx; }} R;\n\
         extern R judecca_f(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);\n\
         static const uint64_t cases[][9] = {{\n{rows}}};\n\
         int main(void) {{\n\
           for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {{\n\
             const uint64_t *a = cases[i];\n\
             R r = judecca_f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);\n\
             printf(\"%llu %llu\\n\", (unsigned long long)r.rax, (unsigned long long)r.rdx);\n\
           }}\n\
           return 0;\n\
         }}\n"
    );
    std::fs::write(dir.join("driver.c"), driver).unwrap();
    let built = Command::new("cc")
        .args(["-O0", "-o"])
        .arg(dir.join("driver"))
        .arg(dir.join("driver.c"))
        .arg(&object_path)
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let run = Command::new(dir.join("driver")).output().unwrap();
    assert!(run.status.success());
    let lines: Vec<String> = String::from_utf8(run.stdout).unwrap().lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), cases.len());
    for (case, line) in cases.iter().zip(lines) {
        let values: Vec<Value> = case.iter().map(|v| Value::Word(*v)).collect();
        let vm = run_function(&program, "f", &values, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let expected = match (&vm.error, vm.values.as_slice()) {
            (None, [Value::Word(w)]) => format!("{} 0", w),
            (Some(e), _) => {
                assert_eq!(e.code, "E3001");
                format!("{} 1", 0x3001)
            }
            other => panic!("unexpected VM result {other:?}"),
        };
        assert_eq!(line, expected, "case={case:?}");
    }

    // 13 parameters stay out of scope and are rejected.
    let thirteen = "%u8; :g<a:word b:word c:word d:word e:word f:word g:word h:word i:word j:word k:word l:word m:word> -> word { a m +; }; :f<x:word> -> word { x 1 2 3 4 5 6 7 8 9 10 11 12 :g; };";
    assert!(self_host_bytes(facade, "compile_program_symbol_object", thirteen).is_empty());
}

#[test]
fn self_host_deep_control_nesting_matches_vm() {
    let facade = facade();
    // 9..31 nested control levels (the old limit was 8): branch ladders,
    // repeats inside deep branches, snapshots and local scopes mixed in,
    // values carried through every join.
    let ladder = |levels: usize| {
        let mut s = String::from("%u8;\n:f<x:word y:word> -> word {\n    [k::0];\n");
        for i in 0..levels {
            s.push_str(&format!("    x {} > ?{{\n", i * 7 % 250));
        }
        s.push_str("    2 #{ k y + 1 + -> k; };\n");
        for i in (0..levels).rev() {
            s.push_str(&format!("    }}:{{ k {} + y ^ -> k; }};\n", i + 1));
        }
        s.push_str("    k x +;\n};");
        s
    };
    let params = [Param::Word, Param::Word];
    let grid = argument_grid(&params);
    for levels in [9usize, 16, 31] {
        let src = ladder(levels);
        let object = self_host_bytes_with_fuel(facade, "compile_program_symbol_object", &src, 20_000_000);
        assert!(!object.is_empty(), "{levels} nested levels must be accepted");
        let program = compile_source(&src).expect("reference program must compile");
        let native = native_observations(&format!("nest_{levels}"), &object, &grid);
        assert_eq!(native.len(), grid.len());
        for (args, observed) in grid.iter().zip(native) {
            assert_eq!(observed, vm_observation(&program, &params, args), "levels={levels} args={args:?}");
        }
    }

    // Mixed kinds: repeat > branch > local scope > repeat > branch ... with a
    // value left on the stack across branches at depth.
    let mut mixed = String::from("%u8;\n:f<x:word y:word> -> word {\n    [acc::x];\n");
    for i in 0..10 {
        if i % 2 == 0 {
            mixed.push_str("    2 #{\n");
        } else {
            mixed.push_str(&format!("    acc {} y + > ?{{\n", i));
        }
    }
    mixed.push_str("    acc acc 3 > ?{ 1 }:{ 2 } + -> acc;\n");
    for i in (0..10).rev() {
        if i % 2 == 0 {
            mixed.push_str("    acc 1 + -> acc; };\n");
        } else {
            mixed.push_str("    }:{ acc y + -> acc; };\n");
        }
    }
    mixed.push_str("    acc;\n};");
    check_wide_program_with_grid(facade, "nest_mixed", &params, &mixed, &grid);

    // 33 levels stays out of scope.
    assert!(self_host_bytes_with_fuel(facade, "compile_program_symbol_object", &ladder(33), 20_000_000).is_empty());
}

#[test]
fn self_host_fixed_width_bytes_conversion_match_vm() {
    let facade = facade();
    // uN_to_bytes / uN_from_bytes through the native runtime (rt_id 28..33):
    // little-endian round trips, byte-level inspection, u64::MAX as a real
    // value (not an error), and wrong-length input trapping like the VM.
    let src = "%u8;\n\
        :f<x:word y:word n:word> -> word {\n\
            [a::x :u16_from_word 8 :u16_from_word :u16_shl y :u16_from_word :u16_add];\n\
            [ab::a :u16_to_bytes];\n\
            [b::x :u32_from_word 24 :u32_from_word :u32_shl y :u32_from_word :u32_add];\n\
            [bb::b :u32_to_bytes];\n\
            [c::0 :u64_from_word 1 :u64_from_word :u64_sub x :u64_from_word :u64_sub];\n\
            [cb::c :u64_to_bytes];\n\
            [back16::ab :u16_from_bytes];\n\
            [back32::bb :u32_from_bytes];\n\
            [back64::cb :u64_from_bytes];\n\
            [probe::n :bytes_new];\n\
            [bad::probe :u16_from_bytes];\n\
            [r::ab 0 :bytes_get ab 1 :bytes_get ^ bb 3 :bytes_get + cb 7 :bytes_get + ab :bytes_len +];\n\
            back16 a :u16_eq back32 b :u32_eq :and back64 c :u64_eq :and ?{ r; }:{ 0; }\n\
            bad :u16_to_word + ;\n\
        };";
    let cases: Vec<Vec<Value>> = [
        (0u8, 0u8, 2u8),
        (1, 2, 2),
        (0, 255, 2),
        (255, 254, 2),
        (17, 200, 2),
        (3, 4, 1),
        (3, 4, 3),
        (3, 4, 0),
    ]
    .iter()
    .map(|&(x, y, n)| vec![Value::Word(x), Value::Word(y), Value::Word(n)])
    .collect();
    check_memory_program_case(facade, "bytes_conv", src, &cases);

    // Each conversion also works as a standalone entry result.
    let u64_src = "%u8; :f<x:word> -> u64 { [v::0 :u64_from_word 1 :u64_from_word :u64_sub x :u64_from_word :u64_sub]; v :u64_to_bytes :u64_from_bytes; };";
    check_memory_program_case(
        facade,
        "bytes_conv_u64_max",
        u64_src,
        &[vec![Value::Word(0)], vec![Value::Word(1)], vec![Value::Word(255)]],
    );

    // Type errors and allocation inside a snapshot are rejected.
    for rejected in [
        "%u8; :f<x:word> -> word { x :u16_to_bytes :bytes_len; };",
        "%u8; :f<x:word> -> word { [b::2 :bytes_new]; b :u16_from_bytes :u32_to_word; };",
        "%u8; :f<x:word> -> word { @{ x :u16_from_word :u16_to_bytes :bytes_free; }; x; };",
    ] {
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject: {rejected}"
        );
    }
}

#[test]
fn self_host_separate_compilation_and_ld_link_match_vm() {
    let facade = facade();
    // Three separate translation units calling across object boundaries:
    //   unit_a.o: defines `add3` (word) and `bump` (void, uses bytes runtime)
    //   unit_b.o: declares `add3`, `bump` as extern; defines `combine` and `run_mem`
    //   unit_c.o: declares `combine`, `add3` as extern; defines `entry`
    let unit_a = "%u8;\n\
        :add3<a:word b:word c:word> -> word { a b + c +; };\n\
        :bump<buf:bytes idx:word delta:word> {\n\
            [v::buf idx :bytes_get];\n\
            buf idx v delta + :bytes_set;\n\
        };";
    let unit_b = "%u8;\n\
        :add3<a:word b:word c:word> -> word;\n\
        :bump<buf:bytes idx:word delta:word>;\n\
        :combine<x:word y:word> -> word {\n\
            x y 1 :add3 x y 2 :add3 +;\n\
        };\n\
        :run_mem<x:word y:word> -> word {\n\
            [b::4 :bytes_new];\n\
            b 0 x :bytes_set;\n\
            b 1 y :bytes_set;\n\
            b 0 y :bump;\n\
            b 1 x :bump;\n\
            [res::b 0 :bytes_get b 1 :bytes_get +];\n\
            b :bytes_free;\n\
            res;\n\
        };";
    let unit_c = "%u8;\n\
        :add3<a:word b:word c:word> -> word;\n\
        :combine<x:word y:word> -> word;\n\
        :entry<x:word y:word> -> word {\n\
            x y :combine x y 5 :add3 +;\n\
        };";

    let obj_a = self_host_bytes_with_fuel(facade, "compile_unit_symbol_object", unit_a, 20_000_000);
    let obj_b = self_host_bytes_with_fuel(facade, "compile_unit_symbol_object", unit_b, 20_000_000);
    let obj_c = self_host_bytes_with_fuel(facade, "compile_unit_symbol_object", unit_c, 20_000_000);
    assert!(!obj_a.is_empty(), "unit_a failed to compile");
    assert!(!obj_b.is_empty(), "unit_b failed to compile");
    assert!(!obj_c.is_empty(), "unit_c failed to compile");

    let dir = work_dir("separate_link");
    let path_a = dir.join("unit_a.o");
    let path_b = dir.join("unit_b.o");
    let path_c = dir.join("unit_c.o");
    std::fs::write(&path_a, &obj_a).unwrap();
    std::fs::write(&path_b, &obj_b).unwrap();
    std::fs::write(&path_c, &obj_c).unwrap();

    // Verify each ELF object is well-formed and has expected DEFINED / UND symbols.
    for (name, p) in [("unit_a.o", &path_a), ("unit_b.o", &path_b), ("unit_c.o", &path_c)] {
        let out = std::process::Command::new("readelf")
            .args(["-h", "-S", "-s", "-r"])
            .arg(p)
            .output()
            .expect("readelf");
        assert!(
            out.status.success(),
            "readelf failed for {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.is_empty(), "readelf warnings for {name}: {stderr}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        if name == "unit_a.o" {
            assert!(stdout.contains("judecca_fn_add3"));
            assert!(stdout.contains("judecca_fn_bump"));
        } else if name == "unit_b.o" {
            assert!(stdout.contains("UND judecca_fn_add3"));
            assert!(stdout.contains("UND judecca_fn_bump"));
            assert!(stdout.contains("judecca_fn_combine"));
            assert!(stdout.contains("judecca_fn_run_mem"));
            assert!(stdout.contains("R_X86_64_PLT32"));
        } else {
            assert!(stdout.contains("UND judecca_fn_combine"));
            assert!(stdout.contains("UND judecca_fn_add3"));
            assert!(stdout.contains("judecca_fn_entry"));
        }
    }

    // 1) Link pure-word units with `ld -r` then `cc` C driver and compare against VM.
    let linked_o = dir.join("linked.o");
    let ld_out = std::process::Command::new("ld")
        .arg("-r")
        .arg(&path_a)
        .arg(&path_b)
        .arg(&path_c)
        .arg("-o")
        .arg(&linked_o)
        .output()
        .expect("ld -r");
    assert!(
        ld_out.status.success(),
        "ld -r failed: {}",
        String::from_utf8_lossy(&ld_out.stderr)
    );

    // Check `linked.o` has resolved all user function symbols (none left UND).
    let linked_syms = std::process::Command::new("readelf")
        .args(["-s"])
        .arg(&linked_o)
        .output()
        .expect("readelf linked.o");
    let linked_stdout = String::from_utf8_lossy(&linked_syms.stdout);
    assert!(!linked_stdout.contains("UND judecca_fn_add3"), "add3 still UND after ld -r");
    assert!(!linked_stdout.contains("UND judecca_fn_bump"), "bump still UND after ld -r");
    assert!(!linked_stdout.contains("UND judecca_fn_combine"), "combine still UND after ld -r");

    // Link unit_a.o + unit_c.o + unit_b.o with a C driver calling `judecca_fn_entry`
    // (providing stubs only for unused runtime symbols referenced by unit_a/b).
    let driver_c = dir.join("driver.c");
    let driver_bin = dir.join("driver");
    std::fs::write(
        &driver_c,
        r#"#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct { uint64_t rax; uint64_t rdx; } R;
extern R judecca_fn_entry(uint64_t x, uint64_t y);
uint64_t judecca_native_last_error(void *c) { (void)c; return 0; }
uint64_t judecca_native_bytes_new(void *c, uint64_t n) { (void)c; (void)n; return 0; }
uint64_t judecca_native_bytes_get(void *c, uint64_t h, uint64_t i) { (void)c; (void)h; (void)i; return 0; }
uint64_t judecca_native_bytes_set(void *c, uint64_t h, uint64_t i, uint64_t v) { (void)c; (void)h; (void)i; (void)v; return 0; }
uint64_t judecca_native_bytes_free(void *c, uint64_t h) { (void)c; (void)h; return 0; }
int main(int argc, char **argv) {
    uint64_t x = strtoull(argv[1], NULL, 10);
    uint64_t y = strtoull(argv[2], NULL, 10);
    R r = judecca_fn_entry(x, y);
    printf("%llu %llu\n", (unsigned long long)r.rax, (unsigned long long)r.rdx);
    return 0;
}
"#,
    )
    .unwrap();
    let cc_out = std::process::Command::new("cc")
        .args(["-O0", "-o"])
        .arg(&driver_bin)
        .arg(&driver_c)
        .arg(&path_a)
        .arg(&path_b)
        .arg(&path_c)
        .output()
        .expect("cc");
    assert!(
        cc_out.status.success(),
        "cc link failed: {}",
        String::from_utf8_lossy(&cc_out.stderr)
    );

    // Build combined reference program for VM comparison.
    let combined_src = "%u8;\n\
        :add3<a:word b:word c:word> -> word { a b + c +; };\n\
        :bump<buf:bytes idx:word delta:word> {\n\
            [v::buf idx :bytes_get];\n\
            buf idx v delta + :bytes_set;\n\
        };\n\
        :combine<x:word y:word> -> word {\n\
            x y 1 :add3 x y 2 :add3 +;\n\
        };\n\
        :run_mem<x:word y:word> -> word {\n\
            [b::4 :bytes_new];\n\
            b 0 x :bytes_set;\n\
            b 1 y :bytes_set;\n\
            b 0 y :bump;\n\
            b 1 x :bump;\n\
            [res::b 0 :bytes_get b 1 :bytes_get +];\n\
            b :bytes_free;\n\
            res;\n\
        };\n\
        :entry<x:word y:word> -> word {\n\
            x y :combine x y 5 :add3 +;\n\
        };";
    let ref_prog = compile_source(combined_src).expect("compile combined reference");

    for (x, y) in [(0u8, 0u8), (3, 7), (10, 20), (100, 150), (255, 255)] {
        let vm = run_function(
            &ref_prog,
            "entry",
            &[Value::Word(x), Value::Word(y)],
            0,
            0,
            100_000,
            TraceLevel::Off,
        );
        assert!(vm.error.is_none(), "vm entry error: {:?}", vm.error);
        let run = std::process::Command::new(&driver_bin)
            .args([x.to_string(), y.to_string()])
            .output()
            .expect("run driver");
        assert!(run.status.success());
        let parts: Vec<u64> = String::from_utf8_lossy(&run.stdout)
            .split_whitespace()
            .map(|s| s.parse::<u64>().unwrap())
            .collect();
        assert_eq!(parts[1], 0, "unexpected trap for ({x}, {y})");
        assert_eq!(vec![Value::Word(parts[0] as u8)], vm.values, "mismatch for ({x}, {y})");
    }

    // 2) Fail-closed checks:
    // - Undeclared extern call fails
    let bad_undecl = "%u8; :f<x:word> -> word { x :missing; };";
    assert!(self_host_bytes(facade, "compile_unit_symbol_object", bad_undecl).is_empty());
    // - Extern-only unit (0 defined functions) fails
    let bad_extern_only = "%u8; :f<x:word> -> word;";
    assert!(self_host_bytes(facade, "compile_unit_symbol_object", bad_extern_only).is_empty());
    // - Legacy compile_program_symbol_object still rejects extern declarations
    assert!(self_host_bytes(facade, "compile_program_symbol_object", unit_c).is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn self_host_named_record_generic_access_matches_vm() {
    let facade = facade();
    // 1) 4-field named record (`AstNode`) and 8-field named record (`IRInstr`)
    //    accessed via record_first, record_second, record_get (dynamic index),
    //    record_with_first, record_with_second, plus passing named record to
    //    anonymous `record` parameter.
    let src = "%u8;\n\
        record AstNode { tag:word; value:word; left:word; right:word; };\n\
        record IRInstr { op:word; res:word; lhs:word; rhs:word; cin:word; cout:word; eff:word; orig:word; };\n\
        :sum_first_two<r:record> -> word {\n\
            r :record_first r :record_second +;\n\
        };\n\
        :f<x:word idx:word> -> word {\n\
            [n::x x 1 + x 2 + x 3 + :AstNode_make];\n\
            [n2::n x 10 + :record_with_first x 20 + :record_with_second];\n\
            [ir::1 2 3 4 5 6 7 x :IRInstr_make];\n\
            [g1::ir idx :record_get];\n\
            [g2::n2 :sum_first_two];\n\
            [g3::n :record_second];\n\
            g1 g2 + g3 +;\n\
        };";
    let cases: Vec<Vec<Value>> = [
        (5u8, 0u8),
        (5, 3),
        (5, 7),
        (200, 7),
        (5, 8), // out-of-range trap on 8-field IRInstr
        (5, 255),
    ]
    .iter()
    .map(|&(x, idx)| vec![Value::Word(x), Value::Word(idx)])
    .collect();
    check_memory_program_case(facade, "named_rec_generic", src, &cases);

    // 2) Fail-closed checks:
    // - 1-field named record rejects record_first / record_second / record_with_first
    let one_field_first = "%u8; record Solo { a:word; }; :f<x:word> -> word { x :Solo_make :record_first; };";
    let one_field_second = "%u8; record Solo { a:word; }; :f<x:word> -> word { x :Solo_make :record_second; };";
    let one_field_with = "%u8; record Solo { a:word; }; :f<x:word> -> Solo { x :Solo_make 1 :record_with_first; };";
    // - Passing AstNode where IRInstr is expected is still rejected
    let wrong_named = "%u8; record A { a:word; b:word; }; record B { a:word; b:word; }; \
        :take_b<b:B> -> word { b :B_a; }; :f<x:word> -> word { x x :A_make :take_b; };";
    for rejected in [one_field_first, one_field_second, one_field_with, wrong_named] {
        assert!(
            self_host_bytes(facade, "compile_program_symbol_object", rejected).is_empty(),
            "must reject: {rejected}"
        );
    }

    // 1-field named record DOES allow record_get(idx) (trapping when idx >= 1).
    let one_field_get = "%u8; record Solo { a:word; }; :f<x:word idx:word> -> word { x :Solo_make idx :record_get; };";
    check_memory_program_case(
        facade,
        "named_rec_solo_get",
        one_field_get,
        &[
            vec![Value::Word(42), Value::Word(0)],
            vec![Value::Word(42), Value::Word(1)],
        ],
    );
}

#[test]
fn self_host_locals_up_to_128_match_vm() {
    let facade = facade();
    // 1) 128 local variables (previously capped at 32), reading early/mid/last
    //    slots and mutating the 128th slot, verified against actual VM.
    let mut src_128 = String::from("%u8;\n:f<x:word y:word> -> word {\n");
    for i in 0..128 {
        if i % 2 == 0 {
            src_128.push_str(&format!("    [l{i}::x];\n"));
        } else {
            src_128.push_str(&format!("    [l{i}::y];\n"));
        }
    }
    src_128.push_str("    l127 x + -> l127;\n");
    src_128.push_str("    l0 l31 + l32 + l63 + l99 + l126 + l127 +;\n};\n");
    let object = self_host_bytes_with_fuel(facade, "compile_program_symbol_object", &src_128, 30_000_000);
    assert!(!object.is_empty(), "128 locals must compile");
    let program = compile_source(&src_128).expect("reference program must compile");
    for (x, y) in [(0u8, 0u8), (1, 2), (7, 13), (100, 55), (255, 1)] {
        let mut ctx = judecca::native_runtime::NativeMemoryContext::new();
        let (rax, rdx) = run_relocated_elf_with_memory(&object, &[u64::from(x), u64::from(y), 0, 0, 0, 0], &mut ctx);
        let empty_store = RegionStore::new(RegionId(0));
        let vm = run_function_with_memory(
            &program,
            "f",
            &[Value::Word(x), Value::Word(y)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &empty_store.snapshot(),
        );
        assert!(vm.error.is_none(), "vm error: {:?}", vm.error);
        assert_eq!(rdx, 0, "unexpected trap for ({x}, {y})");
        assert_eq!(vec![Value::Word(rax as u8)], vm.values, "mismatch for ({x}, {y})");
    }

    // 2) 129th local variable is rejected (fail-closed).
    let mut src_129 = String::from("%u8;\n:f<x:word> -> word {\n");
    for i in 0..129 {
        src_129.push_str(&format!("    [l{i}::x];\n"));
    }
    src_129.push_str("    l128;\n};\n");
    assert!(
        self_host_bytes_with_fuel(facade, "compile_program_symbol_object", &src_129, 30_000_000).is_empty(),
        "129 locals must be rejected"
    );
}

#[test]
fn self_host_diagnose_unit_reason_codes() {
    let facade = facade();
    let diag = |src: &str| -> u8 {
        let mut store = RegionStore::new(RegionId(0));
        let handle = store.alloc(src.as_bytes().to_vec()).unwrap();
        let res = run_function_with_memory(
            facade,
            "diagnose_unit_compile",
            &[Value::Bytes(handle.raw())],
            0,
            0,
            20_000_000,
            TraceLevel::Off,
            &store.snapshot(),
        );
        assert_eq!(res.error, None, "diagnose_unit_compile must not trap");
        match res.values.first() {
            Some(Value::Word(code)) => *code,
            other => panic!("expected Word reason code, got {other:?}"),
        }
    };

    assert_eq!(diag("%u8; :f<x:word> -> word { x 1 +; };"), 0, "OK");
    assert_eq!(diag("%u8; :f<x:word> -> word { $ };"), 1, "LEX_FAIL");
    assert_eq!(diag("bad_header"), 2, "TABLE_FAIL");
    assert_eq!(diag("%u8; :f<x:word> -> word;"), 3, "NO_DEF");
    assert_eq!(diag("%u8; :f<x:word> -> word { x :missing; };"), 15, "IR_LOWER_FAIL");
    assert_eq!(diag("%u8; :f<x:word> -> bool { x; };"), 16, "IR_END_FAIL");

    // >2048 SSA values -> code 11 (IR_VAL_OVERFLOW)
    let mut big_ir = String::from("%u8; :f<x:word> -> word { x");
    for _ in 0..1030 {
        big_ir.push_str(" 1 +");
    }
    big_ir.push_str("; };");
    assert_eq!(diag(&big_ir), 11, "IR_VAL_OVERFLOW");
}

#[test]
fn self_host_long_identifiers_up_to_80_match_vm() {
    let facade = facade();
    // 66-byte and 80-byte function, parameter, and local variable names.
    let fn66 = "emit_main_from_source_span_wide_two_parameter_functions_with_spans";
    assert_eq!(fn66.len(), 66);
    let fn80 = "f_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_x";
    assert_eq!(fn80.len(), 80);
    let param80 = "p_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_y";
    assert_eq!(param80.len(), 80);
    let local80 = "l_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_z";
    assert_eq!(local80.len(), 80);

    let src = format!(
        "%u8;\n\
         :{fn66}<{param80}:word> -> word {{\n\
             [{local80}::{param80} 7 +];\n\
             {local80};\n\
         }};\n\
         :{fn80}<x:word> -> word {{\n\
             x :{fn66} 3 +;\n\
         }};\n\
         :f<x:word> -> word {{\n\
             x :{fn80};\n\
         }};"
    );
    let cases: Vec<Vec<Value>> = [0u8, 1, 10, 200, 255]
        .iter()
        .map(|&x| vec![Value::Word(x)])
        .collect();
    check_memory_program_case(facade, "long_ident_80", &src, &cases);

    // Also verify unit object symbol emission for an 80-byte function name.
    let unit_obj = self_host_bytes_with_fuel(facade, "compile_unit_symbol_object", &src, 20_000_000);
    assert!(!unit_obj.is_empty(), "unit object with 80-byte identifiers must compile");
    let expected_sym = format!("judecca_fn_{fn80}");
    assert!(
        unit_obj.windows(expected_sym.len()).any(|w| w == expected_sym.as_bytes()),
        "ELF strtab must contain {expected_sym}"
    );

    // 81-byte identifier must still fail-closed with LEX_FAIL(1).
    let fn81 = format!("{fn80}a");
    assert_eq!(fn81.len(), 81);
    let bad_src = format!("%u8; :{fn81}<x:word> -> word {{ x; }};");
    assert!(
        self_host_bytes(facade, "compile_unit_symbol_object", &bad_src).is_empty(),
        "81-byte identifier must be rejected"
    );
}

#[test]
fn self_host_param_reassignment_matches_vm() {
    let facade = facade();
    // Mutate both a register parameter (p0) and a stack parameter (p7, index >= 6),
    // matching the pattern in parser.jud::body_local_store_step.
    let src = "%u8;\n\
        :mut8<a:word b:word c:word d:word e:word g:word h:word stack:word> -> word {\n\
            a 1 + -> a;\n\
            stack 1 - -> stack;\n\
            a b + c + d + e + g + h + stack +;\n\
        };\n\
        :f<x:word y:word> -> word {\n\
            x 2 3 4 5 6 7 y :mut8;\n\
        };";
    let cases: Vec<Vec<Value>> = [(0u8, 1u8), (5, 10), (100, 200), (255, 0)]
        .iter()
        .map(|&(x, y)| vec![Value::Word(x), Value::Word(y)])
        .collect();
    check_memory_program_case(facade, "param_reassign", src, &cases);

    // Fail-closed: parameter mutation inside snapshot @{ ... } must be rejected.
    let bad_snap = "%u8; :f<x:word> -> word { @{ x 1 + -> x; x; }; };";
    assert!(
        self_host_bytes(facade, "compile_unit_symbol_object", bad_snap).is_empty(),
        "param reassignment inside snapshot must be rejected"
    );

    // Fail-closed: parameter mutation with mismatched type must be rejected.
    let bad_type = "%u8; :f<x:word> -> word { true -> x; x; };";
    assert!(
        self_host_bytes(facade, "compile_unit_symbol_object", bad_type).is_empty(),
        "param reassignment with wrong type must be rejected"
    );
}

#[test]
fn self_host_dynamic_attr_and_top_level_main_match_vm() {
    let facade = facade();
    // 1. [dynamic] attribute on function definitions called from :f
    let dyn_src = "%u8;\n\
        :step<x:word> -> word [dynamic] {\n\
            x 3 +;\n\
        };\n\
        :f<x:word> -> word {\n\
            x :step 2 *;\n\
        };";
    let cases: Vec<Vec<Value>> = [0u8, 1, 7, 100, 255]
        .iter()
        .map(|&x| vec![Value::Word(x)])
        .collect();
    check_memory_program_case(facade, "dynamic_attr", dyn_src, &cases);

    // 2. Top-level main execution body + [dynamic] + output (!)
    let main_src = "%u8;\n\
        :step<x:word> -> word [dynamic] {\n\
            x 10 +;\n\
        };\n\
        7 :step !;\n\
        42 !;";
    let obj = self_host_bytes(facade, "compile_program_symbol_object", main_src);
    assert!(!obj.is_empty(), "top-level main program must compile");
    let mut ctx = judecca::native_runtime::NativeMemoryContext::new();
    let (_rax, rdx) = run_relocated_elf_with_memory(&obj, &[0u64; 6], &mut ctx);
    assert_eq!(rdx, 0, "top-level main must not trap");
    let native_out = ctx.output_snapshot();
    let vm_program = compile_source(main_src).expect("VM compile top-level main");
    let vm_res = judecca::run_bytecode(&vm_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(vm_res.error.is_none(), "VM top-level main must succeed: {:?}", vm_res.error);
    assert_eq!(native_out, vm_res.output, "top-level main output must match VM");

    // 3. Unit object symbol emission for top-level main (__main) + [dynamic]
    let unit_obj = self_host_bytes(facade, "compile_unit_symbol_object", main_src);
    assert!(!unit_obj.is_empty(), "unit object with [dynamic] and top-level main must compile");
    assert!(
        unit_obj.windows(b"judecca_fn___main".len()).any(|w| w == b"judecca_fn___main"),
        "unit object must export judecca_fn___main"
    );
    assert!(
        unit_obj.windows(b"judecca_fn_step".len()).any(|w| w == b"judecca_fn_step"),
        "unit object must export judecca_fn_step"
    );

    // 4. Wide unit snapshot (@{ ... }) + output (!)
    let snap_src = "%u8;\n\
        :f<x:word> -> word {\n\
            [r::@{ x 1 ~0 x 2 ~1 + x 3 ~2 + }];\n\
            r !;\n\
            r;\n\
        };";
    check_memory_program_case(facade, "wide_unit_snapshot_output", snap_src, &cases);
}

#[test]
fn self_host_result_ops_match_vm() {
    let facade = facade();
    // Test result_ok, result_err, result_is_ok, result_unwrap, result_unwrap_or, result_error
    // including passing and returning `result` across functions and E3001 trap paths.
    let src = "%u8;\n\
        :safe_div<a:word b:word> -> result {\n\
            b 0 = ?{\n\
                9 :result_err;\n\
            }:{\n\
                a b / :result_ok;\n\
            };\n\
        };\n\
        :f<a:word b:word mode:word> -> word {\n\
            [r::a b :safe_div];\n\
            mode 0 = ?{\n\
                r :result_is_ok ?{ 1; }:{ 0; };\n\
            }:{\n\
                mode 1 = ?{\n\
                    r :result_unwrap;\n\
                }:{\n\
                    mode 2 = ?{\n\
                        r 77 :result_unwrap_or;\n\
                    }:{\n\
                        r :result_error;\n\
                    };\n\
                };\n\
            };\n\
        };";
    let cases: Vec<Vec<Value>> = [
        (20u8, 4u8, 0u8), // is_ok(ok(5)) -> 1
        (20, 0, 0),       // is_ok(err(9)) -> 0
        (20, 4, 1),       // unwrap(ok(5)) -> 5
        (20, 0, 1),       // unwrap(err(9)) -> E3001 trap
        (20, 4, 2),       // unwrap_or(ok(5), 77) -> 5
        (20, 0, 2),       // unwrap_or(err(9), 77) -> 77
        (20, 0, 3),       // error(err(9)) -> 9
        (20, 4, 3),       // error(ok(5)) -> E3001 trap
    ]
    .iter()
    .map(|&(a, b, m)| vec![Value::Word(a), Value::Word(b), Value::Word(m)])
    .collect();
    check_memory_program_case(facade, "result_ops", src, &cases);

    // Fail-closed: type mismatch on result_unwrap
    let bad = "%u8; :f<x:word> -> word { x :result_unwrap; };";
    assert!(
        self_host_bytes(facade, "compile_program_symbol_object", bad).is_empty(),
        "result_unwrap on word must be rejected"
    );
}

#[test]
fn self_host_utf8_ops_match_vm() {
    let facade = facade();
    // Test valid ASCII + 2-byte UTF-8 ("A" + U+00E9 = 0x41, 0xC3, 0xA9 -> 2 scalars, 3 bytes)
    // and invalid UTF-8 (0xFF -> utf8_valid=false, utf8_from_bytes=E3001).
    let src = "%u8;\n\
        :f<mode:word> -> word {\n\
            mode 0 = ?{\n\
                [b::3 :bytes_new];\n\
                b 0 65 :bytes_set;\n\
                b 1 195 :bytes_set;\n\
                b 2 169 :bytes_set;\n\
                [v::b :utf8_valid];\n\
                [u::b :utf8_from_bytes];\n\
                [sc::u :utf8_len];\n\
                [bl::u :utf8_byte_len];\n\
                [c::u :utf8_to_bytes];\n\
                [first::c 0 :bytes_get];\n\
                c :bytes_free;\n\
                u :utf8_free;\n\
                b :bytes_free;\n\
                v ?{ sc 10 * bl + first +; }:{ 0; };\n\
            }:{\n\
                mode 1 = ?{\n\
                    [b::1 :bytes_new];\n\
                    b 0 255 :bytes_set;\n\
                    [v::b :utf8_valid];\n\
                    b :bytes_free;\n\
                    v ?{ 1; }:{ 0; };\n\
                }:{\n\
                    [b::1 :bytes_new];\n\
                    b 0 255 :bytes_set;\n\
                    [u::b :utf8_from_bytes];\n\
                    [bl::u :utf8_byte_len];\n\
                    u :utf8_free;\n\
                    b :bytes_free;\n\
                    bl;\n\
                };\n\
            };\n\
        };";
    let cases: Vec<Vec<Value>> = [0u8, 1, 2]
        .iter()
        .map(|&m| vec![Value::Word(m)])
        .collect();
    check_memory_program_case(facade, "utf8_ops", src, &cases);

    // Fail-closed: utf8_from_bytes inside snapshot must be rejected.
    let bad_snap = "%u8; :f<b:bytes> -> word { @{ [u::b :utf8_from_bytes]; u :utf8_len; }; };";
    assert!(
        self_host_bytes(facade, "compile_program_symbol_object", bad_snap).is_empty(),
        "utf8_from_bytes inside snapshot must be rejected"
    );
}

#[test]
fn self_host_v01_untyped_shorthand_match_vm() {
    let facade = facade();
    // 0-param, 1-param, multi-param, mixed typed/untyped, omitted return type,
    // void helper, and recursive function with untyped param + explicit -> word.
    let src = "%u8;\n\
        :const42<> { 42; };\n\
        :inc<a> { a 1 +; };\n\
        :sum<a b> { @{ a b ~ 0 0 ~ - }; };\n\
        :add3<a b c> { a b + c +; };\n\
        :mix<a b:u16 c> { a b :u16_to_word + c +; };\n\
        :emit<a> { a !; };\n\
        :fact<n> -> word { n 1 <= ?{ 1; }:{ n n 1 - :fact *; }; };\n\
        :f<x y> {\n\
            x :emit;\n\
            :const42\n\
            x :inc +\n\
            x y :sum +\n\
            x y 3 :add3 +\n\
            x y :u16_from_word 5 :mix +\n\
            x 5 % :fact +;\n\
        };";
    let cases: Vec<Vec<Value>> = [(0u8, 0u8), (1, 2), (4, 7), (19, 23), (5, 10)]
        .iter()
        .map(|&(a, b)| vec![Value::Word(a), Value::Word(b)])
        .collect();
    check_memory_program_case(facade, "v01_shorthand", src, &cases);

    // Exact examples/stable_sum.jud pattern (untyped params + omitted return + top-level __main)
    let stable_sum = "%u8;\n\
        :sum<a b>{\n\
            @{\n\
                a b ~\n\
                0 0 ~\n\
                -\n\
            }\n\
        };\n\
        19 23 :sum !;";
    let obj = self_host_bytes(facade, "compile_program_symbol_object", stable_sum);
    assert!(!obj.is_empty(), "v01 stable_sum program must compile");
    let mut ctx = judecca::native_runtime::NativeMemoryContext::new();
    let (_rax, rdx) = run_relocated_elf_with_memory(&obj, &[0u64; 6], &mut ctx);
    assert_eq!(rdx, 0, "v01 stable_sum must not trap");
    let native_out = ctx.output_snapshot();
    let vm_program = compile_source(stable_sum).expect("VM compile v01 stable_sum");
    let vm_res = judecca::run_bytecode(&vm_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert!(vm_res.error.is_none(), "VM v01 stable_sum must succeed: {:?}", vm_res.error);
    assert_eq!(native_out, vm_res.output, "v01 stable_sum output must match VM");

    // Fail-closed: recursive function with omitted return type must be rejected by both B0 and self-host.
    let bad_rec = "%u8; :bad<n> { n 0 = ?{ 0; }:{ n 1 - :bad; }; };";
    assert!(
        compile_source(bad_rec).is_err(),
        "reference B0 must reject recursive function without return type"
    );
    assert!(
        self_host_bytes(facade, "compile_program_symbol_object", bad_rec).is_empty(),
        "self-host must reject recursive function without return type"
    );
}
