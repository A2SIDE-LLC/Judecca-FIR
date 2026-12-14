use std::fmt::Debug;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use judecca::{
    compile_source, deserialize_bytecode, format_program, load_session, new_session, parse,
    replay_artifact, run_bytecode, save_session, serialize_bytecode, TraceLevel, TraceRecord,
    DEFAULT_FUEL,
};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn begin(target: &'static str) -> (Instant, Instant, Rng) {
    let seconds = std::env::var("JUDECCA_FUZZ_SECONDS")
        .expect("JUDECCA_FUZZ_SECONDS must be set by the G1-15 runner")
        .parse::<u64>()
        .expect("JUDECCA_FUZZ_SECONDS must be an integer");
    assert!(seconds > 0, "JUDECCA_FUZZ_SECONDS must be positive");
    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds);
    let seed = match target {
        "parser" => 0x4a55444543434101,
        "bytecode" => 0x4a55444543434102,
        "session" => 0x4a55444543434103,
        "trace" => 0x4a55444543434104,
        _ => unreachable!("unknown fuzz target"),
    };
    (start, deadline, Rng::new(seed))
}

fn finish(target: &str, start: Instant, iterations: u64, rng: &Rng) {
    println!(
        "FUZZ_DONE target={} iterations={} seconds={:.3} final_seed={:016x}",
        target,
        iterations,
        start.elapsed().as_secs_f64(),
        rng.0
    );
}

fn no_panic<T, I>(
    target: &str,
    iteration: u64,
    seed: u64,
    input: I,
    operation: impl FnOnce() -> T,
) -> T
where
    I: Debug,
{
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        panic!(
            "FUZZ_FAILURE target={} iteration={} seed={:016x} input={:?}",
            target, iteration, seed, input
        )
    })
}

fn valid_source(seed: u64) -> String {
    let a = (seed & 0xff) as u8;
    let b = (seed.rotate_left(11) & 0xff) as u8;
    match seed % 6 {
        0 => format!("%u8; {a} {b} + !;"),
        1 => format!("%u8; {a} {b} ~ !;"),
        2 => format!("%u8; @{{ {a} {b} ~ 0 0 ~ - }} !;"),
        3 => format!("%u8; {a} {b} = ?{{ 1 !; }}:{{ 2 !; }};"),
        4 => format!("%u8; :f<x:word> -> word {{ x {b} +; }}; {a} :f !;"),
        _ => format!("%u8; {} #{{ 1 :drop; }};", (seed as usize % 31) + 1),
    }
}

fn mutate_bytes(bytes: &mut Vec<u8>, rng: &mut Rng) {
    let operation = rng.next() % 4;
    match operation {
        0 if !bytes.is_empty() => {
            let index = (rng.next() as usize) % bytes.len();
            bytes[index] ^= 1 << (rng.next() % 8);
        }
        1 if !bytes.is_empty() => {
            let index = (rng.next() as usize) % bytes.len();
            bytes[index] = [0, b' ', b'{', b'}', b'~', b'$', 0xff][(rng.next() % 7) as usize];
        }
        2 => {
            let index = if bytes.is_empty() {
                0
            } else {
                (rng.next() as usize) % (bytes.len() + 1)
            };
            bytes.insert(index, rng.byte());
        }
        _ if !bytes.is_empty() => {
            let index = (rng.next() as usize) % bytes.len();
            bytes.remove(index);
        }
        _ => bytes.push(rng.byte()),
    }
}

#[test]
#[ignore = "requires an explicit G1-15 fuzz budget"]
fn fuzz_parser_for_requested_budget() {
    let (start, deadline, mut rng) = begin("parser");
    let mut iterations = 0;
    while Instant::now() < deadline {
        let seed = rng.next();
        let mut bytes = valid_source(seed).into_bytes();
        for _ in 0..(rng.next() % 12) {
            mutate_bytes(&mut bytes, &mut rng);
        }
        let input = String::from_utf8_lossy(&bytes).into_owned();
        let snapshot = input.clone();
        no_panic("parser", iterations, seed, &snapshot, || {
            if let Ok(program) = parse(&input) {
                let formatted = format_program(&program);
                let _ = parse(&formatted).expect("formatter output must parse");
            }
        });
        iterations += 1;
    }
    finish("parser", start, iterations, &rng);
}

#[test]
#[ignore = "requires an explicit G1-15 fuzz budget"]
fn fuzz_bytecode_for_requested_budget() {
    let (start, deadline, mut rng) = begin("bytecode");
    let mut iterations = 0;
    while Instant::now() < deadline {
        let seed = rng.next();
        let source = valid_source(seed);
        let program = compile_source(&source).expect("generated source must compile");
        let original = serialize_bytecode(&program).expect("generated program must serialize");

        no_panic("bytecode", iterations, seed, &original, || {
            let decoded = deserialize_bytecode(&original).expect("own bytecode must load");
            assert_eq!(decoded.digest, program.digest);
        });

        for _ in 0..(1 + rng.next() % 8) {
            let mut mutated = original.clone();
            mutate_bytes(&mut mutated, &mut rng);
            no_panic("bytecode", iterations, seed, &mutated, || {
                let _ = deserialize_bytecode(&mutated);
            });
        }
        iterations += 1;
    }
    finish("bytecode", start, iterations, &rng);
}

#[test]
#[ignore = "requires an explicit G1-15 fuzz budget"]
fn fuzz_session_for_requested_budget() {
    let (start, deadline, mut rng) = begin("session");
    let root = std::env::temp_dir().join(format!(
        "judecca-g1-fuzz-session-{}-{}",
        std::process::id(),
        start.elapsed().as_nanos()
    ));
    let path: PathBuf = root.join("state.jstate");
    fs::create_dir_all(&root).expect("session fuzz root");
    let mut iterations = 0;

    while Instant::now() < deadline {
        let seed = rng.next();
        let program = compile_source(&valid_source(seed)).expect("generated source must compile");
        let mut session = new_session(&program, rng.byte());
        session.revision = iterations + 1;
        session.run_id = iterations + 1;
        session.epoch = rng.next();

        save_session(&path, &session).expect("generated session must save");
        let original = fs::read(&path).expect("saved session must be readable");
        no_panic("session", iterations, seed, &original, || {
            let loaded = load_session(&path).expect("own session must load");
            assert_eq!(loaded.program_digest, program.digest);
        });

        let mut mutated = original.clone();
        for _ in 0..(1 + rng.next() % 8) {
            mutate_bytes(&mut mutated, &mut rng);
        }
        if rng.next() % 5 == 0 {
            mutated.truncate((rng.next() as usize) % (mutated.len() + 1));
        }
        fs::write(&path, &mutated).expect("mutated session must be writable");
        no_panic("session", iterations, seed, &mutated, || {
            let _ = load_session(&path);
        });
        fs::write(&path, &original).expect("session corpus must be restored");
        iterations += 1;
    }

    let _ = fs::remove_dir_all(root);
    finish("session", start, iterations, &rng);
}

#[test]
#[ignore = "requires an explicit G1-15 fuzz budget"]
fn fuzz_trace_for_requested_budget() {
    let (start, deadline, mut rng) = begin("trace");
    let mut iterations = 0;

    while Instant::now() < deadline {
        let seed = rng.next();
        let program = compile_source(&valid_source(seed)).expect("generated source must compile");
        let initial_state = rng.byte();
        let initial_epoch = rng.next();
        let run = run_bytecode(
            &program,
            initial_state,
            initial_epoch,
            DEFAULT_FUEL,
            TraceLevel::Full,
        );
        let record = TraceRecord::from_run(
            TraceLevel::Full,
            &program,
            initial_state,
            initial_epoch,
            &run,
        )
        .expect("generated run must create a trace");
        let original = record.to_bytes().expect("generated trace must serialize");

        no_panic("trace", iterations, seed, &original, || {
            let decoded = TraceRecord::from_bytes(&original).expect("own trace must load");
            let _ = replay_artifact(&decoded);
        });

        for _ in 0..(1 + rng.next() % 8) {
            let mut mutated = original.clone();
            mutate_bytes(&mut mutated, &mut rng);
            if rng.next() % 7 == 0 {
                mutated.truncate((rng.next() as usize) % (mutated.len() + 1));
            }
            no_panic("trace", iterations, seed, &mutated, || {
                let _ = TraceRecord::from_bytes(&mutated);
            });
        }
        iterations += 1;
    }
    finish("trace", start, iterations, &rng);
}
