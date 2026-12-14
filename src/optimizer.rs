//! Meaning-preserving bytecode optimizations.
//!
//! This M5 slice performs local fixed-width constant folding and one exact
//! snapshot cancellation. It never removes a possible trap, context commit,
//! memory/code effect, output, or control-flow structure. More ambitious SSA
//! passes can be added behind the same verify-before/verify-after boundary.

use crate::{BytecodeProgram, Instr, JudeccaError, Word};

/// Optimization policy is part of the executable artifact identity. Debug
/// keeps validated bytecode structure intact for diagnostics; Release runs
/// the currently implemented meaning-preserving passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OptimizationProfile {
    Debug,
    Release,
}

impl OptimizationProfile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptimizationReport {
    pub before_instructions: usize,
    pub after_instructions: usize,
    pub constant_folds: usize,
    pub snapshot_cancellations: usize,
}

impl OptimizationReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"pass\":\"constant_fold+snapshot_cancel\",\"before_instructions\":{},\"after_instructions\":{},\"constant_folds\":{},\"snapshot_cancellations\":{}}}",
            self.before_instructions,
            self.after_instructions,
            self.constant_folds,
            self.snapshot_cancellations
        )
    }
}

/// Optimize a validated bytecode program without changing its source digest.
/// The digest identifies source meaning; optimized artifact/cache identities are
/// the caller's responsibility and must include the optimization profile.
pub fn optimize_program(
    program: &BytecodeProgram,
) -> Result<(BytecodeProgram, OptimizationReport), JudeccaError> {
    optimize_program_with_profile(program, OptimizationProfile::Release)
}

pub fn optimize_program_with_profile(
    program: &BytecodeProgram,
    profile: OptimizationProfile,
) -> Result<(BytecodeProgram, OptimizationReport), JudeccaError> {
    program.validate()?;
    if profile == OptimizationProfile::Debug {
        let instruction_count = count_program_instructions(program);
        return Ok((
            program.clone(),
            OptimizationReport {
                before_instructions: instruction_count,
                after_instructions: instruction_count,
                constant_folds: 0,
                snapshot_cancellations: 0,
            },
        ));
    }
    let mut optimized = program.clone();
    let before_instructions = count_program_instructions(program);
    let mut constant_folds = 0usize;
    let mut snapshot_cancellations = 0usize;
    optimized.main = optimize_sequence(
        &program.main,
        &mut constant_folds,
        &mut snapshot_cancellations,
    );
    for (destination, source) in optimized.functions.iter_mut().zip(program.functions.iter()) {
        destination.code = optimize_sequence(
            &source.code,
            &mut constant_folds,
            &mut snapshot_cancellations,
        );
    }
    optimized.validate()?;
    let after_instructions = count_program_instructions(&optimized);
    Ok((
        optimized,
        OptimizationReport {
            before_instructions,
            after_instructions,
            constant_folds,
            snapshot_cancellations,
        },
    ))
}

fn count_program_instructions(program: &BytecodeProgram) -> usize {
    program
        .functions
        .iter()
        .map(|function| count_sequence(&function.code))
        .sum::<usize>()
        + count_sequence(&program.main)
}

fn count_sequence(code: &[Instr]) -> usize {
    code.iter()
        .map(|instruction| {
            1 + match instruction {
                Instr::Snapshot(body) => count_sequence(body),
                Instr::Branch {
                    then_code,
                    else_code,
                } => count_sequence(then_code) + count_sequence(else_code),
                Instr::Repeat { body, .. } => count_sequence(body),
                _ => 0,
            }
        })
        .sum()
}

fn optimize_sequence(
    code: &[Instr],
    folds: &mut usize,
    snapshot_cancellations: &mut usize,
) -> Vec<Instr> {
    let mut output = Vec::with_capacity(code.len());
    for instruction in code {
        let instruction = match instruction {
            Instr::Snapshot(body) => {
                let body = optimize_sequence(body, folds, snapshot_cancellations);
                Instr::Snapshot(cancel_snapshot_state_correction(
                    body,
                    snapshot_cancellations,
                ))
            }
            Instr::Branch {
                then_code,
                else_code,
            } => Instr::Branch {
                then_code: optimize_sequence(then_code, folds, snapshot_cancellations),
                else_code: optimize_sequence(else_code, folds, snapshot_cancellations),
            },
            Instr::Repeat { count, body } => Instr::Repeat {
                count: *count,
                body: optimize_sequence(body, folds, snapshot_cancellations),
            },
            other => other.clone(),
        };

        match instruction {
            Instr::Binary(operator) => {
                if let Some(replacement) = fold_word_binary(&mut output, &operator) {
                    output.push(replacement);
                    *folds += 1;
                } else {
                    output.push(Instr::Binary(operator));
                }
            }
            Instr::Compare(operator) => {
                if let Some(replacement) = fold_word_compare(&mut output, &operator) {
                    output.push(replacement);
                    *folds += 1;
                } else {
                    output.push(Instr::Compare(operator));
                }
            }
            other => output.push(other),
        }
    }
    output
}

/// Cancel the exact snapshot correction emitted by the stable-sum idiom.
///
/// Inside one snapshot, a b ~ 0 0 ~ - computes (a+b+s)-s using the
/// captured state. Both state operations are variant 0, have no trapping
/// behavior, and the surrounding Instr::Snapshot still owns the single
/// commit. Requiring the exact adjacent bytecode sequence keeps this pass
/// conservative: it does not reason across branches, calls, memory, output,
/// or a different state variant.
fn cancel_snapshot_state_correction(code: Vec<Instr>, cancellations: &mut usize) -> Vec<Instr> {
    const PATTERN_LEN: usize = 5;
    let mut output = Vec::with_capacity(code.len());
    let mut index = 0usize;
    while index < code.len() {
        let matches = index + PATTERN_LEN <= code.len()
            && matches!(code[index], Instr::State)
            && matches!(code[index + 1], Instr::PushWord(0))
            && matches!(code[index + 2], Instr::PushWord(0))
            && matches!(code[index + 3], Instr::State)
            && matches!(&code[index + 4], Instr::Binary(operator) if operator == "-");
        if matches {
            output.push(Instr::Binary("+".to_owned()));
            *cancellations += 1;
            index += PATTERN_LEN;
        } else {
            output.push(code[index].clone());
            index += 1;
        }
    }
    output
}

fn pop_two_words(output: &mut Vec<Instr>) -> Option<(Word, Word)> {
    if output.len() < 2 {
        return None;
    }
    let rhs = match output.pop()? {
        Instr::PushWord(value) => value,
        other => {
            output.push(other);
            return None;
        }
    };
    let lhs = match output.pop()? {
        Instr::PushWord(value) => value,
        other => {
            output.push(other);
            output.push(Instr::PushWord(rhs));
            return None;
        }
    };
    Some((lhs, rhs))
}

fn fold_word_binary(output: &mut Vec<Instr>, operator: &str) -> Option<Instr> {
    let (lhs, rhs) = pop_two_words(output)?;
    let folded = match operator {
        "+" => Some(lhs.wrapping_add(rhs)),
        "-" => Some(lhs.wrapping_sub(rhs)),
        "*" => Some(lhs.wrapping_mul(rhs)),
        "^" => Some(lhs ^ rhs),
        "&" => Some(lhs & rhs),
        "|" => Some(lhs | rhs),
        "<<" if rhs < 8 => Some(lhs.wrapping_shl(u32::from(rhs))),
        ">>" if rhs < 8 => Some(lhs.wrapping_shr(u32::from(rhs))),
        // A zero divisor is intentionally left in the bytecode so the normal
        // E3001 error remains at the original operation and source position.
        "/" if rhs != 0 => Some(lhs / rhs),
        "%" if rhs != 0 => Some(lhs % rhs),
        _ => None,
    };
    match folded {
        Some(value) => Some(Instr::PushWord(value)),
        None => {
            output.push(Instr::PushWord(lhs));
            output.push(Instr::PushWord(rhs));
            None
        }
    }
}

fn fold_word_compare(output: &mut Vec<Instr>, operator: &str) -> Option<Instr> {
    let (lhs, rhs) = pop_two_words(output)?;
    let folded = match operator {
        "=" => Some(lhs == rhs),
        "!=" => Some(lhs != rhs),
        "<" => Some(lhs < rhs),
        "<=" => Some(lhs <= rhs),
        ">" => Some(lhs > rhs),
        ">=" => Some(lhs >= rhs),
        _ => None,
    };
    match folded {
        Some(value) => Some(Instr::PushBool(value)),
        None => {
            output.push(Instr::PushWord(lhs));
            output.push(Instr::PushWord(rhs));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compile_source, run_bytecode, RegionId, TraceLevel};

    #[test]
    fn folds_safe_u8_arithmetic_and_comparison() {
        let program = compile_source(
            "%u8; :fold<x:word> -> word { 1 2 + x +; }; :cmp<x:word> -> bool { 1 2 <; };",
        )
        .unwrap();
        let (optimized, report) = optimize_program(&program).unwrap();
        assert_eq!(report.constant_folds, 2);
        assert_eq!(report.before_instructions, 8);
        assert_eq!(report.after_instructions, 4);
        assert_eq!(
            optimized.functions[0].code,
            vec![
                Instr::PushWord(3),
                Instr::Load(0),
                Instr::Binary("+".to_owned()),
            ]
        );
        assert_eq!(optimized.functions[1].code, vec![Instr::PushBool(true)]);
    }

    #[test]
    fn debug_profile_preserves_validated_structure() {
        let program = compile_source("%u8; :fold<x:word> -> word { 1 2 + x +; };").unwrap();
        let (debug, report) =
            optimize_program_with_profile(&program, OptimizationProfile::Debug).unwrap();
        assert_eq!(debug.main, program.main);
        assert_eq!(debug.functions.len(), program.functions.len());
        assert_eq!(debug.functions[0].code, program.functions[0].code);
        assert_eq!(report.before_instructions, report.after_instructions);
        assert_eq!(report.constant_folds, 0);
        assert_eq!(report.snapshot_cancellations, 0);
        let (release, release_report) =
            optimize_program_with_profile(&program, OptimizationProfile::Release).unwrap();
        assert_ne!(release.functions[0].code, debug.functions[0].code);
        assert!(release_report.constant_folds > 0);
    }

    #[test]
    fn keeps_trapping_constants_and_nested_structure() {
        let program = compile_source("%u8; 1 0 / !; true ?{ 2 3 + !; }:{ 4 5 * !; };").unwrap();
        let (optimized, report) = optimize_program(&program).unwrap();
        assert_eq!(report.constant_folds, 2);
        assert!(matches!(optimized.main[2], Instr::Binary(ref op) if op == "/"));
        assert!(matches!(optimized.main[5], Instr::Branch { .. }));
        let original = run_bytecode(&program, 0, 0, 100, TraceLevel::Off);
        let folded = run_bytecode(&optimized, 0, 0, 100, TraceLevel::Off);
        assert_eq!(
            original.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!(
            folded.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!(original.output, folded.output);
        assert_eq!(optimized.main[0], Instr::PushWord(1));
        let _ = RegionId(0);
    }

    #[test]
    fn report_is_stable_json() {
        let program = compile_source("%u8; 1 2 + !;").unwrap();
        let (_, report) = optimize_program(&program).unwrap();
        assert_eq!(
            report.to_json(),
            r#"{"pass":"constant_fold+snapshot_cancel","before_instructions":4,"after_instructions":2,"constant_folds":1,"snapshot_cancellations":0}"#
        );
    }

    #[test]
    fn cancels_exact_snapshot_state_correction_and_keeps_commit() {
        let program =
            compile_source("%u8; :sum<a b>{ @{ a b ~ 0 0 ~ - } }; 19 23 :sum !;").unwrap();
        let (optimized, report) = optimize_program(&program).unwrap();
        assert_eq!(report.snapshot_cancellations, 1);
        assert_eq!(
            optimized.functions[0].code,
            vec![Instr::Snapshot(vec![
                Instr::Load(0),
                Instr::Load(1),
                Instr::Binary("+".to_owned()),
            ])]
        );

        for state in 0..=Word::MAX {
            let original = run_bytecode(&program, state, 0, crate::DEFAULT_FUEL, TraceLevel::Off);
            let actual = run_bytecode(&optimized, state, 0, crate::DEFAULT_FUEL, TraceLevel::Off);
            assert_eq!(actual.output, original.output, "state={state}");
            assert_eq!(
                (actual.state, actual.epoch),
                (original.state, original.epoch)
            );
            assert_eq!(
                actual.error.as_ref().map(|error| error.code.as_str()),
                original.error.as_ref().map(|error| error.code.as_str()),
                "state={state}"
            );
        }
    }

    #[test]
    fn does_not_cancel_different_state_correction() {
        let program =
            compile_source("%u8; :not_sum<a b>{ @{ a b ~ 1 0 ~ - } }; 19 23 :not_sum !;").unwrap();
        let (_, report) = optimize_program(&program).unwrap();
        assert_eq!(report.snapshot_cancellations, 0);
    }
}
