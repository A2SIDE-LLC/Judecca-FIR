# Judecca Core Semantics Specification

Judecca FIR compiles all five surface syntaxes (`.jds`, `.jai`, `.jud`, `.j9`, and Ghost `j9-stealth`) into a single deterministic stack-and-local IR.

## Execution Model
- Deterministic fuel-metered execution with explicit `source origin` spans on diagnostics.
- Logical state operations (`~0`..`~3`) operate over an explicit `epoch` and state register, with transactional `snapshot` blocks that isolate speculative state mutations and perform a single outer commit.
- Independent bytecode oracle differential testing guarantees semantic equivalence across all five surface tiers and execution backends (VM and native).

## Error Codes
- `E1xxx`: syntax, CLI, and surface lowering errors.
- `E2xxx`: type checking, module resolution, and effect verification errors.
- `E3001`: deterministic runtime arithmetic / state / fuel trap.
- `E3101`: logical memory bounds or generation-stale trap.
- `E6001`: serialization, trace, or artifact integrity error.
