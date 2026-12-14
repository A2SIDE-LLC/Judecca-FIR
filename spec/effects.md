# Judecca Effect System Specification

Every compiled function in Judecca FIR carries a static effect bitmask verified before execution or native lowering.

## Effect Flags
- `ctx.read`: reads the logical execution context / state.
- `ctx.advance`: advances or commits the logical execution context / state.
- `mem.read`: reads from logical typed memory (`bytes`, `utf8`, `array*`).
- `mem.write`: allocates, mutates, or frees logical typed memory.
- `may_trap`: may raise a deterministic runtime trap (division by zero, shift overflow, bounds/generation error, fuel exhaustion).
- `may_diverge`: may exceed bounded loop/recursion depth or fuel limits.
- `opens_snapshot`: opens a transactional state snapshot boundary.

## Verification Contract
- Each `effect` bit is propagated bottom-up through call graphs and validated against bytecode metadata.
- Snapshot scopes enforce single-commit semantics and deterministic rollback/compensation tokens (`token`).
