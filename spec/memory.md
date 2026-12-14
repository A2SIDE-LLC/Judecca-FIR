# Judecca Logical Memory Specification

Judecca FIR provides generation-checked logical memory handles with deterministic bounds and lifetime enforcement.

## Handle Types
- `bytes`: mutable byte buffers with checked indexing.
- `utf8`: validated UTF-8 strings supporting character length and byte length queries.
- `array`, `array_u16`, `array_u32`, `array_u64`: fixed-width typed arrays.

## Safety Guarantees
- Every allocation carries a unique handle ID and generation counter.
- Out-of-bounds access, use-after-free, or stale-generation access raises a deterministic trap (`E3101`).
- Memory handles integrate with session snapshots and deterministic replay traces.
