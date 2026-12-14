# Judecca Optimization Profiles Specification

Judecca FIR supports two standard compilation profiles via `--profile`:

- `debug`: preserves full diagnostic metadata and skips aggressive constant folding / inlining.
- `release` (default): enables verified fixed-width constant folding, pure tail/non-tail inlining, snapshot compensation cancellation, and bounded loop unrolling while preserving exact trap semantics.
