# Judecca Incremental Compilation & Cache Specification

Judecca FIR computes content-addressed build digests incorporating source text, imported modules, compiler version, and optimization profile (`debug` or `release`).

## Cache Identity
- Cache keys combine normalized AST/IR digests, module dependency hashes, and active profile flags.
- Changing any transitive module or profile invalidates only affected compilation units.
- Deterministic layout seeds produce byte-identical artifacts for identical inputs.
