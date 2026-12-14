# Judecca x86-64 ABI Specification

This document summarizes the x86-64 machine IR, encoder, lowering, and ELF64 relocatable object ABI used by Judecca FIR.

## Calling & Register Convention
- System V AMD64 calling convention for native entrypoints and helper calls.
- Dedicated context registers (`R10`/`R11`) carry logical state and commit tracking across lowered blocks.
- Local variables reside in an `RBP`-indexed frame with explicit stack spill/reload balancing.
- Checked arithmetic traps (`/`, `%`, `<<`, `>>`) propagate structured trap status codes without undefined behavior.

## Object & Native Engine Output
- Emits ELF64 relocatable objects (`ET_REL`) with `R_X86_64_PLT32` relocations for external runtime hooks.
- In-process native execution maps compiled code using strict `RW -> RX` transitions (W^X).
