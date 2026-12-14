# JUDECCA self-hosting compiler stages

This directory contains executable JUDECCA source, not a Rust wrapper renamed as
self-hosting. `lexer.jud` is the first G7 implementation slice: it classifies
ASCII source bytes, scans a supplied logical `bytes` handle to count decimal
source bytes, and emits a bounded per-byte token-kind `array`. `parser.jud`
imports that module and adds a bounded delimiter-balance parser kernel and a
named-record typed AST literal node. `ir.jud` adds explicit
opcode/operand/context-token/effect/origin fields plus a guarded literal
constant-folding slice. ir.jud also rejects unknown opcodes and effect bits, checks state token increment/overflow and pure token preservation, and verifies adjacent instruction token joins; this is a bounded verifier slice, not full SSA dominance and value-type phi verification. The literal-fold pass calls the same verifier before rewriting and preserves malformed input unchanged. `codegen.jud` emits a bounded x86-64
`mov eax, imm32; ret` byte sequence into a typed `bytes` handle. It also lowers
verified pure word IR records for `+`, `-`, and `*` to System V EDI/ESI leaf
bytes with the u8 wrapping mask, and has checked variant-0/1/2/3 state emitters
using R10/R11 context registers with an epoch-overflow trap. Variants 4+ and
malformed effect/token metadata remain explicitly rejected.
`object.jud` adds bounded ELF64 ET_REL slices for small executable `.text`
payloads. The legacy entry writes only NULL plus an unnamed executable
PROGBITS section; the small symbol entry preserves its <=128-byte fixed
layout, while the wide symbol entry accepts <=255-byte `.text` payloads in a
separate fixed `.text/.shstrtab/.strtab/.symtab` layout with a local section
symbol and global `main`. Both layouts are independently checked with `readelf`. The bounded
external-call writer scans up to four `call rel32` sites and emits one `.rela.text`
entry per site against undefined `helper`, using `R_X86_64_PLT32`; raw layout and
`readelf -r` both check the table. The compiler facade can feed a checked byte
body into that writer and rejects incomplete or non-zero displacements before
publishing an object; arbitrary relocation graphs and a general multi-section/
linker writer remain explicit later scope.
`bytecode.jud`
emits complete bounded JBC0 programs for literal, binary-add, state-add, explicit `~0`/`~1`/`~2`/`~3` state variants, snapshot-state, one-level nested snapshot-state, branch, bounded-repeat, local Load/Store, direct-call, one-argument-call, one-argument function-declaration, typed output-sequence bodies, and typed postfix add-output-sequence and state-output-sequence bodies, plus typed function-call link plans, repeated call-output-sequence bodies, a bounded inc/double table, and identifier-preserving named-function payload, a bounded three-declaration source-file list parser for addition and state bodies (with effect metadata), a separate bounded postfix body-sequence descriptor for ordered mixed add/state clauses, and one-/two-/three-function flat-list JBC0 paths plus a raw-byte wide source-span path for one to eight declarations, including
little-endian fields and the FNV-1a checksum.
The lexer also exposes a bounded `lex_token_stream` with `[valid, count,
kind, start, length, numeric_value]` records. It preserves source spans and
decimal values for the next typed-AST/parser slice without changing the legacy byte-kind API.
The parser now consumes that stream and emits a bounded ten-word
function-header descriptor containing the name span, parameter count and
bool-parameter mask, return type, balanced body span, next token, and an explicit `[dynamic]` flag. Writers copy that flag into the JBC0 function record; malformed
attributes and signatures are rejected without claiming full G7 grammar coverage.
It also has a bounded source-file span pass: top-level declarations are
recognized only at depth zero, declaration bodies retain nested snapshot/branch/repeat
braces, non-declaration calls are skipped, and a checked `bytes_slice` bridge
re-materializes the exact source range for the next per-function lowering step.
A span can then be restored as a standalone 0.1 unit and passed through the
existing typed function-definition contract; the legacy bridge returns up to
three such descriptors in a bounded table. The wide raw-byte scanner extends
that source-preservation path to eight declarations and a two-pass real JBC0
function table, with name selection rejecting unknown or duplicate declarations.
A parallel named entry point writes real two-parameter records and a two-literal
main call, preserving the second parameter type and state/effect behavior. The
unified wide entry point now measures and writes a mixed one-/two-parameter table
from the same source spans, resolves the selected name to its arity, and records
three versus four main instructions accordingly; a selected two-parameter state
function is exercised through the VM rather than silently using the one-parameter
ABI. This is source preservation/linking evidence, not the complete module linker
or G7-01 PASS. `compiler.jud` now imports the executable compiler modules and
exposes bounded `compile_wide_source_table`, `compile_typed_function`,
`compile_word_binary`, `compile_word_ir`, `compile_word_ir_symbol_object`,
`compile_word_state_source_symbol_object`,
`compile_word_binary_source_symbol_object`,
`compile_word_binary_object`, `compile_word_binary_symbol_object`,
`compile_external_call_object`, and
`compile_external_call_codegen_object` facades, so source linking, typed source
lowering, and the codegen-to-object relocation pipeline can all exercise the
import graph through a single JUDECCA compiler entry. The
symbol-object facades are checked through VM execution plus `readelf`
section/symbol inspection; the typed-IR symbol path preserves the raw state
context body in the wide layout and rejects invalid IR before object
publication. The external-call facade checks a fixed
fixture plus input-fed one- and four-entry `R_X86_64_PLT32` tables against
undefined `helper`; malformed displacement returns an empty object. Arbitrary
relocation graphs remain out of scope. `compile_typed_function` is
covered by a stage test that feeds a one-parameter source unit through the
facade, reloads the returned JBC0, and executes it in the reference VM. The
facade also exposes `compile_typed_ir_sequence`, which runs the bounded
verified optimizer over a logical IR array; literal folding and state-preserving
rejection are both exercised across the facade's memory boundary. The
`check_typed_function_contract` and `lower_typed_function_ir` entries then
cover the bounded parser-to-typed-IR path, including dynamic metadata and
fail-closed invalid output bodies.
The body-summary kernel then classifies bounded postfix operations and tracks a
typed stack (word=1, bool=2). It recognizes bool literals, arithmetic/state
operations, equality and ordered comparisons, `:not`, `:and`, and `:or`, and
returns the maximum/final stack depth, effect mask, operation count, first
invalid token, and state/output counts. Equality requires matching operand
types; ordered comparisons require words; logical operators require bools.
It is deliberately a foundation for typed body checking, not a claim that the
complete grammar or verifier is self-hosted. Explicit `:dup`, `:drop`, and
`:swap` calls preserve their value types and report underflow without silently
consuming a token.
Parameter identifiers are resolved through the header's typed parameter mask;
unknown identifiers produce an invalid body summary instead of defaulting to word.
`parse_function_definition` combines the header and body descriptors and
checks the explicit return arity and final value type (`word`/`bool` versus
`void`) while retaining the first body error, effect summary, and dynamic-slot
flag in its contract descriptor.
The typed body summary handles ?{ then }:{ else } control flow recursively. It
consumes a bool condition, checks both arms from the same incoming typed stack,
requires equal depth and types at every join, merges effects and state/output
counts, and resumes after the else arm with a balanced cursor. Repeat and
snapshot summaries use the same recursive typed-stack contract; branch arms use cloned lexical local tables; arm-only declarations do not escape, while stores to enclosing locals remain type-checked. The
existing bounded bytecode control-flow pipeline remains a separate implementation
slice.
It also recursively recognizes fixed-count `n #{ body }` repeats. Each repeat
body must preserve both stack depth and every value type so later iterations are
well-typed; its effect, state, output, and maximum-stack summary is merged into
the enclosing body. Nested snapshots use the same balanced scanner and typed summary. The snapshot summary adds the boundary effect mask `ctx.read|ctx.advance|may_trap` even when the body has no state operation; nested snapshots retain that mask.
The top-level typed body checker also tracks up to 16 word local slots for
`[x::19];` declarations, `word -> x;` stores, and later identifier reads. It
rejects duplicate or unknown locals and non-word stores. Repeat-local declarations
are isolated, snapshot-local declarations are available only inside the snapshot,
and stores to pre-existing snapshot locals are rejected. Branch arms do not leak
new local declarations into the enclosing scope.
Recursive `@{ body }` snapshots reuse the enclosing typed stack and merge the
body's state/output/effect summary at the snapshot boundary without leaking
snapshot-local declarations. Nested snapshots inherit the outer protected-local set.
The default typed body checker admits the bounded built-in calls `:inc` and `:double` as
word-to-word calls. The table-aware entry point
`parse_function_body_summary_with_table` accepts a bounded call table with up to three
name payloads and checks word/bool argument and return signatures plus effect metadata.
The same table is passed through branch, repeat, and snapshot summaries; unknown names,
wrong argument types, and malformed table entries are rejected.
`parse_function_definition_with_table` carries the same table through the final function
contract, so its return shape and effect summary are checked after linking.
`call_table_put_definition` can derive a bounded entry from an already checked
function descriptor, including the one-argument bool mask and return type.
The signature table also accepts bounded zero-argument returns plus two-argument masks (word/word, word/bool,
bool/word, bool/bool) and checks all stack operands before the call.
Duplicate names are rejected before a new slot is written, preserving deterministic
resolution and leaving the existing table unchanged. This is a real
bounded linking slice, not yet the complete 1.0 module linker or arbitrary call-resolution layer.

`optimizer.jud` imports the typed IR contract and runs a bounded flat-array optimization pass.
It folds two verified pure literal records, keeps their context token and origin, and
returns the original two records unchanged for stateful pairs. Invalid sequence shapes
are rejected rather than optimized speculatively.

The self-host IR module lowers the bounded ordered sequence descriptor emitted by the
parser into typed `IRInstr` records for `+` and `~`. It threads the context token from
one clause to the next, and malformed clauses or context-token overflow produce an
invalid record that the typed IR verifier rejects. The bounded optimizer now also
folds a verified three-record pure literal `+`, `-`, or `*` shape while preserving
stateful triples; the compiler facade sends that result through the generic JBC0
main writer and executes it in the stage VM.

The same IR module now has a separate generic linear-function lowering slice. It
reads the parsed function header and token stream, resolves typed word/bool
parameters, emits SSA-like value ids for literals, arithmetic, comparisons,
boolean calls, `~`, and explicit stack shuffles, and preserves source token
origins. Division/remainder carry the `may_trap` effect bit; state instructions
advance the context token. The compatibility no-table entry rejects ordinary
function calls, output, locals, and control flow outside this closed slice. The
source-span function-table entry separately admits bounded typed direct calls,
so this remains preparation evidence for lowering rather than a claim of the
complete 1.0 grammar or optimizer.
The whole selected function body can then be lowered to a bounded flat array
`[valid, count, stride, IRInstr fields...]`; its verifier reconstructs each instruction
and checks every adjacent context-token join before accepting the sequence.
The bytecode module also has an IR-backed JBC0 path that re-encodes the verified
sequence and is byte-for-byte compared with the descriptor path in the stage test.
The IR-backed path runs the bounded optimizer dispatch for every selected function
before emission; one-instruction bodies are verified and copied, while two-instruction
bodies take the literal-fold or state-preserving branch. The wide source-span table
now builds a bounded signature table before lowering all declarations. A table-aware
linear lower emits a typed direct-call IR record (opcode 30 for pure/may-trap calls)
with the callee slot, argument/return types, context token, and source origin; the
JBC0 writer serializes that record as `Call`. The linker propagates the compact
body summary through up to three table entries for pure, may-trap, and
state-advancing callees; the lowerer maps those summaries to IR effects 0, 8,
and 3 respectively, so a nested state call advances context once at the callee.
Unknown names and argument/type mismatches return an empty artifact instead of
silently selecting slot zero. This remains a bounded source-span slice, not the
complete 1.0 module linker or arbitrary call-resolution layer.
`dynamic.jud` adds the next bounded self-modification slice: `dynamic_rule_candidate`
It also exposes a separate typed bool candidate for `bool -> bool :not`, so the
candidate-to-artifact path exercises both word and bool result boundaries.
constructs a canonical typed IR sequence from runtime rule data for pure add, legacy state
add, or the explicit ~1/~2/~3 state variants. The facade exposes that builder, and the stage
test runs the
independent IR verifier on both accepted variants plus an unsupported-rule rejection. The
sequence is still only a candidate; runtime policy validation, activation, versioning, and
native compilation remain separate gates.
`bytecode.jud` also accepts that verified candidate directly for a bounded one-parameter
dynamic JBC0 artifact. The artifact test deliberately gives the source header a
different literal, then checks the emitted candidate constant, dynamic flag, state
effect metadata, VM result, and empty output for an invalid candidate. The host-side
stage then imports the emitted one-function artifact through `DynamicRuntime`, validates
its signature/effects against the live slot, activates it, and checks that the next live
call observes the candidate body; the artifact's main sequence is not used as a hidden
execution path.

The host-side test invokes these stages through the public generic typed
function API, checks returned values and logical memory against independent Rust
oracles, and verifies full trace coverage. The end-to-end bytecode test runs
source→parser(add/state/state-variant/snapshot/nested-snapshot/branch/repeat/local/call/argument-call/function-declaration/sequence/add-output-sequence/state-output-sequence/function-call/call-output-sequence/symbol-table/named-function/named-function-list/source-function-list/add-body/state-body)→IR→JBC0→loader→VM and preserves the original source handle.
The sequence slice keeps up to two ordered [opcode, constant] clauses per function, carries a compact effect class and dynamic flag, and expands the descriptor into variable-length JBC0 code without changing the legacy 104/105-word list formats. `x 1 ~ 2 +;` is therefore executed in order, including the context transition, instead of being precomputed by the host.

The bounded emitter reads the typed IR record through the generic `record_get` accessor and emits
the actual `push word; push word; binary "+"; output` instruction stream rather than folding it
to a precomputed result. It also lowers the state-add IR opcode to
`push word; push word; state; output`, preserving the VM context transition.
The JBC0 output is additionally
loaded by `deserialize_bytecode` and executed by the reference VM.

The generic linear bridge emit_main_from_linear_function_source now lowers the verified flat IR into a real JBC0 main instruction stream for closed, word-returning bodies. It serializes word/bool literals, arithmetic, comparisons, legacy ~ state, boolean operations, and bounded :inc/:double expansion, then appends output and recalculates the checksum. Parameter loads, control flow, and bool-returning main bodies remain rejected at this closed-main boundary; parameterized linear functions use the typed function-table bridges, and the bounded branch bridge adds the first real function-level control-flow emission.

The parameterized bridge emit_main_from_linear_parameter_function_source now emits one-parameter function records with either word or bool parameter/return types, preserves the parsed function identifier, serializes Load(0), and calls the function from main with an explicit literal argument. It derives JBC0 effect metadata for state (0x403) and may-trap arithmetic (0x400), preserves the final IR result type, and round-trips through the loader and VM. Legacy `~`/`~0` and explicit `~1`/`~2`/`~3` state operations retain their distinct JBC0 forms and context commit. Bool results are converted to word output through an explicit typed branch; bool arguments are restricted to 0/1. The three-source bridge emit_main_from_three_linear_parameter_function_sources emits three independently lowered records and calls an explicit typed slot. The separate emit_main_from_linear_control_function_source bridge now lowers one verified branch function whose condition is either a bool parameter or a word-equality comparison and whose arms are same-typed literals; its function record contains a real JBC0 Branch and its bool result boundary is exercised by the VM. The bounded emit_main_from_linear_repeat_function_source bridge now lowers the typed stack-preserving shape `x n #{ k +; }` for one word parameter and word result into a real JBC0 Repeat body, including zero-count behavior and fail-closed stack/type negatives. The bounded emit_main_from_linear_snapshot_function_source bridge now lowers `@{ x k ~[0..3]; }` and one-level nested `@{ @{ x k ~[0..3]; }; };` into typed JBC0 code, publishes the `ctx.read|ctx.advance|may_trap|opens_snapshot` metadata, and checks shared-capture single-commit behavior through the VM. Nested control flow, repeat-local code generation, and larger tables remain explicit rejection boundaries. The unified emit_main_from_typed_parameter_function_source entry point dispatches snapshot, branch, repeat, and flat typed candidates in that order, frees rejected byte handles, and returns an empty bytes value only after every bounded candidate rejects the source.

The generic linear function bridge also emits a two-parameter JBC0 record:
it writes both primitive parameter tags, both local metadata strings, ordered
literal pushes, Load(0)/Load(1), and the word/bool result boundary. Its
stage test covers arithmetic, state commit, bool return conversion, and the
parsed dynamic flag. The bridge intentionally remains a bounded literal-call
entry point; it does not claim arbitrary source-file linking or complete 1.0
grammar support.
A source-file bridge now scans and validates one to three function spans,
reconstructs standalone 0.1 units, and emits an arity-matched JBC0 artifact: one
function uses the single-record writer, two functions use a real two-record layout,
and three functions use the three-slot table. The wide raw-byte bridge extends the
same checked lowering to one to eight declarations, measures every real function
record before a second write pass, and emits the actual function count without
synthetic padding. Its one-parameter name-aware entry point resolves a `:name;`
call to exactly one declaration slot; unknown and duplicate names fail closed.
The two-parameter entry point uses the same span table and name-resolution policy
with an explicit two-argument call boundary.

The token-kind stream currently uses `0=whitespace`, `1=digit`, `2=identifier`,
`3=:`, `4=;`, `5=open delimiter`, `6=close delimiter`,
`7=operator/other punctuation`, and `8=line comment`. The legacy token stream and
wide raw-byte span bridge both retain the fixed 255-byte 0.1 input boundary; the
wide path uses that budget to recognize up to eight top-level declarations. This
is an explicit bounded grammar limitation, not a claim of full source-grammar
support.

This is intentionally not marked as G7-01 PASS. The remaining compiler stages
(full lexer/parser grammar, complete typed IR/effect verifier, optimizer, full
code generation/object writer/linker, compiler CLI, and the self-hosting fixed point)
are still required before that gate can pass.

The facade also exposes compile_word_state_source_symbol_object, a deliberately
narrow source-to-native slice. It accepts one static function with exactly two
word parameters and one ~0-through-~3 body operation that uses both parameters,
then lowers the source through the typed linear IR, checked self-host x86-64
bytes, and the ELF symbol-object writer. The parameter-use token scan closes the
IR value-id ambiguity between a second parameter and a literal. Dynamic
functions, extra declarations, pure bodies, malformed signatures, and
unsupported shapes return an empty typed bytes value; this is source-to-native
integration evidence, not G7-01 completion.

The same shared leaf helper now exposes compile_word_binary_source_symbol_object
for exactly two word parameters and one pure +, -, or * operation. It rebuilds
the IR record at the facade boundary, verifies the pure effect/token shape, and
publishes the small ELF symbol object only after the self-host x86-64 emitter
accepts it. State operations, dynamic declarations, literal/parameter shape
ambiguity, and additional source declarations remain rejected.

The general code generator (`emit_linear_function_native` in `codegen.jud`) no
longer matches one fixed leaf shape. It walks the whole verified linear IR
sequence produced by `lower_linear_function_source_with_return` (the ordinary
compact IR plus one trailing return value id, needed because dup/swap/drop only
move ids on the lowering stack) and emits one System V function: parameters are
spilled next to the saved RBP, every IR value id gets a 4-byte frame slot, and
each record becomes a load/operate/mask/store sequence. It covers word/bool
literals, up to six word/bool parameters, `+ - * / %`, the six unsigned
comparisons, `:not`/`:and`/`:or`, and dup/swap/drop. Division and remainder
guard a zero divisor and return RAX=0x3001, RDX=1 (E3001); success returns
RDX=0. Every record is rechecked in the emitter (result id = record index,
operands defined earlier, pure context transition, exact effect bits), and state
operations, calls, and unknown opcodes produce empty bytes.
`emit_elf64_text_symbol_object_sized` in `object.jud` places the sections
relative to the real code length, so .text is no longer capped at 128/255 bytes.
The facade entry is `compile_linear_function_symbol_object` (raw code:
`compile_linear_function_native`). `tests/self_host_codegen.rs` links each
emitted object into a C driver with the system toolchain, ORs garbage into the
high argument bits, and compares every (RAX, RDX) observation over an input grid
with the reference VM. Branches, repeats, locals, state, and calls are the next
lowering targets; this is still not G7-01 completion.
