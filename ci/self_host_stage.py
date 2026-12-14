#!/usr/bin/env python3
"""Run the implemented self-hosting compiler foundation stage.

This is preparation evidence only. It deliberately does not mark G7-01..05 as
PASS because parser/type/effect/IR/optimizer/codegen/object-writer fixed-point
stages are not all present yet.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "ci/evidence/self_host_stage.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(command: list[str]) -> str | None:
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip()


def main() -> int:
    # The self-host tests compile and execute large JUDECCA source slices. Running
    # the whole target at the default thread count can exceed the host memory
    # budget, so the foundation runner verifies the legacy set and the wide
    # source-span test as two bounded invocations.
    commands = [
        [
            "cargo",
            "test",
            "--test",
            "self_host_stage",
            "--",
            "--test-threads=2",
            "--skip",
            "self_host_wide_source_spans_emit_and_link_four_functions",
        ],
        [
            "cargo",
            "test",
            "--test",
            "self_host_stage",
            "--",
            "--exact",
            "self_host_wide_source_spans_emit_and_link_four_functions",
            "--nocapture",
        ],
        ["cargo", "test", "--test", "self_host_codegen"],
        [
            "cargo",
            "test",
            "--release",
            "--test",
            "self_host_bootstrap_g7",
            "--",
            "--test-threads=2",
        ],
    ]
    started = time.perf_counter_ns()
    results: list[subprocess.CompletedProcess[str] | None] = []
    timeout_errors: list[str] = []
    for command in commands:
        try:
            result = subprocess.run(
                command,
                cwd=ROOT,
                env={**os.environ, "CARGO_TERM_COLOR": "never"},
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=900,
                check=False,
            )
            results.append(result)
        except subprocess.TimeoutExpired as error:
            results.append(None)
            timeout_errors.append(f"TIMEOUT after 900 seconds: {error}")

    passed = bool(results) and all(
        result is not None and result.returncode == 0 for result in results
    )
    run_command = " && ".join(" ".join(command) for command in commands)
    run_stdout = "\n\n".join(
        result.stdout for result in results if result is not None
    )
    run_stderr = "\n".join(
        timeout_errors + [result.stderr for result in results if result is not None]
    )
    run_exit_code = 0 if passed else next(
        (
            result.returncode
            for result in results
            if result is not None and result.returncode != 0
        ),
        1,
    )
    evidence = {
        "schema": 1,
        "stage": "G7-foundation",
        "status": "PREPARED" if passed else "FAIL",
        "gate_status": "PER_GATE_IN_G7_JSON",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "plan_revision": "2.0",
        "language_release": "0.3.0-dev",
        "scope": {
            "typed_embedding_function_api": True,
            "self_host_source": [
                "compiler-self/lexer.jud",
                "compiler-self/parser.jud",
                "compiler-self/ir.jud",
                "compiler-self/optimizer.jud",
                "compiler-self/codegen.jud",
                "compiler-self/object.jud",
                "compiler-self/bytecode.jud",
                "compiler-self/compiler.jud",
                "compiler-self/dynamic.jud",
            ],
            "source_byte_classification": True,
            "token_kind_array": True,
            "parser_delimiter_balance": True,
            "typed_ast_record": True,
            "bounded_literal_parser": True,
            "typed_ir_record": True,
            "typed_ir_instruction_verifier": True,
            "typed_ir_effect_mask_verifier": True,
            "typed_ir_context_token_join_verifier": True,
            "typed_ir_phi_record_verifier": True,
            "typed_ir_path_specific_context_phi": True,
            "typed_linear_function_ir_lowering": True,
            "typed_linear_parameter_and_bool_lowering": True,
            "typed_linear_arithmetic_comparison_lowering": True,
            "typed_linear_may_trap_effect": True,
            "typed_linear_unsupported_rejection": True,
            "typed_linear_jbc0_main_emission": True,
            "typed_linear_jbc0_opcode_serialization": True,
            "typed_linear_jbc0_word_result_boundary": True,
            "typed_linear_state_variant_noncollapse_rejection": True,
            "typed_linear_parameter_function_jbc0_emission": True,
            "typed_linear_two_parameter_function_jbc0_emission": True,
            "typed_linear_parameter_bool_jbc0_emission": True,
            "typed_linear_parameter_function_table_multi_emission": True,
            "typed_linear_function_effect_metadata": True,
            "typed_linear_nested_snapshot_function_jbc0_emission": True,
            "typed_parameter_function_dispatch_bridge": True,
            "typed_dynamic_attribute_jbc0_flag": True,
            "typed_function_definition_dynamic_metadata": True,
            "typed_linear_function_call_round_trip": True,
            "typed_linear_parameter_abi_boundary": True,
            "typed_ir_optimizer_verifier_precondition": True,
            "typed_flat_ir_optimizer": True,
            "typed_flat_ir_constant_fold": True,
            "typed_flat_ir_state_preservation": True,
            "typed_sequence_clause_ir_lowering": True,
            "typed_sequence_context_chain_lowering": True,
            "typed_sequence_invalid_clause_rejection": True,
            "typed_sequence_flat_ir_array_lowering": True,
            "typed_sequence_array_verifier": True,
            "typed_sequence_ir_jbc0_emission": True,
            "typed_optimizer_on_ir_jbc0_path": True,
            "context_token_chain": True,
            "effect_mask_round_trip": True,
            "guarded_literal_fold": True,
            "x86_64_byte_emission": True,
            "jbc0_bytecode_emission": True,
            "ir_opcode_to_jbc0_lowering": True,
            "bytecode_loader_vm_round_trip": True,
            "bytecode_checksum_rejection": True,
            "source_parser_ir_bytecode_vm_pipeline": True,
            "bounded_add_parser": True,
            "bounded_state_parser": True,
            "bounded_state_variant_parser": True,
            "explicit_state_zero_alias": True,
            "bounded_token_stream_lexer": True,
            "token_span_and_numeric_value_stream": True,
            "token_accessor_helpers": True,
            "generic_function_header_parser": True,
            "source_function_span_parser": True,
            "source_function_bytes_slice": True,
            "source_function_unit_reconstruction": True,
            "source_function_definition_table": True,
            "source_span_multi_function_jbc0": True,
            "source_span_arity_dispatch_1_to_3": True,
            "source_two_function_jbc0_layout": True,
            "source_span_name_aware_link": True,
            "source_span_duplicate_name_rejection": True,
            "source_span_wide_parser_eight": True,
            "source_span_wide_jbc0_table": True,
            "source_span_wide_two_parameter_jbc0_table": True,
            "source_span_wide_two_parameter_name_link": True,
            "source_span_wide_mixed_arity_jbc0_table": True,
            "source_span_wide_mixed_arity_name_link": True,
            "source_span_call_table": True,
            "source_span_direct_call_jbc0": True,
            "source_span_direct_call_two_argument": True,
            "source_span_direct_call_bool_signature": True,
            "source_span_direct_call_callee_effect_propagation": True,
            "source_span_direct_call_may_trap": True,
            "source_span_direct_call_fail_closed": True,
            "self_host_compiler_facade": True,
            "dynamic_typed_ir_candidate_builder": True,
            "dynamic_state_variant_candidates": True,
            "dynamic_bool_candidate_artifact": True,
            "dynamic_bool_invalid_rule_rejection": True,
            "dynamic_candidate_invalid_rule_rejection": True,
            "dynamic_ir_candidate_jbc0_artifact": True,
            "dynamic_artifact_vm_round_trip": True,
            "dynamic_artifact_runtime_activation": True,
            "dynamic_artifact_next_live_call": True,
            "self_host_typed_word_binary_codegen": True,
            "self_host_typed_state_codegen": True,
            "self_host_compiler_facade_codegen": True,
            "self_host_compiler_facade_ir_symbol_object": True,
            "self_host_compiler_facade_typed_pipeline": True,
            "self_host_compiler_facade_optimizer": True,
            "self_host_compiler_facade_parser_ir": True,
            "self_host_compiler_facade_optimized_ir_jbc0": True,
            "self_host_compiler_facade_object_writer": True,
            "self_host_compiler_facade_symbol_object_writer": True,
            "self_host_state_symbol_object_wide": True,
            "self_host_state_source_native_symbol_object": True,
            "self_host_binary_source_native_symbol_object": True,
            "self_host_compiler_facade_relocation_writer": True,
            "self_host_compiler_facade_relocation_input_validation": True,
            "self_host_compiler_bounded_relocation_table": True,
            "self_host_codegen_object_pipeline": True,
            "self_host_general_linear_codegen": True,
            "self_host_general_codegen_native_vm_differential": True,
            "self_host_sized_text_symbol_object": True,
            "self_host_wide_bytes_u16_api": True,
            "balanced_function_body_locator": True,
            "generic_body_opcode_classifier": True,
            "typed_word_stack_summary": True,
            "typed_bool_literal_summary": True,
            "typed_comparison_summary": True,
            "typed_boolean_operator_summary": True,
            "typed_stack_operand_validation": True,
            "typed_bool_parameter_mask": True,
            "typed_parameter_identifier_lookup": True,
            "typed_parameter_operand_validation": True,
            "typed_local_symbol_table": True,
            "typed_local_declaration": True,
            "typed_local_store": True,
            "typed_direct_word_call_signature": True,
            "typed_unknown_call_rejection": True,
            "typed_call_table_layout": True,
            "typed_call_table_name_resolution": True,
            "typed_call_table_signature": True,
            "typed_call_table_nested_control_flow": True,
            "typed_call_table_unknown_rejection": True,
            "typed_call_table_function_contract": True,
            "typed_call_table_definition_registration": True,
            "typed_call_table_duplicate_rejection": True,
            "typed_multi_argument_signature": True,
            "typed_multi_argument_stack_flow": True,
            "typed_multi_argument_mismatch_rejection": True,
            "typed_zero_argument_call": True,
            "typed_zero_argument_definition_registration": True,
            "typed_snapshot_stack_flow": True,
            "typed_snapshot_effect_summary": True,
            "typed_snapshot_boundary_effect": True,
            "typed_nested_snapshot_summary": True,
            "typed_snapshot_local_mutation_rejection": True,
            "typed_local_mutation_rejection": True,
            "typed_unknown_identifier_rejection": True,
            "typed_return_type_contract": True,
            "typed_branch_join": True,
            "typed_branch_effect_merge": True,
            "typed_repeat_stack_invariant": True,
            "typed_repeat_effect_summary": True,
            "typed_nested_repeat_summary": True,
            "typed_nested_repeat_join_rejection": True,
            "typed_nested_branch_summary": True,
            "typed_nested_branch_join_rejection": True,
            "typed_branch_local_scope": True,
            "typed_branch_outer_store_flow": True,
            "typed_repeat_local_policy": True,
            "typed_snapshot_local_policy": True,
            "body_effect_mask_and_first_error": True,
            "explicit_stack_operator_summary": True,
            "stack_operator_underflow_detection": True,
            "function_contract_descriptor": True,
            "header_body_pipeline": True,
            "explicit_return_arity_contract": True,
            "bounded_snapshot_parser": True,
            "bounded_nested_snapshot_parser": True,
            "bounded_branch_parser": True,
            "bounded_repeat_parser": True,
            "bounded_local_parser": True,
            "bounded_call_parser": True,
            "bounded_argument_call_parser": True,
            "bounded_function_declaration_parser": True,
            "bounded_output_sequence_parser": True,
            "bounded_add_output_sequence_parser": True,
            "source_add_ir_vm_pipeline": True,
            "source_add_ir_opcode_vm_pipeline": True,
            "source_state_ir_vm_pipeline": True,
            "state_opcode_to_jbc0_lowering": True,
            "state_variant_ir_and_jbc0_lowering": True,
            "snapshot_ir_context_commit": True,
            "source_snapshot_ir_vm_pipeline": True,
            "snapshot_opcode_to_jbc0_lowering": True,
            "nested_snapshot_ir_shared_capture": True,
            "source_nested_snapshot_ir_jbc0_vm_pipeline": True,
            "source_branch_ir_vm_pipeline": True,
            "branch_opcode_to_jbc0_lowering": True,
            "source_repeat_ir_vm_pipeline": True,
            "repeat_opcode_to_jbc0_lowering": True,
            "source_local_ir_vm_pipeline": True,
            "local_load_store_to_jbc0_lowering": True,
            "source_call_ir_vm_pipeline": True,
            "call_function_table_to_jbc0_lowering": True,
            "source_argument_call_ir_vm_pipeline": True,
            "argument_call_parameter_slot_lowering": True,
            "source_function_declaration_ir_vm_pipeline": True,
            "function_declaration_table_lowering": True,
            "typed_sequence_array_ir": True,
            "source_sequence_jbc0_vm_pipeline": True,
            "typed_add_output_sequence_array_ir": True,
            "source_add_output_sequence_jbc0_vm_pipeline": True,
            "typed_state_output_sequence_array_ir": True,
            "source_state_output_sequence_jbc0_vm_pipeline": True,
            "typed_function_call_link_plan": True,
            "source_function_call_jbc0_vm_pipeline": True,
            "bounded_call_output_sequence_parser": True,
            "typed_call_output_sequence_array_ir": True,
            "source_call_output_sequence_jbc0_vm_pipeline": True,
            "bounded_symbol_slot_parser": True,
            "typed_function_table_link": True,
            "typed_function_table_call_link": True,
            "source_two_function_symbol_jbc0_vm_pipeline": True,
            "identifier_payload_parser": True,
            "named_function_plan_link": True,
            "named_function_jbc0_vm_pipeline": True,
            "named_two_function_jbc0_vm_pipeline": True,
            "bounded_named_function_list_3": True,
            "source_three_named_function_jbc0_vm_pipeline": True,
            "source_function_list_parser": True,
            "source_function_list_ir_lowering": True,
            "source_function_list_jbc0_vm_pipeline": True,
            "source_function_list_add_body": True,
            "source_function_list_state_body": True,
            "source_function_list_effect_metadata": True,
            "source_function_sequence_parser": True,
            "source_function_sequence_typed_effect_ir": True,
            "source_function_sequence_jbc0_vm_pipeline": True,
            "source_function_sequence_ordered_effects": True,
            "bounded_digit_scan": {"max_bytes": 255, "repeat_model": "0.1 fixed literal repeat"},
            "typed_memory_snapshot_round_trip": True,
            "full_trace_observation": True,
            "self_host_full_601_functions_separate_compile": True,
            "standalone_cli_b0_b1_b2_b3_fixed_point": True,
            "parser_type_ir_optimizer_codegen_object_writer_fixed_point": False,
        },
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "kernel": version(["uname", "-a"]),
        },
        "run": {
            "command": run_command,
            "exit_code": run_exit_code,
            "wall_time_ns": time.perf_counter_ns() - started,
            "stdout": run_stdout,
            "stderr": run_stderr,
        },
        "remaining_g7_requirements": [
            "G7-04: P05 and B17/P12 measured on B3; full P01-P16 requires repository G5-08 / locked two-machine manifest / B05-B08 / same-policy Rust baseline",
        ],
        "inputs": {
            "src/lib.rs": sha256(ROOT / "src/lib.rs"),
            "compiler-self/lexer.jud": sha256(ROOT / "compiler-self/lexer.jud"),
            "compiler-self/README.md": sha256(ROOT / "compiler-self/README.md"),
            "compiler-self/parser.jud": sha256(ROOT / "compiler-self/parser.jud"),
            "compiler-self/ir.jud": sha256(ROOT / "compiler-self/ir.jud"),
            "compiler-self/optimizer.jud": sha256(ROOT / "compiler-self/optimizer.jud"),
            "compiler-self/codegen.jud": sha256(ROOT / "compiler-self/codegen.jud"),
            "compiler-self/object.jud": sha256(ROOT / "compiler-self/object.jud"),
            "compiler-self/bytecode.jud": sha256(ROOT / "compiler-self/bytecode.jud"),
            "tests/g2_acceptance.rs": sha256(ROOT / "tests/g2_acceptance.rs"),
            "compiler-self/compiler.jud": sha256(ROOT / "compiler-self/compiler.jud"),
            "tests/self_host_stage.rs": sha256(ROOT / "tests/self_host_stage.rs"),
            "tests/self_host_codegen.rs": sha256(ROOT / "tests/self_host_codegen.rs"),
            "tests/self_host_bootstrap_g7.rs": sha256(ROOT / "tests/self_host_bootstrap_g7.rs"),
            "src/selfc.rs": sha256(ROOT / "src/selfc.rs"),
            "runtime/selfhost_driver.c": sha256(ROOT / "runtime/selfhost_driver.c"),
            "ci/self_host_stage.py": sha256(ROOT / "ci/self_host_stage.py"),
        },
    }
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    print(f"self-host foundation: {'PASS' if passed else 'FAIL'}; see ci/evidence/g7.json for per-gate G7-01..05 status")
    print(f"evidence: {EVIDENCE.relative_to(ROOT)}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
