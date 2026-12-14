G1-15 fuzz corpus

This directory contains seed inputs for parser, bytecode, session, and trace
surfaces. If the harness catches a panic it prints FUZZ_FAILURE with target,
iteration, seed, and input; the smallest reproducer must be preserved under
the corresponding target directory.

ci/g1_fuzz.py --seconds 2 runs a short smoke only. Official G1-15 evidence requires at least 14,400 child CPU seconds per input surface;
the runner also records the wall-time budget and rejects a short CPU run.
