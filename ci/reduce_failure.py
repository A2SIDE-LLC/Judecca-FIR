#!/usr/bin/env python3
"""Reduce a file while an external command still reproduces a failure."""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import tempfile
from pathlib import Path


def reduce_bytes(data: bytes, persists_failure, max_rounds: int = 10_000) -> bytes:
    current = data
    granularity = 2
    rounds = 0
    while len(current) > 1 and rounds < max_rounds:
        rounds += 1
        chunk_size = max(1, (len(current) + granularity - 1) // granularity)
        changed = False
        start = 0
        while start < len(current):
            end = min(len(current), start + chunk_size)
            candidate = current[:start] + current[end:]
            if persists_failure(candidate):
                current = candidate
                granularity = max(2, granularity - 1)
                changed = True
                break
            start = end
        if not changed:
            if granularity >= len(current):
                break
            granularity = min(len(current), granularity * 2)
    return current


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--command",
        required=True,
        help="command template; use {input} for the candidate path",
    )
    parser.add_argument("--failure-exit-code", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()

    original = args.input.read_bytes()
    if len(original) > 8 * 1024 * 1024:
        parser.error("input exceeds the 8 MiB reducer limit")
    command_template = args.command
    if "{input}" not in command_template:
        parser.error("--command must contain {input}")

    def persists_failure(candidate: bytes) -> bool:
        with tempfile.NamedTemporaryFile(
            dir=args.output.parent,
            prefix=".judecca-reduce-",
            delete=False,
        ) as temporary:
            temporary.write(candidate)
            candidate_path = Path(temporary.name)
        try:
            command = shlex.split(command_template.replace("{input}", str(candidate_path)))
            completed = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=args.timeout,
                check=False,
            )
            return completed.returncode == args.failure_exit_code
        except (OSError, subprocess.TimeoutExpired):
            return False
        finally:
            candidate_path.unlink(missing_ok=True)

    if not persists_failure(original):
        raise SystemExit("the original input does not reproduce the requested failure")
    reduced = reduce_bytes(original, persists_failure)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(reduced)
    print(
        json.dumps(
            {
                "input": str(args.input),
                "output": str(args.output),
                "original_bytes": len(original),
                "reduced_bytes": len(reduced),
                "reduction_ratio": len(reduced) / max(1, len(original)),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
