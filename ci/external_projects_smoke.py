#!/usr/bin/env python3
"""Run three independent projects outside the JUDECCA repository.

Each temporary Cargo project depends only on the public judecca crate API. The
projects are intentionally separate from the repository tree so this checks
embedding from an external consumer rather than an in-tree test module.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

PROJECTS = {
    "state-session": r"""
use judecca::{compile_source, run_bytecode, TraceLevel, DEFAULT_FUEL};

fn main() {
    let program = compile_source("%u8; 19 23 ~ !;").unwrap();
    let mut state = 7u8;
    for expected in [49u8, 78u8, 223u8] {
        let result = run_bytecode(&program, state, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(result.error, None);
        assert_eq!(result.output, vec![expected]);
        state = result.state;
    }
    assert_eq!(state, 138);
    println!("external=state-session status=PASS final_state={state}");
}
""",
    "dynamic-rules": r"""
use judecca::{compile_source, DynamicPolicy, DynamicRuntime, DEFAULT_FUEL};

fn main() {
    let program = compile_source(
        "%u8; :step<x:word> -> word [dynamic] { x 1 +; };",
    ).unwrap();
    let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();
    let candidate = runtime
        .code_build("step", "%u8; :step<x:word> -> word { x 2 +; };")
        .unwrap();
    let approved = runtime
        .code_validate(&candidate, DynamicPolicy::default())
        .unwrap();
    assert_eq!(runtime.code_activate("step", 0, approved).unwrap(), 1);
    let result = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
    assert_eq!(result.error, None);
    assert_eq!(result.values, vec![12]);
    assert_eq!(runtime.revision("step").unwrap(), 1);
    println!("external=dynamic-rules status=PASS revision=1 value=12");
}
""",
    "oracle-roundtrip": r"""
use judecca::{
    compile_source, deserialize_bytecode, oracle_run, parse, run_bytecode, serialize_bytecode,
    TraceLevel, DEFAULT_FUEL,
};

fn assert_same(a: &judecca::RunResult, b: &judecca::RunResult) {
    assert_eq!(a.output, b.output);
    assert_eq!(a.state, b.state);
    assert_eq!(a.epoch, b.epoch);
    assert_eq!(a.error.as_ref().map(|e| e.code.as_str()), b.error.as_ref().map(|e| e.code.as_str()));
}

fn main() {
    let source = "%u8; 19 23 + !;";
    let ast = parse(source).unwrap();
    let program = compile_source(source).unwrap();
    let vm = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    let oracle = oracle_run(&ast, 7, 0, DEFAULT_FUEL);
    assert_same(&vm, &oracle);
    let bytes = serialize_bytecode(&program).unwrap();
    let restored = deserialize_bytecode(&bytes).unwrap();
    let roundtrip = run_bytecode(&restored, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
    assert_same(&vm, &roundtrip);
    println!("external=oracle-roundtrip status=PASS bytes={}", bytes.len());
}
""",
}


def run_project(root: Path, name: str, source: str) -> dict[str, object]:
    project = root / name
    project.mkdir()
    (project / "Cargo.toml").write_text(
        """[package]\nname = \"external_%s\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\njudecca = { path = %r }\n"""
        % (name.replace("-", "_"), str(ROOT)),
        encoding="utf-8",
    )
    src = project / "src"
    src.mkdir()
    (src / "main.rs").write_text(source, encoding="utf-8")
    environment = {
        **os.environ,
        "CARGO_TERM_COLOR": "never",
        "CARGO_TARGET_DIR": str(root / "target"),
    }
    completed = subprocess.run(
        ["cargo", "run", "--offline", "--quiet"],
        cwd=project,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=900,
        check=False,
    )
    return {
        "project": name,
        "command": "cargo run --offline --quiet",
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="judecca-g6-external-") as temporary:
        root = Path(temporary)
        results = [run_project(root, name, source) for name, source in PROJECTS.items()]
    report = {
        "schema": 1,
        "status": "PASS" if all(item["exit_code"] == 0 for item in results) else "FAIL",
        "repository_root": str(ROOT),
        "temporary_projects_outside_repository": True,
        "project_count": len(results),
        "projects": results,
        "platform": platform.platform(),
        "python": sys.version,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report["status"] != "PASS":
        return 1
    print("PASS G6-01: three external projects used only public judecca APIs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
