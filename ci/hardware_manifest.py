#!/usr/bin/env python3
"""Collect locked hardware & environment manifest fields for JUDECCA G5-08.

Collects all 12 required_fields from benchmarks/performance_gate_manifest.json:
  cpu_model, cpu_features, microcode, ram_bytes, os, kernel,
  filesystem, power_policy, rustc, cargo, linker, storage_device

Works without cargo/rustc installed (for portable isa_compatibility host runs).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQUIRED_FIELDS = (
    "cpu_model",
    "cpu_features",
    "microcode",
    "ram_bytes",
    "os",
    "kernel",
    "filesystem",
    "power_policy",
    "rustc",
    "cargo",
    "linker",
    "storage_device",
)


def _cmd(args: list[str], timeout: int = 10) -> str | None:
    try:
        res = subprocess.run(
            args,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
        if res.returncode == 0:
            lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
            return lines[0] if lines else ""
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


def _parse_cpuinfo() -> tuple[str, str, str]:
    model = platform.processor() or "unknown"
    features = "unknown"
    microcode = "unknown"
    p = Path("/proc/cpuinfo")
    if p.is_file():
        for line in p.read_text(errors="replace").splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if k == "model name" and model in ("", "unknown", "x86_64"):
                model = v
            elif k == "flags" and features == "unknown":
                features = v
            elif k == "microcode" and microcode == "unknown":
                microcode = v
            if model not in ("", "unknown", "x86_64") and features != "unknown" and microcode != "unknown":
                break
    return model, features, microcode


def _ram_bytes() -> int:
    p = Path("/proc/meminfo")
    if p.is_file():
        for line in p.read_text(errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1]) * 1024
    return 0


def _os_name() -> str:
    p = Path("/etc/os-release")
    if p.is_file():
        for line in p.read_text(errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    return platform.platform()


def _power_policy() -> str:
    gov = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    if gov.is_file():
        try:
            return gov.read_text(errors="replace").strip()
        except OSError:
            pass
    epp = Path("/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference")
    if epp.is_file():
        try:
            return f"epp:{epp.read_text(errors='replace').strip()}"
        except OSError:
            pass
    return "kernel_default_or_unavailable"


def _filesystem_and_storage(target_path: Path) -> tuple[str, str]:
    fs_type = _cmd(["stat", "-f", "-c", "%T", str(target_path)]) or "unknown"
    source_dev = _cmd(["df", "--output=source", str(target_path)])
    # df --output=source prints header on line 0; get last line instead
    storage = "unknown"
    try:
        res = subprocess.run(
            ["df", "--output=source", str(target_path)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        if res.returncode == 0:
            lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
            if len(lines) >= 2:
                storage = lines[-1]
    except (OSError, subprocess.TimeoutExpired):
        pass
    if storage == "unknown" and source_dev:
        storage = source_dev
    return fs_type, storage


def collect_hardware_manifest(
    role: str = "performance_reference",
    host_label: str | None = None,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    target = work_dir or Path.cwd()
    cpu_model, cpu_features, microcode = _parse_cpuinfo()
    fs_type, storage = _filesystem_and_storage(target)

    rustc = _cmd(["rustc", "--version"]) or "not_installed_on_host"
    cargo = _cmd(["cargo", "--version"]) or "not_installed_on_host"
    linker = _cmd(["ld", "--version"]) or _cmd(["cc", "--version"]) or "not_installed_on_host"

    hostname = host_label or socket.gethostname()
    fields = {
        "cpu_model": cpu_model,
        "cpu_features": cpu_features,
        "microcode": microcode,
        "ram_bytes": _ram_bytes(),
        "os": _os_name(),
        "kernel": _cmd(["uname", "-a"]) or platform.release(),
        "filesystem": fs_type,
        "power_policy": _power_policy(),
        "rustc": rustc,
        "cargo": cargo,
        "linker": linker,
        "storage_device": storage,
    }
    missing = [k for k in REQUIRED_FIELDS if k not in fields or fields[k] in (None, "")]
    return {
        "schema": 1,
        "role": role,
        "host": hostname,
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "fields": fields,
        "missing_required_fields": missing,
        "complete": len(missing) == 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--role",
        choices=("performance_reference", "isa_compatibility"),
        default="performance_reference",
    )
    parser.add_argument("--host", default=None, help="Override host label")
    parser.add_argument("--output", type=Path, default=None, help="Write JSON to path")
    args = parser.parse_args()

    manifest = collect_hardware_manifest(role=args.role, host_label=args.host)
    text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text)
        print(f"hardware manifest written: {args.output} (complete={manifest['complete']})")
    else:
        sys.stdout.write(text)
    return 0 if manifest["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
