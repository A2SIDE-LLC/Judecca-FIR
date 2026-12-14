#!/usr/bin/env bash
# Build a portable, zero-cargo x86_64 measurement bundle in .scratch/perf-bundle/
# for running P01-P16 & B17 on the second locked host (isa_compatibility).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/.scratch/perf-bundle"
STAGE="${OUT_DIR}/judecca-perf-bundle"
TAR_PATH="${OUT_DIR}/judecca-perf-bundle.tar.gz"
BOOT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --boot-dir)
      BOOT_DIR="$2"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--boot-dir <B3_bootstrap_dir>]" >&2
      exit 2
      ;;
  esac
done

JUDECCA_BIN="${ROOT}/target/release/judecca"
PROBE_BIN="${ROOT}/target/release/judecca_perf_probe"
RUST_BIN="${ROOT}/benchmarks/rust_baseline/target/release/judecca_rust_baseline"

for req in "$JUDECCA_BIN" "$PROBE_BIN" "$RUST_BIN"; do
  if [[ ! -x "$req" ]]; then
    echo "Error: required executable not found: $req" >&2
    echo "Please complete the release build on the build host first." >&2
    exit 1
  fi
done

CLEAN_BOOT=0
if [[ -z "$BOOT_DIR" ]]; then
  BOOT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/judecca_bundle_boot.XXXXXX")"
  CLEAN_BOOT=1
  trap 'if [[ "$CLEAN_BOOT" -eq 1 ]]; then rm -rf "$BOOT_DIR"; fi' EXIT
  echo "Generating B0 -> B1 -> B2 -> B3 bootstrap..."
  JUDECCA_LAYOUT_SEED=0 "$JUDECCA_BIN" selfc bootstrap "${ROOT}/compiler-self" "$BOOT_DIR" --driver-c "${ROOT}/runtime/selfhost_driver.c"
fi

if [[ ! -x "${BOOT_DIR}/B3" || ! -f "${BOOT_DIR}/driver.o" ]]; then
  echo "Error: B3 or driver.o not found in ${BOOT_DIR}." >&2
  exit 1
fi

rm -rf "$STAGE"
mkdir -p "${STAGE}/bin" "${STAGE}/benchmarks" "${STAGE}/examples" "${STAGE}/compiler-self" "${STAGE}/ci" "${STAGE}/out"

cp -p "$JUDECCA_BIN" "${STAGE}/bin/judecca"
cp -p "$PROBE_BIN" "${STAGE}/bin/judecca_perf_probe"
cp -p "$RUST_BIN" "${STAGE}/bin/judecca_rust_baseline"
cp -p "${BOOT_DIR}/B3" "${STAGE}/bin/B3"
cp -p "${BOOT_DIR}/driver.o" "${STAGE}/bin/driver.o"

cp -p "${ROOT}/benchmarks/performance_gate_manifest.json" "${STAGE}/benchmarks/"
for f in raw.jud native_choose.jud native_forward.jud array.jud sort.jud bytes.jud utf8.jud region_tree.jud state_ops.jud stable_sum.jud session_bytes.jud native_dynamic.jud; do
  cp -p "${ROOT}/examples/${f}" "${STAGE}/examples/"
done
cp -p "${ROOT}/compiler-self/"*.jud "${STAGE}/compiler-self/"
cp -p "${ROOT}/ci/hardware_manifest.py" "${STAGE}/ci/"
cp -p "${ROOT}/ci/performance_final.py" "${STAGE}/ci/"

cat > "${STAGE}/run_on_host.sh" <<'EOF'
#!/usr/bin/env bash
# Execution script for the isa_compatibility (x86_64) host — cargo not required.
set -euo pipefail
BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_LABEL="${1:-$(uname -n)}"
OUT_JSON="${BUNDLE_DIR}/out/performance_final_${HOST_LABEL}.json"

echo "=== Starting JUDECCA isa_compatibility host benchmark (host=${HOST_LABEL}) ==="
python3 "${BUNDLE_DIR}/ci/performance_final.py" \
  --root "${BUNDLE_DIR}" \
  --probe-bin "${BUNDLE_DIR}/bin/judecca_perf_probe" \
  --rust-bin "${BUNDLE_DIR}/bin/judecca_rust_baseline" \
  --b3-bin "${BUNDLE_DIR}/bin/B3" \
  --driver-obj "${BUNDLE_DIR}/bin/driver.o" \
  --role isa_compatibility \
  --host "${HOST_LABEL}" \
  --output "${OUT_JSON}"

echo ""
echo "=== Done ==="
echo "Copy the 2 generated evidence files into ci/evidence/ in the repository, then re-evaluate gates with:"
echo "  1) ${OUT_JSON}"
echo "  2) ${BUNDLE_DIR}/out/performance_final_${HOST_LABEL}_raw.json.gz"
echo "  Re-evaluate: python3 ci/evaluate_perf_gates.py --update-gates"
EOF
chmod +x "${STAGE}/run_on_host.sh"

cat > "${STAGE}/README.md" <<'EOF'
# JUDECCA Portable Performance Measurement Bundle (for `isa_compatibility` Host)

This bundle runs `G5-08` (P01–P16) and `B17` measurements on an `isa_compatibility` (x86_64) host
using only prebuilt binaries and Python 3 scripts, **without cargo or rustc**.

## Included Files
- `bin/judecca` (B0 reference binary)
- `bin/judecca_perf_probe` (B01–B12 kernel batch measurement and P05–P16 probe)
- `bin/judecca_rust_baseline` (Rust baseline with identical algorithms and safety policies)
- `bin/B3`, `bin/driver.o` (standalone self-hosted compiler B3 and driver object)
- `examples/*.jud`, `compiler-self/*.jud`, `benchmarks/performance_gate_manifest.json`
- `ci/hardware_manifest.py`, `ci/performance_final.py`, `run_on_host.sh`

## Running on the Target Host
```bash
tar -xzf judecca-perf-bundle.tar.gz
cd judecca-perf-bundle
./run_on_host.sh            # or ./run_on_host.sh <hostname>
```

## Importing Results
Copy `out/performance_final_<host>.json` and `out/performance_final_<host>_raw.json.gz`
into `ci/evidence/` in the repository and run the command below to automatically recalculate `G5-08`, `G7-04`, and `ci/gates.json`.
```bash
python3 ci/evaluate_perf_gates.py --update-gates
```
EOF

mkdir -p "$OUT_DIR"
tar -C "$OUT_DIR" -czf "$TAR_PATH" "judecca-perf-bundle"
rm -rf "$STAGE"

SHA="$(sha256sum "$TAR_PATH" | awk '{print $1}')"
SIZE="$(stat -c%s "$TAR_PATH")"
echo "PERF BUNDLE READY: ${TAR_PATH} (${SIZE} bytes, sha256=${SHA})"
