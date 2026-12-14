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
      echo "사용법: $0 [--boot-dir <B3_부트스트랩_폴더>]" >&2
      exit 2
      ;;
  esac
done

JUDECCA_BIN="${ROOT}/target/release/judecca"
PROBE_BIN="${ROOT}/target/release/judecca_perf_probe"
RUST_BIN="${ROOT}/benchmarks/rust_baseline/target/release/judecca_rust_baseline"

for req in "$JUDECCA_BIN" "$PROBE_BIN" "$RUST_BIN"; do
  if [[ ! -x "$req" ]]; then
    echo "오류: 필요한 실행 파일이 없습니다: $req" >&2
    echo "먼저 NAS에서 release 빌드를 완료하세요." >&2
    exit 1
  fi
done

CLEAN_BOOT=0
if [[ -z "$BOOT_DIR" ]]; then
  BOOT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/judecca_bundle_boot.XXXXXX")"
  CLEAN_BOOT=1
  trap 'if [[ "$CLEAN_BOOT" -eq 1 ]]; then rm -rf "$BOOT_DIR"; fi' EXIT
  echo "B0 -> B1 -> B2 -> B3 부트스트랩 생성 중..."
  JUDECCA_LAYOUT_SEED=0 "$JUDECCA_BIN" selfc bootstrap "${ROOT}/compiler-self" "$BOOT_DIR" --driver-c "${ROOT}/runtime/selfhost_driver.c"
fi

if [[ ! -x "${BOOT_DIR}/B3" || ! -f "${BOOT_DIR}/driver.o" ]]; then
  echo "오류: ${BOOT_DIR} 에 B3 또는 driver.o 가 없습니다." >&2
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
# 조율자 본컴(isa_compatibility, x86_64) 전용 실행 스크립트 — cargo 불필요.
set -euo pipefail
BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_LABEL="${1:-$(uname -n)}"
OUT_JSON="${BUNDLE_DIR}/out/performance_final_${HOST_LABEL}.json"

echo "=== JUDECCA isa_compatibility 호스트 실측 시작 (host=${HOST_LABEL}) ==="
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
echo "=== 완료 ==="
echo "생성된 증적 파일 2개를 NAS 저장소의 ci/evidence/ 로 복사한 뒤 아래 명령으로 게이트를 재판정하세요:"
echo "  1) ${OUT_JSON}"
echo "  2) ${BUNDLE_DIR}/out/performance_final_${HOST_LABEL}_raw.json.gz"
echo "  NAS 재판정: python3 ci/evaluate_perf_gates.py --update-gates"
EOF
chmod +x "${STAGE}/run_on_host.sh"

cat > "${STAGE}/README.md" <<'EOF'
# JUDECCA 이식 가능한 성능 측정 묶음 (`isa_compatibility` 호스트용)

이 묶음은 **cargo / rustc 없이** NAS에서 빌드된 실행 파일과 Python 3 스크립트만으로
`G5-08`(P01–P16) 및 `B17` 측정을 `isa_compatibility`(x86_64) 호스트에서 수행하기 위한 패키지다.

## 포함 파일
- `bin/judecca` (B0 참조 바이너리)
- `bin/judecca_perf_probe` (B01–B12 커널 배치 측정 및 P05–P16 프로브)
- `bin/judecca_rust_baseline` (동일 알고리즘·동일 안전 정책 Rust 기준선)
- `bin/B3`, `bin/driver.o` (셀프호스트 독립 컴파일러 B3 및 드라이버 오브젝트)
- `examples/*.jud`, `compiler-self/*.jud`, `benchmarks/performance_gate_manifest.json`
- `ci/hardware_manifest.py`, `ci/performance_final.py`, `run_on_host.sh`

## 본컴에서 실행 방법
```bash
tar -xzf judecca-perf-bundle.tar.gz
cd judecca-perf-bundle
./run_on_host.sh            # 또는 ./run_on_host.sh <호스트이름>
```

## 결과 반영 방법 (NAS)
`out/performance_final_<host>.json` 과 `out/performance_final_<host>_raw.json.gz` 를
NAS 저장소의 `ci/evidence/` 로 복사한 뒤 아래 명령을 실행하면 `G5-08`·`G7-04` 및 `ci/gates.json`이 자동 재계산된다.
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
