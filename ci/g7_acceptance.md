# G7 셀프호스팅 및 부트스트랩 인수 기준 (계획서 개정 2.0)

이 문서는 JUDECCA 계획서 개정 2.0의 **G7-01 ~ G7-05** 인수 기준, 측정 방법, 증적 파일, 잔존 Rust/C 목록을 명문화한다.
기준을 임의로 완화하지 않으며, 실측 증적이 기준을 충족한 항목만 `PASS`로 판정하고 나머지는 `NOT_RUN` 또는 `FAIL`과 정확한 원인을 기록한다.

> 관련 원문:
> - "G7-01–G7-05 remain NOT_RUN until the full JUDECCA lexer/parser, typed IR/effects, optimizer, code generator, object writer, and B0–B3 fixed-point bootstrap are implemented."
> - "현재 저장소에 없는 외부 프로젝트·self-hosting 결과·RC soak 를 추정하여 채우지 않는다."

---

## 1. G7 항목별 원문 기준 및 측정 방법

| 항목 | 할 일 (원문) | 합격 기준 (원문) | 측정 방법 및 증적 파일 |
|---|---|---|---|
| **G7-01 범위** | 2장 컴파일러 핵심을 JUDECCA로 구현 | 전체 핵심 구현·잔존 Rust/C 목록 공개. wrapper 만 바꾼 셀프호스팅 금지 | `compiler-self/*.jud` (lexer/parser/ir/optimizer/dynamic/codegen/object/bytecode/compiler)의 전체 언어 문법 포괄 여부 + 본 문서 2절의 잔존 Rust/C 목록 공개 + `ci/evidence/g7.json` |
| **G7-02 고정점** | 고정 input/toolchain/seed 로 B0–B3 생성 | B2/B3 지정 compiler artifact byte-identical, 불일치 원인 0 | `JUDECCA_LAYOUT_SEED=0`, 고정 `compiler-self/*.jud`·`cc -Wl,--build-id=none`·`ld -r` 환경에서 `judecca selfc bootstrap` (및 `tests/self_host_bootstrap_g7.rs`) 실행 → `B1.o == B2.o == B3.o` 및 `B1 == B2 == B3` 바이트 동일성, 불일치 0건, `readelf -h -S -s -r` 무경고, `UND judecca_fn_*` 0개 → `ci/evidence/g7_fixed_point.json` + `ci/evidence/g7.json` |
| **G7-03 의미 회귀** | B0/B1/B2/B3 가 conformance/native corpus 컴파일 | 차등·음성·오류·동적 기능 모두 통과 | `examples/*.jud` 및 G1~G6 conformance/native 코퍼스(차등·음성·오류·동적)를 B0/B1/B2/B3 각각으로 컴파일·실행해 실제 VM(`run_function`/`run_function_with_memory`) 결과와 전수 비교 → `ci/evidence/g7_corpus.json` + `ci/evidence/g7.json` |
| **G7-04 성능 회귀** | 셀프호스팅 compiler 로 P01–P16 과 B17 재실행 | 기존 필수 합격선 유지. bootstrap 만 특별 최적화 금지 | `benchmarks/performance_gate_manifest.json`의 P01–P16 및 B17을 셀프호스팅 컴파일러(B3) 경로로 재실행하여 기존 합격선 유지 여부 검증 → `ci/evidence/g7_perf.json` + `ci/evidence/g7.json` |
| **G7-05 독립성** | B0·독립 오라클·출처 manifest 보존 | 해시 일치를 전체 정당성/악성코드 부재 증명으로 오표시 0 | B0 참조 컴파일러(`src/`), 독립 오라클(`src/lib.rs::oracle_run`), 출처 manifest(입력/툴체인/B0~B3 SHA-256) 보존 확인 + 문서/증적 내 해시 일치 오표시 0건 검사 → `ci/evidence/g7.json` |

---

## 2. G7-01 잔존 Rust/C 목록 (전체 공개)

아래는 셀프호스트 컴파일러(`compiler-self/*.jud` 9개 모듈, 601+함수) 외부에 남아 있는 Rust 및 C 코드의 전체 목록과 역할·잔존 사유다.

### 2.1 `runtime/selfhost_driver.c` (독립 실행형 C 호스트 드라이버 및 네이티브 런타임)

| 위치(함수) | 맡는 일 | 잔존 사유 / 이관 계획 |
|---|---|---|
| `ctx_init` / `ctx_destroy` / `ctx_reset` / `ctx_resolve` / `ctx_alloc_bytes` | 논리 메모리 힙(64MiB 상한, generation+index 핸들 검증) 관리 | JUDECCA 0.3-dev 언어에 OS 메모리 할당(`malloc`/`free`) 원시 연산이 없어 호스트 런타임으로 필수 잔존 |
| `judecca_native_*` (40개 C-ABI 심볼: `last_error`, `output`, `bytes_*`, `array_*`, `array_u16/u32/u64_*`, `u16/u32/u64_to/from_bytes`, `utf8_*`) | `src/native_runtime.rs`와 동일 규약의 네이티브 런타임 ABI | 셀프호스트 코드젠이 호출하는 런타임 심볼. OS 힙·출력·UTF-8을 추상화하는 최소 런타임 계층으로 필수 잔존 |
| `call_judecca_1`, `call_selfc_word`, `call_selfc_bytes`, `compile_source_bytes` | System V AMD64 ABI(`r12=ctx`, `rdi=arg0`, `rax/rdx` 반환)로 `judecca_fn_*` 호출 및 트랩 검사 | C `main`에서 셀프호스트 컴파일러·분할기 진입점 호출용 최소 브리지로 필수 잔존 |
| `read_entire_file`, `write_entire_file`, `ensure_dir` | `.jud` 소스 읽기, `.o` 바이트 쓰기, 출력 디렉터리 생성 | JUDECCA 0.3-dev 언어에 파일 시스템 I/O API가 없어 필수 잔존 |
| `run_process` | `fork`/`execvp`로 외부 링커 `ld -r`, `cc -Wl,--build-id=none` 호출 | JUDECCA 0.3-dev 언어에 프로세스 생성 API가 없어 필수 잔존 |
| `load_module_units`, `assemble_unit_source` | 파일 줄 버퍼를 `compiler-self/compiler.jud`의 `judecca_fn_classify_module_line`·`judecca_fn_extract_fn_proto`·`judecca_fn_extract_fn_callees`에 위임하여 유닛 조립 | **이관 완료(BRCG6 4단계)**: C 측 JUDECCA 구문 파싱(`split_module_source`/`build_unit_source`) 제거, 파일 줄 버퍼링/문자열 연결만 잔존 |
| `cmd_compile_single`, `cmd_compile_self`, `main` | `argv` 파싱 및 `compile-unit`/`compile-program`/`compile-self` CLI 분기 | JUDECCA 0.3-dev 언어에 `argv`/문자열 리터럴이 없어 최소 CLI 진입점으로 잔존 |

### 2.2 `src/selfc.rs` (Rust `judecca selfc` 부트스트랩 오케스트레이터)

| 위치(함수) | 맡는 일 | 잔존 사유 / 이관 계획 |
|---|---|---|
| `MODULES`, `vm_compile_entry`, `vm_compile_unit`, `vm_call_word_1`, `vm_call_bytes_1` | B0(Rust 참조 VM)에서 `compiler-self/compiler.jud` 함수 호출 | B0 초기 시드 부트스트랩(Rust VM → B1 생성)을 위해 필수 잔존 |
| `load_module_units`, `assemble_unit_source` | 모듈 파일 줄을 `compiler.jud`의 `classify_module_line`·`extract_fn_proto`·`extract_fn_callees`에 위임 | **이관 완료(BRCG6 4단계)**: Rust 측 중복 파싱(`split_module_source`/`build_unit_source`) 제거 |
| `run_cmd`, `sha256_hex` | `cc`/`ld`/`B1`/`B2` 외부 프로세스 실행 및 SHA-256 검증 | 호스트 부트스트랩 드라이버 오케스트레이션으로 잔존 |
| `command_bootstrap`, `command_compile_single`, `command_compile_batch`, `command_selfc` | `judecca selfc bootstrap` / `compile-unit` / `compile-program` / `compile-unit-batch` CLI 진입점 및 B1/B2/B3 바이트 동일성 검증 | B0→B1→B2→B3 자동 검증 하네스로 잔존 |

### 2.3 `src/lib.rs` (B0 참조 구현 및 독립 오라클)

| 구성요소 | 맡는 일 | 잔존 사유 |
|---|---|---|
| Rust 참조 컴파일러·VM (`compile_source`, `run_function`, `run_function_with_memory`) | B0 기준 컴파일러 및 VM 대조 기준선 | **G7-05 독립성 기준**: B0 참조 구현 보존 필수 |
| 독립 오라클 (`oracle_run`) | VM과 독립된 참조 의미 실행기 | **G7-05 독립성 기준**: 독립 오라클 보존 필수 |

---

## 3. G7-05 독립성 및 출처 고지

- **B0 보존**: Rust 참조 컴파일러·VM(`src/`)은 저장소에 영구 보존하며 삭제·대체하지 않는다.
- **독립 오라클 보존**: `src/lib.rs::oracle_run`은 VM 및 셀프호스트 코드젠과 독립된 의미 기준선으로 보존한다.
- **출처 manifest**: `ci/evidence/g7.json`은 모든 입력 소스(`compiler-self/*.jud`, `runtime/selfhost_driver.c`, `src/selfc.rs`, `src/lib.rs`), 툴체인 버전(`rustc`, `cargo`, `cc`, `ld`, `readelf`), 고정 시드(`JUDECCA_LAYOUT_SEED=0`), 그리고 B1/B2/B3 산출물의 SHA-256 해시를 기록한다.
- **해시 일치의 한계 명시 (Trusting Trust 고지)**: B1/B2/B3 산출물의 SHA-256 바이트 일치는 **결정적 자기 재현성(고정점)** 을 보일 뿐이며, **컴파일러의 전체 정당성(total correctness)이나 악성코드 부재(absence of backdoors/malware)에 대한 증명이 아니다.** 이 문서를 포함한 어떤 증적 파일에서도 해시 일치를 전체 정당성 또는 악성코드 부재 증명으로 표기하지 않는다.
