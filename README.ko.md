<p align="center">
  <img src="https://count.getloli.com/@judecca%20FIR?theme=original-new&padding=13&offset=0&align=top&scale=1.5&pixelated=1&darkmode=auto" alt="Visitors" />
</p>

<br />

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/judecca-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/judecca-logo-light.svg" />
    <img alt="Judecca FIR" src="assets/judecca-logo-dark.svg" width="380" />
  </picture>
</p>

<br />

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.6.0"><img alt="Release v1.6.0" src="https://img.shields.io/badge/release-v1.6.0-C41A28?style=flat-square" /></a>
  <img alt="Rust 0%" src="https://img.shields.io/badge/rust-0%25-1E2430?style=flat-square" />
  <img alt="Self-Hosted 865 fn" src="https://img.shields.io/badge/self--host-865%20fn-1E2430?style=flat-square" />
  <img alt="Targets ELF64 & PE64" src="https://img.shields.io/badge/targets-ELF64%20%C2%B7%20PE64%20%C2%B7%20ARM64%20%C2%B7%20Mach--O%20%C2%B7%20WASM-1E2430?style=flat-square" />
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-1E2430?style=flat-square" /></a>
</p>

<br />

<p align="center"><a href="README.md">日本語</a> · <a href="README.en.md">English</a> · <strong>한국어</strong></p>

<p align="center">
  <strong>Judecca Variant Forge(<code>.jvar</code> 비공개 컴파일러·VM·파생 언어 생성), 256-bit <code>--seed</code> 및 <code>--forge-seed</code> 컴파일러 단조, 그리고 3단계 정직한 보안 아키텍처를 갖춘 Rust 0% 셀프 호스팅 5티어 프로그래밍 언어 — 오프라인 강화 Poly-VM v4 + MBA v2, 워터마크 임시 스트리밍 V5(<code>FBN5</code> Poly-VM PIC / <code>FWM5</code> X25519 WASM — <code>K_bin</code>과 <code>session_key</code> 평문 미전송), 네이티브·WASM 서버 측 <code>--fir-enclave</code> RPC.</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.6.0">v1.6.0 독립 바이너리</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-ko">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Variant-Forge.md">Variant Forge (<code>.jvar</code>)</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">3티어 보안 &amp; 스트리밍 V5</a> ·
  <a href="LICENSE">MIT 라이선스</a>
</p>


<div align="center">

| **5.7× (`v1.4.3` 대비 약 4.2× 빠름)** | **키 0 B / 233 B 디코이** | **865 fn · Rust 0%** | **순수 `.jds` · 40 KB** |
| :---: | :---: | :---: | :---: |
| Tier 1 64-슬롯 Poly-VM v4 + MBA v2 (고속 스트림 복호화 복원 `~4–6×`) | Tier 2 워터마크 스트리밍 V5(`FBN5` Poly-VM / `FWM5` X25519) &amp; Tier 3 비밀 코드 `0 B` | `libc.so.6` 단독 셀프호스트 | 직접 작성한 C 없는 60 FPS 갤러그(7/7 함수 VM 실행) |

</div>

<br />

---

<details>
<summary><strong>목차</strong></summary>

- [Judecca FIR란 무엇인가](#judecca-fir란-무엇인가)
- [Judecca의 의미와 `IX` 및 `.j9`의 유래](#judecca의-의미와-ix-및-j9의-유래)
- [FIR의 의미](#fir의-의미)
- [왜 만들었는가](#왜-만들었는가)
- [순수 JUDECCA GUI 데모 (직접 작성한 C 없음, 약 40 KB 바이너리)](#순수-judecca-gui-데모-직접-작성한-c-없음-약-40-kb-바이너리)
- [내장 네이티브 컴파일러 스튜디오 (`judeccaFIR gui`)](#내장-네이티브-컴파일러-스튜디오-judeccafir-gui)
- [입문자용 대화형 TUI 마법사 (`judeccaFIR` / `judeccaFIR wizard`)](#입문자용-대화형-tui-마법사-judeccafir--judeccafir-wizard)
- [실전 그래픽스 스택 (Vulkan 3D / OpenGL 3D 동등 API / WASM 2D)](#실전-그래픽스-스택-vulkan-3d--opengl-3d-동등-api--wasm-2d)
- [보안 강화 및 언어 릴리스 (`v1.4.0`–`v1.6.0`)](#보안-강화-및-언어-릴리스-v140v160)
- [하나의 IR, 다섯 가지 상호 호환 문법 티어](#하나의-ir-다섯-가지-상호-호환-문법-티어)
- [컴파일러 동작 원리 (Rust 0% 파이프라인)](#컴파일러-동작-원리-rust-0-파이프라인)
- [직접 검증해 보기 (Rust 불필요)](#직접-검증해-보기-rust-불필요)
- [실측 벤치마크](#실측-벤치마크)
- [자주 묻는 질문 (FAQ)](#자주-묻는-질문-faq)
- [문서 & 라이선스](#문서)

</details>

---

## Judecca FIR란 무엇인가

**Judecca FIR**는 완성도 높은 `.jds` 표층 언어(부호 없는 `word u64`/`u8`와 100% 호환되는 일급 부호 있는 `i64` 및 `libm` 미의존 IEEE-754 `f64`, 제로 오버헤드 SROA 기반 `struct`/`impl`, `enum`/`match`, 스택 배열 `N <= 64` + 최대 `65,536` 대형 경계 검사 버퍼 및 내장 `bytes_*_u16`, 멀티파일 상대 경로 `import` 및 65KB 초과 분할 정규화, 진정한 단락 평가 `&&`/`||`, `assert`, 타입 인식 `print`, 엄격한 `E3001`/`E3002` 및 `file:line:col` 진단), **Judecca Variant Forge(`.jvar`)**, 내장 **RFC 8032 Ed25519 릴리스 서명**(`sig-keygen`/`sig-sign`/`sig-verify`), 강화된 **`styx` 패키지 매니저**, 실제 실행 가능한 크로스 타깃(**Windows x86-64 PE32+ `.exe`** & **Linux AArch64 ELF64**), 경계 방어 도구(**`security-audit`**, **`--enclave-probe-limit`**, **`--anti-step`**), 선택적 함수 가상화(`--fir-only` / `--fir-exclude`), 시드 기반 분리 빌드, 사용자별 구조 고유 컴파일러 단조(`--forge-seed`), 5티어 문법, 그리고 3단계 정직한 보안 아키텍처를 중심으로 설계한 독립형 셀프 호스팅 시스템 프로그래밍 언어(`v1.6.0`, **컴파일러 코어 Rust 0% · LLVM 미사용**)입니다. *(참고: 네이티브 Linux `--fir` 및 `--with-stdlib` 빌드는 코드를 임시 C 파일(`0600`)로 내려보낸 뒤 시스템 `cc`(GCC, Clang 등)로 컴파일·링크하며, 실제 `windows-x86_64` 및 `aarch64-linux` 크로스 빌드는 설치된 `x86_64-w64-mingw32-gcc` / `aarch64-linux-gnu-gcc`를 자동 호출합니다.)*

> **작성자에게는 쾌적하고 빠른 속도 — 표현력 높은 `.jds`(`v1.6.0` 일급 부호 있는 `i64` 및 `libm` 미의존 IEEE-754 `f64`, `--with-stdlib` 없이 동작하는 최대 `65,536` 대형 고정 배열, 멀티파일 상대 경로 `import` 및 65KB 초과 표층 지원, 제로 오버헤드 SROA `struct`/`impl`, `enum`/`match`, 내장 `bytes_*_u16`, 단락 평가 `&&`/`||`, `assert(cond)`, 타입 인식 `print`, 엄격한 `file:line:col` + `E3001`/`E3002` 진단)로 편하게 개발하고, 제로 의존성 내장 Ed25519(`sig-keygen`/`sig-sign`/`sig-verify`)로 릴리스에 서명하며, 실제 실행 가능한 Windows `.exe`와 Linux ARM64 바이너리를 크로스 컴파일하고, Variant Forge(Mode A 드롭인 `.jds` 컴파일러·VM 변형 및 Mode B 독립 파생 언어 생성)로 오픈소스의 "무료 설계도" 약점을 없애며, 핫 루프와 헬퍼 호출이 많은 연산도 빠르게 유지하면서(`v1.5.1` 경계 래핑 동형 핫 ALU · 산술 슈퍼-옵코드 · 선택적 `--fir-only`/`--fir-exclude`, `v1.5.2` `--vm-fast` 보호 리프 헬퍼 인라이닝 및 `#0`번째 호출 봉인 키 스케줄 캐시), 경계 방어 도구(`security-audit` / `--strict-secret-entropy`, `--enclave-probe-limit`, 옵트인 `--anti-step`)와 위협 모델에 맞는 3개 보안 티어를 선택합니다: Tier 1 오프라인 Poly-VM v4 + MBA v2 + 단방향 상수 비교, Tier 2 워터마크 임시 스트리밍 V5(`FBN5` Poly-VM PIC / `FWM5` X25519 WASM, 128비트 Tardos 공모 저항 워터마킹 & `firl-trace-watermark`) & `FIR3`, Tier 3 네이티브·WASM 서버 측 `--fir-enclave` RPC.**

대부분의 툴체인은 고통스러운 트레이드오프 중 한쪽을 선택하도록 강요합니다.

| 접근 방식 | 개발 경험 | 실행 오버헤드 / 크기 | 무단 복사 / 정적 분석 / 비인가 실행 대응 |
|---|---|---|---|
| **일반 컴파일러** (C / Rust / Go) | 쾌적함 | 네이티브 기준선 | 누구나 소스를 복사하거나 직접 디스어셈블 가능 |
| **외부 패커 / 난독화 도구** | 불편함 | 느림 · 비대함 | 고정 스텁이나 동일 패턴이 모든 사용자 바이너리에 적용됨 |
| **Judecca FIR (`v1.6.0`)** | **실전 Rust풍 `.jds`(`i64` · `libm` 미의존 `f64` · `struct`/`impl` SROA · `enum`/`match` · 최대 `65,536` 배열 · 멀티파일 `import` · 65KB 초과 지원 · `bytes_*_u16` · 엄격 `E3001`/`E3002`), AI용 `.jai`, 또는 나만의 `.jvar` 파생 방언** | **경계 래핑 동형 핫 ALU(약 2.5× 변형 루프 부하 해소), 산술 슈퍼-옵코드(`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) + 분기 없는 고속 경로, 옵트인 `--vm-fast` 사전 디코드 직접 스레디드 VM(`v1.5.2` 보호 리프 헬퍼 인라이닝 및 `#0`번째 호출 봉인 키 스케줄 캐시 포함), 선택적 `--fir-only`/`--fir-exclude`(핫 루프는 순수 네이티브 C 속도 + 비밀 함수만 전체 Poly-VM) / `233 B` WASM 디코이** | **Variant Forge(`.jvar` Mode A + Mode B: 4종 VM 토폴로지 `T0`–`T3`, 4..8단계 합성 인코딩 대수 `wrap_chain`, 3종 단방향 해시 패밀리 + 2..8회 커스텀 믹스 라운드, 4종 바이트코드 프레이밍, 커스텀 와이어·컨테이너 매직 및 출력 바이너리 내 `Judecca`/`FIR` 문자열 `0`개 — 오픈소스를 클로즈드소스 블라인드 역공학 수준으로 끌어올림) + `--forge-seed` + 시드별 `.j9` 디코이 + `v1.6.0` Ed25519 릴리스 서명 · `security-audit` · `--enclave-probe-limit` · 옵트인 `--anti-step` + 정직한 3티어: Tier 1 오프라인 Poly-VM v4 + MBA v2(`--fir`, 선택 `--wrap-every-op`, `--anti-step`), Tier 2 키 제로 `FIR3`/워터마크 스트리밍 V5(`FBN5`/`FWM5`, X25519 + 128비트 Tardos 공모 저항 워터마킹), Tier 3 네이티브·WASM `--fir-enclave`(클라이언트 내 비밀 로직 `0 B`)** |

---

## Judecca의 의미와 `IX` 및 `.j9`의 유래

단테 알리기에리의 《신곡》 지옥편(*Inferno*)에서:
- 지옥의 **제8원**은 **Malebolge(말레볼제)**로, 의도적으로 프로그래밍을 거의 불가능하게 만든 전설적인 난해 언어 **Malbolge**의 어원입니다.
- 그 바로 아래에 놓인 지옥의 **제9원이자 가장 깊은 곳**이 바로 ***Judecca(주데카)*** — 배신자들이 얼음 속에 갇히는 곳입니다.

이름과 표기의 유래는 여기에서 비롯됩니다.
- 엠블럼에는 제9원을 뜻하는 로마 숫자 **`IX`**가 새겨져 있습니다.
- Forge에 결합되어 봉인된 소스 파일은 확장자 **`.j9`**를 사용합니다.
- 작성자 본인까지 포함해 *모두*를 괴롭히는 Malbolge와 달리, **Judecca는 무단 복사와 변조만 응징**하며 정당한 작성자는 깔끔하고 읽기 쉬운 코드를 네이티브 속도로 작성할 수 있습니다.

---

## FIR의 의미

> [!IMPORTANT]
> 공식: **Forge-Isolated Release** / 비공식: **F\*ck Illegal Reversers**

공식 명칭의 각 단어는 컴파일러의 구체적인 보호 계층에 그대로 대응합니다.

1. **F — Forge (`FIRF1`, Personal Forge, `--forge-seed` & Variant Forge)**
   - **재현 가능한 공식 릴리스**: `--forge-seed`나 `--variant` 없이 빌드한 공식 릴리스 바이너리는 누구나 공개 SHA-256 해시를 검증할 수 있도록 **모든 사용자에게 100% 비트 동일(`B1 == B2`)** 상태를 유지합니다.
   - **Judecca Variant Forge (`.jvar` Mode A + Mode B, `v1.5.0` 도입 · `v1.5.1`–`v1.6.0` 고속화)**: 사용자 각자가 비공개 `0600` 선언형 `.jvar` 청사진(`variant-init`, 셸 실행 없음·C 코드 주입 없음)으로 자신만의 고유한 컴파일러·VM·파생 언어를 생성할 수 있게 해 오픈소스의 "무료 설계도" 약점을 없애고 **클로즈드소스 블라인드 역공학 수준**까지 난이도를 끌어올립니다(해당 `.jvar`에 대해서도 `B1 == B2` 고정점 재현성을 검증합니다).
     - **Mode A (드롭인 `.jds` 보안 변형)**: `judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar`는 기존 `.jds`/`.jjs` 소스 호환성을 100% 유지하면서 **4종 VM 디스패치 토폴로지**(`T0` computed-goto, `T1` 난독화 아핀 switch 상태 머신, `T2` 2단계 분할 테이블 스레디드 디스패치, `T3` TOS 레지스터 캐시 하이브리드 VM — 모두 슈퍼-옵코드·VM 내부 인코딩 자기 재귀·아웃오브라인 콜드 `_fv_guard_*` 유지), **4..8단계 합성 인코딩 대수**(`wrap_chain`: `rotl`, `rotr`, `add`, `xor`, `odd-mul`, `xorshift`, `bswap`, `half-feistel` 조합 및 자동 수학적 역변환 — `v1.5.1`에서는 바이트코드 상수·진입/반환 ABI·비교 피연산자·함수 간 경계에 `wrap_chain`을 유지하면서 핫 스택/로컬 ALU는 동형 아핀 `E(v)` 상태로 처리해 약 2.5× 변형 루프 부하를 없앴으며, `--wrap-every-op`로 모든 ALU 래핑 복원 가능), **3종 암호학적 단방향 해시 패밀리 + 2..8회 커스텀 `.jvar` 믹스 라운드**(`H0` 64라운드 Custom-IV SHA-256, `H1` 12라운드 Custom-IV BLAKE2s-256, `H2` 20라운드 Custom-IV ChaCha/ARX Davies-Meyer — 128비트 다이제스트, 표준 암호 상수 제로), **4종 바이트코드 프레이밍 모드(`bc_framing` `0..3`)**, 그리고 `FBN5`/`FWM5`/`FIR3`/`.j9` 도메인을 대체하는 **커스텀 와이어·컨테이너 매직 + 헤더 필드 순열(`hdr_perm` `0..5`)**을 구워 넣어 변형 출력 바이너리에 `Judecca`/`FIR` 문자열이 **`0`개**만 남도록 만듭니다.
     - **Mode B (완전 파생 언어 / 방언 생성)**: `judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang`은 독립형 `B1 == B2` 셀프 호스팅 파생 컴파일러(`libc.so.6` 단일 의존성) + 독립 자가 재빌드 소스 트리(`./nova-lang/src/`) + 스타터 예제(`hello.nv`) + 주석·문자열 인식 마이그레이터(`./nova-lang/nova migrate app.jds -o app.nv [--reverse]`)를 한 번에 생성합니다. 렉서 단계 키워드 매핑(`strict_dialect = 1` 기본값으로 순정 `.jds` 거부, `--compat-jds` 선택 지원) 덕분에 네이티브, Poly-VM, WASM, Tier 2 Tardos 스트리밍, Tier 3 엔클레이브, OpenGL/Vulkan, LSP, TUI, 네이티브 스튜디오 GUI가 모두 파생 언어 그대로 동작합니다.
     - *정직한 보안 경계:* Variant Forge는 공개 소스 설계도에서 비롯되는 공격자 이점을 없애 클로즈드소스 블라인드 역공학 수준으로 난이도를 높이지만, 공격자 CPU 위에서의 로컬 RAM 동적 분석과 초소형 도메인(8비트, 예: `u8 == 173`) 전수 탐색은 여전히 물리적·암호학적 한계로 남습니다. 유출 추적이나 클라이언트 RAM 내 비밀 로직 차단이 필요하면 **Tier 2 128비트 Tardos 공모 저항 워터마킹**과 **Tier 3 `--fir-enclave`**를 함께 사용하세요. 자세한 내용은 [Judecca Variant Forge](docs/Variant-Forge.md)를 참고하세요.
   - **구조 고유 비공개 컴파일러 (`v1.4.12`–`v1.6.0` `--forge-seed` 절차적 파이프라인 합성)**: `judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]`로 나만의 `my_judeccaFIR`를 단조하면 컴파일 시점 구조 프로파일이 바이너리에 직접 구워집니다(해당 시드에 대해서도 `B1 == B2` 고정점 재현성을 검증합니다). 절차적 파이프라인 합성은 **6종 전단사 프리미티브**(`rotl`, `xor`, `add`, 자기역원 `x^=(x>>S)`, `bswap64`, 정확한 역원이 있는 홀수 `mul`)로 조합한 **4단계 가역 스택 래퍼(`WRAP`/`UNWRAP`)**, **`_fv_owh128` 128비트 Custom-IV SHA-256 단방향 상수 비교용 고유 IV 및 마스킹 라운드 상수**(표준 SHA-256 시그니처 제로), 그리고 **시드별로 달라지는 슈퍼-옵코드 마스크 및 피연산자 배치**를 컴파일 시점에 합성합니다(바이트코드 스트림 복호화 `F0`–`F3`, MBA 대수 항등식 `F0`–`F3`, `g_fir_ok_seal` 유도 수식 + 직접 시스템콜 안티디버그 검사 순열 `P0`–`P5`, WASM 상수 분할 `F0`–`F2`, 그리고 **`.j9` / `forge-bind` 컴파일러 도메인 바인딩**도 함께 적용 — `my_judeccaFIR`로 봉인한 `.j9`는 `.j9`와 `--seed`가 모두 유출돼도 `my_judeccaFIR`에서만 해제되고 공식 `judeccaFIR`나 다른 단조 컴파일러에서는 조용히 디코이 실행; `--standard-domain`으로 해제 가능). `--version`은 비밀이 아닌 공개 Forge 지문(`judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)`)을 표시합니다. 단조한 `my_judeccaFIR`나 `--variant` 바이너리에는 구조 상수가 내장되므로 **비공개 빌드 도구**로 관리하고 배포하지 마세요.
   - `forge-seal`(`v1.4.3`부터 FNV-1a 대신 **키 기반 HMAC-SHA256** 논스 사용)로 소스코드를 봉인하면 실제 로직은 **Speck128-CTR + 64-bit MAC**으로 암호화되어 비가시 Unicode 이체자 선택기(`U+FE00..U+FE0F`) 내부에 숨겨지고, 겉면에는 완전히 유효하고 실행 가능한 **디코이 프로그램**이 평문으로 놓입니다.
   - **올바른 시드(도메인 바인딩 시에는 일치하는 단조 컴파일러 포함)가 있으면** `build`와 `run`이 `.j9`를 자동으로 해제하고 MAC을 검증해 조용히 실제 코드(`77`)를 실행합니다. **시드나 컴파일러가 맞지 않으면** 크래시나 경고 없이 조용히 디코이(`13`)를 빌드·실행합니다.
2. **I — Isolated (3단계 정직한 보안 티어)**
   - **Tier 1 — 오프라인 강화 (`--fir` / `--fir --shield=max` / `--with-stdlib --fir` + `v1.5.1` `--fir-only` / `--fir-exclude` / `--vm-fast` / `--wrap-every-op`)**: **강화 다형성 VM v4 + MBA v2**(`v1.4.11` 강화, `v1.4.13` 재귀 고속 경로, `v1.4.14` VM 내부 인코딩 자기 재귀, `v1.4.15` 절차적 합성 · 슈퍼-옵코드 융합, `v1.4.16` 진정한 단방향 128비트 상수 비교, 그리고 **`v1.5.1` 성능 엔진 및 선택적 가상화**)를 사용합니다. 함수별 독립 키 `HMAC-SHA256(seed, src_hash || fn_id)`, 64-슬롯 무작위 ISA 내부의 **슈퍼-옵코드 융합**(`v1.5.1` 상시 ON 산술 슈퍼-옵코드 `MUL_IMM`, `ADD_IMM_S`, `MOD_IMM` + 검증된 분기 없는 이항 고속 경로로 보안 손실 제로; 기존 `loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b` 포함), **루프 인식 암호화 `.rodata` 스트림 복호화**, **진정한 단방향 128비트 상수 비교 (`_fv_owh128`)**, **VM 내부 인코딩 자기 재귀**(깊이 `64`까지 `_fr_pc`/`_fr_loc`/`_fr_lp`), **직접 인라인 x86-64 시스템콜**, **경계 래핑 동형 핫 ALU**(`v1.5.1` 기본 ON: Variant Forge의 4..8단계 `wrap_chain`을 바이트코드 상수·진입/반환 ABI·비교 피연산자·함수 간 경계에 유지하면서 핫 스택/로컬 ALU는 동형 아핀 `E(v) = (v * A + B) mod 2^64`로 처리해 `_st[]`/`_loc[]` 평문 제로를 지키고 약 2.5× 변형 루프 부하를 없앰; 모든 ALU 연산마다 래핑하려면 `--wrap-every-op` 사용), **임시 사전 디코드 직접 스레디드 VM**(`--vm-fast` / `FIR_VM_FAST=1`: 루프·재귀 함수 바이트코드를 최상위 진입 시 한 번만 스택 로컬 테이블로 디코드하고 암호화된 `E(c)` 즉시값과 마스킹된 핸들러 디스패치로 실행한 뒤 호출 `#0` 시 `g_fir_ok_seal`에 결합된 원자적 봉인 캐시(`_fc.dt[]`)로 보관(Tier 2 PIC는 반환 시 소거)하며 `_fv_owh128`과 콜드 직접 시스템콜 `_fv_guard_*`를 유지; `v1.5.2`에서는 작은 순수 보호 헬퍼 함수를 암호화된 Poly-VM 바이트코드 내 보호 호출자 안으로 자동 융합하는 **보호 리프 헬퍼 인라이닝**과 `#0`번째 호출에서 함수별 아핀 키를 봉인 캐싱하는 **봉인 키 스케줄 캐시**를 추가해, 함수를 제외하거나 보호 강도를 낮추지 않고도 고정소수점 망델브로 집합처럼 헬퍼 호출이 많은 워크로드를 전체 `--fir --vm-fast` 상태에서 크게 가속), **선택적 함수 가상화**(`--fir-only <fn1,fn2,...>` 및 `--fir-exclude <fn1,fn2,...>`: 핫 연산·렌더링 루프는 순수 네이티브 C 속도로 실행하고 선택한 비밀·라이선스·안티치트 함수만 동일 바이너리 안에서 전체 Poly-VM + Variant Forge로 감싸며, 존재하지 않는 함수명의 엄격한 오타 차단과 빈 보호 대상 방지 규칙 적용), 오프셋 결합 비선형 즉시값 + `_ret_ok` 센티넬 가드, `g_fir_ok_seal` + 콜드 가드 `_fv_guard_*`, 이중 MBA 별칭, `FPVM_STR` & `FPVM_HOSTCALL`(`galaga.jds` 7/7 함수 전체)을 적용합니다. *정직한 위협 모델:* 고엔트로피 64비트 상수 비교는 디컴파일된 C에서도 대수·SMT 역산을 차단하지만(`2^64` 탐색), `u8 == 173` 같은 작은 8비트 입력은 256개 값 전수 탐색이 가능합니다. `--vm-fast`는 상수를 `E(c)`로 유지하고 핸들러 포인터를 마스킹·종료 소거하지만 함수 실행 중에는 스택에 임시 사전 디코드 프레임이 존재하며, `--fir-only`/`--fir-exclude`로 제외한 함수는 일반 네이티브 코드로 실행됩니다. 오프라인 바이너리 자체는 충분한 시간과 연산 자원이 있으면 본질적으로 역공학 가능하므로, 비밀 로직이 클라이언트 RAM에 절대 들어가면 안 될 때는 `--fir-enclave`를 사용하세요.
   - **Tier 2 — 외부 키 및 워터마크 임시 스트리밍 V5 (`--fir --external-key`, `--fir --fir-lease`, WASM `--fir-shield`)**: **클라이언트 바이너리와 브라우저 파일 내부에 복호화 키 바이트가 단 1바이트도 없으며, 정적 `K_bin`이 서버 밖으로 나가지 않고 스트리밍 V5(`v1.4.11` 도입, `v1.4.16`에서 128비트 Tardos 공모 저항 핑거프린팅으로 강화)에서는 고객별 공모 저항 포렌식 워터마크(`firl-trace-watermark`)를 삽입합니다.**
     - 네이티브 `--external-key`는 **`FIR3` AEAD**(SHA-256 CTR + Encrypt-then-MAC `HMAC-SHA256`)를 사용하며, 바이너리별 유도 키 `FIR_EXEC_KEY` = `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)`만 출력·요구합니다. `v1.4.11`부터 **`--key-out <path>`(`0600`) 지정이 기본 필수**입니다(`--print-key-unsafe`를 명시하지 않으면 비밀 키를 `stderr`에 출력하지 않음).
     - 네이티브 `--fir-lease` + `firl-serve` V5는 서버 호스팅 서명 `.firbin` 번들(`FBN5`)을 생성하며, 스트리밍 페이로드가 평문 x86-64가 아닌 독립형 PIC **Poly-VM v4** 바이너리입니다(`_fv_owh128` 단방향 상수 비교와 슈퍼-옵코드 융합 포함). 러너는 직접 인라인 시스템콜(`mmap`/`mprotect`/`munmap` + 안티디버그)로 실행하고(`op=0x03`, `F4` 프레이밍; 기존 정적 키 리스 `op=0x01`은 `--allow-static-key-lease` 미지정 시 비활성화), **`v1.4.16`**에서 `firl-serve`가 암호화된 Poly-VM 바이트코드 내부에 구별 불가능한 이중 옵코드 변형(`ADD`/`ADD_B`, `XOR`/`XOR_B`, `SUB`/`SUB_B`)으로 **128비트 Tardos 공모 저항 핑거프린트**(실시간 `wm_bc_mask` 재마스킹 병행)를 각인합니다. 두 고객(Alice + Bob)이 공모해 사본을 비교하고 서로 다른 바이트를 모두 지우거나 뒤섞더라도 실행이 유지되는 한 약 64개의 동일 위치가 온전히 살아남아, `firl-trace-watermark`가 정수 Z-점수(`Z >= +3.80σ`, `libm` 미사용, 무고한 사용자 오탐 제로)로 공모자 양쪽을 모두 특정합니다. `--user-tokens-file`의 `bin_id` 바인딩 토큰(`<user>:<token>@<bin_id>` / `@*` / `--allow-unbound-tokens`) 즉시 철회와 `firl-keygen`도 그대로 지원합니다.
     - WASM `--target wasm32 --fir-shield`는 **233 B 디코이 전용 `app.wasm`**(사용자 함수 0 B)을 배포하고 서버 호스팅 서명 `.firwasm` 번들(`FWM5`, 공개 웹루트에 정적 `payload.enc` 미배치, WASM 상수 분할/난독화)을 생성합니다. `loader.js`와 `firl-web-serve`가 **임시 X25519 키 교환**으로 세션 키를 합의해 HTTP `/lease` JSON 응답에 `session_key`를 **절대 포함하지 않으며**(저장된 HAR/프록시 로그로 오프라인 복호화 불가, `Cache-Control: no-store`), **`v1.4.16`**에서 `firl-web-serve`가 서버 RAM의 `.wasm`에 **128개 실시간 Tardos 비밀-쌍 핑거프린트 사이트**를 각인해 단독 유출과 2인 공모 유출 모두 `firl-trace-watermark` 정수 Z-점수(`Z >= +3.80σ`, `libm` 미사용, 무고한 사용자 오탐 제로)로 추적합니다.
     - *정직한 한계:* 로컬 RAM 실행 코드는 맞춤형 커널/`ptrace`/브라우저 도구를 사용하는 인가된 사용자가 여전히 덤프할 수 있습니다. 128비트 Tardos 워터마킹은 단독 유출뿐 아니라 2인 공모 유출에서도 유출 고객 토큰·`user_id`를 특정해 즉시 철회할 수 있는 추적성을 제공하고, Poly-VM v4는 덤프 후 역공학 비용을 높입니다. 비밀 로직이 클라이언트 RAM에 절대 들어가면 안 될 때는 Tier 3(네이티브 또는 WASM `--fir-enclave`)을 사용하세요.
   - **Tier 3 — 서버 측 원격 엔클레이브 (네이티브 `--fir-enclave` X25519 RPC & WASM `--target wasm32 --fir-enclave` `POST /rpc`)**: 순수 비밀 함수를 `0600` `HMAC-SHA256` 서명 `.firsrv` v3 바이트코드 번들(`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`; 자동 생성 키는 `--print-key-unsafe` 미지정 시 `--key-out <path>`(`0600`) 기본 필수; 구형 v1 제거; 미서명 v2는 `--allow-unsigned-enclave` 미지정 시 기본 거부)로 컴파일해 `firl-serve` / `firl-web-serve`(`POST /rpc`는 `/lease`의 `"JUDECCA-WEB-LEASE-V3\0"`과 분리된 `"JUDECCA-WEB-RPC-V3\0"` 사용)의 제로 시스템콜·100만 명령 연료 제한 샌드박스에서 실행하며, IP 제한에 더해 **토큰/`user_id`별 RPC 속도 제한 및 고속 열거 이상 탐지 알림**을 적용합니다. 기본으로 `FIR_ENCLAVE_FLAG_PUBLIC`이 표시된 최상위 진입점(`main` 또는 클라이언트가 호출하는 경계 함수)만 외부 호출을 허용하며, 빌드 시 `--enclave-export <fn1,fn2>`로 지정하고 서버 측 `--allow-fn <id>`로 공개 내보내기와의 교집합 범위로 더 좁힐 수 있습니다(비공개 함수로 확장 불가). 클라이언트 바이너리에는 **비밀 함수 바이트가 0바이트**뿐이며(X25519 인증 또는 웹 세션 HMAC 인증 RPC 스텁만 포함), 인가된 사용자가 클라이언트에서 `gdb`를 돌려도 비밀 로직을 덤프할 수 없고 `FIR_USER_TOKEN`을 철회하면 실행이 즉시 중단됩니다. *정직한 한계:* 엔클레이브 내부라도 입력 도메인이 매우 좁은 함수(예: 단일 `u8` 인자)는 인가된 호출자가 블랙박스 질의로 전수 열거할 수 있으므로, 엔클레이브 인터페이스는 넓은 입력·컨텍스트와 속도 제한을 전제로 설계하세요.
3. **R — Release (MIT 오픈소스, Rust 0% 셀프 호스팅)**
   - **MIT 라이선스**로 완전 공개되어 있습니다. 누구나 **20개의 순수 `.jud` 컴파일러 모듈(865개 함수)**의 모든 줄을 직접 검토하고, 검증 테스트 스위트를 실행하며, `rustc`나 `cargo` 없이 컴파일러 자체를 비트 단위로 동일하게 재빌드할 수 있습니다.

---

## 왜 만들었는가

Judecca FIR는 세 가지 집요한 엔지니어링 질문에서 출발했습니다.

1. **"복사된 코드가 다른 사람에게는 다른 결과를 낸다"는 개념이 실제 언어로 동작할 수 있을까?**
   소설이나 난해 언어 전승에는 남의 코드를 그대로 복사해도 똑같이 실행되지 않는 언어가 종종 등장합니다. 우리는 작성자에게 고통을 주지 *않으면서도* 이를 현실로 구현하고자 했습니다.
2. **부트스트랩 언어 의존성이 0%인 진정한 셀프 호스팅 컴파일러를 만들 수 있을까?**
   Rust 스테이지-0 시드(`bootstrap-rust`)에서 시작해 5티어 프론트엔드, 렉서, 파서, IR, 옵티마이저, x86-64 코드젠, ELF64 이미터, Windows PE32+ `.exe` 이미터, Speck128 `FIR2` 실드, `FIRF1` Personal Forge, 표준 라이브러리 테이블 빌더, JSON IDE 진단 기능까지 컴파일러 전체를 **20개의 순수 `.jud` 모듈(865개 함수)**로 재작성했습니다. 바이트 단위 동일 자가 재빌드(`sha256(B1) == sha256(B2)`)를 검증한 뒤 `main` 브랜치를 **Rust 파일 0개** 상태로 졸업시켰습니다.
3. **하나의 언어가 사람, AI 에이전트, 스텔스 배포를 동시에 만족시킬 수 있을까?**
   사람은 깔끔한 Rust/C 스타일 문법(`.jds`)을 선호하고, AI 에이전트는 모호함이 없는 S-표현식(`.jai`)에 강하며, 컴파일러는 간결한 후위 표기 IR(`.jud`)을 선호합니다. 봉인 배포에는 이중 계층 `.j9`와 비가시 `Ghost`가 필요합니다. 하나의 문법으로 타협하는 대신, JUDECCA는 **단일 정규 IR 위에 다섯 가지 문법을 모두 제공**합니다.

---

## 순수 JUDECCA GUI 데모 (직접 작성한 C 없음, 약 40 KB 바이너리)

`examples/galaga.jds`는 **100% JUDECCA `.jds`**(직접 작성한 C 없음)로 만든 60 FPS 갤러그 아케이드 게임으로, `judeccaFIR`(Rust 0%)를 통해 SplitMix64 셔플 GUI 호스트콜이 적용된 독립형 **약 40 KB** 네이티브 ELF64 실행 파일로 컴파일됩니다(내부적으로는 `--fir` / `--with-stdlib`가 임시 C로 내려보낸 뒤 시스템 `cc`로 컴파일합니다):

<p align="center">
  <img src="assets/galaga-demo.gif" alt="Pure JUDECCA Galaga Demo" width="300" />
</p>

```bash
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/judeccaFIR-v1.6.0-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.6.0-linux-x86_64.tar.gz
make galaga
./galaga
```

---

## 내장 네이티브 컴파일러 스튜디오 (`judeccaFIR gui`)

단독 `judeccaFIR` 바이너리에서 데스크톱 IDE를 바로 실행할 수 있습니다. **브라우저도, GUI 라이브러리 정적 링크도 필요 없습니다**(`ldd judeccaFIR`는 `libc.so.6` 단일 의존성을 유지하며, X11과 Cairo/PangoCairo를 실행 시 `dlopen`으로 불러오고 미설치 환경에서는 비트맵으로 폴백합니다).

| 탭 | 주요 기능 |
|---|---|
| **Workspace** | 편집 가능한 코드 에디터(`Ctrl+S` 저장, `Ctrl+B` 빌드, `Ctrl+R` 실행), 타깃 선택(`linux-x86_64`·`wasm32`, 그리고 MinGW/AArch64 GCC 설치 시 실제 실행 가능한 `windows-x86_64`·`aarch64-linux` 크로스 컴파일; `aarch64-macos`는 실험적/스텁 컨테이너 출력), 세부 보안 토글 |
| **Templates** | `.jds`, `.jjs`, 보호 빌드용 시작 템플릿 |
| **Live 2FA Approvals** | 보호된 실행 요청을 처리하는 로컬 GUI 전용 승인·거부 큐 |
| **OTP Auth & QR** | 오프라인 TOTP 등록용 QR 코드와 실시간 6자리 검증기 |

- **타일링 WM 반응형 지원**: Hyprland, Sway, i3 환경에 자연스럽게 맞춰지며 `--size WxH` 옵션을 지원합니다.
- **헤드리스 폴백**: 로컬 X11/XWayland 디스플레이가 없으면 `./judeccaFIR gui --web`으로 실행합니다.

자세한 내용은 [네이티브 스튜디오 & 대화형 마법사 Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard-ko)를 참고하세요.

---

## 입문자용 대화형 TUI 마법사 (`judeccaFIR` / `judeccaFIR wizard`)

대화형 TTY에서 인자 없이 `./judeccaFIR`를 실행하면 안내형 터미널 마법사가 자동으로 열립니다(`./judeccaFIR wizard`로도 직접 실행 가능).

- **언어 전환**: `L` 키로 **KO / EN / JA**를 바로 전환합니다.
- **비-TTY 호환**: 파이프나 리다이렉션 환경에서는 TUI 대신 표준 `Usage:` 안내를 출력해 스크립트와 CI에서 안전하게 동작합니다.
- **표준 CLI 도움말**: `--help`, `-h`, `help`로 전체 명령어와 옵션 목록을 출력합니다.

---

## 실전 그래픽스 스택 (Vulkan 3D / OpenGL 3D 동등 API / WASM 2D)

순수 `.jds` 코드에서 **Vulkan 3D(`vk3d_*`)**와 **OpenGL 3D(`gl3d_*`)**를 동등한 기능 구성과 **정적 링크 제로**(실행 시 `dlopen`)로 사용할 수 있으며, **WASM Canvas 2D** 도형 API도 확장했습니다.

- **3D 엔진 동등 API (`vk3d_*` & `gl3d_*`)**: 동적 스왑체인 리사이즈, PNG/JPEG(`dlopen`) 및 내장 PPM/BMP/TGA 텍스처, Wavefront `.obj` 메시, 4개 광원, 안개, Blinn-Phong 반사광·알파 블렌딩, `look_at` / `fov` / `sky` / `grid` / `wireframe` / `cull`, `sphere` / `plane` / `cylinder` / `line` 기본 도형, 2D HUD 텍스트·스프라이트.
- **WASM 2D (`--target wasm32`)**: 기존 Canvas 2D 호스트콜에 더해 `web_circle`, `web_line`, `web_tri`, `web_alpha` 지원.

<details>
<summary><strong>빠른 실행: <code>examples/vk3d_showcase.jds</code> &amp; <code>examples/gl3d_showcase.jds</code> (bash &amp; fish)</strong></summary>

```bash
# bash — Vulkan 3D 쇼케이스
./judeccaFIR build examples/vk3d_showcase.jds --with-stdlib --function main -o vk3d_showcase
./vk3d_showcase
# 선택: 헤드리스/Lavapipe 프레임 덤프
JUDECCA_VK_DUMP_PPM=/tmp/vk3d_showcase.ppm ./vk3d_showcase

# bash — OpenGL 3D 쇼케이스
./judeccaFIR build examples/gl3d_showcase.jds --with-stdlib --function main -o gl3d_showcase
./gl3d_showcase
```

```fish
# fish — Vulkan 3D 쇼케이스
./judeccaFIR build examples/vk3d_showcase.jds --with-stdlib --function main -o vk3d_showcase
./vk3d_showcase
# 선택: 헤드리스/Lavapipe 프레임 덤프
env JUDECCA_VK_DUMP_PPM=/tmp/vk3d_showcase.ppm ./vk3d_showcase

# fish — OpenGL 3D 쇼케이스
./judeccaFIR build examples/gl3d_showcase.jds --with-stdlib --function main -o gl3d_showcase
./gl3d_showcase
```

</details>

자세한 내용은 [동적 FFI, OpenGL 3D 및 Vulkan Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan-ko)와 [WebAssembly & `.jjs` Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS-ko)를 참고하세요.

---

## 보안 강화 및 언어 릴리스 (`v1.4.0`–`v1.6.0`)

- **로컬 GUI 전용 2FA 승인**: 승인은 네이티브 스튜디오의 로컬 버튼 클릭으로만 가능하며, HTTP `/approve`와 `/deny` 엔드포인트는 비활성화(`403`)됩니다.
- **요청 & CSRF 보호**: 로컬 스튜디오 엔드포인트에서 엄격한 `Host` / `Origin` 허용 목록, `Sec-Fetch-Site` 차단, CSRF 방어를 적용합니다.
- **PIN 마스킹 & 환경 변수 전용 비밀 전달**: UI에서 PIN 입력을 가리고, 비밀 값은 `JUDECCA_2FA_PIN`과 `JUDECCA_FORGE_SEED` 환경 변수로만 전달합니다(자식 프로세스 `argv`에는 노출하지 않음).
- **안전한 임시 파일 & FD 격리**: 전용 `0700` `mkdtemp` 디렉터리 안의 `O_NOFOLLOW`, `--fir` / `--with-stdlib`용 `0600` 임시 C 파일, `SOCK_CLOEXEC` / `FD_CLOEXEC`, 자식 빌드 프로세스 그룹 타임아웃을 적용합니다.
- **`v1.4.2` 런타임·검증 수정**: OpenGL PNG 5인자 ABI 수정, LP64 JPEG 가드, `/poll` ID 상수 시간 비교를 반영했습니다.
- **`v1.4.3` 암호·`.j9`·릴리스 위생 개선**: `forge-seal` 논스를 FNV-1a에서 키 기반 **HMAC-SHA256**으로 교체, `build`/`run`의 `.j9` 자동 해제 추가(시드가 없거나 틀리면 조용히 디코이 컴파일), `--fir`의 `cc` 호출에 `-fno-ident -Wl,--build-id=none` 추가, `SHA256SUMS.txt`에 상대 파일명을 사용해 `sha256sum -c`가 바로 동작하도록 개선했습니다.
- **`v1.4.4` 리스·서버·타깃 보안 강화**: `firl-web-serve` `/lease` 증명에 서버 비밀 기반 키드 **HMAC-SHA256**(`FIRL_PROOF_SECRET` / `--proof-secret` / 임시 CSPRNG)을 필수화해 미인증 증명을 거부합니다. `firl-serve`는 유휴 타임아웃이 있는 논블로킹 동시 `poll()` 루프를 사용해 유휴 연결 DoS를 완화합니다. 비-Linux 네이티브 `--fir` 크로스 타깃(`windows-x86_64`, `aarch64-linux`, `aarch64-macos`)은 `--allow-experimental-stub`을 명시하지 않으면 기본 거부됩니다. 2FA OTP 키 파일 초기화(`forge-2fa-init`)는 최소 **8자** PIN 길이를 강제합니다. `styx` 레지스트리는 동일 버전 덮어쓰기를 차단(`HTTP 409 Conflict`)하고 slowloris 유휴 지연 공격을 방어합니다. 속도 제한은 루프백에서 프록시 신뢰를 명시적으로 활성화하지 않는 한 위조된 `X-Forwarded-For` / `CF-Connecting-IP` 헤더를 무시합니다.
- **`v1.4.5` 로더·레거시 리스·`styx`·2FA 보안 강화**: `--web-out` `loader.js`에서 구형 `proofMix`를 제거하고 `/api/lease-proof`(`window.__JUDECCA_LEASE_PROOF_URL__`로 재정의 가능, `credentials: 'include'`)에서 서명된 증명(또는 프록시 리스)을 받아오도록 수정했습니다. `FIRL_PROOF_SECRET`은 반드시 인증된 백엔드에만 보관하고 브라우저 JS에 포함하면 안 됩니다. `firl-serve`에서 `--allow-legacy-lease`를 제거해 미인증 레거시 리스를 차단했으며, 해당 플래그를 전달하면 종료 코드 `2`를 반환합니다. `styx` 레지스트리는 추가 전용 `<name>.versions` 추적으로 버전 핑퐁 덮어쓰기(`0.1.0 → 0.1.1 → 0.1.0` 시 `HTTP 409 Conflict`)를 막고, 최대 동시 워커를 64개(IP당 최대 4개, 초과 시 `HTTP 429`)로 높였습니다. `forge-2fa-init`는 반복·연속 PIN을 거부하고 12자 이상 또는 2종 이상 문자 조합(최소 8자)을 요구하며, 기존 8자 미만 OTP 키 파일을 열 때는 경고를 기록합니다. 네이티브 `judeccaFIR gui`와 `fir_gui_server` 2FA 승인 브리지는 기본 닫힘(default-closed)으로 전환해 `POST /request`에 `X-Request-Token`(`JUDECCA_2FA_REQ_TOKEN` 또는 시작 시 생성되는 32자리 16진수 난수 토큰)을, `GET /poll`에 요청별 128비트 `poll_secret`을 요구합니다(`--allow-open-requests`로 해제 가능).
- **`v1.4.6` `styx`·리스 프록시 예제·2FA PIN 보안 강화**: `styx` `pkg_versions_contains`가 4 MiB 상한 없이 `.versions`를 한 줄씩 스트리밍하고 읽기 오류 시 페일 클로즈(`HTTP 500`)로 동작해 대용량 이력 덮어쓰기 우회를 차단합니다. `lease_proxy_example.py`는 `--fir-lease`가 설정될 때(`--fir-shield` 빌드 포함) 생성되며 기본 `127.0.0.1:19460`에서 동작하고, `FIRL_PROOF_SECRET`과 `SESSION_TOKEN`이 모두 없으면 시작을 거부하며 Bearer/쿠키 인증을 상수 시간으로 검증합니다(불일치 시 `401`; 공개 웹루트에서 제공하지 마세요). `forge-2fa-init`는 `password*`, `qwerty*`, `abcd1234`, `123456*` 등 흔히 예측 가능한 패턴을 추가로 거부합니다.
- **`v1.4.7` 3티어 보안 아키텍처 재설계 (Tier 1 Poly-VM + MBA v2, Tier 2 키 제로 `FIR3` / X25519 리스 V3 / WASM `JWE3`, Tier 3 `--fir-enclave` RPC)**:
  - **Tier 1 (오프라인 강화)**: 오프라인 Linux 빌드의 기존 자체 키 `FIR2` 평문 x86 래퍼를 **강화 다형성 VM + MBA v2**로 교체했습니다 — 함수별 독립 키 `HMAC-SHA256(seed, src_hash || fn_id)`(전역 `_fv_m`/`vm_seed` 없음), 64-슬롯 computed-goto 러너(`v1.4.3` 대비 약 4.2× 빠름: 20M mod-LCG 루프 `24×`→`5.7×`), 이중 MBA 별칭, 아핀 스택 인코딩, `FPVM_STR` & `FPVM_HOSTCALL`(`galaga.jds` 7/7 함수), 무음 안티디버그 오염.
  - **Tier 2 (내장 키 제로)**: 네이티브 `--fir --external-key`(`FIR3` AEAD: SHA-256 CTR + Encrypt-then-MAC `HMAC-SHA256`, 실행 시 `FIR_EXEC_KEY` 필수); 네이티브 `--fir-lease` + `firl-serve` V3(순수 C11 임시 **X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) + AEAD**, 즉시 철회 가능한 `FIR_USER_TOKEN` / `--user-tokens-file`, 바이너리별 고유 키 `K_bin = HMAC-SHA256(master_key, "JUDECCA-BIN-KEY-V3\0" || bin_id)`, 새 `firl-keygen` 서브커맨드, 정적 `AK`/`MK` 제거 · 평문 `CHALLENGE`/`LEASE` 제거 · `FIR_LEASE` 재전송 차단); WASM `--target wasm32 --fir-shield`는 **233 B 디코이 전용 `app.wasm`**(사용자 함수 0 B) + `payload.enc`(`JWE3` AEAD)를 인증된 `/api/lease-proof` 뒤의 `firl-web-serve` V3에서 제공(`--seed` 생략 시 `/dev/urandom` 난수 `forge_id`).
  - **Tier 3 (서버 측 원격 엔클레이브)**: `--fir-enclave`가 순수 비밀 함수를 `0600` `.firsrv` 바이트코드 번들로 컴파일해 `firl-serve` / `firl-web-serve`(`POST /rpc`)의 제로 시스템콜·100만 명령 연료 제한 샌드박스에서 실행합니다. 클라이언트에는 비밀 로직이 **0바이트**만 남으며 `FIR_USER_TOKEN` 철회 시 즉시 차단됩니다.
- **`v1.4.8` `bin_id` ACL · 키 도메인 분리 · 엔클레이브 공개 허용 목록 · `while` 상한 수정 · 프록시 및 2FA 강화**:
  - **`bin_id`별 토큰 ACL 바인딩**: `firl-serve`는 특정 `bin_id`에 바인딩된 토큰(`<user>:<token>@<bin_id>`, 명시적 와일드카드 `@*`, 또는 `--allow-unbound-tokens`)을 요구해 앱 A용 토큰이 앱 B를 리스하거나 호출하지 못하게 막습니다.
  - **외부 키 도메인 분리**: `--fir --external-key`는 `K_bin` 유도에 `"JUDECCA-EXT-KEY-V3\0"`을 사용해 `--fir-lease`의 `"JUDECCA-BIN-KEY-V3\0"`과 암호학적으로 분리했습니다.
  - **엔클레이브 함수 공개 허용 목록**: `.firsrv` v2가 `FIR_ENCLAVE_FLAG_PUBLIC`을 기록하며, 기본으로는 최상위 진입점(`main` 또는 클라이언트가 호출하는 경계 함수)만 외부 호출을 허용합니다(`--enclave-export <fn1,fn2>`로 지정, 서버 `--allow-fn <id>`로 공개 내보내기와의 교집합으로 좁히기). *정직한 한계:* 엔클레이브 내부라도 입력 도메인이 매우 좁은 함수(예: 단일 `u8` 인자)는 인가된 호출자가 블랙박스 질의로 전수 열거할 수 있으므로, 엔클레이브 인터페이스는 넓은 입력·컨텍스트와 속도 제한을 전제로 설계하세요.
  - **`.jds` `while` 반복문 255회 상한 수정**: `max <N>`이 없는 `word u64` `.jds` `while` 반복문이 이제 `1,000,000,000` 상한 + 조기 `:break;`로 내려가므로 엔클레이브·VM·네이티브 모두 255회를 넘어 정확히 동작합니다(폭주 루프도 255회째에 조용히 반환하지 않고 100만 명령 연료 한도에 깔끔히 도달합니다).
  - **`lease_proxy_example.py` 보안 강화**: `Origin` 헤더를 필수화(누락 또는 불일치 시 `403`)하고, 세션마다 명시적인 사용자별 `bin_id` 바인딩(`SESSION_TOKENS` 또는 `SESSION_TOKEN` + `ALLOWED_BIN_IDS`)을 요구합니다.
  - **2FA PIN 리트스피크·키보드 차단 목록 및 `JUDECCA_2FA_STRICT_PIN=1`**: `forge-2fa-init`가 리트스피크 치환(`@`/`4`→`a`, `3`→`e`, `1`/`!`→`i`/`l`, `0`→`o`, `$`/`5`→`s`, `7`→`t`)을 정규화해 키보드 패턴과 흔한 비밀번호를 차단합니다. 기존 8자 미만 OTP 키 파일을 열 때 `JUDECCA_2FA_STRICT_PIN=1`을 지정하면 페일 클로즈(거부)로 동작하고, 미지정 시 하위 호환을 위해 기존처럼 `stderr` 경고만 남깁니다.
- **`v1.4.9` 바이너리별 유도 `FIR_EXEC_KEY` · 서명 `.firsrv` v3 · 전체 `while` 상한 수정 · 웹 증명 도메인 분리 및 2FA 강도 추정기**:
  - **바이너리별 유도 `FIR_EXEC_KEY`**: `--fir --external-key`가 이제 마스터 키 자체가 아니라 바이너리별 유도 키 `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)`를 출력·요구하므로, 운영자가 마스터 키를 재사용하더라도 모드 간 키 유도를 방지합니다.
  - **서명된 `.firsrv` v3 및 구형 v1 제거**: 레거시 `.firsrv` v1 번들은 무조건 거부되며, `.firsrv` v3 번들은 `HMAC-SHA256`으로 인증됩니다(`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`, 자동 생성 또는 `--fir-key-hex`에서 유도). 미서명 `.firsrv` v2 번들은 `--allow-unsigned-enclave`를 전달하지 않으면 기본 거부됩니다.
  - **`--allow-fn` 동작 설명 정확화**: `--allow-fn <id>`는 서버 측에서 `FIR_ENCLAVE_FLAG_PUBLIC` 공개 내보내기와의 교집합으로만 좁히는 허용 목록이며 비공개 함수를 확장하지 않음을 명확히 반영했습니다.
  - **`word u8` `while` 반복문 255회 상한 수정**: `max <N>`이 없는 모든 `.jds` `while` 반복문(`word u8`과 `word u64` 모두)이 이제 `1,000,000,000` 상한 + 조기 `:break;`로 내려갑니다.
  - **`/lease` vs `/rpc` 증명 도메인 분리 및 멀티스레드 `lease_proxy_example.py`**: `firl-web-serve` `POST /rpc`는 `/lease`의 `"JUDECCA-WEB-LEASE-V3\0"`과 분리된 `"JUDECCA-WEB-RPC-V3\0"`을 사용하며, `lease_proxy_example.py`는 IP별 동시 연결 상한을 갖춘 `ThreadingHTTPServer`를 사용합니다.
  - **강도 기반 2FA PIN 검사기 · Unicode 정규화 및 기본 엄격 해제**: `forge-2fa-init`가 앞뒤 공백 패딩(` `, `\t`, `\r`, `\n`, `\v`, `\f`, `U+00A0`, `U+3000`)과 제어 문자를 거부하고, 전각 ASCII · Latin-1 악센트 · 결합 발음 구별 기호(`U+0300..U+036F`)를 정규화하며, 가로/세로/대각선/Shift 키보드 패턴 및 `Word+Year`/`Word+digits` 구조를 탐지해 유효 엔트로피 하한(`≥ 40`비트)을 검증합니다. 기존 8자 미만 OTP 키 파일 해제는 이제 **기본 거부**되며 마이그레이션 시에만 `JUDECCA_2FA_ALLOW_LEGACY_PIN=1`을 설정해야 합니다.
- **`v1.4.10` Poly-VM v3 · 임시 서버 스트리밍 V4 (`FBN4`/`FWM4`) · WASM `--fir-enclave` · `--key-out` · 프록시 총 시간 제한 및 2FA PIN 전면 강화**:
  - **Poly-VM v3 (K1 오프라인 강화)**: 온더플라이 `.rodata` 바이트 복호화로 쓰기 가능한 평문 `_db` 스택 버퍼를 제거하고, 오프셋 결합 비선형 즉시값 + `_ret_ok` 센티넬 가드(자동 트레이스/오라클 탐색 및 선형 차분 유출 차단)와 비영(non-zero) 무결성 봉인 `g_fir_ok_seal` + 함수별 인라인 `TracerPid` 검사(1회 쓰기 플래그 0화 차단)를 도입했습니다. *정직한 한계:* 외부 비밀 없이 로컬 실행되는 오프라인 바이너리는 맞춤형 동적·심볼릭 도구를 쓰는 숙련 분석가라면 결국 역공학할 수 있습니다.
  - **임시 서버 스트리밍 V4 (K2 & K4 — `K_bin`은 서버 밖으로 나가지 않음)**: 네이티브 `--fir-lease`가 서버 호스팅 서명 `.firbin` 번들(`FBN4`)을 생성하고 실행마다 X25519로 재암호화한 페이로드를 스트리밍합니다(`op=0x03`, `F4` 프레이밍; 정적 키 리스 `op=0x01`은 `--allow-static-key-lease` 미지정 시 기본 비활성화). 웹 WASM `--target wasm32 --fir-shield`는 서버 호스팅 서명 `.firwasm` 번들(`FWM4`, 공개 웹루트에 정적 `payload.enc` 없음)을 생성하며, `firl-web-serve` `POST /lease`가 요청마다 새 일회용 `session_key` + 재암호화 페이로드를 반환합니다(`Cache-Control: no-store`, 정적 `K_bin` 미전송). *정직한 한계:* 임시 스트리밍되더라도 사용자/브라우저 RAM에서 로컬 실행되는 코드는 인가된 사용자가 `mmap`/`WebAssembly.instantiate`를 후킹해 캡처할 수 있으므로, 비밀 로직이 클라이언트 RAM에 절대 들어가면 안 될 때는 `--fir-enclave`(네이티브 또는 WASM)을 사용하세요.
  - **WASM Tier 3 엔클레이브 (`--target wasm32 --fir-enclave`)**: 디코이 `app.wasm` + RPC `loader.js`를 생성해 순수 비밀 함수를 `firl-web-serve` `POST /rpc`에서 실행하며 **브라우저 내 비밀 로직이 0바이트**만 남습니다.
  - **`--key-out <path>` (`0600`)**: `FIR_EXEC_KEY` / `FIRL_ENCLAVE_KEY_HEX`를 `stderr`/CI 로그에 출력하는 대신 `0600` 파일로 직접 기록합니다.
  - **`lease_proxy_example.py` 강화**: 엄격한 `3.0 s` 전체 요청 wall-clock 데드라인(분산 slow-drip 고갈 방어), `MAX_PER_IP = 4`, 그리고 토큰별 `:lease` / `:rpc` 스코프 분리를 적용했습니다.
  - **2FA PIN 강화 및 해제 시 전체 정책 적용**: 비가시 Unicode 서식 문자(`Cf` 카테고리: `U+00AD`, `U+034F`, `U+061C`, `U+115F`/`U+1160`/`U+180E`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+206F`, `U+3164`, `U+FE00..U+FE0F`, `U+FEFF`, `U+FFA0`, `U+E0100..U+E01EF`)를 거부하고, 내부 공백·이모지·구분자 제거 후 재검사, 달력 날짜·Dvorak/교차 행 키보드 패턴·브랜드/기기 단어·연속 한글 음절 탐지(비연속 정상 한국어 패스프레이즈는 통과)를 추가했으며, OTP 키 파일 해제 시에도 **전체 강도 정책**을 강제합니다(`JUDECCA_2FA_ALLOW_LEGACY_PIN=1`로만 우회 허용).
- **`v1.4.11` Poly-VM v4 · 워터마크 스트리밍 V5 (`FBN5` Poly-VM PIC / `FWM5` X25519 WASM) · 포렌식 유출 추적 (`firl-trace-watermark`) · 엔클레이브 계정 속도 제한 · 기본 안전 `--key-out` 및 2FA PIN v3**:
  - **Tier 1 Poly-VM v4**: 직접 인라인 x86-64 시스템콜(`syscall`/`getenv`/`prctl`/`setrlimit` 대상 `LD_PRELOAD` libc 후킹 무력화), 동형 아핀 스택 인코딩 `E(v) = (v * A + B) mod 2^64`(`PUSH_U64`/`EQ`/`ADD`/`SUB` 중 상수 평문 미노출), 고속 암호화 `.rodata` 스트림 복호화(`15×` → `~4–6×` 속도 복원)를 도입했습니다.
  - **Tier 2 네이티브 스트리밍 V5 (`FBN5` `.firbin`)**: 스트리밍 페이로드가 평문 x86-64가 아닌 독립형 PIC **Poly-VM v4** 바이너리로 전환됐으며, 러너가 직접 인라인 시스템콜(`mmap`/`mprotect`/`munmap` + 안티디버그)을 쓰고, `firl-serve`가 고객 스트림마다 **실시간 개별 워터마크**(`wm_bc_mask` 바이트코드 재마스킹 + 분할 상수 셰어)를 각인합니다.
  - **웹 WASM V5 (`FWM5` `.firwasm`)**: `loader.js`와 `firl-web-serve`가 **임시 X25519 키 교환**으로 합의해 HTTP `/lease` JSON 응답에 `session_key`를 **절대 넣지 않으며**(저장된 HAR/프록시 로그 오프라인 복호화 차단), WASM 상수를 분할·난독화하고 `firl-web-serve`가 서버 RAM에서 `.wasm`에 **사용자별 실시간 10바이트 SLEB128 분할 상수 워터마크**를 각인합니다.
  - **포렌식 유출 추적 (`firl-trace-watermark`)**: 유출된 네이티브 RAM 덤프나 `.wasm` 파일에서 내장 고객 워터마크를 추출해 유출 고객 토큰 또는 `user_id`를 정확히 특정해 즉시 철회할 수 있습니다. *정직한 한계:* 로컬 RAM 실행 코드는 맞춤형 커널/`ptrace`/브라우저 도구를 쓰는 인가된 사용자가 여전히 덤프할 수 있습니다(워터마크는 유출 귀속을, Poly-VM v4는 덤프 후 역공학 비용 상승을 제공합니다. 비밀 로직이 클라이언트 RAM에 절대 들어가면 안 될 때는 `--fir-enclave`를 사용하세요).
  - **Tier 3 엔클레이브 계정별 속도 제한**: `firl-serve`와 `firl-web-serve`가 IP 제한에 더해 토큰/`user_id`별 RPC 속도 제한과 고속 열거 이상 탐지 알림을 강제합니다.
  - **기본 안전 `--key-out <path>` (`0600`)**: `--external-key`와 자동 생성 `--fir-enclave` 키는 이제 **기본으로 `--key-out <path>`가 필수**이며, `--print-key-unsafe`를 명시하지 않으면 비밀 키를 `stderr`에 출력하지 않습니다.
  - **2FA PIN v3**: 키릴/그리스 유사 문자(homoglyph) ASCII 정규화, 확장 달력 날짜(영문 월 이름·한글/CJK 날짜·2자리 연도·`2kYY`), 한글 두벌식 자모 키보드 워크, 역순+리트스피크 탐지를 추가하고, 무작위 강력 8자 PIN 오탐 **`0 / 10,000`** 및 정상 한국어 패스프레이즈 오탐 **`0 / 30`**을 달성했습니다.
- **`v1.4.12` 사용자별 구조 고유 컴파일러 (`--forge-seed`)**:
  - **재현 가능한 공식 릴리스 및 시드별 고정점**: `--forge-seed` 없이 빌드한 공식 릴리스 바이너리는 공개 SHA-256 재현 검증을 위해 100% 비트 동일(`B1 == B2`) 상태를 유지합니다. `judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]`로 개인 컴파일러를 단조하면 컴파일 시점 구조 프로파일이 `my_judeccaFIR`에 직접 구워지며, **해당 시드에 대해서도 `B1 == B2` 고정점 재현성을 검증합니다**.
  - **`my_judeccaFIR`에 내장되는 컴파일 시점 구조 패밀리**:
    - **4종 전단사(bijective) VM 스택 인코딩 패밀리** (`F0` 순수 아핀, `F1` 비트 회전 아핀, `F2` XOR 샌드위치 아핀, `F3` 바이트 스왑 XOR 아핀)
    - **4종 바이트코드 스트림 복호화 수식** (`F0`–`F3`, 컴파일러 고유 승수·회전)
    - **4종 MBA 대수 항등식 패밀리** (`F0`–`F3`)
    - **4종 `g_fir_ok_seal` 유도 수식** (`F0`–`F3`) + **6종 직접 시스템콜 안티디버그 검사 순열** (`P0`–`P5`)
    - **3종 WASM 상수 분할 패밀리** (`F0` XOR, `F1` ADD/SUB, `F2` 혼합 XOR+ADD)
  - **내장 컴파일러 도메인 바인딩 (`.j9` / `forge-bind`)**: `my_judeccaFIR`로 봉인한 `.j9`는 `my_judeccaFIR`에서만 해제됩니다. `.j9`와 `--seed`가 모두 유출되더라도 공식 `judeccaFIR`나 다른 단조 컴파일러는 조용히 디코이를 실행합니다(이식 가능한 `.j9`가 필요하면 `--standard-domain`으로 옵트아웃).
  - **비비밀 공개 Forge 지문 및 기본 안전 `--key-out`**: `./my_judeccaFIR --version`은 공개 구조 지문 `judeccaFIR 1.4.12 (forge=<8-hex>, enc=F<n>, ks=F<n>, mba=F<n>, guard=P<n>)`를 출력합니다. `--forge-seed auto`는 기본으로 `--key-out <path>`(`0600`)가 필수입니다(`--print-key-unsafe`로 옵트인).
  - **정직한 보안 및 운영 가이드**: 단조한 컴파일러 바이너리(`my_judeccaFIR`)는 구조 단조 상수를 내장하므로 **비공개 빌드 도구**로 취급하고 외부에 배포하지 마세요. 구조 고유 컴파일러 단조는 공개 소스 기반 자동 분석 도구를 무력화하고 단일 바이너리 역공학 비용을 높이지만, 전담 블랙박스 동적 분석 앞에서 로컬 오프라인 바이너리를 수학적으로 해독 불가하게 만드는 것은 아닙니다 — 위협 모델에 맞춰 **Tier 2 V5**(Poly-VM + 고객별 실시간 워터마크)와 **Tier 3**(`--fir-enclave`)를 함께 활용하세요.
- **`v1.4.13` 재귀 Poly-VM v4 성능 수정**:
  - **아웃오브라인 콜드 가드 (`_fv_guard_*`)**: 함수별 직접 시스템콜 `TracerPid` 검사 및 `FNV-1a-64` 바이트코드 무결성 검증을 아웃오브라인 콜드 가드(`_fv_guard_*`)로 분리해 `#0`번째 호출에서 무조건 실행하고 이후 `4,096`회 호출마다 샘플링 검증합니다(탐지 시 `g_fir_ok_seal` 영구 오염).
  - **루프 인식 키스트림 평가**: 루프가 없는 직선·재귀 함수(`!has_loop`)는 호출마다 264 B `_kp` 재구축·소거 및 미사용 `_lrem` 스택 프레임을 거치지 않고 즉석으로 복호화합니다.
  - **재귀 시스템콜 병목 해소**: `--fir --shield=max` 환경에서 `fib(34)`가 수 분 대신 밀리초 단위로 완료되며, 루프 처리량 저하 없이 `#0`번째 호출 + 주기적 안티디버그·무결성 보호를 온전히 유지합니다.
- **`v1.4.14` VM 내부 인코딩 자기 재귀**:
  - **내부 동형 인코딩 호출 프레임 스택 (`_fr_pc`, `_fr_loc`, `_fr_lp`)**: 자기 재귀하는 Poly-VM v4 함수를 깊이 `64`까지 VM 내부에서 직접 실행해, 재귀 경계를 넘나드는 C-ABI 호출·재진입 오버헤드, 호출별 키 재구축, 그리고 인자·반환값의 평문 복호화를 제거했습니다(재귀 인자와 중간 반환값을 끝까지 동형 `E(v)` 형태로 유지).
  - **VM 내부 가드 샘플링 및 프레임 소거**: 내부 호출 `16,384`회마다 `_fv_guard_*`를 주기적으로 실행하고(탐지 시 `g_fir_ok_seal`과 활성 `_A`/`_B`를 모두 오염), 종료 시 내부 호출 프레임을 소거합니다.
  - **자연스러운 C 스택 폴백**: 재귀 깊이가 `>= 64`에 도달하면 함수 동작을 바꾸지 않고 일반 C 호출 스택으로 매끄럽게 폴백합니다.
- **`v1.4.15` 절차적 컴파일러 합성 · 6라운드 비선형 전단사 상수 비교 및 슈퍼-옵코드 융합**:
  - **절차적 파이프라인 합성 (`--forge-seed`)**: 고정 4종 `F0..F3` 분기를 대체해 **6종 전단사 프리미티브**(`rotl`, `xor`, `add`, 자기역원 `x^=(x>>S)`, `bswap64`, 정확한 역원이 있는 홀수 `mul`)로 구성한 **4단계 가역 스택 래퍼(`WRAP`/`UNWRAP`)**, **6라운드 비선형 전단사**, 그리고 **시드별로 달라지는 슈퍼-옵코드 마스크 및 피연산자 배치**를 컴파일 시점에 합성해 공개 소스 기반 고정 템플릿 스크립트를 무력화합니다.
  - **6라운드 비선형 전단사 상수 비교 (`FPVM_BIJ_EQ`/`NE`)**: 사이트별 솔트가 적용된 충돌 없는 64비트 전단사로 `x == CONST` / `x != CONST`를 `P_site(x) == P_site(CONST)`로 변환(공식 빌드와 단조 빌드, Tier 1과 Tier 2 PIC 모두 적용)해 `CONST`나 `E(CONST)`가 바이트코드나 CPU 레지스터에 전혀 나타나지 않도록 막습니다.
  - **슈퍼-옵코드 융합**: 64-슬롯 무작위 ISA(Tier 1 및 Tier 2 PIC 모두) 내부에서 핫 패턴(`loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`)을 융합해 루프와 재귀의 VM 디스패치 오버헤드를 줄이면서 `--forge-seed`마다 피연산자 배치를 바꿉니다.
  - **정직한 보안 경계**: 공개 소스 기반 범용 도구와 선형·차분 상수 추적을 무력화해 단일 바이너리 역공학 난이도를 전담 SMT/심볼릭 분석 수준으로 끌어올리지만, 오프라인 바이너리는 충분한 시간과 연산 자원이 있으면 본질적으로 역공학 가능합니다 — 비밀 로직이 클라이언트 RAM에 절대 들어가면 안 될 때는 `--fir-enclave`를 사용하세요.
- **`v1.4.16` 암호학적 단방향 상수 비교 (`_fv_owh128`) & 128비트 Tardos 공모 저항 워터마킹**:
  - **진정한 단방향 128비트 Custom-IV SHA-256 상수 비교 (`_fv_owh128`)**: `v1.4.15`의 단계별 역산 가능 6라운드 전단사를 **64라운드 Davies-Meyer Custom-IV SHA-256 단방향 해시**로 교체했습니다(128비트 다이제스트, 사이트별 솔트, 마스킹 라운드 상수, `--forge-seed` 합성 커스텀 IV — 표준 SHA-256 시그니처 제로; 단조 컴파일러 `--version` 태그가 `synth=W4H128`로 갱신됨). 디컴파일된 C 코드에서도 고엔트로피 64비트 상수를 대수 계산이나 SMT 솔버로 역산할 수 없으며(`2^64` 전수 탐색 필요, 충돌 확률 `2^-128`), 루프·재귀 벤치마크에서 속도 저하는 **`0%`**입니다. *(정직한 한계: `u8 == 173` 같은 작은 8비트 입력은 정보 이론상 256개 값으로 전수 탐색 가능합니다.)*
  - **128비트 Tardos 공모 저항 핑거프린팅 (`FBN5` 네이티브 & `FWM5` 웹) + Z-점수 판별기 (`firl-trace-watermark`)**: 네이티브 `FBN5` 암호화 Poly-VM 바이트코드(구별 불가능한 이중 옵코드 변형 `ADD`/`ADD_B`, `XOR`/`XOR_B`, `SUB`/`SUB_B`)와 웹 `FWM5` WASM(128개 실시간 비밀-쌍 사이트)에 **128개 이진 Tardos 핑거프린트 사이트**를 내장합니다. 두 고객(Alice + Bob)이 공모해 사본을 비교하고 서로 다른 바이트를 모두 지우거나 뒤섞더라도 실행이 유지되는 한 약 64개의 동일 위치가 온전히 살아남으며, `firl-trace-watermark`가 정수 Z-점수(`Z >= +3.80σ`, `libm` 미사용, 무고한 사용자 오탐 제로)로 공모자 양쪽을 모두 특정합니다.
- **`v1.5.0` Judecca Variant Forge (`.jvar` Mode A 보안 변형 & Mode B 파생 언어 생성)**:
  - **비공개 선언형 청사진 (`.jvar`, 권한 `0600`)**: `judeccaFIR variant-init my_secret.jvar [--name ...] [--ext ...] [--dialect auto|none] [--topology 0..3|auto] [--hash 0..2|auto] [--bc-framing 0..3|auto] [--wrap-steps 4..8] [--mix-rounds 2..8]`로 셸 실행·C 코드 주입이 전혀 없는 선언형 청사진을 생성하며, 해당 `.jvar` 기준의 `B1 == B2` 고정점 재현성을 유지합니다.
  - **Mode A — 드롭인 `.jds` 보안 변형 (`selfc build-standalone ./my_compiler --variant my_secret.jvar`)**: 기존 `.jds`/`.jjs` 소스를 100% 그대로 호환하면서 **4종 VM 디스패치 토폴로지**(`T0` computed-goto, `T1` 난독화 아핀 switch 상태 머신, `T2` 2단계 분할 테이블 스레디드 디스패치, `T3` TOS 레지스터 캐시 하이브리드 VM — 모두 슈퍼-옵코드·VM 내부 인코딩 자기 재귀·콜드 `_fv_guard_*` 유지), **4..8단계 합성 인코딩 대수**(`wrap_chain`: `rotl`, `rotr`, `add`, `xor`, `odd-mul`, `xorshift`, `bswap`, `half-feistel` + 자동 수학적 역변환), **3종 암호학적 단방향 해시 패밀리 + 2..8회 커스텀 `.jvar` 믹스 라운드(`mix_chain`)**(`H0` 64라운드 Custom-IV SHA-256, `H1` 12라운드 Custom-IV BLAKE2s-256, `H2` 20라운드 Custom-IV ChaCha/ARX Davies-Meyer — 128비트 다이제스트, 표준 암호 상수 제로), **4종 바이트코드 프레이밍 모드(`bc_framing` `0..3`)**, 그리고 `FBN5`/`FWM5`/`FIR3`/`.j9` 도메인을 대체하는 **커스텀 와이어·컨테이너 매직 + 헤더 필드 순열(`hdr_perm` `0..5`)**을 적용해 변형 출력 바이너리의 `Judecca`/`FIR` 문자열을 **`0`개**로 줄입니다.
  - **Mode B — 완전 파생 언어 / 방언 생성 (`spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang`)**: 독립형 `B1 == B2` 셀프 호스팅 파생 컴파일러(`libc.so.6` 단일 의존성) + 독립 자가 재빌드 소스 트리(`./nova-lang/src/`) + 스타터 예제(`hello.nv`) + 주석·문자열 인식 마이그레이터(`./nova-lang/nova migrate app.jds -o app.nv [--reverse]`)를 생성합니다. 렉서 단계 키워드 매핑(`strict_dialect = 1` 기본값으로 순정 `.jds` 거부, `--compat-jds` 옵션 지원)을 적용해 네이티브, Poly-VM, WASM, Tier 2 Tardos 스트리밍, Tier 3 엔클레이브, OpenGL/Vulkan, LSP, TUI, 네이티브 스튜디오 GUI가 모두 파생 언어 그대로 동작합니다.
  - **정직한 보안 포지셔닝**: Variant Forge는 오픈소스의 "무료 설계도" 약점을 제거해 역공학 난이도를 **클로즈드소스 블라인드 역공학 수준**까지 끌어올립니다. 다만 공격자 CPU에서의 로컬 RAM 동적 분석과 초소형 도메인(8비트) 전수 탐색은 여전히 물리적·암호학적 한계이므로, 높은 보안이 필요한 비밀 로직에는 **Tier 2 128비트 Tardos 공모 저항 워터마킹**과 **Tier 3 `--fir-enclave`**를 함께 적용하세요. 자세한 내용은 [Judecca Variant Forge](docs/Variant-Forge.md)를 참고하세요.
- **`v1.5.1` Poly-VM · 변형 성능 엔진 및 선택적 함수 가상화**:
  - **경계 래핑 동형 핫 ALU (기본 ON) + `--wrap-every-op` (옵트인 초강경 모드)**: Variant Forge의 4..8단계 `wrap_chain`을 바이트코드 상수·진입/반환 ABI·비교 피연산자·함수 간 경계에 그대로 두면서 핫 스택/로컬 ALU는 동형 아핀 `E(v) = A*v + B`(**`_st[]`/`_loc[]` 평문 제로**) 상태로 유지해 약 2.5× 변형 루프 부하를 없앴습니다. 처리량보다 모든 ALU 연산별 래핑을 원할 때는 `--wrap-every-op`로 복원할 수 있습니다.
  - **임시 사전 디코드 직접 스레디드 VM (`--vm-fast` / `FIR_VM_FAST=1`)**: 루프·재귀 함수 바이트코드를 최상위 진입 시 한 번만 스택 로컬 테이블로 디코드하고, 암호화된 `E(c)` 즉시값과 마스킹된 핸들러 디스패치로 실행한 뒤 호출 `#0` 시 `g_fir_ok_seal`에 결합된 원자적 봉인 캐시(`_fc.dt[]`)로 보관(Tier 2 PIC는 반환 시 소거)하며 `_fv_owh128`과 콜드 직접 시스템콜 `_fv_guard_*`를 유지합니다. *(정직한 트레이드오프: 상수는 암호화된 `E(c)`로 유지되고 핸들러 포인터도 마스킹 및 종료 소거되지만, 함수 실행 중에는 스택 위에 임시 사전 디코드 프레임이 존재합니다.)*
  - **산술 슈퍼-옵코드 융합 (`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) & 검증된 분기 없는 이항 고속 경로 (상시 ON)**: 자주 쓰이는 즉시값 산술 패턴을 무작위 ISA 안에서 융합하고 검증된 분기 없는 고속 경로를 적용해 **보안 손실 제로**로 산술 루프 디스패치 횟수를 줄입니다.
  - **선택적 함수 가상화 (`--fir-only <fn1,fn2,...>` & `--fir-exclude <fn1,fn2,...>`)**: 핫 연산·렌더링 루프는 순수 네이티브 C 속도로 돌리고, 지정한 비밀·라이선스·안티치트 함수만 동일 바이너리 안에서 전체 Poly-VM + Variant Forge로 감쌉니다. 존재하지 않는 함수 이름을 바로 오류로 차단하는 **엄격한 오타 검증**과 보호 함수가 0개가 되는 실수를 막는 **빈 보호 대상 방지**를 포함합니다. *(정직한 트레이드오프: 제외된 함수는 일반 네이티브 기계어로 컴파일되므로, 민감한 로직은 반드시 보호 대상 목록 또는 Tier 3 `--fir-enclave`에 포함하세요.)*
- **`v1.5.2` `.jds` 표층 언어 완성 · 엄격한 의미 진단 및 `--vm-fast` 보호 리프 헬퍼 인라이닝**:
  - **`.jds` 표층 언어 완성 (`runtime/fir_surface_desugar.c`)**:
    - **`struct` & `impl` 메서드**: 제로 오버헤드 SROA(Scalar Replacement of Aggregates)로 `self`, 필드 읽기·쓰기, 후행 쉼표(trailing comma)를 지원하며 `word u64`·`word u8`·네이티브·`--fir`·`--vm-fast`·Variant Forge 전반에서 동작합니다.
    - **`enum` (`S::B` & `S.B`) & `match`**: 표현식과 문장 형식을 모두 지원하며 `_` 와일드카드, `|` 다중 패턴, 후행 쉼표, 검사 대상(scrutinee) 1회 평가를 보장합니다.
    - **고정 크기 배열 & 내장 동적 바이트 버퍼**: 스택 스칼라 확장 방식의 경계 안전 고정 배열(`let mut a = [0; 8];`, `let a: [word; 4] = [1, 2, 3, 4];`, `a[i]`, `a[i] = v`, `a.len()`, 최대 `N <= 64`)과 함께 `--with-stdlib` 없이도 바로 동작하는 동적 버퍼 `bytes_new_u16` / `bytes_get_u16` / `bytes_set_u16` / `bytes_len_u16`을 내장했습니다.
    - **진정한 단락 평가 `&&` / `||` · `assert(cond)` · 타입 인식 `print(...)`**: `&&`/`||`에서 단락이 발생하면 오른쪽 피연산자를 아예 평가하지 않습니다. `assert(cond)`는 거짓일 때 실패 줄을 `stderr`에 출력하고 0이 아닌 종료 코드로 종료합니다(네이티브 및 `--fir` 지원). `print("hello")`는 실제 문자열(`hello`)을, `print(n)`은 정수 값을 출력합니다.
    - **명확한 정수 의미론**: `word u64`는 부호 없는 64비트 랩어라운드 산술(`word u8`은 부호 없는 8비트 랩어라운드)을 따르며, 0으로 나누기·나머지는 크래시 없이 안전하게 `0`을 반환합니다(`7 / 0 == 0`).
  - **엄격한 의미 진단 (`check` + `build` + `run`)**:
    - **정확한 `file:line:col` 구문 오류 위치** 출력(기존 범용 메시지 `1:1: surface normalization failed` 대체).
    - **엄격한 호출 인자 개수 검사 (`E3001`)**: `fn add(a, b)`에 `add(1)`을 호출하는 등 인자 수 불일치를 `check`와 `build` 양쪽에서 잡아냅니다.
    - **엄격한 렉시컬 스코프 미정의 변수 검사 (`E3002`)**: C 코드젠 단계로 넘어가기 전에 `check`에서 `nope` 같은 미정의 식별자를 즉시 보고합니다.
  - **`--vm-fast` 보호 리프 헬퍼 인라이닝 및 봉인 키 스케줄 캐시**: 작고 순수한 보호 헬퍼 함수를 암호화된 Poly-VM 바이트코드 안의 보호 호출자로 자동 융합하고 `#0`번째 호출에서 함수별 아핀 키를 봉인 캐싱해, 함수를 제외하거나 보호를 약화하지 않고도 고정소수점 망델브로 집합 같은 헬퍼 집약 워크로드를 전체 `--fir --vm-fast` 상태에서 크게 가속합니다.
- **`v1.6.0` `.jds` 언어 대폭 강화(`i64`/`f64`, 대형 배열, 멀티파일 `import`, 65KB 초과 지원) · 내장 Ed25519 서명 · `styx` 강화 · 실제 Windows/ARM64 크로스 타깃 및 경계 방어 도구**:
  - **`.jds` 언어 대폭 강화**:
    - **일급 부호 있는 `i64` & `libm` 미의존 IEEE-754 `f64`**: 부호 있는 `i64`(`let x: i64 = -42;`, 부호 있는 `< <= > >= / % >>`, `print(x)`가 `-42` 출력, 안전한 0 나눗셈·나머지 `0` 반환 및 UB 없는 `INT64_MIN` 처리)와 IEEE-754 `f64`(`let pi: f64 = 3.14;`, `+ - * / == != < <= > >=`, 단항 `-`, `f64()` / `i64()` / `u64()` 캐스트, `print(pi)`가 `3.14` 출력, **`libm` 의존성 제로**)를 지원하며, 기존 부호 없는 `word u64` / `u8`과 100% 하위 호환됩니다.
    - **대형 고정 크기 배열 (`N > 64`, 최대 `65,536`)**: `[0; 1024]`, `[0.0; 4096]`은 `--with-stdlib` 없이도 독립형 경계 검사 버퍼로 자동 내려가며, `N <= 64`는 기존 제로 힙 스칼라 SROA를 유지합니다.
    - **멀티파일 `import "rel/path.jds";` 및 65KB 초과 표층 지원**: 경로 이탈 및 순환 참조 차단, 다이아몬드 중복 제거를 포함한 상대 경로 모듈 임포트와 분할 표층 정규화를 도입해 기존 65,534바이트 단일 파일 표층 상한을 해소했습니다.
  - **운영, 내장 Ed25519 릴리스 서명, `styx` 강화 및 실제 크로스 타깃**:
    - **내장 RFC 8032 Ed25519 서명 (`sig-keygen`, `sig-sign`, `sig-verify`)**: `libc.so.6` 단일 의존성으로 동작하는 제로 의존성 릴리스·아티팩트 서명 도구입니다. 릴리스 타르볼과 `SHA256SUMS.txt`는 `judeccaFIR sig-verify`로 검증할 수 있는 `.sig` 서명 파일과 함께 배포됩니다.
    - **`styx` 보안 강화 (H8 + 멀티 IP 공정성)**: `--pin-pubkey`, `--pin-sha256`, `--require-pinned-key`(`STYX_REQUIRE_PINNED=1`), Ed25519 레지스트리 서명 검증, `~/.styx/trusted_keys` TOFU 불일치 시 페일 클로즈(`E5032`)를 추가하고, `styx serve`에 128 클라이언트 상한, `/24` 서브넷 상한, slow-header 축출을 적용했습니다.
    - **실제 실행 가능한 크로스 타깃 (`--target windows-x86_64` & `--target aarch64-linux`)**: `x86_64-w64-mingw32-gcc`(또는 `FIR_CC_WINDOWS`)로 실제 실행 가능한 Windows x86-64 PE32+ `.exe`를 자동 크로스 컴파일하며(`--fir --shield=max`에서 Win32 `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` + `FNV-1a` 무결성 포함), `aarch64-linux-gnu-gcc`(또는 `FIR_CC_AARCH64`)로 실제 Linux AArch64 ELF64를 자동 컴파일합니다. 크로스 컴파일러가 없으면 설치 안내와 함께 페일 클로즈로 중단합니다(스텁 컨테이너가 필요할 때를 위해 `--allow-experimental-stub`은 유지되며, `aarch64-macos`는 실험적/스텁 상태 유지).
  - **경계 방어 도구**:
    - **`judeccaFIR security-audit <file.jds> [--json]` & `--strict-secret-entropy`**: Tier 1 오프라인 빌드에서 `<= 16비트` 저엔트로피 비밀 상수 비교를 정적 탐지(`W4001` / `E4001`)해 `>= 64비트` 비밀 값 또는 Tier 3 `--fir-enclave` 전환을 권고합니다.
    - **Tier 3 엔클레이브 적응형 탐색 잠금 (`--enclave-probe-limit N`, 기본 `32`/60초)**: 고유 인자 열거 스윕(예: 8비트 `0..255` 오라클 스크래핑)을 감지해 정상 반복 호출에는 영향을 주지 않으면서 점진적 임시 잠금(`ERR_PROBE_LOCKOUT` / HTTP `429`)을 적용합니다.
    - **옵트인 타이밍 이상 안티스텝 가드 (`--anti-step` / `FIR_ANTI_STEP=1`)**: 콜드 `_fv_guard_*` 내부의 단조 시계 검사(Linux 직접 시스템콜 `228` / Win32 `QPC`)로 단일 스텝 디버깅이나 무거운 에뮬레이션 지연(`> 250 ms`)을 감지하면 조용히 `g_fir_ok_seal`을 오염시킵니다.
    - **정직한 보안 경계**: `--anti-step`, `security-audit`, `--enclave-probe-limit`는 동적 스텝 추적, 저엔트로피 실수, 오라클 스크래핑에 대한 방어를 강화하지만, 로컬 RAM의 물리적 한계나 초소형 도메인의 오프라인 전수 탐색 수학을 깬다고 주장하지 않습니다.

---

## 하나의 IR, 다섯 가지 상호 호환 문법 티어

모든 티어는 동일한 정규 `.jud` IR로 무손실 정규화되며, 서로 다른 티어로 작성된 파일끼리 자유롭게 임포트하고 호출할 수 있습니다.

| 티어 | 별칭 | 적합한 용도 | 예시 (`gcd`) |
|---|---|---|---|
| **Tier 1 (`.jds`)** | *Heaven* | 일상적인 개발 | `fn gcd(a: word, b: word) -> word { if b > 0 { return gcd(b, a % b); } else { return a; } }` |
| **Tier 2 (`.jai`)** | *Purgatory* | 결정론적 LLM / AI 코드 생성 | `(judecca-ai 1 (word u8) (fn gcd ((a word) (b word)) word (if (> b 0) (call gcd b (% a b)) a)))` |
| **Tier 3 (`.jud`)** | *Core* | 컴파일러 내부 및 스택 IR | `%u8; :gcd<a:word b:word> -> word { b 0 > ?{ b a b % :gcd }:{ a }; };` |
| **Tier 4 (`.j9`)** | *Inferno* | 2D 사행(serpentine) 룬 미로 | `./judeccaFIR transpile gcd.jds j9 gcd.j9` |
| **Tier 5 (`Ghost`)** | *Limbo* | 비가시 Unicode 스테가노그래피 | `./judeccaFIR transpile gcd.jds ghost gcd_ghost.j9` *(또는 `forge-seal` 기반 키 이중 봉인)* |

---

## 컴파일러 동작 원리 (Rust 0% 파이프라인)

```mermaid
flowchart LR
  IN["5-Tier 소스<br/>.jds / .jai / .jud / .j9 / Ghost"] --> F["1. Personal Forge<br/>fir_forge_self.jud<br/>Speck128-CTR + MAC64"]
  F -->|"본인 시드"| S["2. 5-Tier 정규화 & IR<br/>fir_surface_5tier.jud<br/>619 코어 함수"]
  F -->|"타인 시드"| D["가짜 미끼 침묵 실행<br/>(에러 없음)"]
  S --> B1["Linux ELF64<br/>object.jud"]
  S --> B2["실제 크로스 타깃 (v1.6.0)<br/>Win64 PE32+ (.exe) · AArch64 ELF64"]
  S --> B3["3티어 보안 & Variant Forge (v1.6.0)<br/>Poly-VM v4 (T0–T3 · 선택적 가상화 · --vm-fast · --anti-step) · Stream V5 · Enclave"]
  S --> B4["Stdlib 24 호스트콜<br/>f64 · FS · TCP · GUI"]
```

---

## 직접 검증해 보기 (Rust 불필요)

### 1. `v1.6.0` 독립형 컴파일러 다운로드 및 서명 검증 (`libc.so.6`만 의존)
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/judeccaFIR-v1.6.0-linux-x86_64.tar.gz
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt.sig
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf judeccaFIR-v1.6.0-linux-x86_64.tar.gz
./judeccaFIR --version   # -> judeccaFIR 1.6.0
# 선택: 공개 Ed25519 키로 릴리스 서명 검증
./judeccaFIR sig-verify SHA256SUMS.txt SHA256SUMS.txt.sig <release-pubkey-hex>
```

### 2. 비공개 변형 생성 (`.jvar` Mode A / Mode B), 단조 (`--forge-seed`) 및 Personal Forge 격리 검증
```bash
# Variant Forge: 비공개 0600 선언형 .jvar 청사진 초기화 (셸 실행·C 주입 없음)
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4

# Mode A: 드롭인 .jds 보안 변형 컴파일러 빌드 (※ ./my_compiler는 외부 배포 금지)
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar

# Mode B: 독립형 B1 == B2 파생 언어 및 소스 트리 생성 (예: nova / .nv)
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang
./nova-lang/nova migrate examples/galaga.jds -o ./nova-lang/galaga.nv

# 또는 경량 --forge-seed 절차적 합성 사용 (※ ./my_judeccaFIR는 외부 배포 금지)
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)

printf '%%u8;\n:main<> -> word { 77; };\n' > /tmp/real.jud
printf '%%u8;\n:main<> -> word { 13; };\n' > /tmp/decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

./judeccaFIR forge-seal   /tmp/real.jud /tmp/decoy.jud "$SEED_A" /tmp/secret.j9
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_A" /tmp/out_a.jud   # -> 77 (정품 소유자)
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_B" /tmp/out_b.jud   # -> 13 (사일런트 디코이)
```

### 3. 3개 보안 티어로 빌드하기 (오프라인 Poly-VM v4 · 키 제로 `FIR3`/스트리밍 V5 · 네이티브·WASM 엔클레이브)
```bash
# Tier 1 — 오프라인 강화 (강화 다형성 VM v4 + MBA v2, 직접 인라인 시스템콜, 동형 아핀 스택)
./judeccaFIR build app.jds --fir --seed "$SEED_A" -o app_tier1
./judeccaFIR build app.jds --fir --shield=max --seed "$SEED_A" -o app_tier1_max
./judeccaFIR build examples/galaga.jds --with-stdlib --fir -o galaga_tier1

# Tier 1 (v1.5.1–v1.6.0) — 선택적 가상화 · --vm-fast · --wrap-every-op · --anti-step & security-audit
./judeccaFIR security-audit app.jds [--json]
./judeccaFIR build app.jds --fir --strict-secret-entropy --anti-step -o app_hardened
./judeccaFIR build app.jds --fir --fir-only check_license,verify_key -o app_selective
./judeccaFIR build app.jds --fir --fir-exclude render_frame,physics_step -o app_fast_render
./judeccaFIR build app.jds --fir --vm-fast -o app_vm_fast
./my_compiler build app.jds --fir --wrap-every-op -o app_wrap_all

# Tier 2A — 외부 키 FIR3 AEAD (바이너리 내 복호화 키 0 B; --key-out 기본 필수)
./judeccaFIR build app.jds --fir --external-key --key-out app_ext.key -o app_ext
FIR_EXEC_KEY="$(cat app_ext.key)" ./app_ext

# Tier 2B — 워터마크 스트리밍 V5 (FBN5 Poly-VM v4 PIC .firbin; 128비트 Tardos 공모 저항 핑거프린트)
./judeccaFIR firl-keygen   # X25519 서버 키쌍 생성 (세부 옵션은 ./judeccaFIR --help 참고)
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 -o app_leased
FIR_USER_TOKEN="<user-token>" ./app_leased

# Tier 2C — WASM Shield V5 (233 B 디코이 app.wasm + FWM5 X25519 .firwasm + 128비트 Tardos 핑거프린트)
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-shield --web-out dist_web

# 포렌식 유출 추적 (단독 유출 및 2인 공모 유출 정수 Z-점수 Z >= +3.80σ 특정)
./judeccaFIR firl-trace-watermark --dump leaked.bin --key-hex "$KEY" --user-tokens-file tokens.txt

# Tier 3 — 서버 측 원격 엔클레이브 (네이티브/브라우저 내 비밀 로직 0 B)
./judeccaFIR build app.jds --fir-enclave --key-out enclave.key -o app_enclave
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-enclave --web-out dist_enclave

# 실제 실행 가능한 Windows PE32+ (.exe) & Linux AArch64 ELF64 크로스 컴파일 (v1.6.0)
./judeccaFIR build app.jds --fir --shield=max --target windows-x86_64 -o app.exe   # x86_64-w64-mingw32-gcc / FIR_CC_WINDOWS 사용
./judeccaFIR build app.jds --fir --target aarch64-linux -o app_arm64              # aarch64-linux-gnu-gcc / FIR_CC_AARCH64 사용
# 크로스 컴파일러가 없을 때 스텁 컨테이너 출력이 필요한 경우:
./judeccaFIR build app.jds --fir --target windows-x86_64 --allow-experimental-stub -o app_stub.exe
```

### 4. 컴파일러 자가 재빌드 및 Rust 0% 테스트 실행
```bash
make selfhost   # compiler-self/*.jud에서 ./judeccaFIR 재빌드 (B1 == B2)
sha256sum ./judeccaFIR
# -> 308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7
make test       # rustc/cargo 호출 0회로 E2E 테스트 실행
```

---

## 실측 벤치마크

### Tier 1 강화 Poly-VM + MBA v2 (`20M` mod-LCG 촘촘한 루프, `v1.4.7` vs `v1.4.3`)

| VM 엔진 | 네이티브 대비 오버헤드 | `v1.4.3` 대비 속도 향상 | 비고 |
|---|---:|---:|---|
| **`v1.4.7` Tier 1 강화 Poly-VM + MBA v2** (`--fir` / `--shield=max`) | **`5.7×`** | **약 `4.2×` 빠름** | 64-슬롯 computed-goto 러너, 함수별 `HMAC-SHA256` 키, 이중 MBA 별칭, 아핀 스택, `FPVM_STR` / `FPVM_HOSTCALL` (`galaga.jds` 7/7 함수) |
| `v1.4.3` 46-핸들러 다형성 스택 VM (`--with-stdlib --shield=max`) | `24×` | `1.0×` (기준) | 기존 단일 러너 switch 루프 |

### 과거 시작·복호화 기준선 (`gcd(48, 18) + 100`, 50회 중앙값)

| 대상 | 바이너리 크기 | 실행 시간 중앙값 | 비고 |
|---|---:|---:|---|
| **구형 `FIR2` (`v1.4.3`–`v1.4.6` `--fir`, VM 없음)** | `18.2 KB` | `0.670 ms` | 과거 전체 블롭 x86-64 컨테이너 (`v1.4.7` 오프라인 Linux `--fir`에서 Tier 1 Poly-VM + MBA v2로 대체) |
| **C (`cc -O2`)** | `15.6 KB` | `0.757 ms` | 미보호 기준선 |
| **JUDECCA CLI (`run` + 이중 `.j9` 복호화)** | — | `1.193 ms` | 복호화 오버헤드 `+0.018 ms` (18 µs) |
| **Python 3** | — | `20.256 ms` | 기준선 |

> **참고:** `v1.4.7`부터 오프라인 Linux `--fir` 빌드는 기존 자체 키 `FIR2` 평문 x86 래퍼 대신 Tier 1 64-슬롯 computed-goto 강화 다형성 VM + MBA v2(`20M` mod-LCG 루프에서 `v1.4.3`의 `24×` 대비 `5.7×`)로 컴파일됩니다. `v1.4.13`에서는 함수별 직접 시스템콜 `TracerPid` + `FNV-1a-64` 무결성 검증을 아웃오브라인 콜드 가드(`_fv_guard_*`, `#0`번째 호출 + `4,096`회마다)로 옮기고 루프 인식 즉석 키스트림 평가(`!has_loop`)를 도입해, 루프 처리량 저하 없이 재귀 시스템콜 병목을 해소했습니다(`--fir --shield=max`에서 `fib(34)`가 수 분 대신 밀리초 단위로 완료). `v1.4.14`에서는 VM 내부 인코딩 자기 재귀를 통해 자기 재귀하는 Poly-VM v4 함수를 깊이 `64`까지 내부 동형 인코딩 프레임(`_fr_pc`, `_fr_loc`, `_fr_lp`)으로 VM 안에서 직접 실행해, 재귀 경계의 C-ABI 호출·재진입 오버헤드, 호출별 키 재구축, 인자·반환값 평문 복호화를 제거했습니다(재귀 인자와 중간 반환값을 끝까지 `E(v)` 형태로 유지, 내부 호출 `16,384`회마다 `_fv_guard_*`를 실행해 `g_fir_ok_seal`과 활성 `_A`/`_B` 오염, 종료 시 프레임 소거, 깊이 `>= 64`에서 C 호출 스택으로 매끄럽게 폴백). `v1.4.15`에서는 64-슬롯 무작위 ISA(Tier 1 및 Tier 2 PIC) 내부의 **슈퍼-옵코드 융합**(`loc = loc + 1`, `loc +/- CONST`, `if loc <= CONST`, `while loc_a < loc_b`)으로 루프와 재귀의 VM 디스패치 오버헤드를 한층 낮추고, **6라운드 비선형 전단사 상수 비교(`FPVM_BIJ_EQ`/`NE`)**와 **`--forge-seed` 절차적 파이프라인 합성**을 추가했습니다. `v1.4.16`에서는 **`_fv_owh128`**이 가역 6라운드 전단사를 **64라운드 Davies-Meyer Custom-IV SHA-256 단방향 해시**(128비트 다이제스트, 사이트별 솔트, 마스킹 라운드 상수, `--forge-seed` 합성 커스텀 IV)로 교체하면서도 루프·재귀 벤치마크에서 **`0%`** 속도 저하를 유지하며, 스트리밍 V5에 **128비트 Tardos 공모 저항 워터마킹**(`FBN5` & `FWM5`)을 더했습니다. **`v1.5.0`**에서는 **Judecca Variant Forge(`.jvar`)**가 VM을 **4종 디스패치 토폴로지(`T0`–`T3`)**, **4..8단계 합성 인코딩 대수(`wrap_chain`)**, **3종 단방향 해시 패밀리(`H0` SHA-256 / `H1` BLAKE2s-256 / `H2` ChaCha/ARX) + 2..8회 커스텀 믹스 라운드(`mix_chain`)**, **4종 바이트코드 프레이밍 + 커스텀 와이어 매직**으로 일반화했으며, 모든 토폴로지에서 슈퍼-옵코드, VM 내부 인코딩 자기 재귀, 아웃오브라인 콜드 `_fv_guard_*`를 그대로 유지합니다. **`v1.5.1`**에서는 **경계 래핑 동형 핫 ALU**(기본 ON: Variant Forge의 4..8단계 `wrap_chain`을 상수·ABI·비교·함수 간 경계에 두면서 핫 스택/로컬 ALU를 동형 아핀 `E(v)`로 유지해 약 2.5× 변형 루프 부하 해소; `--wrap-every-op`로 모든 ALU 래핑 복원), **산술 슈퍼-옵코드 융합(`MUL_IMM`, `ADD_IMM_S`, `MOD_IMM`) + 검증된 분기 없는 이항 고속 경로**(상시 ON, 보안 손실 제로), 옵트인 **`--vm-fast` / `FIR_VM_FAST=1`** 임시 사전 디코드 직접 스레디드 VM(암호화된 `E(c)` 즉시값·마스킹된 핸들러·반환 시 `memzero` 소거; 정직한 트레이드오프: 실행 중 스택에 임시 프레임 존재), 그리고 **`--fir-only` / `--fir-exclude`** 선택적 함수 가상화(핫 루프는 순수 네이티브 C 속도 + 비밀 함수만 전체 Poly-VM/Variant 보호; 엄격한 오타 차단 및 빈 보호 대상 방지 포함)를 도입했습니다. **`v1.5.2`**에서는 `--vm-fast`에 **보호 리프 헬퍼 인라이닝**(작고 순수한 보호 헬퍼 함수를 암호화된 Poly-VM 바이트코드 내 보호 호출자로 자동 융합)과 **`#0`번째 호출 봉인 키 스케줄 캐시**를 더해, 함수를 제외하거나 보호 강도를 낮추지 않고도 고정소수점 망델브로 집합 같은 헬퍼 집약 워크로드를 전체 `--fir --vm-fast` 상태에서 크게 가속합니다. 클라이언트 내 키 제로나 비밀 로직 제로가 필요하면 Tier 2(`--external-key` / `--fir-lease` / WASM `--fir-shield`) 또는 Tier 3(`--fir-enclave`)를 선택하세요.

---

## 자주 묻는 질문 (FAQ)

### Q. `judeccaFIR`는 정말로 Rust 0%인가요?
**네.** 공식 `v1.6.0` `judeccaFIR` 독립 바이너리(`--forge-seed`·`--variant` 미지정 — 공개 재현 검증을 위해 모든 사용자에게 100% 비트 동일; `--forge-seed`와 `--variant` 빌드도 해당 시드·청사진의 `B1 == B2` 검증)에 대한 포렌식 검사 결과는 다음과 같습니다.

| 검증 항목 | 결과 |
|---|---|
| `ldd judeccaFIR` | `libc.so.6`만 의존 |
| `nm -C` Rust 심볼 (`std::`, `core::`, `alloc::`, `panicking`) | **0** (`865`개의 순수 `judecca_fn_*` 함수) |
| `strings` Rust 아티팩트 (`rustc`, `library/std`, `cargo`, `.rs:`) | **0** |
| 자가 재빌드 고정점 (`B1 == B2`) | `sha256(B1) == sha256(B2)` = `308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7` |
| 트랩 테스트 (`rustc` 및 `cargo`를 `exit 99` 스텁으로 대체) | **호출 0회 — 모든 빌드 통과** |

외부 호스트 의존성은 시스템 C 컴파일러/링커(GCC, Clang 등 `cc` + `libc`)입니다. 네이티브 Linux `--fir` 및 `--with-stdlib` 빌드는 코드를 임시 C 파일(`0600`)로 내려보낸 뒤 `cc`로 컴파일·링크하며(`--fir`에서는 `-fno-ident -Wl,--build-id=none` 적용), 셀프 호스트 재빌드는 얇은 OS 경계 드라이버(`runtime/*.c`)를 링크합니다. 과거의 Rust 스테이지-0 시드는 출처 증명을 위해 [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) 브랜치에 아카이브되어 있습니다.

### Q. 오픈소스이면 역공학자에게 "무료 설계도"를 주는 셈 아닌가요?
순정 공개 빌드로만 배포하면 그렇습니다. **Judecca Variant Forge(`.jvar`, `v1.5.0`+, `v1.5.1`–`v1.6.0` 고속화)**는 바로 그 오픈소스 고유의 구조적 약점을 해결하기 위해 설계됐습니다. 각 사용자가 비공개 `.jvar` 청사진으로 고유한 VM 디스패치 토폴로지(`T0`–`T3`), 4..8단계 합성 인코딩 대수(`v1.5.1`에서는 상수·ABI·비교·호출 경계만 기본 래핑해 약 2.5× 변형 루프 부하를 없애며 `--wrap-every-op`로 모든 ALU 래핑 선택 가능), 커스텀 해시 패밀리(`H0`–`H2`) + 2..8회 믹스 라운드, 커스텀 바이트코드 프레이밍·와이어 매직(출력 바이너리 내 `Judecca`/`FIR` 문자열 `0`개), 그리고 선택적 방언 키워드를 갖춘 비공개 컴파일러·VM·파생 언어를 직접 생성해 **클로즈드소스 블라인드 역공학 수준**까지 난이도를 높입니다. 정직한 한계: 공격자 CPU에서의 로컬 RAM 동적 분석과 초소형 도메인(8비트) 전수 탐색은 여전히 물리적·암호학적 한계로 남으며(`v1.6.0`의 `security-audit`, `--anti-step`, `--enclave-probe-limit`는 저엔트로피 실수·동적 스텝 추적·오라클 스크래핑에 대한 방어를 강화하되 그 물리적·수학적 한계를 깬다고 주장하지 않습니다), 유출 귀속과 클라이언트 RAM 격리가 필요할 때는 **Tier 2 128비트 Tardos 공모 저항 워터마킹**과 **Tier 3 `--fir-enclave`**를 함께 사용하세요. 자세한 내용은 [Judecca Variant Forge](docs/Variant-Forge.md)를 참고하세요.

### Q. LLVM을 사용하나요?
**아니요.** 셀프 호스팅 컴파일러 코어는 Rust 0%, LLVM 미사용입니다. `compiler-self/codegen.jud`와 `object.jud`가 x86-64 기계어와 ELF64 재배치 가능 오브젝트를 직접 생성하고, `--target wasm32`는 WebAssembly 1.0을 직접 출력합니다. 네이티브 Linux `--fir`와 `--with-stdlib` 빌드는 임시 C(`0600`)로 내려보낸 뒤 시스템 `cc`(GCC 또는 Clang 등)로 컴파일합니다.

### Q. 장난감이 아니라 실제 프로그램도 만들 수 있나요?
일급 부호 있는 `i64` 및 `libm` 미의존 IEEE-754 `f64`, 최대 `65,536` 대형 고정 배열, 멀티파일 `import` 및 65KB 초과 표층 지원, 파일시스템 I/O, TCP/HTTPS, 60 FPS SDL2/X11 GUI(`examples/galaga.jds`), Vulkan 3D 및 OpenGL 3D 동등 API(`vk3d_*` / `gl3d_*`), 런타임 검증이 완료된 Linux x86-64 및 WebAssembly 1.0 타깃과 실제 실행 가능한 Windows x86-64 PE32+ `.exe` · Linux AArch64 ELF64 크로스 컴파일(`x86_64-w64-mingw32-gcc` / `aarch64-linux-gnu-gcc`, macOS ARM64는 실험적/스텁), 내장 RFC 8032 Ed25519 서명(`sig-keygen`/`sig-sign`/`sig-verify`), 내장 네이티브 컴파일러 스튜디오(`judeccaFIR gui`), IDE JSON 진단(`check --json`), `security-audit`, 코드 포매터(`fmt`)가 모두 `libc.so.6` 단일 의존성 바이너리 하나에 들어 있습니다.

### Q. 왜 GitHub 언어 막대에 아직 "Judecca"가 표시되지 않나요?
GitHub Linguist는 공식 사전에 등록된 확장자만 집계합니다(`.jud`/`.jds`를 사용하는 고유 공개 저장소 200개 이상 필요). 등록 전까지 Linguist는 1.1 MB의 `.jud` 컴파일러 코드를 건너뛰고 얇은 `runtime/*.c`와 셸 테스트 파일만 집계합니다.

---

## 문서

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — 사이드바 내비게이션을 갖춘 전체 멀티페이지 위키 ([한국어 홈](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-ko) · [Variant Forge](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Variant-Forge-ko) · [네이티브 스튜디오 & 마법사](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard-ko) · [FFI / OpenGL 3D / Vulkan](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan-ko) · [WebAssembly & `.jjs`](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS-ko))
- **[Getting Started](docs/Getting-Started.md)** — 사전 요구사항, 빌드, 60초 퀵스타트, CLI 레퍼런스
- **[Judecca Variant Forge (`.jvar` Mode A & Mode B)](docs/Variant-Forge.md)** — 비공개 `.jvar` 청사진, 4종 VM 디스패치 토폴로지(`T0`–`T3`), 4..8단계 인코딩 대수, 3종 단방향 해시 패밀리 + 믹스 라운드, 커스텀 와이어 매직(`Judecca`/`FIR` 문자열 `0`개), 완전 파생 언어 생성 및 마이그레이터
- **[Tutorials: Zero to Game](docs/Tutorials-Zero-to-Game.md)** — 복사·붙여넣기로 따라 하는 입문 튜토리얼 4편 (계산기 -> 25줄 60 FPS GUI 앱)
- **[JDS Language Reference](docs/JDS-Language-Reference.md)** — `.jds` 전체 문법, 타입, 반복문, 구조체, 연산자 및 예약어
- **[Troubleshooting & FAQ](docs/Troubleshooting-and-FAQ.md)** — 자주 발생하는 오류(`E1001`, `E2001`, `E3001`, `E3002`, `W4001`/`E4001`, `E5032`, 종료 코드 `5`) 즉시 해결법
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost 스텔스, `word u64;`
- **[Personal Forge (`FIRF1`) & `--forge-seed`](docs/Personal-Forge.md)** — 구조 고유 비공개 컴파일러 단조(`--forge-seed`), 빌더별 256-bit 시드, 이중 계층 `.j9` 봉인 및 도메인 바인딩, `--forge-state`
- **[3티어 보안, 스트리밍 V5 & 원격 엔클레이브](docs/FIR2-Shield-and-Server-Lease.md)** — Tier 1 Poly-VM v4 + MBA v2, Tier 2 `FIR3` / 워터마크 스트리밍 V5(`FBN5`/`FWM5`, `firl-trace-watermark`), Tier 3 네이티브·WASM `--fir-enclave` RPC
- **[Stdlib: `f64`, FS, Sockets & GUI](docs/Stdlib-f64-and-GUI.md)** — 순수 `.jds` 60 FPS GUI (`examples/galaga.jds`), `f64` AOT, FS & TCP
- **[Tools, IDE & Self-Hosting](docs/Tools-and-IDE.md)** — VS Code 확장, JSON 진단, Web Studio, 부트스트랩

---

## 라이선스

[MIT License](LICENSE) 하에 배포됩니다.

---

<p align="center">
  <sub>Developed by</sub><br />
  <a href="https://a2side.com">
    <img src="assets/a2side.png" alt="A2SIDE LLC" width="140" />
  </a>
</p>
