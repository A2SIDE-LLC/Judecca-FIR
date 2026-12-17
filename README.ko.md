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
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.4.1"><img alt="Release v1.4.1" src="https://img.shields.io/badge/release-v1.4.1-C41A28?style=flat-square" /></a>
  <img alt="Rust 0%" src="https://img.shields.io/badge/rust-0%25-1E2430?style=flat-square" />
  <img alt="Self-Hosted 865 fn" src="https://img.shields.io/badge/self--host-865%20fn-1E2430?style=flat-square" />
  <img alt="Targets ELF64 & PE64" src="https://img.shields.io/badge/targets-ELF64%20%C2%B7%20PE64%20%C2%B7%20ARM64%20%C2%B7%20Mach--O%20%C2%B7%20WASM-1E2430?style=flat-square" />
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-1E2430?style=flat-square" /></a>
</p>

<br />

<p align="center"><a href="README.md">日本語</a> · <a href="README.en.md">English</a> · <strong>한국어</strong></p>

<p align="center">
  <strong>빌드마다 고유한 컴파일러를 단조하는 Rust 0% 셀프 호스팅 5티어 프로그래밍 언어 — 복사된 소스는 조용히 디코이를 실행하고, 범용 언패커는 무력화됩니다.</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.4.1">v1.4.1 독립 바이너리</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-ko">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">FIR2 Shield</a> ·
  <a href="LICENSE">MIT 라이선스</a>
</p>


<div align="center">

| **0.67 ms** | **18.2 KB** | **865 fn · Rust 0%** | **C 0줄 · 40 KB** |
| :---: | :---: | :---: | :---: |
| FIR2 실행 중앙값 (`cc -O2`보다 빠름) | Speck128 + 46-handler VM ELF64 | `libc.so.6` 단독 셀프호스트 | 순수 `.jds` 60 FPS 갤러그 |

</div>

<br />

---

<details>
<summary><strong>목차</strong></summary>

- [Judecca FIR란 무엇인가](#judecca-fir란-무엇인가)
- [Judecca의 의미와 `IX` 및 `.j9`의 유래](#judecca의-의미와-ix-및-j9의-유래)
- [FIR의 의미](#fir의-의미)
- [왜 만들었는가](#왜-만들었는가)
- [순수 JUDECCA GUI 데모 (C 코드 0줄, 약 40 KB 바이너리)](#순수-judecca-gui-데모-c-코드-0줄-약-40-kb-바이너리)
- [내장 네이티브 컴파일러 스튜디오 (`judeccaFIR gui`)](#내장-네이티브-컴파일러-스튜디오-judeccafir-gui)
- [입문자용 대화형 TUI 마법사 (`judeccaFIR` / `judeccaFIR wizard`)](#입문자용-대화형-tui-마법사-judeccafir--judeccafir-wizard)
- [실전 그래픽스 스택 (Vulkan 3D / OpenGL 3D 동등 API / WASM 2D)](#실전-그래픽스-스택-vulkan-3d--opengl-3d-동등-api--wasm-2d)
- [보안 강화 (`v1.4.0`–`v1.4.1`)](#보안-강화-v140v141)
- [하나의 IR, 다섯 가지 상호 호환 문법 티어](#하나의-ir-다섯-가지-상호-호환-문법-티어)
- [컴파일러 동작 원리 (Rust 0% 파이프라인)](#컴파일러-동작-원리-rust-0-파이프라인)
- [직접 검증해 보기 (Rust 불필요)](#직접-검증해-보기-rust-불필요)
- [실측 벤치마크](#실측-벤치마크-gcd48-18--100-50회-중앙값)
- [자주 묻는 질문 (FAQ)](#자주-묻는-질문-faq)
- [문서 & 라이선스](#문서)

</details>

---

## Judecca FIR란 무엇인가

**Judecca FIR**는 기존 컴파일러의 동작 방식을 뒤집어 설계한 독립형 셀프 호스팅 시스템 프로그래밍 언어(`v1.4.1`, **`main` 브랜치 Rust 0%**, **LLVM 미사용**)입니다.

> **작성자에게는 쾌적하고 C 수준의 속도 — 무단 복사자에게는 조용히 디코이를 실행하며, 범용 리버스 엔지니어링 도구에는 구조적으로 저항합니다.**

대부분의 툴체인은 고통스러운 트레이드오프 중 한쪽을 선택하도록 강요합니다.

| 접근 방식 | 개발 경험 | 실행 속도 | 바이너리 크기 | 무단 복사 / 범용 언패커 대응 |
|---|---|---|---|---|
| **일반 컴파일러** (C / Rust / Go) | 쾌적함 | 빠름 | 작음 | 누구나 소스를 복사하거나 직접 디스어셈블 가능 |
| **외부 패커 / 난독화 도구** | 불편함 | 느림 | 비대함 | 범용 언패커 하나로 모든 사용자의 바이너리가 해제됨 |
| **Judecca FIR (`v1.4.1`)** | **Rust풍 `.jds` 또는 AI용 `.jai`** | **`0.67 ms`** | **`18.2 KB`** | **빌더별 256-bit Forge ISA + 사일런트 디코이 `.j9` + Speck128 `FIR2`** |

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

1. **F — Forge (`FIRF1`, Personal Forge)**
   - 모든 컴파일러 인스턴스는 고유한 **256-bit 암호화 시드**를 보유합니다.
   - `forge-seal`로 소스코드를 봉인하면 실제 로직은 **Speck128-CTR + 64-bit MAC**으로 암호화되어 비가시 Unicode 이체자 선택기(`U+FE00..U+FE0F`) 내부에 숨겨지고, 겉면에는 완전히 유효하고 실행 가능한 **디코이 프로그램**이 평문으로 놓입니다.
   - **작성자의 컴파일러**는 MAC을 검증해 조용히 실제 코드(`77`)를 실행합니다. **다른 사람의 컴파일러**는 MAC 검증에 실패해도 크래시나 경고 없이 조용히 디코이(`13`)를 실행합니다.
2. **I — Isolated (`FIR2` Shield + `FIRL:` 서버 리스)**
   - `--fir` 옵션을 사용하면 모든 함수가 **Speck128/128-CTR**로 개별 암호화되어 호출 시 온디맨드로 복호화되고 반환 즉시 스택에서 소거됩니다. 여기에 빌더 고유의 **46-핸들러 상태 기반 MBA VM**과 **SplitMix64로 셔플된 24개 표준 라이브러리 호스트콜**이 결합됩니다.
   - `--fir-lease` 옵션을 사용하면 실행 시 `firl-serve`로부터 실시간 2-of-2 암호화 리스를 받아야 하며, 오프라인이거나 만료된 경우 종료 코드 `5`로 페일 클로즈(fail-closed)됩니다.
   - 서로 다른 두 빌더가 동일한 옵코드/호스트콜 순열을 공유하지 않으므로, 특정 사용자의 바이너리를 겨냥해 작성된 범용 언패커는 다른 바이너리에서 동작하지 않습니다.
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

## 순수 JUDECCA GUI 데모 (C 코드 0줄, 약 40 KB 바이너리)

`examples/galaga.jds`는 **100% JUDECCA `.jds`**로 작성된 60 FPS 갤러그 아케이드 게임으로, `judeccaFIR`(Rust 0%)를 통해 SplitMix64 셔플 GUI 호스트콜이 적용된 독립형 **약 40 KB** 네이티브 ELF64 실행 파일로 컴파일됩니다.

<p align="center">
  <img src="assets/galaga-demo.gif" alt="Pure JUDECCA Galaga Demo" width="300" />
</p>

```bash
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.1/judeccaFIR-v1.4.1-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.4.1-linux-x86_64.tar.gz
make galaga
./galaga
```

---

## 내장 네이티브 컴파일러 스튜디오 (`judeccaFIR gui`)

단독 `judeccaFIR` 바이너리에서 데스크톱 IDE를 바로 실행할 수 있습니다. **브라우저도, GUI 라이브러리 정적 링크도 필요 없습니다**(`ldd judeccaFIR`는 `libc.so.6` 단일 의존성을 유지하며, X11과 Cairo/PangoCairo를 실행 시 `dlopen`으로 불러오고 미설치 환경에서는 비트맵으로 폴백합니다).

| 탭 | 주요 기능 |
|---|---|
| **Workspace** | 편집 가능한 코드 에디터(`Ctrl+S` 저장, `Ctrl+B` 빌드, `Ctrl+R` 실행), 5대 타깃 크로스 컴파일(`linux-x86_64`, `windows-x86_64`, `aarch64-linux`, `aarch64-macos`, `wasm32`), 세부 보안 토글 |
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

## 보안 강화 (`v1.4.0`–`v1.4.1`)

- **로컬 GUI 전용 2FA 승인**: 승인은 네이티브 스튜디오의 로컬 버튼 클릭으로만 가능하며, HTTP `/approve`와 `/deny` 엔드포인트는 비활성화(`403`)됩니다.
- **요청 & CSRF 보호**: 로컬 스튜디오 엔드포인트에서 엄격한 `Host` / `Origin` 허용 목록, `Sec-Fetch-Site` 차단, CSRF 방어를 적용합니다.
- **PIN 마스킹 & 환경 변수 전용 비밀 전달**: UI에서 PIN 입력을 가리고, 비밀 값은 `JUDECCA_2FA_PIN`과 `JUDECCA_FORGE_SEED` 환경 변수로만 전달합니다(자식 프로세스 `argv`에는 노출하지 않음).
- **안전한 임시 파일 & FD 격리**: 전용 `0700` `mkdtemp` 디렉터리 안의 `O_NOFOLLOW`, `SOCK_CLOEXEC` / `FD_CLOEXEC`, 자식 빌드 프로세스 그룹 타임아웃을 적용합니다.
- **`v1.4.1` 런타임·검증 수정**: OpenGL PNG 5인자 ABI 수정, LP64 JPEG 가드, `/poll` ID 상수 시간 비교를 반영했습니다.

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
  S --> B2["Windows PE32+ .exe<br/>fir_pe_self.jud"]
  S --> B3["FIR2 Shield + FIRL<br/>fir_shield_self.jud"]
  S --> B4["Stdlib 24 호스트콜<br/>f64 · FS · TCP · GUI"]
```

---

## 직접 검증해 보기 (Rust 불필요)

### 1. `v1.4.1` 독립형 컴파일러 다운로드 (`libc.so.6`만 의존)
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.1/judeccaFIR-v1.4.1-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.4.1-linux-x86_64.tar.gz
./judeccaFIR --version   # -> judeccaFIR 1.4.1
```

### 2. Personal Forge 격리 검증 (같은 파일, 다른 빌더)
```bash
printf '%%u8;\n:main<> -> word { 77; };\n' > /tmp/real.jud
printf '%%u8;\n:main<> -> word { 13; };\n' > /tmp/decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

./judeccaFIR forge-seal   /tmp/real.jud /tmp/decoy.jud "$SEED_A" /tmp/secret.j9
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_A" /tmp/out_a.jud   # -> 77 (정품 소유자)
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_B" /tmp/out_b.jud   # -> 13 (사일런트 디코이)
```

### 3. 보호된 Linux ELF64, Windows PE64 `.exe`, 2-of-2 `FIRL:` 리스 생성
```bash
# Speck128 보호 Linux ELF64 (약 15 KB)
./judeccaFIR build app.jds --fir -o app_fir

# Linux에서 Windows PE32+ (.exe) 직접 크로스 컴파일 (약 1.5 KB)
./judeccaFIR build app.jds --fir --target windows-x86_64 -o app.exe

# 2-of-2 서버 리스: 서버 가동 시 정상 실행, 오프라인 시 종료 코드 5
./judeccaFIR firl-serve --bind 127.0.0.1:9443 --key-hex "$SEED_A" &
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 --fir-key-hex "$SEED_A" -o app_leased
```

### 4. 컴파일러 자가 재빌드 및 Rust 0% 테스트 실행
```bash
make selfhost   # compiler-self/*.jud에서 ./judeccaFIR 재빌드 (B1 == B2)
sha256sum ./judeccaFIR
# -> f41db11cf70529b6de3d828d6661f084ec7279c1a813e32ca0d91050b26dc494
make test       # rustc/cargo 호출 0회로 E2E 테스트 실행
```

---

## 실측 벤치마크 (`gcd(48, 18) + 100`, 50회 중앙값)

| 대상 | 바이너리 크기 | 실행 시간 중앙값 | 비고 |
|---|---:|---:|---|
| **`Judecca FIR2` (`--fir` + Personal Forge)** | **`18.2 KB`** | **`0.670 ms`** | Speck128 + 46-핸들러 VM + Forge ISA |
| **C (`cc -O2`)** | `15.6 KB` | `0.757 ms` | 미보호 기준선 |
| **JUDECCA CLI (`run` + 이중 `.j9` 복호화)** | — | `1.193 ms` | 복호화 오버헤드 `+0.018 ms` (18 µs) |
| **Python 3** | — | `20.256 ms` | 기준선 |

---

## 자주 묻는 질문 (FAQ)

### Q. `judeccaFIR`는 정말로 Rust 0%인가요?
**네.** `v1.4.1` `judeccaFIR` 독립 바이너리에 대한 포렌식 검사 결과는 다음과 같습니다.

| 검증 항목 | 결과 |
|---|---|
| `ldd judeccaFIR` | `libc.so.6`만 의존 |
| `nm -C` Rust 심볼 (`std::`, `core::`, `alloc::`, `panicking`) | **0** (`865`개의 순수 `judecca_fn_*` 함수) |
| `strings` Rust 아티팩트 (`rustc`, `library/std`, `cargo`, `.rs:`) | **0** |
| 자가 재빌드 고정점 (`B1 == B2`) | `sha256(B1) == sha256(B2)` = `f41db11cf70529b6de3d828d6661f084ec7279c1a813e32ca0d91050b26dc494` |
| 트랩 테스트 (`rustc` 및 `cargo`를 `exit 99` 스텁으로 대체) | **호출 0회 — 모든 빌드 통과** |

외부 호스트 의존성은 Go/Zig/Rust가 OS 바인딩을 위해 시스템 링커에 의존하는 것과 마찬가지로, 얇은 OS 경계 드라이버(`runtime/*.c`)를 링크하기 위한 시스템 C 링커(`cc` + `libc`)뿐입니다. 과거의 Rust 스테이지-0 시드는 출처 증명을 위해 [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) 브랜치에 아카이브되어 있습니다.

### Q. LLVM을 사용하나요?
**아니요.** `compiler-self/codegen.jud`, `object.jud`, `fir_pe_self.jud`가 x86-64 기계어, ELF64 재배치 가능 오브젝트, Windows PE32+ `.exe` 컨테이너를 직접 생성합니다.

### Q. 장난감이 아니라 실제 프로그램도 만들 수 있나요?
`f64` 부동소수점 연산, 파일시스템 I/O, TCP/HTTPS, 60 FPS SDL2/X11 GUI(`examples/galaga.jds`), Vulkan 3D 및 OpenGL 3D 동등 API(`vk3d_*` / `gl3d_*`), 5대 타깃 크로스 컴파일(Linux/Windows x86-64, ARM64 Linux/macOS, WebAssembly 1.0), 내장 네이티브 컴파일러 스튜디오(`judeccaFIR gui`), IDE JSON 진단(`check --json`), 코드 포매터(`fmt`)가 모두 `libc.so.6` 단일 의존성 바이너리 하나에 들어 있습니다.

### Q. 왜 GitHub 언어 막대에 아직 "Judecca"가 표시되지 않나요?
GitHub Linguist는 공식 사전에 등록된 확장자만 집계합니다(`.jud`/`.jds`를 사용하는 고유 공개 저장소 200개 이상 필요). 등록 전까지 Linguist는 1.1 MB의 `.jud` 컴파일러 코드를 건너뛰고 얇은 `runtime/*.c`와 셸 테스트 파일만 집계합니다.

---

## 문서

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — 사이드바 내비게이션을 갖춘 전체 멀티페이지 위키 ([한국어 홈](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Home-ko) · [네이티브 스튜디오 & 마법사](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard-ko) · [FFI / OpenGL 3D / Vulkan](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan-ko) · [WebAssembly & `.jjs`](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS-ko))
- **[Getting Started](docs/Getting-Started.md)** — 사전 요구사항, 빌드, 60초 퀵스타트, CLI 레퍼런스
- **[Tutorials: Zero to Game](docs/Tutorials-Zero-to-Game.md)** — 복사·붙여넣기로 따라 하는 입문 튜토리얼 4편 (계산기 -> 25줄 60 FPS GUI 앱)
- **[JDS Language Reference](docs/JDS-Language-Reference.md)** — `.jds` 전체 문법, 타입, 반복문, 구조체, 연산자 및 예약어
- **[Troubleshooting & FAQ](docs/Troubleshooting-and-FAQ.md)** — 자주 발생하는 오류(`E1001`, `E2001`, 종료 코드 `5`) 즉시 해결법
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost 스텔스, `word u64;`
- **[Personal Forge (`FIRF1`)](docs/Personal-Forge.md)** — 빌더별 256-bit 시드, 이중 계층 `.j9` 봉인, `--forge-state`
- **[FIR2 Shield & Server Lease (`FIRL:`)](docs/FIR2-Shield-and-Server-Lease.md)** — Speck128 VM, Linux/Windows `.exe`, 2-of-2 서버 리스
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
