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

<p align="center"><strong>日本語</strong> · <a href="README.en.md">English</a> · <a href="README.ko.md">한국어</a></p>

<p align="center">
  <strong>ビルドごとに固有のコンパイラを鍛造する、Rust 0%・セルフホスティング対応の5ティア・プログラミング言語 — コピーされたソースは静かにデコイを実行し、汎用アンパッカーは機能しなくなります。</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.4.1">v1.4.1 スタンドアロン・バイナリ</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">FIR2 Shield</a> ·
  <a href="LICENSE">MIT ライセンス</a>
</p>


<div align="center">

| **0.67 ms** | **18.2 KB** | **865 fn · Rust 0%** | **0 行の C · 40 KB** |
| :---: | :---: | :---: | :---: |
| FIR2 実行中央値 (`cc -O2` 比高速) | Speck128 + 46-handler VM ELF64 | `libc.so.6` のみの独立セルフホスト | 純粋 `.jds` 60 FPS Galaga |

</div>

<br />

---

<details>
<summary><strong>目次</strong></summary>

- [Judecca FIR とは](#judecca-fir-とは)
- [Judecca と `IX` および `.j9` の由来](#judecca-と-ix-および-j9-の由来)
- [FIR の意味](#fir-の意味)
- [なぜ作ったのか](#なぜ作ったのか)
- [純粋 JUDECCA GUI デモ（C言語 0行、約 40 KB バイナリ）](#純粋-judecca-gui-デモc言語-0行約-40-kb-バイナリ)
- [内蔵ネイティブ・コンパイラ Studio（`judeccaFIR gui`）](#内蔵ネイティブコンパイラ-studiojudeccafir-gui)
- [初心者向け対話型 TUI ウィザード（`judeccaFIR` / `judeccaFIR wizard`）](#初心者向け対話型-tui-ウィザードjudeccafir--judeccafir-wizard)
- [実用グラフィックス・スタック（Vulkan 3D / OpenGL 3D パリティ / WASM 2D）](#実用グラフィックススタックvulkan-3d--opengl-3d-パリティ--wasm-2d)
- [セキュリティ強化（`v1.4.0`–`v1.4.1`）](#セキュリティ強化v140v141)
- [1つの IR、5つの相互変換可能な構文ティア](#1つの-ir5つの相互変換可能な構文ティア)
- [コンパイラの仕組み（Rust 0% パイプライン）](#コンパイラの仕組みrust-0-パイプライン)
- [再現可能な検証手順（Rust 不要）](#再現可能な検証手順rust-不要)
- [実測ベンチマーク](#実測ベンチマークgcd48-18--10050回中央値)
- [よくある質問（FAQ）](#よくある質問faq)
- [ドキュメント & ライセンス](#ドキュメント)

</details>

---

## Judecca FIR とは

**Judecca FIR** は、通常のコンパイラの前提を根底から逆転させて設計された、スタンドアロンかつセルフホスティング対応のシステムプログラミング言語（`v1.4.1`、**`main` ブランチ上 Rust 0%**、**LLVM 不使用**）です。

> **作者にとっては快適かつ C 並みの高速さ — コピペ利用者には静かにデコイを実行させ、汎用リバースエンジニアリングツールには構造的に耐性を持つ。**

従来のツールチェーンでは、常に厳しいトレードオフを迫られます。

| アプローチ | 開発体験 | 実行速度 | バイナリサイズ | コピペ・汎用アンパッカーへの耐性 |
|---|---|---|---|---|
| **通常のコンパイラ**（C / Rust / Go） | 快適 | 高速 | 小さい | ソースのコピーも直接の逆アセンブルも容易 |
| **外部パッカー・難読化ツール** | 煩雑 | 低速 | 肥大化 | 1つの汎用アンパッカーで全ユーザーのバイナリが破られる |
| **Judecca FIR (`v1.4.1`)** | **Rust 風 `.jds` または AI 向け `.jai`** | **`0.67 ms`** | **`18.2 KB`** | **ビルダー固有 256-bit Forge ISA + サイレントデコイ `.j9` + Speck128 `FIR2`** |

---

## Judecca と `IX` および `.j9` の由来

ダンテ・アリギエーリ『神曲』地獄篇（*Inferno*）において：
- 地獄の**第8圏**は **Malebolge（マレボルジェ）** — 意図的にプログラミングをほぼ不可能にした伝説的難解プログラミング言語 **Malbolge** の語源です。
- そのさらに真下に位置するのが、地獄の**第9圏にして最深部：*Judecca（ジュデッカ）*** — 裏切り者が氷漬けにされる領域です。

これが名前の由来となっています。
- エンブレムには第9圏を意味するローマ数字 **`IX`** を掲げています。
- Forge に紐づけて封印されたソースファイルには拡張子 **`.j9`** を使用します。
- 作者本人まで含めて*全員*を苦しめる Malbolge とは異なり、**Judecca が罰するのは無断コピーと改ざんだけ**です。正規の作者はクリーンで読みやすいコードを、ネイティブそのままの速度で書けます。

---

## FIR の意味

> [!IMPORTANT]
> 公式: **Forge-Isolated Release** / 非公式: **F\*ck Illegal Reversers**

公式名称の各語は、コンパイラの具体的な保護レイヤーにそのまま対応しています。

1. **F — Forge（`FIRF1`, Personal Forge）**
   - コンパイラの各インスタンスは固有の **256-bit 暗号シード** を保持します。
   - `forge-seal` でソースコードを封印すると、本来のロジックは **Speck128-CTR + 64-bit MAC** で暗号化されて不可視の Unicode 異体字セレクタ（`U+FE00..U+FE0F`）内に格納され、表面には完全に有効で実行可能な**デコイプログラム**が平文で配置されます。
   - **作者のコンパイラ**は MAC を検証し、静かに本来のコード（`77`）を実行します。**他の誰かのコンパイラ**は MAC 検証に失敗してもクラッシュや警告を一切出さず、何事もなかったかのようにデコイ（`13`）を実行します。
2. **I — Isolated（`FIR2` Shield + `FIRL:` サーバーリース）**
   - `--fir` を指定すると、すべての関数が **Speck128/128-CTR** で個別に暗号化され、呼び出し時にオンデマンドで復号、リターン直後にスタックから即座に消去されます。さらにビルダー固有の **46ハンドラ状態付き MBA VM** と **SplitMix64 でシャッフルされた 24 種の標準ライブラリ・ホストコール** によって保護されます。
   - `--fir-lease` を指定すると、実行時に `firl-serve` からのライブな 2-of-2 暗号リースが必須となり、オフラインまたは期限切れの場合は終了コード `5` でフェイルクローズします。
   - どの2つのビルダーも同一のオペコード／ホストコール順列を共有しないため、あるユーザーのバイナリ向けに書かれた汎用アンパッカーは他のバイナリでは動作しません。
3. **R — Release（MIT オープンソース、Rust 0% セルフホスティング）**
   - **MIT ライセンス**のもとで完全オープンソースとして公開されています。**20個の純粋 `.jud` コンパイラモジュール（865関数）** の全行を誰でも検証でき、検証テストスイートを実行し、`rustc` や `cargo` を一切使わずにコンパイラ自身をビット単位で完全に再ビルドできます。

---

## なぜ作ったのか

Judecca FIR は、3つの技術的な問いから生まれました。

1. **「コピーされたコードが他人の環境では別の結果を返す」という仕組みは、実用的な言語として成立するか？**
   フィクションや難解言語の世界では、他人のコードをそのままコピーしても同じ動作にならない言語がよく語られます。私たちはそれを、作者に苦行を強いる*ことなく*現実のものにしたいと考えました。
2. **ブートストラップ言語への依存を 0% にした、真のセルフホスティング・コンパイラは作れるか？**
   Rust 製のステージ0シード（`bootstrap-rust`）から出発し、5ティア・フロントエンド、字句解析器、構文解析器、IR、最適化器、x86-64 コード生成器、ELF64 エミッタ、Windows PE32+ `.exe` エミッタ、Speck128 `FIR2` シールド、`FIRF1` Personal Forge、標準ライブラリ・テーブルビルダー、JSON IDE 診断機能に至るまで、コンパイラ全体を **20個の純粋 `.jud` モジュール（865関数）** へ書き換えました。バイト単位で同一の自己再ビルド（`sha256(B1) == sha256(B2)`）を検証したうえで、`main` ブランチを **Rust ファイル 0 件** へ移行しています。
3. **人間・AI エージェント・ステルス配布のすべてを1つの言語でカバーできるか？**
   人間はクリーンな Rust / C 風構文（`.jds`）を好み、AI エージェントは曖昧さのない S 式（`.jai`）を得意とし、コンパイラはコンパクトな後置記法 IR（`.jud`）を好みます。そして封印配布には二層構造の `.j9` や不可視の `Ghost` が求められます。単一の構文を巡って妥協するのではなく、JUDECCA は **1つの正規 IR の上に5つすべての構文** を備えています。

---

## 純粋 JUDECCA GUI デモ（C言語 0行、約 40 KB バイナリ）

`examples/galaga.jds` は **100% JUDECCA `.jds`** で書かれた 60 FPS のギャラガ風アーケードゲームです。`judeccaFIR`（Rust 0%）によって、SplitMix64 シャッフル済み GUI ホストコールを備えたスタンドアロン **約 40 KB** のネイティブ ELF64 実行ファイルへコンパイルされます。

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

## 内蔵ネイティブ・コンパイラ Studio（`judeccaFIR gui`）

スタンドアロンの `judeccaFIR` バイナリから、そのままデスクトップ IDE を起動できます。**ブラウザ不要**・**GUI ライブラリの静的リンクゼロ**です（`ldd judeccaFIR` は `libc.so.6` のみのまま、X11 と Cairo/PangoCairo を実行時に `dlopen` で読み込み、未導入時はビットマップへフォールバックします）。

| タブ | 主な機能 |
|---|---|
| **Workspace** | 編集可能なコードエディタ（`Ctrl+S` 保存、`Ctrl+B` ビルド、`Ctrl+R` 実行）、5 ターゲットのクロスコンパイル（`linux-x86_64`, `windows-x86_64`, `aarch64-linux`, `aarch64-macos`, `wasm32`）、詳細なセキュリティトグル |
| **Templates** | `.jds` / `.jjs` / 保護済みビルド用のスターターテンプレート |
| **Live 2FA Approvals** | 保護された実行に対するローカル GUI 専用の承認・拒否キュー |
| **OTP Auth & QR** | オフライン TOTP 登録用 QR コードとリアルタイム 6 桁検証 |

- **タイリング WM 対応**: Hyprland / Sway / i3 で見やすく収まるレスポンシブ設計で、`--size WxH` 指定にも対応します。
- **ヘッドレス・フォールバック**: ローカルの X11/XWayland 環境がない場合は `./judeccaFIR gui --web` で起動できます。

詳細は [ネイティブ Studio & 対話型ウィザード Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard-ja) をご覧ください。

---

## 初心者向け対話型 TUI ウィザード（`judeccaFIR` / `judeccaFIR wizard`）

対話型 TTY で引数なしに `./judeccaFIR` を実行すると、ガイド付きターミナルウィザードが自動で開きます（`./judeccaFIR wizard` でも起動可能）。

- **言語切替**: `L` キーで **KO / EN / JA** を即座に切り替えられます。
- **非 TTY 互換**: パイプやリダイレクト時は TUI を開かず、スクリプトや CI で扱いやすい `Usage:` を出力します。
- **標準 CLI ヘルプ**: `--help` / `-h` / `help` で全コマンドとフラグの一覧を表示します。

---

## 実用グラフィックス・スタック（Vulkan 3D / OpenGL 3D パリティ / WASM 2D）

純粋な `.jds` から、**Vulkan 3D（`vk3d_*`）** と **OpenGL 3D（`gl3d_*`）** を同等の機能セット・**静的リンクゼロ**（実行時 `dlopen`）で扱えます。さらに **WASM Canvas 2D** のプリミティブも拡張しました。

- **3D エンジン・パリティ（`vk3d_*` & `gl3d_*`）**: 動的スワップチェーン・リサイズ、PNG/JPEG（`dlopen`）＋内蔵 PPM/BMP/TGA テクスチャ、Wavefront `.obj` メッシュ、4 光源、フォグ、Blinn-Phong スペキュラ／アルファブレンド、`look_at` / `fov` / `sky` / `grid` / `wireframe` / `cull`、`sphere` / `plane` / `cylinder` / `line` プリミティブ、2D HUD テキスト＆スプライト。
- **WASM 2D（`--target wasm32`）**: 既存の Canvas 2D ホストコールに加え、`web_circle`、`web_line`、`web_tri`、`web_alpha` を追加。

<details>
<summary><strong>クイック実行: <code>examples/vk3d_showcase.jds</code> &amp; <code>examples/gl3d_showcase.jds</code>（bash &amp; fish）</strong></summary>

```bash
# bash — Vulkan 3D ショーケース
./judeccaFIR build examples/vk3d_showcase.jds --with-stdlib --function main -o vk3d_showcase
./vk3d_showcase
# 任意: ヘッドレス／Lavapipe でのフレームダンプ
JUDECCA_VK_DUMP_PPM=/tmp/vk3d_showcase.ppm ./vk3d_showcase

# bash — OpenGL 3D ショーケース
./judeccaFIR build examples/gl3d_showcase.jds --with-stdlib --function main -o gl3d_showcase
./gl3d_showcase
```

```fish
# fish — Vulkan 3D ショーケース
./judeccaFIR build examples/vk3d_showcase.jds --with-stdlib --function main -o vk3d_showcase
./vk3d_showcase
# 任意: ヘッドレス／Lavapipe でのフレームダンプ
env JUDECCA_VK_DUMP_PPM=/tmp/vk3d_showcase.ppm ./vk3d_showcase

# fish — OpenGL 3D ショーケース
./judeccaFIR build examples/gl3d_showcase.jds --with-stdlib --function main -o gl3d_showcase
./gl3d_showcase
```

</details>

詳細は [動的 FFI・OpenGL 3D・Vulkan Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan-ja) および [WebAssembly & `.jjs` Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS-ja) をご覧ください。

---

## セキュリティ強化（`v1.4.0`–`v1.4.1`）

- **ローカル GUI 専用の 2FA 承認**: 承認はネイティブ Studio のローカルボタン操作のみに限定され、HTTP `/approve` と `/deny` は無効化（`403`）されています。
- **リクエスト & CSRF 保護**: ローカル Studio エンドポイントで厳格な `Host` / `Origin` 検証、`Sec-Fetch-Site` 拒否、CSRF 対策を適用します。
- **PIN マスク & 環境変数専用シークレット**: UI で PIN 入力をマスクし、秘密情報は `JUDECCA_2FA_PIN` / `JUDECCA_FORGE_SEED` 環境変数のみで渡します（子プロセスの `argv` には渡しません）。
- **安全な一時ファイル & FD 分離**: 専用 `0700` `mkdtemp` ディレクトリ内での `O_NOFOLLOW`、`SOCK_CLOEXEC` / `FD_CLOEXEC`、子ビルドのプロセスグループ単位タイムアウトを導入しました。
- **`v1.4.1` のランタイム・検証修正**: OpenGL PNG の 5 引数 ABI 修正、LP64 JPEG ガード、`/poll` ID の定数時間比較を反映しています。

---

## 1つの IR、5つの相互変換可能な構文ティア

すべてのティアは同一の正規 `.jud` IR へ可逆的に正規化され、異なるティアで書かれたファイル同士でも自由にインポート・呼び出しが可能です。

| ティア | 通称 | 適した用途 | 例（`gcd`） |
|---|---|---|---|
| **Tier 1 (`.jds`)** | *Heaven* | 人間による日常的な開発 | `fn gcd(a: word, b: word) -> word { if b > 0 { return gcd(b, a % b); } else { return a; } }` |
| **Tier 2 (`.jai`)** | *Purgatory* | 決定論的な LLM / AI コード生成 | `(judecca-ai 1 (word u8) (fn gcd ((a word) (b word)) word (if (> b 0) (call gcd b (% a b)) a)))` |
| **Tier 3 (`.jud`)** | *Core* | コンパイラ内部表現・スタック IR | `%u8; :gcd<a:word b:word> -> word { b 0 > ?{ b a b % :gcd }:{ a }; };` |
| **Tier 4 (`.j9`)** | *Inferno* | 2次元蛇行ルーン迷路形式 | `./judeccaFIR transpile gcd.jds j9 gcd.j9` |
| **Tier 5 (`Ghost`)** | *Limbo* | 不可視 Unicode ステガノグラフィ | `./judeccaFIR transpile gcd.jds ghost gcd_ghost.j9` *(または `forge-seal` による鍵付き二層封印)* |

---

## コンパイラの仕組み（Rust 0% パイプライン）

```mermaid
flowchart LR
  IN["5-Tier ソース<br/>.jds / .jai / .jud / .j9 / Ghost"] --> F["1. Personal Forge<br/>fir_forge_self.jud<br/>Speck128-CTR + MAC64"]
  F -->|"本人シード"| S["2. 5-Tier 正規化 & IR<br/>fir_surface_5tier.jud<br/>619 コア関数"]
  F -->|"不一致シード"| D["表面デコイを実行<br/>(エラー無し)"]
  S --> B1["Linux ELF64<br/>object.jud"]
  S --> B2["Windows PE32+ .exe<br/>fir_pe_self.jud"]
  S --> B3["FIR2 Shield + FIRL<br/>fir_shield_self.jud"]
  S --> B4["Stdlib 24 Hostcalls<br/>f64 · FS · TCP · GUI"]
```

---

## 再現可能な検証手順（Rust 不要）

### 1. `v1.4.1` スタンドアロン・コンパイラをダウンロード（依存は `libc.so.6` のみ）
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.4.1/judeccaFIR-v1.4.1-linux-x86_64.tar.gz
tar -xzf judeccaFIR-v1.4.1-linux-x86_64.tar.gz
./judeccaFIR --version   # -> judeccaFIR 1.4.1
```

### 2. Personal Forge の分離を実証（同一ファイル・別ビルダー）
```bash
printf '%%u8;\n:main<> -> word { 77; };\n' > /tmp/real.jud
printf '%%u8;\n:main<> -> word { 13; };\n' > /tmp/decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

./judeccaFIR forge-seal   /tmp/real.jud /tmp/decoy.jud "$SEED_A" /tmp/secret.j9
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_A" /tmp/out_a.jud   # -> 77 (正規オーナー)
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_B" /tmp/out_b.jud   # -> 13 (サイレントデコイ)
```

### 3. 保護済み Linux ELF64・Windows PE64 `.exe`・2-of-2 `FIRL:` リースを生成
```bash
# Speck128 保護済み Linux ELF64 (約 15 KB)
./judeccaFIR build app.jds --fir -o app_fir

# Linux 上で Windows PE32+ (.exe) を直接クロスコンパイル (約 1.5 KB)
./judeccaFIR build app.jds --fir --target windows-x86_64 -o app.exe

# 2-of-2 サーバーリース: サーバー稼働中のみ実行、オフライン時は終了コード 5
./judeccaFIR firl-serve --bind 127.0.0.1:9443 --key-hex "$SEED_A" &
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 --fir-key-hex "$SEED_A" -o app_leased
```

### 4. コンパイラ自身の再ビルド & Rust 0% テストの実行
```bash
make selfhost   # compiler-self/*.jud から ./judeccaFIR を再ビルド (B1 == B2)
sha256sum ./judeccaFIR
# -> f41db11cf70529b6de3d828d6661f084ec7279c1a813e32ca0d91050b26dc494
make test       # rustc/cargo 呼び出し 0 回で E2E テストを実行
```

---

## 実測ベンチマーク（`gcd(48, 18) + 100`、50回中央値）

| 対象 | バイナリサイズ | 実行時間中央値 | 備考 |
|---|---:|---:|---|
| **`Judecca FIR2`（`--fir` + Personal Forge）** | **`18.2 KB`** | **`0.670 ms`** | Speck128 + 46ハンドラ VM + Forge ISA |
| **C（`cc -O2`）** | `15.6 KB` | `0.757 ms` | 無保護ベースライン |
| **JUDECCA CLI（`run` + 二層 `.j9` 復号）** | — | `1.193 ms` | 復号オーバーヘッド `+0.018 ms`（18 µs） |
| **Python 3** | — | `20.256 ms` | ベースライン |

---

## よくある質問（FAQ）

### Q. `judeccaFIR` は本当に Rust 0% ですか？
**はい。** `v1.4.1` の `judeccaFIR` スタンドアロン・バイナリに対するフォレンジック検証結果は以下の通りです。

| 検証項目 | 結果 |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` のみ |
| `nm -C` による Rust シンボル検出（`std::`, `core::`, `alloc::`, `panicking`） | **0**（純粋な `judecca_fn_*` 関数 `865` 個） |
| `strings` による Rust 痕跡検出（`rustc`, `library/std`, `cargo`, `.rs:`） | **0** |
| 自己再ビルドの不動点（`B1 == B2`） | `sha256(B1) == sha256(B2)` = `f41db11cf70529b6de3d828d6661f084ec7279c1a813e32ca0d91050b26dc494` |
| トラップテスト（`rustc` / `cargo` を `exit 99` スタブに置換） | **呼び出し 0 回 — 全ビルド成功** |

外部ホストへの依存は、Go / Zig / Rust が OS バインディングのためにシステムリンカを利用するのと同じく、薄い OS 境界ドライバ（`runtime/*.c`）をリンクするためのシステム C リンカ（`cc` + `libc`）のみです。歴史的な Rust ステージ0シードは出自証明のため [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) ブランチにアーカイブされています。

### Q. LLVM は使っていますか？
**いいえ。** `compiler-self/codegen.jud`、`object.jud`、`fir_pe_self.jud` が x86-64 マシン語、ELF64 リロケータブル・オブジェクト、Windows PE32+ `.exe` コンテナを直接生成します。

### Q. おもちゃではなく実用的なプログラムも書けますか？
`f64` 浮動小数点演算、ファイルシステム I/O、TCP/HTTPS、60 FPS の SDL2/X11 GUI（`examples/galaga.jds`）、Vulkan 3D & OpenGL 3D パリティ（`vk3d_*` / `gl3d_*`）、5 ターゲットのクロスコンパイル（Linux/Windows x86-64、ARM64 Linux/macOS、WebAssembly 1.0）、内蔵ネイティブ・コンパイラ Studio（`judeccaFIR gui`）、IDE 向け JSON 診断（`check --json`）、コードフォーマッタ（`fmt`）まで、すべて `libc.so.6` のみに依存する単一バイナリに収まっています。

### Q. なぜ GitHub の言語バーに「Judecca」と表示されないのですか？
GitHub Linguist は公式辞書に登録された拡張子のみを集計します（`.jud` / `.jds` を使用する公開リポジトリが 200 件以上必要です）。登録されるまでは、1.1 MB の `.jud` コンパイラ本体はスキップされ、薄い `runtime/*.c` とシェルテストのみがカウントされます。

---

## ドキュメント

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — サイドバー付きマルチページ Wiki（[ネイティブ Studio & ウィザード](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard-ja) · [FFI / OpenGL 3D / Vulkan](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan-ja) · [WebAssembly & `.jjs`](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS-ja)）
- **[Getting Started](docs/Getting-Started.md)** — 前提条件、ビルド手順、60秒クイックスタート、CLI リファレンス
- **[Tutorials: Zero to Game](docs/Tutorials-Zero-to-Game.md)** — コピペで動く初心者向けチュートリアル 4 本（電卓 -> 25行 60 FPS GUI アプリ）
- **[JDS Language Reference](docs/JDS-Language-Reference.md)** — `.jds` の全構文、型、ループ、構造体、演算子・予約語一覧
- **[Troubleshooting & FAQ](docs/Troubleshooting-and-FAQ.md)** — よくあるエラー（`E1001`, `E2001`, 終了コード `5`）の即効解決集
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost ステルス、`word u64;`
- **[Personal Forge (`FIRF1`)](docs/Personal-Forge.md)** — ビルダー固有 256-bit シード、二層 `.j9` 封印、`--forge-state`
- **[FIR2 Shield & Server Lease (`FIRL:`)](docs/FIR2-Shield-and-Server-Lease.md)** — Speck128 VM、Linux/Windows `.exe`、2-of-2 サーバーリース
- **[Stdlib: `f64`, FS, Sockets & GUI](docs/Stdlib-f64-and-GUI.md)** — 純粋 `.jds` 60 FPS GUI（`examples/galaga.jds`）、`f64` AOT、FS & TCP
- **[Tools, IDE & Self-Hosting](docs/Tools-and-IDE.md)** — VS Code 拡張機能、JSON 診断、Web Studio、ブートストラップ

---

## ライセンス

[MIT License](LICENSE) のもとで公開されています。

---

<p align="center">
  <sub>Developed by</sub><br />
  <a href="https://a2side.com">
    <img src="assets/a2side.png" alt="A2SIDE LLC" width="140" />
  </a>
</p>
