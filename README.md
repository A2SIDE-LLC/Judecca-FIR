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

<p align="center"><strong>日本語</strong> · <a href="README.en.md">English</a> · <a href="README.ko.md">한국어</a></p>

<p align="center">
  <strong>Judecca Variant Forge（<code>.jvar</code> プライベート・コンパイラ／VM／派生言語生成）、256-bit <code>--seed</code> および <code>--forge-seed</code> コンパイラ鍛造、そして 3 段階の正直なセキュリティ・アーキテクチャを備えた、Rust 0%・セルフホスティング対応の 5 ティア言語 — オフライン強化 Poly-VM v4 + MBA v2、透かし入りエフェメラル・ストリーミング V5（<code>FBN5</code> Poly-VM PIC / <code>FWM5</code> X25519 WASM — <code>K_bin</code> と <code>session_key</code> を平文送信しない）、ネイティブ＆WASM サーバー側 <code>--fir-enclave</code> RPC。</strong>
</p>

<p align="center">
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/releases/tag/v1.6.0">v1.6.0 スタンドアロン・バイナリ</a> ·
  <a href="https://github.com/A2SIDE-LLC/Judecca-FIR/wiki">Wiki</a> ·
  <a href="docs/Getting-Started.md">Getting Started</a> ·
  <a href="docs/Variant-Forge.md">Variant Forge (<code>.jvar</code>)</a> ·
  <a href="docs/Personal-Forge.md">Personal Forge</a> ·
  <a href="docs/FIR2-Shield-and-Server-Lease.md">3 層セキュリティ &amp; ストリーミング V5</a> ·
  <a href="LICENSE">MIT ライセンス</a>
</p>


<div align="center">

| **5.7×（`v1.4.3` 比 約 4.2× 高速）** | **鍵 0 B / 233 B デコイ** | **865 fn · Rust 0%** | **純粋 `.jds` · 40 KB** |
| :---: | :---: | :---: | :---: |
| Tier 1 64 スロット Poly-VM v4 + MBA v2（高速ストリーム復号を `~4–6×` へ復元） | Tier 2 透かし入りストリーミング V5（`FBN5` Poly-VM / `FWM5` X25519）＆ Tier 3 機密コード `0 B` | `libc.so.6` のみの独立セルフホスト | 手書き C 不要の 60 FPS Galaga（7/7 関数が VM 動作） |

</div>

<br />

---

<details>
<summary><strong>目次</strong></summary>

- [Judecca FIR とは](#judecca-fir-とは)
- [Judecca と `IX` および `.j9` の由来](#judecca-と-ix-および-j9-の由来)
- [FIR の意味](#fir-の意味)
- [なぜ作ったのか](#なぜ作ったのか)
- [純粋 JUDECCA GUI デモ（手書き C 不要、約 40 KB バイナリ）](#純粋-judecca-gui-デモ手書き-c-不要約-40-kb-バイナリ)
- [内蔵ネイティブ・コンパイラ Studio（`judeccaFIR gui`）](#内蔵ネイティブコンパイラ-studiojudeccafir-gui)
- [初心者向け対話型 TUI ウィザード（`judeccaFIR` / `judeccaFIR wizard`）](#初心者向け対話型-tui-ウィザードjudeccafir--judeccafir-wizard)
- [実用グラフィックス・スタック（Vulkan 3D / OpenGL 3D パリティ / WASM 2D）](#実用グラフィックススタックvulkan-3d--opengl-3d-パリティ--wasm-2d)
- [セキュリティ強化と言語リリース（`v1.4.0`–`v1.6.0`）](#セキュリティ強化と言語リリースv140v160)
- [1つの IR、5つの相互変換可能な構文ティア](#1つの-ir5つの相互変換可能な構文ティア)
- [コンパイラの仕組み（Rust 0% パイプライン）](#コンパイラの仕組みrust-0-パイプライン)
- [再現可能な検証手順（Rust 不要）](#再現可能な検証手順rust-不要)
- [実測ベンチマーク](#実測ベンチマーク)
- [よくある質問（FAQ）](#よくある質問faq)
- [ドキュメント & ライセンス](#ドキュメント)

</details>

---

## Judecca FIR とは

**Judecca FIR** は、実用的な `.jds` 表層言語（符号なし `word u64`/`u8` と 100% 互換のファーストクラス符号付き `i64` ＆ `libm` 不要 IEEE-754 `f64`、ゼロオーバーヘッド SROA による `struct`/`impl`、`enum`/`match`、スタック配列 `N <= 64` ＋ 最大 `65,536` の大型境界チェック付きバッファ＆組み込み `bytes_*_u16`、複数ファイル相対 `import` ＆ 65KB 超チャンク正規化、真の短絡評価 `&&`/`||`、`assert`、型認識 `print`、厳密な `E3001`/`E3002` ＆ `file:line:col` 診断）、**Judecca Variant Forge（`.jvar`）**・組み込み **RFC 8032 Ed25519 リリース署名**（`sig-keygen`/`sig-sign`/`sig-verify`）・強化された **`styx` パッケージマネージャ**・実動クロスターゲット（**Windows x86-64 PE32+ `.exe`** ＆ **Linux AArch64 ELF64**）・境界防御ツール（**`security-audit`**・**`--enclave-probe-limit`**・**`--anti-step`**）・選択的関数仮想化（`--fir-only` / `--fir-exclude`）・シード分離ビルド・ユーザー別の構造固有コンパイラ鍛造（`--forge-seed`）・5 ティア構文・3 段階の正直なセキュリティ層を中心に設計された、スタンドアロンかつセルフホスティング対応のシステムプログラミング言語（`v1.6.0`、**コンパイラコアは Rust 0%・LLVM 不使用**）です。*（注：ネイティブ Linux の `--fir` および `--with-stdlib` ビルドではコードを一時 C ファイル（`0600`）へローワリングしシステムの `cc`（GCC や Clang など）でコンパイル・リンクします。実動 `windows-x86_64` / `aarch64-linux` クロスビルドでは導入済みの `x86_64-w64-mingw32-gcc` / `aarch64-linux-gnu-gcc` を自動呼び出しします。）*

> **作者にとっては快適かつ高速 — 完成度の高い `.jds`（`v1.6.0` のファーストクラス符号付き `i64` ＆ `libm` 不要 IEEE-754 `f64`、`--with-stdlib` 不要で最大 `65,536` 要素の大型固定長配列、複数ファイル相対 `import` ＆ 65KB 超表層対応、ゼロオーバーヘッド SROA `struct`/`impl`、`enum`/`match`、組み込み `bytes_*_u16`、真の短絡評価 `&&`/`||`、`assert(cond)`、型認識 `print`、厳密な `file:line:col`＋`E3001`/`E3002` 診断）で快適に記述でき、ゼロ依存の組み込み Ed25519（`sig-keygen`/`sig-sign`/`sig-verify`）でリリースへ署名し、実動 Windows `.exe` や Linux ARM64 バイナリをクロスコンパイルできます。さらに Variant Forge（Mode A ドロップイン `.jds` コンパイラ／VM 変種および Mode B 完全派生言語生成）でオープンソース特有の「無料設計図」の弱点を解消し、ホットループとヘルパー多用処理も高速に維持しつつ（`v1.5.1` 境界ラップ準同型ホット ALU・算術スーパーオペコード・選択的 `--fir-only`/`--fir-exclude`、`v1.5.2` `--vm-fast` 保護下リーフヘルパー・インライン展開＆呼び出し `#0` 封印鍵スケジュールキャッシュ）、境界防御ツール（`security-audit` / `--strict-secret-entropy`、`--enclave-probe-limit`、オプトイン `--anti-step`）と脅威モデルに合った 3 層を選択できます：Tier 1 オフライン Poly-VM v4 + MBA v2 + 一方向定数比較、Tier 2 透かし入りエフェメラル・ストリーミング V5（`FBN5` Poly-VM PIC / `FWM5` X25519 WASM、128-bit Tardos 結託耐性電子透かし＆`firl-trace-watermark`）＆ `FIR3`、Tier 3 ネイティブ／WASM サーバー側 `--fir-enclave` RPC。**

従来のツールチェーンでは、常に厳しいトレードオフを迫られます。

| アプローチ | 開発体験 | 実行オーバーヘッド / サイズ | コピペ・静的解析・無断実行への対応 |
|---|---|---|---|
| **通常のコンパイラ**（C / Rust / Go） | 快適 | ネイティブ基準 | ソースのコピーも直接の逆アセンブルも容易 |
| **外部パッカー・難読化ツール** | 煩雑 | 低速・肥大化 | 固定スタブや同一パターンが全ユーザーのバイナリに共通する |
| **Judecca FIR (`v1.6.0`)** | **実用 Rust 風 `.jds`（`i64`・`libm` 不要 `f64`・`struct`/`impl` SROA・`enum`/`match`・最大 `65,536` 配列・複数ファイル `import`・65KB 超対応・`bytes_*_u16`・厳密 `E3001`/`E3002`）、AI 向け `.jai`、または独自の `.jvar` 派生方言** | **境界ラップ準同型ホット ALU（約 2.5× の変種ループ負荷を解消）、算術スーパーオペコード（`MUL_IMM`・`ADD_IMM_S`・`MOD_IMM`）＋分岐レス高速パス、オプトイン `--vm-fast` 事前デコード直接スレッド VM（`v1.5.2` 保護下リーフヘルパー・インライン展開＆呼び出し `#0` 封印鍵スケジュールキャッシュ付き）、選択的 `--fir-only` / `--fir-exclude`（ホットループは素のネイティブ C 速度・機密関数のみ完全 Poly-VM）／`233 B` WASM デコイ** | **Variant Forge（`.jvar` Mode A + Mode B：4 種の VM トポロジ `T0`–`T3`、4..8 段の合成符号化代数 `wrap_chain`、3 種の一方向ハッシュファミリ＋2..8 回のカスタムミックスラウンド、4 種のバイトコード・フレーミング、独自ワイヤ／コンテナ・マジック＆出力バイナリ内 `Judecca`/`FIR` 文字列 `0` 件 — オープンソースをクローズドソースのブラインド解析水準へ引き上げ）＋ `--forge-seed` ＋シード別 `.j9` デコイ＋ `v1.6.0` Ed25519 リリース署名・`security-audit`・`--enclave-probe-limit`・オプトイン `--anti-step` ＋正直な 3 層：Tier 1 オフライン Poly-VM v4 + MBA v2（`--fir`、任意 `--wrap-every-op`、`--anti-step`）、Tier 2 鍵ゼロ `FIR3`/透かし入りストリーミング V5（`FBN5`/`FWM5`、X25519＋128-bit Tardos 結託耐性電子透かし）、Tier 3 ネイティブ＆WASM `--fir-enclave`（クライアント内機密コード `0 B`）** |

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

1. **F — Forge（`FIRF1`, Personal Forge, `--forge-seed` & Variant Forge）**
   - **再現可能な公式リリース**：`--forge-seed` や `--variant` なしでビルドされた公式リリースバイナリは、誰もが公開 SHA-256 を検証できるよう **全ユーザーで 100% ビット同一（`B1 == B2`）** を維持します。
   - **Judecca Variant Forge（`.jvar` Mode A + Mode B、`v1.5.0` 導入・`v1.5.1`–`v1.6.0` 高速化）**：各ユーザーが非公開 `0600` の宣言的 `.jvar` ブループリント（`variant-init`、シェル実行ゼロ・C コード注入ゼロ）から独自の構造を持つコンパイラ／VM／派生言語を生成できるようにし、オープンソース特有の「無料設計図」の弱点を解消して **クローズドソースのブラインド解析水準** へ引き上げます（ご自身の `.jvar` に対する `B1 == B2` 不動点再現性もそのまま検証します）：
     - **Mode A（ドロップイン `.jds` セキュリティ変種）**：`judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar` は既存の `.jds`/`.jjs` ソースを 100% 互換のまま保ちつつ、**4 種の VM ディスパッチ・トポロジ**（`T0` computed-goto、`T1` 難読化アフィン switch ステートマシン、`T2` 2 段分割テーブル・スレッドディスパッチ、`T3` TOS レジスタキャッシュ型ハイブリッド VM — すべてスーパーオペコード・VM 内部符号化済み自己再帰・コールド `_fv_guard_*` を維持）、**4..8 段の合成符号化代数**（`wrap_chain`：`rotl`、`rotr`、`add`、`xor`、`odd-mul`、`xorshift`、`bswap`、`half-feistel` を組み合わせ自動数学的逆変換を生成 — `v1.5.1` ではバイトコード定数・エントリ／リターン ABI・比較オペランド・関数間境界で `wrap_chain` を維持しつつ、ホットなスタック／ローカル ALU は準同型アフィン `E(v)` のまま保ち約 2.5× の変種ループ負荷を解消；`--wrap-every-op` で全 ALU ラップに戻すことも可能）、**3 種の暗号的一方向ハッシュファミリ＋2..8 回のカスタム `.jvar` ミックスラウンド**（`H0` 64 ラウンド Custom-IV SHA-256、`H1` 12 ラウンド Custom-IV BLAKE2s-256、`H2` 20 ラウンド Custom-IV ChaCha/ARX Davies-Meyer — 128-bit ダイジェスト、標準暗号定数ゼロ）、**4 種のバイトコード・フレーミングモード（`bc_framing` `0..3`）**、および `FBN5`/`FWM5`/`FIR3`/`.j9` ドメインを置換する **カスタムワイヤ／コンテナ・マジック＋ヘッダフィールド順列（`hdr_perm` `0..5`）** を焼き込み、変種出力バイナリ内の `Judecca`/`FIR` 文字列を **`0` 件** にします。
     - **Mode B（完全派生言語／方言生成）**：`judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang` により、スタンドアロン `B1 == B2` セルフホスティング派生コンパイラ（`libc.so.6` のみ依存）＋独立した自己再ビルド可能ソースツリー（`./nova-lang/src/`）＋スターターサンプル（`hello.nv`）＋コメント・文字列認識マイグレータ（`./nova-lang/nova migrate app.jds -o app.nv [--reverse]`）を一括生成します。字句解析段階のキーワード対応付け（`strict_dialect = 1` 既定で標準 `.jds` を拒否、`--compat-jds` 任意許可）により、ネイティブ・Poly-VM・WASM・Tier 2 Tardos ストリーミング・Tier 3 エンクレーブ・OpenGL/Vulkan・LSP・TUI・ネイティブ Studio GUI がすべて派生言語のまま動作します。
     - *正直なセキュリティ境界：*Variant Forge は公開ソース設計図による攻撃者の優位を取り除きクローズドソースのブラインド解析水準まで引き上げますが、攻撃者 CPU 上でのローカル RAM 動的解析や極小ドメイン（8-bit、例：`u8 == 173`）総当たりは物理的・暗号学的限界として残ります。漏洩元の追跡やクライアント RAM への機密コード非配置が必要な場合は **Tier 2 128-bit Tardos 結託耐性電子透かし** と **Tier 3 `--fir-enclave`** を併用してください。詳細は [Judecca Variant Forge](docs/Variant-Forge.md) をご覧ください。
   - **構造固有プライベートコンパイラ（`v1.4.12`–`v1.6.0` `--forge-seed` 手続き的パイプライン合成）**：`judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]` で自分専用の `my_judeccaFIR` を鍛造すると、コンパイル時の構造プロファイルがバイナリ本体へ直接焼き込まれます（ご自身のシードに対する `B1 == B2` 不動点再現性もそのまま検証します）。手続き的パイプライン合成では、**6 種の全単射プリミティブ**（`rotl`、`xor`、`add`、自己逆元 `x^=(x>>S)`、`bswap64`、厳密逆元付き奇数 `mul`）から合成する **4 段可逆スタックラッパー（`WRAP`/`UNWRAP`）**、**`_fv_owh128` 128-bit カスタム IV SHA-256 一方向定数比較用の独自 IV ＆マスク済みラウンド定数**（標準 SHA-256 シグネチャゼロ）、および **シード別に変化するスーパーオペコードマスク＆オペランド配置** をコンパイル時に合成します（バイトコードストリーム復号 `F0`–`F3`、MBA 代数恒等式 `F0`–`F3`、`g_fir_ok_seal` 導出式＋直接 syscall アンチデバッグ順列 `P0`–`P5`、WASM 定数分割 `F0`–`F2`、および **`.j9` / `forge-bind` のコンパイラ・ドメイン結合** も維持：`my_judeccaFIR` で封印した `.j9` は `.j9` と `--seed` の両方が漏洩しても `my_judeccaFIR` 以外では静かにデコイを実行；`--standard-domain` で解除可）。`--version` には非秘密の公開 Forge フィンガープリント（`judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)`）が表示されます。鍛造した `my_judeccaFIR` や `--variant` バイナリは構造定数を内包するため、**非公開ビルドツール**として扱い公開しないでください。
   - `forge-seal`（`v1.4.3` では FNV-1a に代わり **鍵付き HMAC-SHA256** のナンスを使用）でソースコードを封印すると、本来のロジックは **Speck128-CTR + 64-bit MAC** で暗号化されて不可視の Unicode 異体字セレクタ（`U+FE00..U+FE0F`）内に格納され、表面には完全に有効で実行可能な**デコイプログラム**が平文で配置されます。
   - **正しいシード（およびドメイン結合時は同一の鍛造コンパイラ）がある場合**、`build` と `run` は `.j9` を自動で開封し、MAC を検証して静かに本来のコード（`77`）を実行します。**シードやコンパイラが不一致の場合**はクラッシュや警告を出さず、静かにデコイ（`13`）をビルド・実行します。
2. **I — Isolated（3 段階・正直なセキュリティ層）**
   - **Tier 1 — オフライン強化（`--fir` / `--fir --shield=max` / `--with-stdlib --fir` ＋ `v1.5.1` `--fir-only` / `--fir-exclude` / `--vm-fast` / `--wrap-every-op`）**：**強化ポリモーフィック VM v4 + MBA v2**（`v1.4.11` 強化、`v1.4.13` 再帰高速パス、`v1.4.14` VM 内部符号化済み自己再帰、`v1.4.15` 手続き的合成＋スーパーオペコード融合、`v1.4.16` 真の一方向 128-bit 定数比較、そして **`v1.5.1` 高速化＆選択的仮想化**）を採用しています。関数別独立鍵 `HMAC-SHA256(seed, src_hash || fn_id)`、64 スロット乱択 ISA 内の **スーパーオペコード融合**（`v1.5.1` 常時 ON の算術スーパーオペコード `MUL_IMM`・`ADD_IMM_S`・`MOD_IMM`＋検証済み分岐レス二項高速パス（セキュリティ低下ゼロ）に加え、`loc = loc + 1`、`loc +/- CONST`、`if loc <= CONST`、`while loc_a < loc_b`）、**ループ認識型の暗号化 `.rodata` ストリーム復号**、**真の一方向 128-bit 定数比較（`_fv_owh128`）**、**VM 内部の符号化済み自己再帰**（深さ `64` まで `_fr_pc`/`_fr_loc`/`_fr_lp`）、**直接インライン x86-64 システムコール**、**境界ラップ準同型ホット ALU**（`v1.5.1` 既定 ON：Variant Forge の 4..8 段 `wrap_chain` をバイトコード定数・エントリ／リターン ABI・比較オペランド・関数間境界に保ちつつホットなスタック／ローカル ALU は準同型アフィン `E(v) = (v * A + B) mod 2^64` のまま維持して `_st[]`/`_loc[]` に平文を残さず約 2.5× の変種ループ負荷を解消；全 ALU ラップが必要な場合は `--wrap-every-op` を指定）、**エフェメラル事前デコード直接スレッド VM**（`--vm-fast` / `FIR_VM_FAST=1`：ループ・再帰関数のバイトコードをトップレベル突入時に 1 度だけスタック局所テーブルへ復号し、暗号化即値 `E(c)` とマスク済みハンドラ・ディスパッチで実行、終了時に `memzero` 消去しつつ `_fv_owh128` とコールド直接 syscall `_fv_guard_*` を維持；`v1.5.2` ではさらに、小さな純粋保護ヘルパー関数を暗号化 Poly-VM バイトコード内の呼び出し元へ自動融合する**保護下リーフヘルパー・インライン展開**と、呼び出し `#0` で関数別アフィン鍵を封印キャッシュする**封印鍵スケジュールキャッシュ**を追加し、関数を除外したり保護を弱めたりすることなく固定小数点マンデルブロ集合のようなヘルパー多用ワークロードを大幅に高速化）、**選択的関数仮想化**（`--fir-only <fn1,fn2,...>` および `--fir-exclude <fn1,fn2,...>`：重い演算／描画ループを素のネイティブ C 速度で動かし、機密・ライセンス・アンチチート関数だけを同一バイナリ内で完全 Poly-VM＋Variant Forge に収容；存在しない関数名の厳格なタイポ拒否と空シールド防止を内蔵）、オフセット結合非線形即値＋`_ret_ok` センチネル、非ゼロ整合シール `g_fir_ok_seal`＋コールドガード `_fv_guard_*`、二重 MBA エイリアス、`FPVM_STR` & `FPVM_HOSTCALL`（`galaga.jds` 全 7/7 関数）を備えます。*正直な脅威モデル：*高エントロピー 64-bit 定数比較は逆コンパイル済み C からでも代数・SMT 逆算を遮断します（`2^64` 探索）が、`u8 == 173` のような極小 8-bit 入力は 256 通り総当たり可能です。`--vm-fast` は定数を `E(c)` に保ちハンドラポインタをマスク＆終了時消去する一方、関数実行中はスタック上に一時的な事前デコード・フレームが存在します。また `--fir-only` / `--fir-exclude` で除外された関数は通常のネイティブ機械語で実行され、オフライン自己完結バイナリ自体は十分な時間と計算資源があれば原理的に解析可能です — 機密ロジックをクライアント RAM に一切載せてはならない場合は `--fir-enclave` を使用してください。
   - **Tier 2 — 外部鍵 & 透かし入りエフェメラル・ストリーミング V5（`--fir --external-key`、`--fir --fir-lease`、WASM `--fir-shield`）**：**クライアントバイナリおよびブラウザ配信ファイル内に復号鍵バイトを 1 バイトも含めず、静的鍵 `K_bin` はサーバー外へ一切出ません。ストリーミング V5（`v1.4.11` 導入、`v1.4.16` で 128-bit Tardos 結託耐性フィンガープリントへ強化）では顧客ごとの結託耐性ライブ透かし（`firl-trace-watermark`）を埋め込みます。**
     - ネイティブ `--external-key` は **`FIR3` AEAD**（SHA-256 CTR + Encrypt-then-MAC `HMAC-SHA256`）を使用し、バイナリ固有の導出鍵 `FIR_EXEC_KEY` = `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)` のみを出力・要求します。`v1.4.11` より **`--key-out <path>`（`0600`）が既定で必須**となりました（`--print-key-unsafe` を明示しない限り秘密鍵を `stderr` へ出力しません）。
     - ネイティブ `--fir-lease` + `firl-serve` V5 はサーバー側ホストの署名付き `.firbin` バンドル（`FBN5`）を生成し、配信ペイロードは平文 x86-64 ではなく独立 PIC **Poly-VM v4** バイナリになりました（`_fv_owh128` 一方向定数比較とスーパーオペコード融合も適用）。ランナーは直接インライン・システムコール（`mmap`/`mprotect`/`munmap`＋アンチデバッグ）で実行し（`op=0x03`、`F4` フレーミング；静的鍵リース `op=0x01` は `--allow-static-key-lease` 未指定時は既定で無効）、**`v1.4.16`** では `firl-serve` が暗号化 Poly-VM バイトコード内へ識別不能な二重オペコード変種（`ADD`/`ADD_B`、`XOR`/`XOR_B`、`SUB`/`SUB_B`）による **128 ビット Tardos 結託耐性フィンガープリント**（ライブ `wm_bc_mask` 再マスク併用）を刻印します。2 名の結託顧客（Alice＋Bob）がコピーを差分比較して異なるバイトをすべて消去・撹乱しても、実行可能性を保つ限り約 64 か所の一致ビットが生存し、`firl-trace-watermark` が整数 Z スコア（`Z >= +3.80σ`、`libm` 不使用、無実ユーザーの誤告発ゼロ）で結託者双方を特定します。`--user-tokens-file` の `bin_id` 拘束トークン（`<user>:<token>@<bin_id>` / `@*` / `--allow-unbound-tokens`）による即時失効と `firl-keygen` も継続提供します。
     - WASM `--target wasm32 --fir-shield` は **233 B のデコイ専用 `app.wasm`**（ユーザー関数 0 B）を配信し、定数分割・難読化済みのサーバー側署名付き `.firwasm` バンドル（`FWM5`、公開ウェブルートに静的 `payload.enc` なし）を生成します。`loader.js` と `firl-web-serve` は **エフェメラル X25519 鍵交換** を行い、HTTP `/lease` JSON レスポンスに `session_key` を**一切含めない**ため保存済み HAR／プロキシログからのオフライン復号を防ぎます（`Cache-Control: no-store`）。さらに **`v1.4.16`** では `firl-web-serve` がサーバー RAM 上で `.wasm` に **128 か所のライブ Tardos 秘密ペア透かし** を刻印し、単独漏洩・2 人結託漏洩のいずれでも `firl-trace-watermark` が整数 Z スコア（`Z >= +3.80σ`、`libm` 不使用、誤告発ゼロ）で帰属特定します。
     - *正直な注意点：*ローカル RAM 上で実行されるコードは、カスタムカーネル／`ptrace`／ブラウザ解析ツールを用いる正規ユーザーによって依然ダンプされ得ます。128-bit Tardos 透かしは単独漏洩および 2 人結託漏洩の双方で漏洩元トークン／`user_id` を特定して即時失効させる帰属追跡を提供し、Poly-VM v4 はダンプ後の解析コストを引き上げます。機密ロジックをクライアント RAM に一切載せてはならない場合は Tier 3（ネイティブまたは WASM `--fir-enclave`）を使用してください。
   - **Tier 3 — サーバー側リモート・エンクレーブ（ネイティブ `--fir-enclave` X25519 RPC & WASM `--target wasm32 --fir-enclave` `POST /rpc`）**：純粋な機密関数を `0600` の `HMAC-SHA256` 署名付き `.firsrv` v3 バイトコードバンドル（`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`、自動生成鍵は `--print-key-unsafe` 未指定時 `--key-out <path>`（`0600`）必須、旧 v1 廃止、未署名 v2 は `--allow-unsigned-enclave` 未指定時は拒否）へコンパイルし、`firl-serve` / `firl-web-serve`（`/rpc` は `/lease` の `"JUDECCA-WEB-LEASE-V3\0"` と分離された `"JUDECCA-WEB-RPC-V3\0"` を使用）上のゼロシステムコール・100 万命令フューエル制限サンドボックス内で実行します（IP 制限に加え **トークン／`user_id` 単位の RPC レート制限と高速列挙異常アラート** を適用）。既定では `FIR_ENCLAVE_FLAG_PUBLIC` が付与されたトップレベル入口（`main` またはクライアントから呼び出される境界関数）のみ外部呼び出し可能で、ビルド時の `--enclave-export <fn1,fn2>` に加え、サーバー側 `--allow-fn <id>` で公開済み関数の範囲をさらに絞り込めます（公開エクスポートとの積集合であり、非公開関数へ広げることはできません）。クライアントバイナリには**機密関数のコードが 0 バイト**しか含まれず（X25519 認証済み、または Web 向けセッション HMAC 認証済みの RPC スタブのみ）、正規ユーザーがクライアント上で `gdb` を動かしても機密ロジックをダンプできず、`FIR_USER_TOKEN` の失効で即座に実行を停止できます。*正直な注意点：*エンクレーブ内であっても、入力ドメインが極端に狭い関数（例：単一の `u8` 引数）は正規呼び出し元によるブラックボックス総当たりで列挙され得ます。エンクレーブ境界は広い入力・コンテキストとレート制限を前提に設計してください。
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

## 純粋 JUDECCA GUI デモ（手書き C 不要、約 40 KB バイナリ）

`examples/galaga.jds` は **100% JUDECCA `.jds`**（手書き C なし）で書かれた 60 FPS のギャラガ風アーケードゲームです。`judeccaFIR`（Rust 0%）によって、SplitMix64 シャッフル済み GUI ホストコールを備えたスタンドアロン **約 40 KB** のネイティブ ELF64 実行ファイルへコンパイルされます（内部では `--fir` / `--with-stdlib` が一時 C へローワリングし、システムの `cc` でコンパイルします）。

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

## 内蔵ネイティブ・コンパイラ Studio（`judeccaFIR gui`）

スタンドアロンの `judeccaFIR` バイナリから、そのままデスクトップ IDE を起動できます。**ブラウザ不要**・**GUI ライブラリの静的リンクゼロ**です（`ldd judeccaFIR` は `libc.so.6` のみのまま、X11 と Cairo/PangoCairo を実行時に `dlopen` で読み込み、未導入時はビットマップへフォールバックします）。

| タブ | 主な機能 |
|---|---|
| **Workspace** | 編集可能なコードエディタ（`Ctrl+S` 保存、`Ctrl+B` ビルド、`Ctrl+R` 実行）、ターゲット選択（`linux-x86_64`・`wasm32` に加え、MinGW / AArch64 GCC 導入時は実動 `windows-x86_64`・`aarch64-linux` クロスビルドに対応；`aarch64-macos` は実験的・スタブのコンテナ出力）、詳細なセキュリティトグル |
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

## セキュリティ強化と言語リリース（`v1.4.0`–`v1.6.0`）

- **ローカル GUI 専用の 2FA 承認**: 承認はネイティブ Studio のローカルボタン操作のみに限定され、HTTP `/approve` と `/deny` は無効化（`403`）されています。
- **リクエスト & CSRF 保護**: ローカル Studio エンドポイントで厳格な `Host` / `Origin` 検証、`Sec-Fetch-Site` 拒否、CSRF 対策を適用します。
- **PIN マスク & 環境変数専用シークレット**: UI で PIN 入力をマスクし、秘密情報は `JUDECCA_2FA_PIN` / `JUDECCA_FORGE_SEED` 環境変数のみで渡します（子プロセスの `argv` には渡しません）。
- **安全な一時ファイル & FD 分離**: 専用 `0700` `mkdtemp` ディレクトリ内での `O_NOFOLLOW`、`--fir` / `--with-stdlib` 向けの一時 C ファイル（`0600`）、`SOCK_CLOEXEC` / `FD_CLOEXEC`、子ビルドのプロセスグループ単位タイムアウトを導入しました。
- **`v1.4.2` のランタイム・検証修正**: OpenGL PNG の 5 引数 ABI 修正、LP64 JPEG ガード、`/poll` ID の定数時間比較を反映しています。
- **`v1.4.3` の暗号・`.j9`・リリース衛生強化**: `forge-seal` のナンスを FNV-1a から鍵付き **HMAC-SHA256** へ修正、`build` / `run` での `.j9` 自動開封を追加（シード欠如または不一致時は静かにデコイをコンパイル）、`--fir` の `cc` 呼び出しに `-fno-ident -Wl,--build-id=none` を付与、さらに `SHA256SUMS.txt` を相対ファイル名にして `sha256sum -c` がそのまま通るようにしました。
- **`v1.4.4` のリース・サーバー・ターゲット強化**: `firl-web-serve` の `/lease` 証明にサーバーシークレット付き **HMAC-SHA256**（`FIRL_PROOF_SECRET` / `--proof-secret` / 一時 CSPRNG）を必須化し未認証証明を拒否；`firl-serve` にアイドルタイムアウト付きのノンブロッキング並行 `poll()` ループを導入（アイドル接続 DoS を緩和）；非 Linux ネイティブ `--fir` クロスターゲット（`windows-x86_64`、`aarch64-linux`、`aarch64-macos`）は `--allow-experimental-stub` を明示しない限り既定で拒否；2FA OTP 鍵ファイル初期化（`forge-2fa-init`）で PIN の最小長 **8 文字**を強制；`styx` レジストリで同一バージョンの上書きをブロック（`HTTP 409 Conflict`）し slowloris アイドル停滞への耐性を強化；レート制限はループバック上でプロキシ信頼を明示的に有効化しない限り、偽装された `X-Forwarded-For` / `CF-Connecting-IP` を無視するようにしました。
- **`v1.4.5` のローダー・旧リース・`styx`・2FA 強化**: `--web-out` の `loader.js` から旧 `proofMix` を削除し、`/api/lease-proof`（`window.__JUDECCA_LEASE_PROOF_URL__` で上書き可能、`credentials: 'include'`）から署名済み証明（またはプロキシ経由リース）を取得するよう更新しました（`FIRL_PROOF_SECRET` は必ず認証済みバックエンドにのみ保持し、ブラウザ JS には決して埋め込まないでください）；`firl-serve` から `--allow-legacy-lease` を削除し未認証の旧リースを不可としました（指定時は終了コード `2`）；`styx` レジストリに追記専用 `<name>.versions` 追跡を追加してバージョンのピンポン上書き（`0.1.0 → 0.1.1 → 0.1.0` は `HTTP 409 Conflict`）を防止し、最大同時ワーカー数を 64（IP あたり上限 4、`HTTP 429`）へ引き上げました；`forge-2fa-init` で反復・連番 PIN を拒否し、12 文字以上または 2 文字種以上（最小 8 文字）を必須化（8 文字未満の既存 OTP 鍵ファイル開封時は警告を出力）；ネイティブ `judeccaFIR gui` と `fir_gui_server` の 2FA 承認ブリッジを既定でクローズ化し、`POST /request` に `X-Request-Token`（`JUDECCA_2FA_REQ_TOKEN` または起動時生成の 32 桁 16 進ランダムトークン）、`GET /poll` にリクエスト単位の 128 ビット `poll_secret` を必須としました（`--allow-open-requests` で無効化可能）。
- **`v1.4.6` の `styx`・リースプロキシ例・2FA PIN 強化**: `styx` の `pkg_versions_contains` を 4 MiB 上限なしの行単位ストリーミングへ変更し、読み取りエラー時はフェイルクローズ（`HTTP 500`）して巨大履歴による上書き回避を防止しました；`--fir-lease` 指定時（`--fir-shield` ビルドを含む）に生成される `lease_proxy_example.py` は既定で `127.0.0.1:19460` を使用し、`FIRL_PROOF_SECRET` と `SESSION_TOKEN` の両方が未設定の場合は起動を拒否、Bearer／Cookie 認証を定数時間で検証します（不一致時は `401`。公開ウェブルートからは配信しないでください）；`forge-2fa-init` で `password*`、`qwerty*`、`abcd1234`、`123456*` などの推測しやすい定番パターンを追加で拒否します。
- **`v1.4.7` の 3 層セキュリティ・アーキテクチャ再設計（Tier 1 Poly-VM + MBA v2、Tier 2 鍵ゼロ `FIR3` / X25519 リース V3 / WASM `JWE3`、Tier 3 `--fir-enclave` RPC）**:
  - **Tier 1（オフライン強化）**: オフライン Linux ビルドの旧自己鍵 `FIR2` 素 x86 ラッパーを **強化ポリモーフィック VM + MBA v2** へ刷新 — 関数別独立鍵 `HMAC-SHA256(seed, src_hash || fn_id)`（グローバル `_fv_m`/`vm_seed` 廃止）、64 スロット computed-goto ランナー（`v1.4.3` 比 約 4.2× 高速化：20M mod-LCG ループで `24×`→`5.7×`）、二重 MBA エイリアス、アフィン・スタック符号化、`FPVM_STR` & `FPVM_HOSTCALL`（`galaga.jds` 7/7 関数）、サイレントなアンチデバッグ汚染。
  - **Tier 2（鍵埋め込みゼロ）**: ネイティブ `--fir --external-key`（`FIR3` AEAD：SHA-256 CTR + Encrypt-then-MAC `HMAC-SHA256`、実行時 `FIR_EXEC_KEY` 必須）；ネイティブ `--fir-lease` + `firl-serve` V3（純 C11 エフェメラル **X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) + AEAD**、失効可能な `FIR_USER_TOKEN` / `--user-tokens-file`、バイナリ固有鍵 `K_bin = HMAC-SHA256(master_key, "JUDECCA-BIN-KEY-V3\0" || bin_id)`、新サブコマンド `firl-keygen`、静的 `AK`/`MK` 廃止・平文 `CHALLENGE`/`LEASE` 廃止・`FIR_LEASE` リプレイ不可）；WASM `--target wasm32 --fir-shield` は **233 B デコイ専用 `app.wasm`**（ユーザー関数 0 B）＋ `payload.enc`（`JWE3` AEAD）を `firl-web-serve` V3（認証済み `/api/lease-proof` 背後）から配信（`--seed` 省略時は `/dev/urandom` のランダム `forge_id`）。
  - **Tier 3（サーバー側リモート・エンクレーブ）**: `--fir-enclave` が純粋な機密関数を `0600` `.firsrv` バイトコードバンドルへコンパイルし、`firl-serve` / `firl-web-serve`（`POST /rpc`）のゼロシステムコール・100 万命令フューエル制限サンドボックス上で実行。クライアント内には機密コードが **0 バイト** しか存在せず、`FIR_USER_TOKEN` の失効で即座に停止します。
- **`v1.4.8` の `bin_id` ACL・鍵ドメイン分離・エンクレーブ公開許可リスト・`while` 上限修正・プロキシ＆2FA 強化**:
  - **`bin_id` 単位のトークン ACL 拘束**: `firl-serve` は特定の `bin_id` に紐づけたトークン（`<user>:<token>@<bin_id>`、明示的ワイルドカード `@*`、または `--allow-unbound-tokens`）を必須とし、アプリ A 向けトークンによるアプリ B のリース取得・エンクレーブ呼び出しを防止します。
  - **外部鍵のドメイン分離**: `--fir --external-key` は `K_bin` の導出に `"JUDECCA-EXT-KEY-V3\0"` を使用し、`--fir-lease` の `"JUDECCA-BIN-KEY-V3\0"` と暗号学的に分離しました。
  - **エンクレーブ関数エクスポート許可リスト**: `.firsrv` v2 に `FIR_ENCLAVE_FLAG_PUBLIC` を記録し、既定ではトップレベル入口（`main` またはクライアントから呼ばれる境界関数）のみ外部から呼び出し可能としました（`--enclave-export <fn1,fn2>` でカスタマイズ、サーバー側 `--allow-fn <id>` で公開エクスポートとの積集合へ絞り込み可能）。*正直な注意点：*入力空間が極端に小さい関数（例：単一の `u8` 引数）は、エンクレーブ内でも正規呼び出し元によるブラックボックス総当たりで列挙され得ます。エンクレーブ API は広い入力・コンテキストとレート制限を前提に設計してください。
  - **`.jds` `while` ループの 255 回上限を修正**: `max <N>` を指定しない `word u64` の `.jds` `while` ループを `1,000,000,000` 上限＋早期 `:break;` へローワリングするよう修正し、エンクレーブ／VM／ネイティブのいずれでも 255 回を超える反復が正確に動作するようにしました（暴走ループは 255 回目で黙って戻るのではなく、100 万命令フューエル制限へクリーンに到達します）。
  - **`lease_proxy_example.py` の強化**: `Origin` ヘッダーを必須化し（欠如または不一致時は `403`）、セッションごとに明示的な `bin_id` 拘束（`SESSION_TOKENS` または `SESSION_TOKEN` + `ALLOWED_BIN_IDS`）を要求します。
  - **2FA PIN のリート文字・キーボード配列拒否リスト & `JUDECCA_2FA_STRICT_PIN=1`**: `forge-2fa-init` でリート文字（`@`/`4`→`a`、`3`→`e`、`1`/`!`→`i`/`l`、`0`→`o`、`$`/`5`→`s`、`7`→`t`）を正規化したうえでキーボード配列や定番パスワードを拒否します。既存 8 文字未満の OTP 鍵ファイル開封時は、`JUDECCA_2FA_STRICT_PIN=1` を設定するとフェイルクローズ（拒否）され、未設定時は後方互換のため従来通り `stderr` 警告のみを出力します。
- **`v1.4.9` バイナリ別導出 `FIR_EXEC_KEY`・署名付き `.firsrv` v3・全 `while` 上限修正・Web 証明ドメイン分離＆2FA 強度評価**:
  - **バイナリ別導出 `FIR_EXEC_KEY`**: `--fir --external-key` はマスター鍵そのものではなく、バイナリ固有の導出鍵 `K_ext = HMAC-SHA256(key, "JUDECCA-EXT-KEY-V3\0" || bin_id)` を出力・要求するようになり、運用者がマスター鍵を再利用した場合でもモード間の鍵導出を防ぎます。
  - **署名付き `.firsrv` v3 と旧 v1 廃止**: レガシーな `.firsrv` v1 バンドルは無条件に拒否されます。`.firsrv` v3 バンドルは `HMAC-SHA256` で認証され（`--enclave-sign-key-hex` / `FIRL_ENCLAVE_KEY_HEX`、自動生成または `--fir-key-hex` から導出）、未署名 v2 は `--allow-unsigned-enclave` を指定しない限り既定で拒否されます。
  - **`--allow-fn` の仕様説明を正確に修正**: `--allow-fn <id>` はサーバー側で公開エクスポート（`FIR_ENCLAVE_FLAG_PUBLIC`）との積集合へ絞り込む許可リストであり、非公開関数へ広げる機能ではないことを明確化しました。
  - **`word u8` `while` ループの 255 回上限を修正**: `max <N>` を指定しないすべての `.jds` `while` ループ（`word u8` および `word u64` の両方）が `1,000,000,000` 上限＋早期 `:break;` へローワリングされるようになりました。
  - **`/lease` と `/rpc` の証明ドメイン分離＆マルチスレッド化 `lease_proxy_example.py`**: `firl-web-serve` の `POST /rpc` は `/lease` の `"JUDECCA-WEB-LEASE-V3\0"` とは別ドメインの `"JUDECCA-WEB-RPC-V3\0"` を使用し、`lease_proxy_example.py` は IP 単位の同時接続上限を備えた `ThreadingHTTPServer` へ移行しました。
  - **2FA PIN 強度評価・Unicode 正規化＆既定厳格解除**: `forge-2fa-init` で前後空白パディング（` `・`\t`・`\r`・`\n`・`\v`・`\f`・`U+00A0`・`U+3000`）と制御文字を拒否し、全角 ASCII・Latin-1 アクセント・結合ダイアクリティカルマーク（`U+0300..U+036F`）を正規化、キーボード配列（横・縦・斜め・Shift 押し・逆順）および `Word+Year` / `Word+digits` パターンを検出して実効エントロピー下限（`≥ 40` bit）を検証します。8 文字未満の旧 OTP 鍵ファイル開封は既定で拒否され、移行時のみ `JUDECCA_2FA_ALLOW_LEGACY_PIN=1` が必要です。
- **`v1.4.10` Poly-VM v3・エフェメラル・サーバーストリーミング V4（`FBN4`/`FWM4`）・WASM `--fir-enclave`・`--key-out`・プロキシ総時間制限＆2FA PIN 全面強化**:
  - **Poly-VM v3（K1 オフライン強化）**: オンザフライ `.rodata` バイト復号により書き込み可能な平文 `_db` スタックバッファを廃止し、オフセット結合の非線形即値＋`_ret_ok` センチネル検証（自動トレース／オラクル探索や線形差分リークを遮断）、さらに非ゼロ整合シール `g_fir_ok_seal`＋関数ごとのインライン `TracerPid` 検査（1 回書き込みによるフラグゼロ化を防止）を追加しました。*正直な注意点：*外部シークレットなしでローカル実行されるオフラインバイナリである以上、専用の動的・シンボリック解析ツールを用いる熟練解析者なら最終的に解析可能です。
  - **エフェメラル・サーバーストリーミング V4（K2 & K4 — `K_bin` はサーバー外へ出ない）**: ネイティブ `--fir-lease` はサーバー側ホストの署名付き `.firbin` バンドル（`FBN4`）を生成し、実行ごとに X25519 で再暗号化したペイロードを配信します（`op=0x03`、`F4` フレーミング；静的鍵リース `op=0x01` は `--allow-static-key-lease` 未指定時は既定で無効）。Web WASM `--target wasm32 --fir-shield` はサーバー側ホストの署名付き `.firwasm` バンドル（`FWM4`、公開ウェブルートに静的 `payload.enc` なし）を生成し、`firl-web-serve` `POST /lease` がリクエストごとに新しい使い捨て `session_key`＋再暗号化ペイロードを返却します（`Cache-Control: no-store`、静的 `K_bin` は非送信）。*正直な注意点：*エフェメラル配信であってもローカルのユーザー／ブラウザ RAM 上で実行されるコードは、正規ユーザーが `mmap` / `WebAssembly.instantiate` をフックすることで取得し得ます。機密ロジックをクライアント RAM に一切載せてはならない場合は `--fir-enclave`（ネイティブまたは WASM）を使用してください。
  - **WASM Tier 3 エンクレーブ（`--target wasm32 --fir-enclave`）**: デコイ `app.wasm`＋RPC `loader.js` を生成し、純粋な機密関数を `firl-web-serve` `POST /rpc` 上で実行します（**ブラウザ内の機密ロジック 0 バイト**）。
  - **`--key-out <path>`（`0600`）**: `FIR_EXEC_KEY` / `FIRL_ENCLAVE_KEY_HEX` を `stderr` や CI ログに出力する代わりに `0600` ファイルへ直接書き出します。
  - **`lease_proxy_example.py` の強化**: リクエスト全体の厳格な `3.0 s` 実時間（wall-clock）デッドライン（分散スロードリップ枯渇を防止）、`MAX_PER_IP = 4`、およびトークンごとの `:lease` / `:rpc` スコープ分離を実装しました。
  - **2FA PIN 強化＆解除時のフルポリシー適用**: 不可視 Unicode 書式文字（`Cf` カテゴリ：`U+00AD`、`U+034F`、`U+061C`、`U+115F`/`U+1160`/`U+180E`、`U+200B..U+200F`、`U+202A..U+202E`、`U+2060..U+206F`、`U+3164`、`U+FE00..U+FE0F`、`U+FEFF`、`U+FFA0`、`U+E0100..U+E01EF`）を拒否し、内部空白・絵文字・区切り文字を除去した再検査、カレンダー日付・Dvorak／交互行キーボード配列・ブランド／端末語・連続ハングル音節の検出（非連続な韓国語パスフレーズは正常に許可）を追加。さらに OTP 鍵ファイル解除時にも**完全な強度ポリシー**を適用します（移行時のみ `JUDECCA_2FA_ALLOW_LEGACY_PIN=1` でバイパス可）。
- **`v1.4.11` Poly-VM v4・透かし入りストリーミング V5（`FBN5` Poly-VM PIC / `FWM5` X25519 WASM）・フォレンジック追跡（`firl-trace-watermark`）・エンクレーブアカウント単位レート制限・既定安全 `--key-out`＆2FA PIN v3**:
  - **Tier 1 Poly-VM v4**: 直接インライン x86-64 システムコール（`syscall`/`getenv`/`prctl`/`setrlimit` の `LD_PRELOAD` libc フック無効化）、準同型アフィン・スタック符号化 `E(v) = (v * A + B) mod 2^64`（`PUSH_U64`/`EQ`/`ADD`/`SUB` 中に定数を平文で実体化しない）、および高速暗号化 `.rodata` ストリーム復号（`15×` から `~4–6×` へ速度復元）を導入しました。
  - **Tier 2 ネイティブ・ストリーミング V5（`FBN5` `.firbin`）**: 配信ペイロードが平文 x86-64 ではなく独立 PIC **Poly-VM v4** バイナリになり、ランナーが直接インライン・システムコール（`mmap`/`mprotect`/`munmap`＋アンチデバッグ）を使用。`firl-serve` が顧客ストリームごとに **ライブ透かし**（`wm_bc_mask` バイトコード再マスク＋分割定数シェア）を刻印します。
  - **Web WASM V5（`FWM5` `.firwasm`）**: `loader.js`＋`firl-web-serve` が **エフェメラル X25519 鍵交換** を実施し、HTTP `/lease` JSON レスポンスに `session_key` を**一切含めません**（保存された HAR／プロキシログからのオフライン復号を遮断）。WASM 定数を分割・難読化し、`firl-web-serve` がサーバー RAM 上で `.wasm` に **ユーザー別ライブ 10 バイト SLEB128 分割定数透かし** を刻印します。
  - **フォレンジック漏洩追跡（`firl-trace-watermark`）**: 漏洩したネイティブ RAM ダンプや `.wasm` から埋め込み透かしを抽出し、漏洩元の顧客トークンまたは `user_id` を特定して即時失効できます。*正直な注意点：*ローカル RAM 実行コードはカスタムカーネル／`ptrace`／ブラウザ解析ツールを用いる正規ユーザーに依然ダンプされ得ます（透かしは漏洩元の帰属追跡を、Poly-VM v4 はダンプ後の解析コスト上昇を提供します。機密ロジックをクライアント RAM に一切載せてはならない場合は `--fir-enclave` を使用してください）。
  - **Tier 3 エンクレーブのアカウント単位レート制限**: `firl-serve` と `firl-web-serve` が IP 制限に加え、トークン／`user_id` 単位の RPC レート制限と高速列挙異常アラートを強制します。
  - **既定安全 `--key-out <path>`（`0600`）**: `--external-key` および自動生成 `--fir-enclave` 鍵は **既定で `--key-out <path>` を必須** とし、`--print-key-unsafe` を明示しない限り秘密鍵を `stderr` へ出力しません。
  - **2FA PIN v3**: キリル／ギリシャ類似文字（ホモグリフ）の ASCII 正規化、拡張日付（英語月名・韓国語／CJK 日付・2 桁年・`2kYY`）、韓国語 2 バル式字母キーボード配列、逆順＋リート文字検出を追加し、ランダムな強力 8 文字 PIN で誤拒否 **`0 / 10,000`**・自然な韓国語パスフレーズで誤拒否 **`0 / 30`** を達成しました。
- **`v1.4.12` ユーザー別構造固有コンパイラ（`--forge-seed`）**:
  - **再現可能な公式リリース & シード別不動点**：`--forge-seed` なしでビルドされた公式リリースバイナリは公開再現検証のため 100% ビット同一（`B1 == B2`）を維持します。`judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed <64-hex|auto> [--key-out <path>]` で自分専用のコンパイラを鍛造すると、コンパイル時の構造プロファイルが `my_judeccaFIR` へ直接焼き込まれ、**そのシードでも `B1 == B2` 不動点再現性を検証します**。
  - **`my_judeccaFIR` へ焼き込まれる構造ファミリ**：
    - **4 種の全単射 VM スタック符号化ファミリ**（`F0` 純アフィン、`F1` ビット回転アフィン、`F2` XOR サンドイッチ・アフィン、`F3` バイトスワップ XOR アフィン）
    - **4 種のバイトコードストリーム復号式**（`F0`–`F3`、コンパイラ固有の乗数・回転）
    - **4 種の MBA 代数恒等式ファミリ**（`F0`–`F3`）
    - **4 種の `g_fir_ok_seal` 導出式**（`F0`–`F3`）＋ **6 種の直接システムコール・アンチデバッグ検査順列**（`P0`–`P5`）
    - **3 種の WASM 定数分割ファミリ**（`F0` XOR、`F1` ADD/SUB、`F2` 混合 XOR+ADD）
  - **コンパイラ組み込みドメイン結合（`.j9` / `forge-bind`）**：`my_judeccaFIR` で封印した `.j9` は `my_judeccaFIR` でのみ開封でき、`.j9` と `--seed` の両方が漏洩しても公式 `judeccaFIR` や別の鍛造コンパイラでは静かにデコイを実行します（汎用 `.j9` が必要な場合は `--standard-domain` でオプトアウト可能）。
  - **非秘密の Forge フィンガープリント & 既定安全 `--key-out`**：`./my_judeccaFIR --version` は公開フィンガープリント `judeccaFIR 1.4.12 (forge=<8-hex>, enc=F<n>, ks=F<n>, mba=F<n>, guard=P<n>)` を表示します。`--forge-seed auto` は既定で `--key-out <path>`（`0600`）を必須とします（`--print-key-unsafe` でオプトイン）。
  - **正直なセキュリティ＆運用指針**：鍛造したコンパイラバイナリ（`my_judeccaFIR`）には構造定数が埋め込まれるため、**非公開のビルドツール**として管理し公開しないでください。構造固有コンパイラの鍛造は公開ソース由来の汎用解析ツールを無効化し単体バイナリの解析コストを引き上げますが、専用のブラックボックス動的解析に対してローカル・オフライン実行バイナリを数学的に解読不能にするわけではありません。脅威モデルに応じて **Tier 2 V5**（Poly-VM＋顧客別ライブ透かし）および **Tier 3**（`--fir-enclave`）を併用してください。
- **`v1.4.13` 再帰 Poly-VM v4 パフォーマンス修正**:
  - **アウトオブラインのコールドガード（`_fv_guard_*`）**：関数ごとの直接システムコール `TracerPid` 検査および `FNV-1a-64` バイトコード整合性検証をアウトオブラインのコールドガード（`_fv_guard_*`）へ分離し、呼び出し `#0` で無条件実行したうえで以降は `4,096` 回ごとにサンプリング実行します（検知時は `g_fir_ok_seal` を恒久的に汚染）。
  - **ループ認識型キーストリーム評価**：ループを持たない直線・再帰関数（`!has_loop`）では、呼び出しごとの 264 B `_kp` 再構築・消去や未使用 `_lrem` スタックフレームなしでオンザフライ復号します。
  - **再帰システムコール・ボトルネックの解消**：`--fir --shield=max` 下での `fib(34)` が数分から数ミリ秒で完了するようになり、ループスループットの劣化ゼロのまま呼び出し `#0`＋定期的なアンチデバッグ／整合性保護を維持します。
- **`v1.4.14` VM 内部の符号化済み自己再帰**:
  - **準同型符号化済みの内部コールフレーム・スタック（`_fr_pc`、`_fr_loc`、`_fr_lp`）**：自己再帰する Poly-VM v4 関数を深さ `64` まで VM 内部で直接実行し、再帰境界をまたぐ C-ABI 呼び出し／再突入オーバーヘッド、呼び出しごとの鍵再構築、および引数・戻り値の平文復号を排除しました（再帰引数と中間戻り値を端から端まで準同型 `E(v)` 形式のまま維持）。
  - **VM 内ガードサンプリング & フレーム消去**：内部呼び出し `16,384` 回ごとに `_fv_guard_*` を定期実行し（検知時は `g_fir_ok_seal` と稼働中の `_A`/`_B` の双方を汚染）、終了時に内部コールフレームを消去します。
  - **シームレスな C スタック・フォールバック**：再帰の深さが `>= 64` に達した場合は、関数の意味論を変えることなく通常の C コールスタックへ透過的にフォールバックします。
- **`v1.4.15` 手続き的コンパイラ合成・6 ラウンド非線形全単射定数比較＆スーパーオペコード融合**:
  - **手続き的パイプライン合成（`--forge-seed`）**：固定 4 通り `F0..F3` 切替を置き換え、**6 種の全単射プリミティブ**（`rotl`、`xor`、`add`、自己逆元 `x^=(x>>S)`、`bswap64`、厳密逆元付き奇数 `mul`）から合成する **4 段可逆スタックラッパー（`WRAP`/`UNWRAP`）**、**6 ラウンド非線形全単射**、および **シード別に変化するスーパーオペコードマスク＆オペランド配置** をコンパイル時に合成し、公開ソース由来の固定テンプレート解析スクリプトを無効化します。
  - **6 ラウンド非線形全単射定数比較（`FPVM_BIJ_EQ`/`NE`）**：サイト固有ソルト付きの衝突ゼロ保証 64-bit 全単射により `x == CONST` / `x != CONST` を `P_site(x) == P_site(CONST)` へ変換（公式ビルドおよび鍛造ビルド、Tier 1 および Tier 2 PIC の双方で有効）し、`CONST` も `E(CONST)` もバイトコードおよび CPU レジスタに一切出現させません。
  - **スーパーオペコード融合**：64 スロット乱択 ISA（Tier 1 および Tier 2 PIC）内でホットパターン（`loc = loc + 1`、`loc +/- CONST`、`if loc <= CONST`、`while loc_a < loc_b`）を融合し、ループおよび再帰時の VM ディスパッチ負荷を削減しつつ `--forge-seed` ごとにオペランド配置を変化させます。
  - **正直なセキュリティ境界**：公開ソース由来の汎用ツールや線形・差分定数追跡を無効化し単体解析コストを専用の SMT／シンボリック解析レベルまで引き上げますが、オフラインバイナリは十分な時間と計算資源があれば原理的に解析可能です — 機密ロジックをクライアント RAM に一切載せてはならない場合は `--fir-enclave` を使用してください。
- **`v1.4.16` 暗号的一方向定数比較（`_fv_owh128`）＆ 128-bit Tardos 結託耐性電子透かし**:
  - **真の一方向 128-bit カスタム IV SHA-256 定数比較（`_fv_owh128`）**：`v1.4.15` の段階的に逆算可能な 6 ラウンド全単射を **64 ラウンド Davies-Meyer カスタム IV SHA-256 一方向ハッシュ** へ置換（128-bit ダイジェスト、サイト固有ソルト、マスク済みラウンド定数、`--forge-seed` 合成カスタム IV — 標準 SHA-256 シグネチャゼロ；鍛造コンパイラの `--version` タグを `synth=W4H128` へ更新）。逆コンパイル済み C からでも高エントロピー 64-bit 定数を代数計算や SMT ソルバで逆算できず（`2^64` 総当たりが必要、衝突確率 `2^-128`）、ループ／再帰ベンチマークの速度低下は **`0%`** です。*（正直な注意点：`u8 == 173` のような極小 8-bit 入力は情報理論上 256 通りで総当たり可能です。）*
  - **128-bit Tardos 結託耐性フィンガープリント（`FBN5` ネイティブ & `FWM5` Web）＋ Z スコア告発器（`firl-trace-watermark`）**：ネイティブ `FBN5` の暗号化 Poly-VM バイトコード内（識別不能な二重オペコード変種 `ADD`/`ADD_B`、`XOR`/`XOR_B`、`SUB`/`SUB_B`）および Web `FWM5` WASM 内（128 か所のライブ秘密ペア）に **128 か所の二値 Tardos フィンガープリント** を埋め込みます。2 名の結託顧客（Alice＋Bob）がコピーを比較して異なるバイトをすべて消去・撹乱しても、実行可能性を保つ限り約 64 か所の一致位置が生存し、`firl-trace-watermark` が整数 Z スコア（`Z >= +3.80σ`、`libm` 不使用、無実ユーザーへの誤告発ゼロ）で結託者双方を特定します。
- **`v1.5.0` Judecca Variant Forge（`.jvar` Mode A セキュリティ変種 & Mode B 派生言語生成）**:
  - **非公開の宣言的ブループリント（`.jvar`、権限 `0600`）**：`judeccaFIR variant-init my_secret.jvar [--name ...] [--ext ...] [--dialect auto|none] [--topology 0..3|auto] [--hash 0..2|auto] [--bc-framing 0..3|auto] [--wrap-steps 4..8] [--mix-rounds 2..8]` により、シェル実行ゼロ・C コード注入ゼロの宣言的ブループリントを作成し、ご自身の `.jvar` に対する `B1 == B2` 不動点再現性を維持したまま構造合成を制御します。
  - **Mode A — ドロップイン `.jds` セキュリティ変種（`selfc build-standalone ./my_compiler --variant my_secret.jvar`）**：既存の `.jds`/`.jjs` ソースを 100% 互換のまま保ちつつ、**4 種の VM ディスパッチ・トポロジ**（`T0` computed-goto、`T1` 難読化アフィン switch ステートマシン、`T2` 2 段分割テーブル・スレッドディスパッチ、`T3` TOS レジスタキャッシュ型ハイブリッド VM — すべてスーパーオペコード・VM 内部符号化済み自己再帰・コールド `_fv_guard_*` を維持）、**4..8 段の合成符号化代数**（`wrap_chain`：`rotl`、`rotr`、`add`、`xor`、`odd-mul`、`xorshift`、`bswap`、`half-feistel` と自動数学的逆変換）、**3 種の暗号的一方向ハッシュファミリ＋2..8 回のカスタム `.jvar` ミックスラウンド（`mix_chain`）**（`H0` 64 ラウンド Custom-IV SHA-256、`H1` 12 ラウンド Custom-IV BLAKE2s-256、`H2` 20 ラウンド Custom-IV ChaCha/ARX Davies-Meyer — 128-bit ダイジェスト、標準暗号定数ゼロ）、**4 種のバイトコード・フレーミングモード（`bc_framing` `0..3`）**、および `FBN5`/`FWM5`/`FIR3`/`.j9` ドメインを置換する **カスタムワイヤ／コンテナ・マジック＋ヘッダフィールド順列（`hdr_perm` `0..5`）** を適用し、変種出力バイナリ内の `Judecca`/`FIR` 文字列を **`0` 件** にします。
  - **Mode B — 完全派生言語／方言生成（`spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang`）**：スタンドアロン `B1 == B2` セルフホスティング派生コンパイラ（`libc.so.6` のみ依存）＋独立した自己再ビルド可能ソースツリー（`./nova-lang/src/`）＋スターターサンプル（`hello.nv`）＋コメント・文字列認識マイグレータ（`./nova-lang/nova migrate app.jds -o app.nv [--reverse]`）を生成します。字句解析段階のキーワード対応付け（`strict_dialect = 1` 既定で標準 `.jds` を拒否、`--compat-jds` 任意許可）により、ネイティブ・Poly-VM・WASM・Tier 2 Tardos ストリーミング・Tier 3 エンクレーブ・OpenGL/Vulkan・LSP・TUI・ネイティブ Studio GUI がすべて派生言語のまま動作します。
  - **正直なセキュリティ位置づけ**：Variant Forge はオープンソース特有の「無料設計図」の弱点を解消し、解析難易度を **クローズドソースのブラインド解析水準** まで引き上げます。一方で、攻撃者の CPU 上でのローカル RAM 動的解析や極小ドメイン（8-bit）総当たりは物理的・暗号学的限界として残るため、高価値な機密ロジックには **Tier 2 128-bit Tardos 結託耐性電子透かし** および **Tier 3 `--fir-enclave`** を併用してください。詳細は [Judecca Variant Forge](docs/Variant-Forge.md) をご覧ください。
- **`v1.5.1` Poly-VM＆変種パフォーマンス・エンジン ＋ 選択的関数仮想化**:
  - **境界ラップ準同型ホット ALU（既定 ON）＋ `--wrap-every-op`（オプトイン厳格モード）**：Variant Forge の 4..8 段 `wrap_chain` をバイトコード定数・エントリ／リターン ABI・比較オペランド・関数間境界に維持しつつ、ホットなスタック／ローカル ALU は準同型アフィン `E(v) = A*v + B`（**`_st[]`/`_loc[]` に平文ゼロ**）のまま演算し、約 2.5× の変種ループ負荷を解消します。速度よりも演算ごとの多重ラップを優先したい場合は `--wrap-every-op` を指定して復元できます。
  - **エフェメラル事前デコード直接スレッド VM（`--vm-fast` / `FIR_VM_FAST=1`）**：ループ・再帰関数のバイトコードをトップレベル突入時に 1 度だけスタック局所テーブルへ復号し、暗号化即値 `E(c)` とマスク済みハンドラ・ディスパッチで高速実行、終了時に `memzero` で消去しつつ `_fv_owh128` とコールド直接 syscall `_fv_guard_*` を維持します。*（正直なトレードオフ：定数は暗号化 `E(c)` のまま維持され、ハンドラポインタもマスク＆終了時消去されますが、関数実行中はスタック上に一時的な事前デコード・フレームが存在します。）*
  - **算術スーパーオペコード融合（`MUL_IMM`・`ADD_IMM_S`・`MOD_IMM`）＆ 検証済み分岐レス二項高速パス（常時 ON）**：頻出の即値算術パターンを乱択 ISA 内で融合し、検証済み分岐レス高速パスで二項演算を処理することで、**セキュリティ低下ゼロ**のまま算術ループのディスパッチ回数を削減します。
  - **選択的関数仮想化（`--fir-only <fn1,fn2,...>` & `--fir-exclude <fn1,fn2,...>`）**：重い計算・描画ループを素のネイティブ C 速度で動かしながら、指定した機密・ライセンス・アンチチート関数だけを同一バイナリ内で完全 Poly-VM＋Variant Forge 保護下に置きます。存在しない関数名を即座にエラーとする **厳格なタイポ拒否** と、保護対象が空になることを防ぐ **空シールド防止** を内蔵します。*（正直なトレードオフ：除外された関数は通常のネイティブ機械語でコンパイルされるため、機密ロジックは必ず保護対象セットまたは Tier 3 `--fir-enclave` に含めてください。）*
- **`v1.5.2` `.jds` 表層言語の完全化・厳密な意味診断＆ `--vm-fast` 保護下リーフヘルパー・インライン展開**:
  - **`.jds` 表層言語の完全化（`runtime/fir_surface_desugar.c`）**:
    - **`struct` & `impl` メソッド**：ゼロオーバーヘッド SROA（集約体のスカラー置換）により `self`・フィールド参照／書き換え・末尾カンマに対応（`word u64`・`word u8`・ネイティブ・`--fir`・`--vm-fast`・Variant Forge のすべてで動作）。
    - **`enum`（`S::B` & `S.B`）& `match`**：式形式および文形式の双方に対応し、`_` ワイルドカード、`|` マルチパターン、末尾カンマ、判定対象の単一評価（single-eval scrutinee）を保証。
    - **固定長配列＆組み込み動的バイトバッファ**：スタック上でスカラー展開される境界安全な固定長配列（`let mut a = [0; 8];`、`let a: [word; 4] = [1, 2, 3, 4];`、`a[i]`、`a[i] = v`、`a.len()`、最大 `N <= 64`）に加え、`--with-stdlib` なしでも動作する組み込み動的バッファ `bytes_new_u16` / `bytes_get_u16` / `bytes_set_u16` / `bytes_len_u16` を提供。
    - **真の短絡評価 `&&` / `||`・`assert(cond)`・型認識 `print(...)`**：`&&`/`||` が短絡した場合は右辺を一切評価しません。`assert(cond)` は偽のとき失敗行を `stderr` へ出力して非ゼロ終了（ネイティブ＆`--fir` 対応）。`print("hello")` は文字列そのもの（`hello`）を、`print(n)` は整数値を出力します。
    - **正確な整数セマンティクス**：`word u64` は符号なし 64-bit ラップアラウンド演算（`word u8` は符号なし 8-bit ラップアラウンド）であり、0 除算・0 剰余は安全に `0` を返します（`7 / 0 == 0`）。
  - **厳密な意味診断（`check` + `build` + `run`）**:
    - **正確な `file:line:col` 構文エラー位置**（従来の汎用メッセージ `1:1: surface normalization failed` を置換）。
    - **厳密な呼び出し引数個数チェック（`E3001`）**：`fn add(a, b)` に対する `add(1)` のような引数不一致を `check` と `build` の双方で検出。
    - **厳密な静的スコープ未定義変数チェック（`E3002`）**：未定義識別子（例：`nope`）を C コード生成前の `check` 段階で検出。
  - **`--vm-fast` 保護下リーフヘルパー・インライン展開＆封印鍵スケジュールキャッシュ**：小さな純粋保護ヘルパー関数を暗号化 Poly-VM バイトコード内の保護された呼び出し元へ自動融合し、呼び出し `#0` で関数別アフィン鍵を封印キャッシュします。関数を除外したり保護を弱めたりすることなく、固定小数点マンデルブロ集合のようなヘルパー多用ワークロードをフル `--fir --vm-fast` のまま大幅に高速化します。
- **`v1.6.0` `.jds` 言語大幅強化（`i64`/`f64`・大型配列・複数ファイル `import`・65KB 超対応）・組み込み Ed25519 署名・`styx` 強化・実動 Windows/ARM64 クロスターゲット＆境界防御ツール**:
  - **`.jds` 言語大幅強化**:
    - **ファーストクラス符号付き `i64` ＆ `libm` 不要 IEEE-754 `f64`**：符号付き `i64`（`let x: i64 = -42;`、符号付き `< <= > >= / % >>`、`print(x)` で `-42` を出力、安全な 0 除算・0 剰余 `0` 返却＆未定義動作なしの `INT64_MIN` 処理）および IEEE-754 `f64`（`let pi: f64 = 3.14;`、`+ - * / == != < <= > >=`、単項 `-`、`f64()` / `i64()` / `u64()` キャスト、`print(pi)` で `3.14` を出力、**`libm` 依存ゼロ**）に対応し、既存の符号なし `word u64` / `u8` との 100% 後方互換を維持します。
    - **大型固定長配列（`N > 64`、最大 `65,536`）**：`[0; 1024]` や `[0.0; 4096]` を `--with-stdlib` 不要の独立した境界チェック付きバッファへ自動ローワリングします（`N <= 64` はゼロヒープのスカラー SROA を維持）。
    - **複数ファイル `import "rel/path.jds";` ＆ 65KB 超表層サポート**：パストラバーサル／循環参照拒否およびダイヤモンド重複排除を備えた相対モジュールインポートと、従来の 65,534 バイト単一ファイル表層上限を撤廃するチャンク表層正規化を導入しました。
  - **運用・組み込み Ed25519 リリース署名・`styx` 強化＆実動クロスターゲット**:
    - **組み込み RFC 8032 Ed25519 署名（`sig-keygen`、`sig-sign`、`sig-verify`）**：`libc.so.6` のみで動作するゼロ依存のリリース／アーティファクト署名機能。リリースの tarball と `SHA256SUMS.txt` に `judeccaFIR sig-verify` で検証可能な `.sig` ファイルを添付します。
    - **`styx` セキュリティ強化（H8 + マルチ IP 公平性）**：`--pin-pubkey`、`--pin-sha256`、`--require-pinned-key`（`STYX_REQUIRE_PINNED=1`）、Ed25519 レジストリ署名検証、`~/.styx/trusted_keys` の TOFU 不一致時フェイルクローズ（`E5032`）に加え、`styx serve` に 128 クライアント上限・`/24` サブネット上限・slow-header 排除を追加しました。
    - **実動クロスターゲット（`--target windows-x86_64` & `--target aarch64-linux`）**：`x86_64-w64-mingw32-gcc`（または `FIR_CC_WINDOWS`）で実動する Windows x86-64 PE32+ `.exe`（`--fir --shield=max` 時の Win32 `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` + `FNV-1a` 整合性検査を含む）を、`aarch64-linux-gnu-gcc`（または `FIR_CC_AARCH64`）で実動する Linux AArch64 ELF64 を自動コンパイルします。クロスコンパイラ未導入時は導入ガイド付きでフェイルクローズします（スタブコンテナ向けに `--allow-experimental-stub` を維持；`aarch64-macos` は実験的／スタブのまま）。
  - **境界防御ツール**:
    - **`judeccaFIR security-audit <file.jds> [--json]` & `--strict-secret-entropy`**：Tier 1 オフラインビルド内の `<= 16-bit` 低エントロピー秘密定数比較を静的検出（`W4001` / `E4001`）し、`>= 64-bit` の秘密値または Tier 3 `--fir-enclave` を推奨します。
    - **Tier 3 エンクレーブ適応型プローブロックアウト（`--enclave-probe-limit N`、既定 `32`/60秒）**：ユニーク引数の総当たり列挙スイープ（例：8-bit `0..255` オラクル抽出）を検知し、通常の反復呼び出しにはペナルティを与えずに段階的な一時ロックアウト（`ERR_PROBE_LOCKOUT` / HTTP `429`）を適用します。
    - **オプトイン・タイミング異常アンチステップガード（`--anti-step` / `FIR_ANTI_STEP=1`）**：コールド `_fv_guard_*` 内の単調増加クロック検査（Linux 直接システムコール `228` / Win32 `QPC`）により、ステップ実行や重いエミュレーションによる遅延（`> 250 ms`）を検知して静かに `g_fir_ok_seal` を汚染します。
    - **正直なセキュリティ境界**：`--anti-step`・`security-audit`・`--enclave-probe-limit` は動的ステップ追跡・低エントロピー設計ミス・オラクル抽出に対する耐性を高めるものであり、ローカル RAM の物理法則や極小ドメインのオフライン総当たり数学を破ると主張するものではありません。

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
  S --> B2["実動クロスターゲット (v1.6.0)<br/>Win64 PE32+ (.exe) · AArch64 ELF64"]
  S --> B3["3 層セキュリティ & Variant Forge (v1.6.0)<br/>Poly-VM v4 (T0–T3 · 選択的仮想化 · --vm-fast · --anti-step) · Stream V5 · Enclave"]
  S --> B4["Stdlib 24 Hostcalls<br/>f64 · FS · TCP · GUI"]
```

---

## 再現可能な検証手順（Rust 不要）

### 1. `v1.6.0` スタンドアロン・コンパイラのダウンロード＆署名検証（依存は `libc.so.6` のみ）
```bash
git clone https://github.com/A2SIDE-LLC/Judecca-FIR.git
cd Judecca-FIR
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/judeccaFIR-v1.6.0-linux-x86_64.tar.gz
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt
curl -LO https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.6.0/SHA256SUMS.txt.sig
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf judeccaFIR-v1.6.0-linux-x86_64.tar.gz
./judeccaFIR --version   # -> judeccaFIR 1.6.0
# 任意: 公開 Ed25519 鍵でリリース署名を検証
./judeccaFIR sig-verify SHA256SUMS.txt SHA256SUMS.txt.sig <release-pubkey-hex>
```

### 2. プライベート変種生成（`.jvar` Mode A / Mode B）・鍛造（`--forge-seed`）& Personal Forge 分離を実証
```bash
# Variant Forge: 非公開 0600 宣言的 .jvar ブループリントを初期化（シェル実行・C 注入ゼロ）
./judeccaFIR variant-init my_secret.jvar --topology auto --hash auto --bc-framing auto --wrap-steps 6 --mix-rounds 4

# Mode A: ドロップイン .jds セキュリティ変種コンパイラをビルド（※ ./my_compiler は公開しないこと）
./judeccaFIR selfc build-standalone ./my_compiler --variant my_secret.jvar

# Mode B: 独立 B1 == B2 派生言語＆ソースツリーを生成（例: nova / .nv）
./judeccaFIR spawn-variant --variant my_secret.jvar --name nova --ext .nv --dialect auto --out-dir ./nova-lang
./nova-lang/nova migrate examples/galaga.jds -o ./nova-lang/galaga.nv

# または軽量な --forge-seed 手続き的合成を使用（※ ./my_judeccaFIR は公開しないこと）
./judeccaFIR selfc build-standalone ./my_judeccaFIR --forge-seed auto --key-out my_forge.seed
./my_judeccaFIR --version
# -> judeccaFIR 1.6.0 (forge=<8-hex>, synth=W4H128, ...)

printf '%%u8;\n:main<> -> word { 77; };\n' > /tmp/real.jud
printf '%%u8;\n:main<> -> word { 13; };\n' > /tmp/decoy.jud

SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"

./judeccaFIR forge-seal   /tmp/real.jud /tmp/decoy.jud "$SEED_A" /tmp/secret.j9
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_A" /tmp/out_a.jud   # -> 77 (正規オーナー)
./judeccaFIR forge-unseal /tmp/secret.j9 "$SEED_B" /tmp/out_b.jud   # -> 13 (サイレントデコイ)
```

### 3. 3 つのセキュリティ層でビルドする（オフライン Poly-VM v4・鍵ゼロ `FIR3`/ストリーミング V5・ネイティブ＆WASM エンクレーブ）
```bash
# Tier 1 — オフライン強化（強化ポリモーフィック VM v4 + MBA v2、直接インライン syscall、準同型アフィン・スタック）
./judeccaFIR build app.jds --fir --seed "$SEED_A" -o app_tier1
./judeccaFIR build app.jds --fir --shield=max --seed "$SEED_A" -o app_tier1_max
./judeccaFIR build examples/galaga.jds --with-stdlib --fir -o galaga_tier1

# Tier 1 (v1.5.1–v1.6.0) — 選択的関数仮想化・--vm-fast・--wrap-every-op・--anti-step & security-audit
./judeccaFIR security-audit app.jds [--json]
./judeccaFIR build app.jds --fir --strict-secret-entropy --anti-step -o app_hardened
./judeccaFIR build app.jds --fir --fir-only check_license,verify_key -o app_selective
./judeccaFIR build app.jds --fir --fir-exclude render_frame,physics_step -o app_fast_render
./judeccaFIR build app.jds --fir --vm-fast -o app_vm_fast
./my_compiler build app.jds --fir --wrap-every-op -o app_wrap_all

# Tier 2A — 外部鍵 FIR3 AEAD（バイナリ内復号鍵 0 B、既定で --key-out 必須）
./judeccaFIR build app.jds --fir --external-key --key-out app_ext.key -o app_ext
FIR_EXEC_KEY="$(cat app_ext.key)" ./app_ext

# Tier 2B — 透かし入りストリーミング V5（FBN5 Poly-VM v4 PIC .firbin、128-bit Tardos 結託耐性フィンガープリント）
./judeccaFIR firl-keygen   # X25519 サーバー鍵ペアを生成（詳細は ./judeccaFIR --help）
./judeccaFIR build app.jds --fir --fir-lease 127.0.0.1:9443 -o app_leased
FIR_USER_TOKEN="<user-token>" ./app_leased

# Tier 2C — WASM Shield V5（233 B デコイ app.wasm + FWM5 X25519 .firwasm + 128-bit Tardos フィンガープリント）
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-shield --web-out dist_web

# フォレンジック漏洩追跡（単独漏洩および 2 人結託漏洩の整数 Z スコア Z >= +3.80σ 帰属特定）
./judeccaFIR firl-trace-watermark --dump leaked.bin --key-hex "$KEY" --user-tokens-file tokens.txt

# Tier 3 — サーバー側リモート・エンクレーブ（ネイティブ／ブラウザとも機密ロジック 0 B）
./judeccaFIR build app.jds --fir-enclave --key-out enclave.key -o app_enclave
./judeccaFIR build examples/web_demo.jjs --target wasm32 --fir-enclave --web-out dist_enclave

# 実動 Windows PE32+ (.exe) & Linux AArch64 ELF64 クロスコンパイル (v1.6.0)
./judeccaFIR build app.jds --fir --shield=max --target windows-x86_64 -o app.exe   # x86_64-w64-mingw32-gcc / FIR_CC_WINDOWS を使用
./judeccaFIR build app.jds --fir --target aarch64-linux -o app_arm64              # aarch64-linux-gnu-gcc / FIR_CC_AARCH64 を使用
# クロスコンパイラ未導入時にスタブコンテナを出力する場合:
./judeccaFIR build app.jds --fir --target windows-x86_64 --allow-experimental-stub -o app_stub.exe
```

### 4. コンパイラ自身の再ビルド & Rust 0% テストの実行
```bash
make selfhost   # compiler-self/*.jud から ./judeccaFIR を再ビルド (B1 == B2)
sha256sum ./judeccaFIR
# -> 308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7
make test       # rustc/cargo 呼び出し 0 回で E2E テストを実行
```

---

## 実測ベンチマーク

### Tier 1 強化 Poly-VM + MBA v2（`20M` mod-LCG 密ループ、`v1.4.7` vs `v1.4.3`）

| VM エンジン | ネイティブ比オーバーヘッド | `v1.4.3` 比高速化 | 備考 |
|---|---:|---:|---|
| **`v1.4.7` Tier 1 強化 Poly-VM + MBA v2**（`--fir` / `--shield=max`） | **`5.7×`** | **約 `4.2×` 高速** | 64 スロット computed-goto、関数別 `HMAC-SHA256` 鍵、二重 MBA エイリアス、アフィン・スタック、`FPVM_STR` / `FPVM_HOSTCALL`（`galaga.jds` 7/7 関数） |
| `v1.4.3` 46 ハンドラ・ポリモーフィック・スタック VM（`--with-stdlib --shield=max`） | `24×` | `1.0×`（基準） | 旧単一ランナー switch ループ |

### 履歴ベースライン：起動＆復号（`gcd(48, 18) + 100`、50回中央値）

| 対象 | バイナリサイズ | 実行時間中央値 | 備考 |
|---|---:|---:|---|
| **旧 `FIR2`（`v1.4.3`–`v1.4.6` `--fir`、VM なし）** | `18.2 KB` | `0.670 ms` | 旧ホールブロブ x86-64 コンテナ（`v1.4.7` のオフライン Linux `--fir` では Tier 1 Poly-VM + MBA v2 へ置換） |
| **C（`cc -O2`）** | `15.6 KB` | `0.757 ms` | 無保護ベースライン |
| **JUDECCA CLI（`run` + 二層 `.j9` 復号）** | — | `1.193 ms` | 復号オーバーヘッド `+0.018 ms`（18 µs） |
| **Python 3** | — | `20.256 ms` | ベースライン |

> **注記:** `v1.4.7` のオフライン Linux `--fir` ビルドでは従来の自己鍵付き `FIR2` 素 x86 ラッパーは使われず、Tier 1 の 64 スロット computed-goto 強化ポリモーフィック VM + MBA v2（20M mod-LCG ループで `v1.4.3` の `24×` から `5.7×` へ高速化）へコンパイルされます。`v1.4.13` では、関数ごとの直接システムコール `TracerPid`＋`FNV-1a-64` 整合性検証をアウトオブラインのコールドガード（`_fv_guard_*`、呼び出し `#0`＋`4,096` 回ごと）へ分離し、ループ認識型のオンザフライ・キーストリーム評価（`!has_loop`）を導入したことで、ループスループットの劣化ゼロのまま再帰呼び出し時のシステムコール・ボトルネックを解消しました（`--fir --shield=max` 下での `fib(34)` が数分から数ミリ秒で完了）。さらに `v1.4.14` では、VM 内部の符号化済み自己再帰により、自己再帰する Poly-VM v4 関数を深さ `64` まで準同型符号化済みの内部フレーム（`_fr_pc`、`_fr_loc`、`_fr_lp`）で VM 内直接実行し、再帰境界での C-ABI 呼び出し／再突入オーバーヘッド、呼び出しごとの鍵再構築、および引数・戻り値の平文復号を排除しました（再帰引数と中間戻り値を端から端まで `E(v)` 形式のまま維持、内部呼び出し `16,384` 回ごとに `_fv_guard_*` を実行して `g_fir_ok_seal` と稼働中 `_A`/`_B` を汚染、終了時のフレーム消去、深さ `>= 64` で C コールスタックへ透過的にフォールバック）。`v1.4.15` では、64 スロット乱択 ISA（Tier 1 および Tier 2 PIC）内での **スーパーオペコード融合**（`loc = loc + 1`、`loc +/- CONST`、`if loc <= CONST`、`while loc_a < loc_b`）によりループ・再帰時の VM ディスパッチ負荷をさらに削減し、あわせて **6 ラウンド非線形全単射定数比較（`FPVM_BIJ_EQ`/`NE`）** と **`--forge-seed` 手続き的パイプライン合成** を導入しました。`v1.4.16` では、**`_fv_owh128`** が可逆 6 ラウンド全単射を **64 ラウンド Davies-Meyer カスタム IV SHA-256 一方向ハッシュ**（128-bit ダイジェスト、サイト固有ソルト、マスク済みラウンド定数、`--forge-seed` 合成カスタム IV）へ置き換えながらループ／再帰ベンチマークの速度低下 **`0%`** を維持し、さらにストリーミング V5 へ **128-bit Tardos 結託耐性電子透かし**（`FBN5` & `FWM5`）を導入しました。**`v1.5.0`** では、**Judecca Variant Forge（`.jvar`）** が VM を **4 種のディスパッチ・トポロジ（`T0`–`T3`）**、**4..8 段の合成符号化代数（`wrap_chain`）**、**3 種の一方向ハッシュファミリ（`H0` SHA-256 / `H1` BLAKE2s-256 / `H2` ChaCha/ARX）＋2..8 回のカスタムミックスラウンド（`mix_chain`）**、**4 種のバイトコード・フレーミング＋独自ワイヤ・マジック** へと一般化し、すべてのトポロジでスーパーオペコード・VM 内部符号化済み自己再帰・アウトオブラインのコールド `_fv_guard_*` を維持します。**`v1.5.1`** では、**境界ラップ準同型ホット ALU**（既定 ON：Variant Forge の 4..8 段 `wrap_chain` を定数・ABI・比較・呼び出し境界に維持しつつホットなスタック／ローカル ALU を準同型アフィン `E(v)` に保ち約 2.5× の変種ループ負荷を解消；`--wrap-every-op` で全 ALU ラップを復元）、**算術スーパーオペコード融合（`MUL_IMM`・`ADD_IMM_S`・`MOD_IMM`）＋検証済み分岐レス二項高速パス**（常時 ON・セキュリティ低下ゼロ）、オプトインの **`--vm-fast` / `FIR_VM_FAST=1`** エフェメラル事前デコード直接スレッド VM（暗号化即値 `E(c)`・マスク済みハンドラ・終了時 `memzero` 消去；正直なトレードオフとして実行中はスタック上に一時フレームが存在）、そして **`--fir-only` / `--fir-exclude`** 選択的関数仮想化（ホットループは素のネイティブ C 速度・機密関数のみ完全 Poly-VM＋Variant Forge；厳格なタイポ拒否と空シールド防止付き）を追加しています。**`v1.5.2`** では、`--vm-fast` に**保護下リーフヘルパー・インライン展開**（小さな純粋保護ヘルパー関数を暗号化 Poly-VM バイトコード内の保護された呼び出し元へ自動融合）および**呼び出し `#0` 封印鍵スケジュールキャッシュ**を追加し、関数を除外したり保護を弱めたりすることなく固定小数点マンデルブロ集合のようなヘルパー多用ワークロードをフル `--fir --vm-fast` のまま大幅に高速化しました。クライアント内の鍵埋め込みゼロや機密コードゼロが必要な場合は Tier 2（`--external-key` / `--fir-lease` / WASM `--fir-shield`）または Tier 3（`--fir-enclave`）を選択してください。

---

## よくある質問（FAQ）

### Q. `judeccaFIR` は本当に Rust 0% ですか？
**はい。** 公式 `v1.6.0` の `judeccaFIR` スタンドアロン・バイナリ（`--forge-seed`・`--variant` なし・公開再現検証のため全ユーザーで 100% ビット同一；`--forge-seed` や `--variant` ビルドでもシード／ブループリント別 `B1 == B2` を検証）に対するフォレンジック検証結果は以下の通りです。

| 検証項目 | 結果 |
|---|---|
| `ldd judeccaFIR` | `libc.so.6` のみ |
| `nm -C` による Rust シンボル検出（`std::`, `core::`, `alloc::`, `panicking`） | **0**（純粋な `judecca_fn_*` 関数 `865` 個） |
| `strings` による Rust 痕跡検出（`rustc`, `library/std`, `cargo`, `.rs:`） | **0** |
| 自己再ビルドの不動点（`B1 == B2`） | `sha256(B1) == sha256(B2)` = `308d6a18b7670c611a2732c0656a053ea65937593064537902556356441874a7` |
| トラップテスト（`rustc` / `cargo` を `exit 99` スタブに置換） | **呼び出し 0 回 — 全ビルド成功** |

外部ホストへの依存はシステムの C コンパイラ／リンカ（GCC や Clang などの `cc` + `libc`）です。ネイティブ Linux の `--fir` および `--with-stdlib` ビルドではコードを一時 C ファイル（`0600`）へローワリングして `cc` でコンパイル・リンクします（`--fir` では `-fno-ident -Wl,--build-id=none` を付与）。セルフホスト再ビルドでは薄い OS 境界ドライバ（`runtime/*.c`）をリンクします。歴史的な Rust ステージ 0 シードは出自証明のため [`bootstrap-rust`](https://github.com/A2SIDE-LLC/Judecca-FIR/tree/bootstrap-rust) ブランチにアーカイブされています。

### Q. オープンソースだと解析者に「無料の設計図」を渡すことになりませんか？
標準ビルドのまま配布する限りはその通りです。**Judecca Variant Forge（`.jvar`、`v1.5.0`+、`v1.5.1`–`v1.6.0` で高速化）**はまさにそのオープンソース固有の非対称性を解消するために設計されました。各ユーザーが非公開の `.jvar` ブループリントから独自の VM ディスパッチ・トポロジ（`T0`–`T3`）、4..8 段の合成符号化代数（`v1.5.1` では既定で定数・ABI・比較・呼び出し境界をラップして約 2.5× の変種ループ負荷を解消、`--wrap-every-op` で全 ALU ラップも選択可能）、カスタムハッシュファミリ（`H0`–`H2`）＋2..8 回のミックスラウンド、独自バイトコード・フレーミング＆ワイヤ・マジック（出力バイナリ内の `Judecca`/`FIR` 文字列 `0` 件）、さらに任意の方言キーワードを備えたプライベートなコンパイラ／VM／派生言語を生成することで、解析難易度を **クローズドソースのブラインド解析水準** まで引き上げます。正直な注意点：攻撃者 CPU 上でのローカル RAM 動的解析や極小ドメイン（8-bit）総当たりは依然として物理的・暗号学的限界として残ります（`v1.6.0` の `security-audit`・`--anti-step`・`--enclave-probe-limit` は低エントロピー設計ミス・動的ステップ実行・オラクル抽出に対する耐性を高めますが、その根本限界を破ると主張するものではありません）。漏洩帰属やクライアント RAM からの機密隔離が必要な場合は **Tier 2 128-bit Tardos 結託耐性電子透かし** と **Tier 3 `--fir-enclave`** を併用してください。詳細は [Judecca Variant Forge](docs/Variant-Forge.md) をご覧ください。

### Q. LLVM は使っていますか？
**いいえ。** セルフホスティング・コンパイラコアは Rust 0%・LLVM 不使用です。`compiler-self/codegen.jud` と `object.jud` が x86-64 マシン語と ELF64 リロケータブル・オブジェクトを直接生成し、`--target wasm32` は WebAssembly 1.0 を直接出力します。ネイティブ Linux の `--fir` と `--with-stdlib` ビルドは一時 C（`0600`）へローワリングし、システムの `cc`（GCC または Clang など）でコンパイルします。

### Q. おもちゃではなく実用的なプログラムも書けますか？
ファーストクラス符号付き `i64` ＆ `libm` 不要 IEEE-754 `f64`、最大 `65,536` の大型固定長配列、複数ファイル `import` ＆ 65KB 超表層対応、ファイルシステム I/O、TCP/HTTPS、60 FPS の SDL2/X11 GUI（`examples/galaga.jds`）、Vulkan 3D & OpenGL 3D パリティ（`vk3d_*` / `gl3d_*`）、実行検証済みの Linux x86-64・WebAssembly 1.0 ターゲットに加えて実動 Windows x86-64 PE32+ `.exe`・Linux AArch64 ELF64 クロスコンパイル（`x86_64-w64-mingw32-gcc` / `aarch64-linux-gnu-gcc`；macOS ARM64 は実験的・スタブ）、組み込み RFC 8032 Ed25519 署名（`sig-keygen`/`sig-sign`/`sig-verify`）、内蔵ネイティブ・コンパイラ Studio（`judeccaFIR gui`）、IDE 向け JSON 診断（`check --json`）、`security-audit`、コードフォーマッタ（`fmt`）まで、すべて `libc.so.6` のみに依存する単一バイナリに収まっています。

### Q. なぜ GitHub の言語バーに「Judecca」と表示されないのですか？
GitHub Linguist は公式辞書に登録された拡張子のみを集計します（`.jud` / `.jds` を使用する公開リポジトリが 200 件以上必要です）。登録されるまでは、1.1 MB の `.jud` コンパイラ本体はスキップされ、薄い `runtime/*.c` とシェルテストのみがカウントされます。

---

## ドキュメント

- **[GitHub Wiki](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki)** — サイドバー付きマルチページ Wiki（[Variant Forge](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Variant-Forge-ja) · [ネイティブ Studio & ウィザード](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/Native-Studio-and-Wizard-ja) · [FFI / OpenGL 3D / Vulkan](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/FFI-OpenGL-and-Vulkan-ja) · [WebAssembly & `.jjs`](https://github.com/A2SIDE-LLC/Judecca-FIR/wiki/WebAssembly-and-JJS-ja)）
- **[Getting Started](docs/Getting-Started.md)** — 前提条件、ビルド手順、60秒クイックスタート、CLI リファレンス
- **[Judecca Variant Forge（`.jvar` Mode A & Mode B）](docs/Variant-Forge.md)** — 非公開 `.jvar` ブループリント、4 種の VM ディスパッチ・トポロジ（`T0`–`T3`）、4..8 段符号化代数、3 種の一方向ハッシュファミリ＋ミックスラウンド、独自ワイヤ・マジック（`Judecca`/`FIR` 文字列 `0` 件）、完全派生言語生成＆マイグレータ
- **[Tutorials: Zero to Game](docs/Tutorials-Zero-to-Game.md)** — コピペで動く初心者向けチュートリアル 4 本（電卓 -> 25行 60 FPS GUI アプリ）
- **[JDS Language Reference](docs/JDS-Language-Reference.md)** — `.jds` の全構文、型、ループ、構造体、演算子・予約語一覧
- **[Troubleshooting & FAQ](docs/Troubleshooting-and-FAQ.md)** — よくあるエラー（`E1001`, `E2001`, `E3001`, `E3002`, `W4001`/`E4001`, `E5032`, 終了コード `5`）の即効解決集
- **[5-Tier Syntax Guide](docs/5-Tier-Syntax.md)** — `.jds`, `.jai`, `.jud`, `.j9`, Ghost ステルス、`word u64;`
- **[Personal Forge (`FIRF1`) & `--forge-seed`](docs/Personal-Forge.md)** — 構造固有プライベートコンパイラ鍛造（`--forge-seed`）、ビルダー固有 256-bit シード、二層 `.j9` 封印とドメイン結合、`--forge-state`
- **[3 層セキュリティ・ストリーミング V5・リモート・エンクレーブ](docs/FIR2-Shield-and-Server-Lease.md)** — Tier 1 Poly-VM v4 + MBA v2、Tier 2 `FIR3` / 透かし入りストリーミング V5（`FBN5`/`FWM5`、`firl-trace-watermark`）、Tier 3 ネイティブ＆WASM `--fir-enclave` RPC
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
