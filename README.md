# WLSA Solo (v0.1.0-beta.4)

**Windows イベントログ (.evtx) のオフライン・スタンドアロン解析＆セキュリティ診断ツール**

中小企業の IT 担当者・フォレンジック実務家・セキュリティ研究者向けの無料ポータブルツールです。
インストール不要・オフライン動作で、**この PC のワンクリック自動診断**や**外部 `.evtx` ファイルの解析**を行い、MITRE ATT&CK マッピング付きの検出結果と日本語 PDF レポートを生成します。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![.NET 8](https://img.shields.io/badge/.NET-8.0-blueviolet)](https://dotnet.microsoft.com/)
[![Build](https://github.com/LongTailSecurity/wlsa-solo/actions/workflows/build.yml/badge.svg)](https://github.com/LongTailSecurity/wlsa-solo/actions/workflows/build.yml)
[![Status: Public Beta](https://img.shields.io/badge/Release-v0.1.0--beta.4-blue)](https://github.com/LongTailSecurity/wlsa-solo/releases)

> **English Overview**: **WLSA Solo** is an open-source, offline Windows Event Log (`.evtx`) forensics and security diagnostic tool built with .NET 8 and Blazor Hybrid (WPF). It performs one-click local log scans or analyzes exported `.evtx` files using rule-based detection (Windows standard logs, Critical Events, and Sysmon), MITRE ATT&amp;CK mapping, ONNX ML inference, and PDF/CSV reporting. Event logs and results never leave your PC. Binaries are currently unsigned. See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for signing status and privacy details.

---

## デモ・ベータ版公開＆フィードバックのお願い

現在 **v0.1.0-beta.4（デモ・プレビュー版）** として公開しています。
操作性・誤検知（フォルスポジティブ）・追加してほしい検出ルール・レポートの見やすさなど、ぜひ率直なご意見をお聞かせください。

- **ご意見・ご要望・バグ報告**: [GitHub Issues](https://github.com/LongTailSecurity/wlsa-solo/issues)
- **ダウンロード (ポータブル ZIP)**: [GitHub Releases](https://github.com/LongTailSecurity/wlsa-solo/releases)

---

## 主な機能

- **この PC のワンクリック自動診断**: Security / System / PowerShell / Windows Defender / Sysmon ログを自動収集して横断解析
- **現在の状態チェック（v0.1.0-beta.3 で追加）**: ワンクリック診断のときに、実行中のプロセス・通信・ログオン中の利用者・サービスを確認し、ログで見つかった「不審なサービスの登録」と「ログイン失敗の多発」が**今も続いているか**を表示。専門家に渡すための記録も保存可能
- **外部 EVTX ファイル解析**: 「ファイルを選択」から別 PC で取得した `.evtx` ファイルを指定して解析 (Eric Zimmerman/Evtx パーサー)
- **Windows 標準ログ 19 ルール**: 監査ログ消去 (1102 / 104)、不審なサービス登録 (7045 / 4697)、スケジュールタスク作成 (4698)、アカウント追加・権限昇格、Defender の検知・無効化・除外の追加、バックアップの破壊などを検出
- **Critical Events 検出**: 4625 (ログイン失敗・ブルートフォース / Credential Stuffing) / 4624 (失敗が続いた直後のログイン成功) / 4720 (アカウント作成) / 4104 (PowerShell 不審コマンド)
- **Sysmon 解析 (8 サブアナライザ)**: EID 1, 3, 7, 10, 11, 12, 13, 14, 17, 22（LSASS アクセス、不審プロセス、DGA ドメイン、レジストリ永続化、Defender や UAC の無効化、攻撃ツールのパイプなど）
- **日本語アラート解説ガイド**: 各検出に対し「何が起きたか / なぜ注意が必要か / いま何をすべきか」を非専門家にも分かりやすく表示
- **MITRE ATT&CK マッピング & コンテキスト判定**: 時間帯・アカウント属性・ホスト情報から重要度を自動調整
- **ONNX 機械学習推論 (ON/OFF 切替可)**: scikit-learn 4 モデルアンサンブル（異常検知・挙動分析・脅威分類・リスクスコア）をオフライン実行
- **PDF レポート & CSV エクスポート**: エグゼクティブサマリ / MITRE カバレッジ / 高リスク Top 10 / 全検出一覧を 1 クリックで出力
- **SQLite 解析履歴**: 過去の解析結果をローカルに保存 (`%LOCALAPPDATA%\WLSA\Solo\solo.db`)

---

## システム要件

- **OS**: Windows 10 (1809 以降) / Windows 11 (x64)
- **WebView2 Runtime**: Microsoft Edge WebView2 Runtime（Windows 11 は標準同梱）
- **.NET ランタイム**: 不要（Releases の配布 ZIP は自己完結型バイナリのため、別途インストール不要で動作します）

---

## 使い方（ポータブル版）

1. [Releases](https://github.com/LongTailSecurity/wlsa-solo/releases) から最新の `WLSA-Solo-v0.1.0-beta.4-win-x64.zip` をダウンロードします。
2. 任意のフォルダに ZIP を展開します。
3. `WLSA.Solo.exe` を起動します。
4. メニューの **「PC 診断 / 解析」** から以下いずれかを実行します：
   - **この PC を今すぐ診断**: ローカル PC の主要ログを自動でスナップショット取得して診断
   - **ファイルを選択 → 選択ファイルを解析**: 外部から取得した `.evtx` ファイルを指定して解析
5. 解析完了後、検出一覧や詳細ガイドの確認、CSV / PDF レポートの出力ができます。

### 現在の状態チェックについて（v0.1.0-beta.3 で追加）

| 項目 | 内容 |
|------|------|
| 確認するもの | 実行中のプロセス、確立中の TCP 通信、ログオン中の利用者、サービスとドライバー |
| 確認しないもの | メモリの中身、待ち受けポート、ファイルの内容（一致した実行ファイルの SHA-256 計算を除く） |
| このチェックで履歴に残るもの | 突き合わせの結果だけ（一致したプロセスの場所と SHA-256、通信先、利用者名を含む）。取得した一覧と引数は残しません。**ログの検出には、イベントログに記録されていたコマンドが引数ごと残ります** |
| 外部への送信 | 行いません |

「専門家に渡すために保存」を押すと、選んだフォルダに 2 種類の記録を書き出します。

- **`共有用_状態記録.json`**: 引数を含みません。まずこちらだけを渡してください（PC 名・利用者名・フォルダ名・通信先は含みます）。
- **`原本_外部に送らないでください`**: 引数を含むため、パスワードなどが入っていることがあります。メールやチャットでは送らないでください。

隠れて動くマルウェアは見つけられないことがあります。裁判などで使う証拠の保全には、専門業者による作業が必要です。

### 管理者権限について

- 通常ユーザー権限のままでも起動し、外部 `.evtx` ファイルの解析や一部標準ログの診断は実行できます。
- **Security ログや Sysmon ログを含めて PC 全体を完全診断する場合**は、`WLSA.Solo.exe` を右クリック → **「管理者として実行」** で起動してください。
- コマンドの検出には、Sysmon か、Windows の「プロセス作成の監査」でコマンドラインを記録する設定が必要です。どちらもない PC では、コマンドの記録そのものが残りません。
- 普段と別の管理者アカウントで起動した場合、解析履歴はそのアカウントのものになり、これまでの履歴は表示されません（元のアカウントには残っています）。

---

## Windows SmartScreen の警告について（重要）

本ベータ版はコード署名証明書を付与していない**未署名の OSS ビルド**であるため、初回起動時に Windows Defender SmartScreen の「Windows によって PC が保護されました」画面が表示される場合があります。

- **起動方法**: 警告画面の **「詳細情報」** → **「実行」** をクリックしてください。
- **プライバシー・安全性**: WLSA Solo はオフラインで動作し、イベントログや解析結果を外部サーバーへ送信しません。ソースコードもすべて本リポジトリで公開しています。
- **画面部品の通信**: v0.1.0-beta.2 までは、画面表示に使う Microsoft Edge WebView2 が、起動時に自動で Microsoft などのサーバーへ接続していました（ログや解析結果は含みません）。v0.1.0-beta.3 でこの自動通信を止めました。WebView2 自体の更新は、Windows と Edge の仕組みが別に行います。
- **改ざんチェック (SHA-256)**: Releases ページに同梱されている `.sha256` ファイルを使い、PowerShell で整合性を確認できます。

```powershell
Get-FileHash .\WLSA-Solo-v0.1.0-beta.4-win-x64.zip -Algorithm SHA256
```

---

## ソースからのビルド方法

### 必要環境
- .NET 8.0 SDK (Windows x64)

### ビルドと起動
```powershell
dotnet build src/Solo.Hybrid/Solo.Hybrid.csproj -c Release
dotnet run --project src/Solo.Hybrid/Solo.Hybrid.csproj
```

### テスト実行
```powershell
dotnet test tests/Solo.Core.Tests/Solo.Core.Tests.csproj -c Release
```

### 自己完結型ポータブル版のビルド
```powershell
dotnet publish src/Solo.Hybrid/Solo.Hybrid.csproj -c Release -r win-x64 `
  --self-contained true `
  -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:DebugType=none `
  -p:DebugSymbols=false `
  -p:SatelliteResourceLanguages=ja
```

---

## 技術スタック

| 領域 | 採用技術 |
|------|---------|
| ランタイム | .NET 8.0 (Windows x64) |
| UI | Blazor Hybrid + WPF + WebView2 + MudBlazor 6.21.0 |
| EVTX パース | [Evtx (Eric Zimmerman)](https://github.com/EricZimmerman/Evtx) 1.5.2 |
| ML 推論 | Microsoft.ML.OnnxRuntime 1.20.1 |
| 永続化 | Microsoft.Data.Sqlite 8.0.10 + Dapper 2.1.35 |
| PDF 生成 | QuestPDF 2024.12.0 (Community License) |
| CSV 出力 | CsvHelper 33.0.1 |
| MITRE | WLSA.Common.Mitre |

---

## ライセンス

**MIT License** — 詳細は [LICENSE](LICENSE) を参照してください。

## Code Signing Policy

現在の配布ファイルには**コード署名を付けていません**。改ざんの有無は、Releases にある `.sha256` ファイルで確認してください。

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

詳細は [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) を参照してください。

---

## 貢献・フィードバック

バグ報告、検出ルールのアイデア、誤検知サンプルの共有、UI 改善の提案などを歓迎します！

- [GitHub Issues（ご意見・バグ報告）](https://github.com/LongTailSecurity/wlsa-solo/issues)
- Pull Request も歓迎しています。

## クレジット

- [EricZimmerman/Evtx](https://github.com/EricZimmerman/Evtx) — EVTX パーサー
- [MITRE ATT&CK](https://attack.mitre.org/) — 技術カタログ
- [MudBlazor](https://mudblazor.com/) — Material Design Blazor コンポーネント
- [QuestPDF](https://www.questpdf.com/) — PDF 生成
