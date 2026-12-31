# Code Signing Policy

**WLSA Solo binaries are currently not code-signed.** Windows SmartScreen may show a warning on first launch. Verify downloads with the `.sha256` file published on the Releases page.

現在の配布ファイルにはコード署名を付けていません。Releases ページの `.sha256` ファイルで確認してください。

## Project Information

- **Project**: WLSA Solo
- **Repository**: https://github.com/LongTailSecurity/wlsa-solo
- **License**: [MIT License](LICENSE)
- **Build Pipeline**: [.github/workflows/build.yml](.github/workflows/build.yml)

## Build and Release Roles

If code signing is introduced in the future, these roles will also apply to signing approval.

- **Authors / Committers**: `@Masahero-PC` (Organization Owner, LongTailSecurity)
- **Reviewers**: `@Masahero-PC` (Organization Owner, LongTailSecurity)
- **Approvers**: `@Masahero-PC` (Organization Owner, LongTailSecurity)

## Privacy Policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

- WLSA Solo analyzes Windows Event Log (`.evtx`) files strictly offline on the local machine.
- Analysis results and history are stored locally (`%LOCALAPPDATA%\WLSA\Solo\solo.db`) and are never transmitted to external servers.
- The live state check (added in v0.1.0-beta.3) reads the running processes, established TCP connections, logged-on sessions and services of the local machine during a one-click scan. It does not read process memory. Only the findings are stored in `solo.db`; full lists and command-line arguments are written to disk only when the user explicitly chooses to save them.
- Up to v0.1.0-beta.2, the Microsoft Edge WebView2 component used for the user interface contacted Microsoft and other servers on startup by itself. This traffic did not include event logs or results. v0.1.0-beta.3 disables it. Updates of the WebView2 Runtime itself are handled separately by Windows and Edge.
- Detections stored in `solo.db` include the commands recorded in the event logs, with their arguments.
- External links (such as GitHub Issues for feedback) open in the user's default web browser only when explicitly clicked by the user.

---

## 日本語補足（ポリシー概要）

- 本プログラムはユーザーまたは運用者による明示的な操作（ブラウザで外部リンクを開く等）を除き、他のネットワークシステムへいかなる情報も送信しません。
- 現在の状態チェック（v0.1.0-beta.3 で追加）は、ワンクリック診断のときに、この PC のプロセス・通信・ログオン中の利用者・サービスを読み取ります。メモリの中身は読みません。一覧とプログラムの引数は、利用者が保存を選んだ場合にだけファイルに書き出します。
- イベントログの解析および結果の保存はすべてローカル環境内で完結します。履歴に残る検出には、イベントログに記録されていたコマンドが引数ごと含まれます。
- v0.1.0-beta.2 までは、画面部品（WebView2）が起動時に自動で Microsoft などのサーバーへ接続していました（ログや結果は含みません）。v0.1.0-beta.3 で止めました。
