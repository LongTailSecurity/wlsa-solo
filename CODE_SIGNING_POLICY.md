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

WLSA Solo does not transfer your event logs or analysis results to other networked systems.

- WLSA Solo analyzes Windows Event Log (`.evtx`) files on the local machine.
- Analysis results and history are stored locally (`%LOCALAPPDATA%\WLSA\Solo\solo.db`) and are never transmitted to external servers.
- The Microsoft Edge WebView2 component used for the user interface may contact Microsoft and other servers on startup by itself. This traffic does not include event logs or analysis results.
- External links (such as GitHub Issues for feedback) open in the user's default web browser only when explicitly clicked by the user.

---

## 日本語補足（ポリシー概要）

- 本プログラムは、イベントログや解析結果を他のネットワークシステムへ送信しません。
- 画面表示に使う Microsoft Edge WebView2 が、起動時に自動で Microsoft などのサーバーへ接続することがあります。この通信に、イベントログや解析結果は含まれません。
- イベントログの解析および結果の保存はすべてローカル環境内で完結します。
