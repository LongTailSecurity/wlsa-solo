# Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## Project Information

- **Project**: WLSA Solo
- **Repository**: https://github.com/LongTailSecurity/wlsa-solo
- **License**: [MIT License](LICENSE)
- **Build Pipeline**: [.github/workflows/build.yml](.github/workflows/build.yml)

## Code Signing Roles & Team Members

All signed binaries are built reproducibly via GitHub Actions directly from the public source repository above. Multi-Factor Authentication (MFA) is enforced on GitHub and SignPath for all maintainers.

- **Authors / Committers**: `@Masahero-PC` (Organization Owner, LongTailSecurity)
- **Reviewers**: `@Masahero-PC` (Organization Owner, LongTailSecurity)
- **Approvers**: `@Masahero-PC` (Organization Owner, LongTailSecurity)

## Privacy Policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

- WLSA Solo analyzes Windows Event Log (`.evtx`) files strictly offline on the local machine.
- Analysis results and history are stored locally (`%LOCALAPPDATA%\WLSA\Solo\solo.db`) and are never transmitted to external servers.
- External links (such as GitHub Issues for feedback) open in the user's default web browser only when explicitly clicked by the user.

---

## 日本語補足（ポリシー概要）

- 本プログラムはユーザーまたは運用者による明示的な操作（ブラウザで外部リンクを開く等）を除き、他のネットワークシステムへいかなる情報も送信しません。
- イベントログの解析および結果の保存はすべてローカル環境内で完結します。
