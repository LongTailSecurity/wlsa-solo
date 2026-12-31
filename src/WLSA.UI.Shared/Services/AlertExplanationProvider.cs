using WLSA.UI.Shared.Models;

namespace WLSA.UI.Shared.Services;

/// <summary>
/// 非専門家 (中小企業の IT 担当者) 向けに、アラートを
/// 「何が起きたか / なぜ注意が必要か / いま何をすべきか」の平易な日本語へ変換する。
///
/// 検知ルールの rule_id・MITRE 技術・タクティック・重大度から段階的に解決し、
/// どのアラートでも必ず何らかの説明を返す (空にならない) ことを保証する。
/// 表示上の関心事なので Blazor 層で完結し、Python API/DB には手を入れない。
/// </summary>
public sealed class AlertExplanationProvider
{
    // rule_id 完全一致の個別説明 (最優先)。攻撃が具体的で定型対処を書けるものだけ。
    private static readonly IReadOnlyDictionary<string, AlertExplanation> ByRuleId =
        new Dictionary<string, AlertExplanation>(StringComparer.OrdinalIgnoreCase)
        {
            ["RANSOMWARE_SHADOW_COPY_DELETION"] = new()
            {
                WhatHappened = "このPCで、Windowsのバックアップ(シャドウコピー)を消去するコマンドが実行されました。",
                WhyItMatters = "ランサムウェアは暗号化の直前に復元手段を破壊します。この操作は、まさにその前兆である可能性が高い危険な兆候です。",
                RecommendedActions = new[]
                {
                    "このPCをただちにネットワークから切り離す(LANケーブルを抜く / Wi-Fiを切る)。",
                    "PCの電源は切らずそのままにし、社内のセキュリティ担当者または委託先に連絡する。",
                    "同じ利用者・同じ共有フォルダを使う他のPCも念のため確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["CREDENTIAL_DUMPING_ATTEMPT"] = new()
            {
                WhatHappened = "PC内でパスワードを保持しているWindowsのプロセスやファイルにアクセスしようとするMimikatz等の手口の兆候が見つかりました。",
                WhyItMatters = "成功すると、ログイン中の利用者や管理者のパスワードが盗まれ、他のPCやサーバーへ侵入を広げられる恐れがあります。",
                RecommendedActions = new[]
                {
                    "このPCをネットワークから切り離す。",
                    "このPCでログインしていた利用者・管理者のパスワードを別の安全なPCから変更する。",
                    "セキュリティ担当者に連絡し、他PCへの侵入拡大がないか確認を依頼する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["DCSYNC_ATTACK"] = new()
            {
                WhatHappened = "ドメイン管理サーバー(Active Directory)から、全利用者のパスワード情報を複製しようとする操作が検出されました。",
                WhyItMatters = "正規の管理者以外がこれを行った場合、組織内の全アカウントのパスワードが盗まれる極めて重大な事態です。",
                RecommendedActions = new[]
                {
                    "この操作を行ったアカウントが正規のドメイン管理者・同期処理かをすぐ確認する。",
                    "心当たりがなければ、そのアカウントを無効化し、セキュリティ担当者へ緊急連絡する。",
                    "ドメイン管理者(krbtgt含む)のパスワードリセットを検討する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["UAC_BYPASS_ATTEMPT"] = new()
            {
                WhatHappened = "Windowsの「管理者権限の確認(UAC)」を回避して、勝手に管理者権限を得ようとする手口が検出されました。",
                WhyItMatters = "マルウェアがPCを完全に乗っ取るための足がかりに使われる典型的な手口です。",
                RecommendedActions = new[]
                {
                    "直前に自分が特別な操作(管理者向けツールの実行など)をしていたか思い出す。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "このPCで最近インストールしたソフトや開いた添付ファイルを確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["AUDIT_LOG_CLEARED"] = new()
            {
                WhatHappened = "Windowsのセキュリティ監査ログやイベントログが消去されました。",
                WhyItMatters = "攻撃者が不正侵入や操作の痕跡を隠すためにログを削除することがあります。",
                RecommendedActions = new[]
                {
                    "サーバーやPCのメンテナンス担当者が意図してログをクリアしたか確認する。",
                    "心当たりがなければ不正侵入の疑いが高いため、PCをネットワークから切り離す。",
                    "他のログ(Sysmon・ファイアウォール等)や同時間帯の操作履歴とあわせて調査する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SUSPICIOUS_SERVICE_7045"] = new()
            {
                WhatHappened = "不審な実行ファイルまたはユーザー領域を参照する新しいWindowsサービスが登録されました。",
                WhyItMatters = "マルウェアがPC再起動後も自動で動き続ける(永続化・裏口)ために悪用する代表的な手口です。",
                RecommendedActions = new[]
                {
                    "登録されたサービス名や実行ファイルパスに業務上インストールしたソフトの心当たりがあるか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、該当サービスを停止・削除の対象として調査する。",
                    "同じPCや共有環境に同じ不審ファイルが置かれていないか確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["PRIVILEGED_GROUP_ADD"] = new()
            {
                WhatHappened = "Administratorsなどの管理者権限を持つ特権グループにアカウントが追加されました。",
                WhyItMatters = "攻撃者が一般ユーザーアカウントに管理者権限を与え、PCやドメインを完全に支配する際によく使われます。",
                RecommendedActions = new[]
                {
                    "追加されたアカウント名と操作を行った管理者が正規の作業か確認する。",
                    "心当たりがなければ該当アカウントの特権グループ所属を解除・無効化し、パスワードを変更する。",
                    "操作元のアカウントが乗っ取られていないか不審なログイン履歴も確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["SUSPICIOUS_SCHEDULED_TASK_4698"] = new()
            {
                WhatHappened = "PowerShellや外部通信などの不審なコマンドを含むスケジュールタスクが登録されました。",
                WhyItMatters = "マルウェアが定期的に再実行されるための仕組み(永続化)としてよく悪用されます。",
                RecommendedActions = new[]
                {
                    "タスク名や実行コマンドが正規ソフトのアップデート等によるものか確認する。",
                    "心当たりがなければタスクスケジューラから該当タスクを無効化し、PCをネットワークから切り離して調査する。",
                    "実行ファイルやダウンロード先URLのアクセス履歴を確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["RANSOMWARE_SHADOW_COPY_4688"] = new()
            {
                WhatHappened = "Windowsのバックアップ(ボリュームシャドウコピー)を削除するコマンドが実行されました。",
                WhyItMatters = "ランサムウェアがファイルを暗号化する直前に復元手段を破壊する極めて危険な兆候です。",
                RecommendedActions = new[]
                {
                    "このPCをただちにネットワークから切り離す(LANケーブルを抜く / Wi-Fiを切る)。",
                    "電源は切らずそのままにし、社内のセキュリティ担当者または委託先に緊急連絡する。",
                    "同じ利用者・共有フォルダを利用する他のPCも暗号化されていないか確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["CREDENTIAL_DUMP_4688"] = new()
            {
                WhatHappened = "MimikatzやProcDump等のツールを使い、Windowsの認証情報(LSASS)を読み取ろうとする操作が検出されました。",
                WhyItMatters = "成功するとログイン中ユーザーや管理者のパスワードが盗まれ、他のPC・サーバーへ横展開される危険があります。",
                RecommendedActions = new[]
                {
                    "このPCをただちにネットワークから切り離す。",
                    "このPCでログインしていた利用者・管理者のパスワードを別の安全なPCから変更する。",
                    "セキュリティ担当者に連絡し、周辺PCへの侵入拡大がないか確認を依頼する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["CREDENTIAL_TOOL_MENTION_4688"] = new()
            {
                WhatHappened = "認証情報を盗むツールの名前が、コマンドの中に文章として出てきました。ツールが実行された記録ではありません。",
                WhyItMatters = "検索や開発の作業でもよく起こります。ただし、同じ時間帯にほかの警告があれば、合わせて確認してください。",
                RecommendedActions = new[]
                {
                    "検索や開発など、自分や担当者の作業だったか確認する。",
                    "心当たりがなければ、同じ時間帯のほかの検出を確認する。",
                },
                Urgency = ResponseUrgency.Review,
            },
            ["SYSMON_CRED_TOOL_MENTION_1"] = new()
            {
                WhatHappened = "認証情報を盗むツールの名前が、コマンドの中に文章として出てきました。ツールが実行された記録ではありません。",
                WhyItMatters = "検索や開発の作業でもよく起こります。ただし、同じ時間帯にほかの警告があれば、合わせて確認してください。",
                RecommendedActions = new[]
                {
                    "検索や開発など、自分や担当者の作業だったか確認する。",
                    "心当たりがなければ、同じ時間帯のほかの検出を確認する。",
                },
                Urgency = ResponseUrgency.Review,
            },
            ["POWERSHELL_ENCODED_4688"] = new()
            {
                WhatHappened = "内容を隠すためBase64でエンコード(難読化)されたPowerShellコマンドが実行されました。",
                WhyItMatters = "攻撃者がセキュリティ監視の目をすり抜けて悪意ある命令やダウンローダーを実行する定番手口です。",
                RecommendedActions = new[]
                {
                    "直前に管理者ツールや正規スクリプトを実行した心当たりがあるか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、Base64内容を復号して確認する。",
                    "直後に不審な通信やファイル作成が起きていないかあわせて確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["LOLBINS_ABUSE_4688"] = new()
            {
                WhatHappened = "certutilやmshta等のWindows標準ツールを使って外部からファイル取得・実行しようとする動きが検出されました。",
                WhyItMatters = "攻撃者がウイルス対策ソフトの検知を回避するため、OS標準の正規ツールを悪用する手口(LOLBins)です。",
                RecommendedActions = new[]
                {
                    "コマンドラインに含まれるURLやファイル名に正規業務の心当たりがあるか確認する。",
                    "心当たりがなければダウンロードされた可能性のあるファイルを隔離し、PCをネットワークから切り離す。",
                    "起動元プロセス(Word/Excelやブラウザ等)や不審な添付ファイルを確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["DEFENDER_DISABLED_5001"] = new()
            {
                WhatHappened = "Windows Defenderのリアルタイム保護機能が無効化されました。",
                WhyItMatters = "マルウェアがウイルス対策ソフトに阻止されずに活動するため、保護機能を強制停止させる危険な兆候です。",
                RecommendedActions = new[]
                {
                    "直前に自身や管理者が設定変更・他社セキュリティソフト導入を行っていないか確認する。",
                    "心当たりがなければすぐにリアルタイム保護を有効に戻し、PCをネットワークから切り離す。",
                    "フルスキャンおよび不審なプロセス・サービスの確認を実施する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["DEFENDER_MALWARE_DETECTED_1116"] = new()
            {
                WhatHappened = "Windows Defenderがマルウェアまたは危険なソフトウェアを検出しました。",
                WhyItMatters = "端末内に悪意あるファイルやスクリプトが存在している状態です。放置や手動復元は感染拡大につながります。",
                RecommendedActions = new[]
                {
                    "Windowsセキュリティの保護の履歴を開き、対象が完全に隔離・削除されたか確認する。",
                    "削除・隔離に失敗している場合や繰り返す場合は、PCをネットワークから切り離してスキャンを実施する。",
                    "侵入経路(直前のメール添付・ダウンロード履歴等)を確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["DEFENDER_MALWARE_ACTION_1117"] = new()
            {
                WhatHappened = "Windows Defenderが検出したマルウェアに対して駆除・隔離アクションを実行しました。",
                WhyItMatters = "一時的にブロックされていても、別のマルウェアや元の侵入経路が残っている可能性があります。",
                RecommendedActions = new[]
                {
                    "Windowsセキュリティの保護の履歴で、対処結果が「検疫済み/削除済み」になっているか確認する。",
                    "念のためオフラインスキャンまたはフルスキャンを実行する。",
                    "感染のきっかけとなったファイルやWebアクセス元を確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["BRUTE_FORCE_SUCCESS_4624"] = new()
            {
                WhatHappened = "ログインの失敗が何度も続いた直後に、同じ接続元からのログインが成功しました。",
                WhyItMatters = "パスワードを次々に試す攻撃が成功し、侵入された可能性があります。ご自身がパスワードを何度か打ち間違えた直後なら、問題ありません。",
                RecommendedActions = new[]
                {
                    "記録された時刻に、自分や利用者がパスワードを打ち間違えて入り直していないか確認する。",
                    "接続元(IPアドレス)に心当たりがなければ、PCをネットワークから切り離し、別の安全なPCからパスワードを変更する。",
                    "ログイン成功後に、アカウントの追加やソフトの導入がないか確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SUSPICIOUS_SERVICE_4697"] = new()
            {
                WhatHappened = "不審な実行ファイルまたは利用者用のフォルダーを参照する新しいWindowsサービスが登録されました。",
                WhyItMatters = "マルウェアがPCの再起動後も自動で動き続けるために使う、代表的な手口です。",
                RecommendedActions = new[]
                {
                    "サービス名と実行ファイルの場所が、最近入れたソフトのものか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "同じファイルが他のPCに置かれていないか確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["CREDENTIAL_HIVE_DUMP_4688"] = new()
            {
                WhatHappened = "Windowsがパスワード情報を保存している領域(SAM / SECURITY)を、ファイルに書き出すコマンドが実行されました。",
                WhyItMatters = "書き出したファイルから、このPCのアカウントのパスワードを解析される恐れがあります。",
                RecommendedActions = new[]
                {
                    "バックアップや調査のために、管理者が実行したものか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、このPCで使っているパスワードを別の安全なPCから変更する。",
                    "書き出されたファイルが残っていれば、触らずに場所を記録して担当者に伝える。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SYSMON_CRED_HIVE_DUMP_1"] = new()
            {
                WhatHappened = "Windowsがパスワード情報を保存している領域(SAM / SECURITY)を、ファイルに書き出すコマンドが実行されました。",
                WhyItMatters = "書き出したファイルから、このPCのアカウントのパスワードを解析される恐れがあります。",
                RecommendedActions = new[]
                {
                    "バックアップや調査のために、管理者が実行したものか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、このPCで使っているパスワードを別の安全なPCから変更する。",
                    "書き出されたファイルが残っていれば、触らずに場所を記録して担当者に伝える。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SYSMON_RANDOM_SUBDOMAIN_22"] = new()
            {
                WhatHappened = "ランダムな文字列に見えるサブドメインへの問い合わせがありました。同じ親ドメインへの問い合わせは1件にまとめています。",
                WhyItMatters = "クラウドの正規のサービスでもよく使われる形です。違う名前が次々に続く場合は、DNSを使ってデータを持ち出している可能性があります。",
                RecommendedActions = new[]
                {
                    "親ドメインと、問い合わせたプログラムに心当たりがあるか確認する。",
                    "心当たりがなく、問い合わせの件数や種類が多い場合は、セキュリティ担当者に相談する。",
                },
                Urgency = ResponseUrgency.Review,
            },
            ["SYSMON_RECOVERY_INHIBIT_1"] = new()
            {
                WhatHappened = "Windowsのバックアップ(シャドウコピー)や回復機能を使えなくするコマンドが実行されました。",
                WhyItMatters = "ランサムウェアが、ファイルを暗号化する直前に復元の手段を壊すために使う操作です。",
                RecommendedActions = new[]
                {
                    "このPCをただちにネットワークから切り離す(LANケーブルを抜く / Wi-Fiを切る)。",
                    "電源は切らずそのままにし、社内のセキュリティ担当者または委託先に緊急連絡する。",
                    "共有フォルダーや他のPCのファイルが暗号化されていないか確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["PS_SHADOW_COPY_4104"] = new()
            {
                WhatHappened = "PowerShellで、Windowsのバックアップ(シャドウコピー)を削除する処理が実行されました。",
                WhyItMatters = "ランサムウェアが、ファイルを暗号化する直前に復元の手段を壊すために使う操作です。",
                RecommendedActions = new[]
                {
                    "バックアップの整理など、管理者が意図した作業か確認する。",
                    "心当たりがなければPCをただちにネットワークから切り離し、電源は切らずに担当者へ連絡する。",
                    "共有フォルダーや他のPCのファイルが暗号化されていないか確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SYSMON_LOLBIN_DOWNLOAD_1"] = new()
            {
                WhatHappened = "certutilやmshtaなどのWindows標準ツールを使って、外部からファイルを取得・実行しようとする動きが検出されました。",
                WhyItMatters = "ウイルス対策ソフトに見つかりにくくするため、正規のツールを悪用する手口です。",
                RecommendedActions = new[]
                {
                    "コマンドに含まれるURLやファイル名に心当たりがあるか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "直前に開いた添付ファイルやリンクを確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["DEFENDER_SCAN_DISABLED_5010"] = new()
            {
                WhatHappened = "Windows Defenderのウイルス検査が無効になりました。",
                WhyItMatters = "マルウェアが見つからないように、保護を止めた可能性があります。他社のウイルス対策ソフトを入れたときにも、同じ記録が残ることがあります。",
                RecommendedActions = new[]
                {
                    "他社のウイルス対策ソフトを導入した直後か、自分で設定を変えたか確認する。",
                    "心当たりがなければ、Windowsセキュリティで保護を有効に戻し、フルスキャンを実行する。",
                    "有効に戻せない場合は、PCをネットワークから切り離して担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["SYSMON_DEFENDER_DISABLED_13"] = new()
            {
                WhatHappened = "Windows Defenderの保護を無効にする設定が、レジストリに書き込まれました。",
                WhyItMatters = "画面を通さずに保護を止めるのは、マルウェアがよく使う方法です。他社のウイルス対策ソフトを入れたときにも、同じ記録が残ることがあります。",
                RecommendedActions = new[]
                {
                    "他社のウイルス対策ソフトの導入や、会社の管理設定によるものか確認する。",
                    "心当たりがなければ、Windowsセキュリティで保護の状態を確認し、フルスキャンを実行する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["PS_DEFENDER_DISABLED_4104"] = new()
            {
                WhatHappened = "PowerShellで、Windows Defenderの保護を無効にする命令が実行されました。",
                WhyItMatters = "マルウェアが、活動する前に保護を止めるためによく使う命令です。",
                RecommendedActions = new[]
                {
                    "検証や開発のために、自分や管理者が実行したものか確認する。",
                    "心当たりがなければ、保護を有効に戻してフルスキャンを実行する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["PS_AMSI_BYPASS_4104"] = new()
            {
                WhatHappened = "PowerShellの内容をウイルス対策ソフトに見せないようにする処理が検出されました。",
                WhyItMatters = "悪意あるスクリプトが、検査を避けるために最初に行う手口です。通常の業務で使うことはほとんどありません。",
                RecommendedActions = new[]
                {
                    "セキュリティの検証や学習で、自分が実行したものか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "直前に実行したスクリプトや、開いた添付ファイルを確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["DEFENDER_EXCLUSION_5007"] = new()
            {
                WhatHappened = "Windows Defenderの検査から外すファイルやフォルダーが追加されました。",
                WhyItMatters = "除外した場所にマルウェアを置くと、見つからなくなります。開発ツールなどが、動作を速くするために追加することもあります。",
                RecommendedActions = new[]
                {
                    "追加された場所や種類が、自分で設定したもの、または導入したソフトによるものか確認する。",
                    "心当たりがなければ、Windowsセキュリティの「除外」から削除し、その場所をスキャンする。",
                    "ドライブ全体や、ダウンロード・一時フォルダーの除外は、理由がなければ外す。",
                },
                Urgency = ResponseUrgency.Review,
            },
            ["DEFENDER_ACTION_FAILED_1118"] = new()
            {
                WhatHappened = "Windows Defenderがマルウェアを見つけましたが、駆除や隔離に失敗しました。",
                WhyItMatters = "マルウェアがまだPCに残っている可能性があります。",
                RecommendedActions = new[]
                {
                    "Windowsセキュリティの「保護の履歴」で、対象のファイルと状態を確認する。",
                    "PCをネットワークから切り離し、Microsoft Defender オフライン スキャンを実行する。",
                    "繰り返す場合は、セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SYSMON_UAC_DISABLED_13"] = new()
            {
                WhatHappened = "管理者の操作の前に確認する機能(UAC)を、無効にする設定が書き込まれました。",
                WhyItMatters = "無効になると、マルウェアが確認なしで管理者の権限を使えるようになります。",
                RecommendedActions = new[]
                {
                    "ソフトの導入手順などに従って、自分や管理者が変更したものか確認する。",
                    "心当たりがなければ、UACを有効に戻してPCを再起動する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["SYSMON_UAC_BYPASS_13"] = new()
            {
                WhatHappened = "管理者の確認(UAC)を出さずに、プログラムを管理者として動かすための細工が見つかりました。",
                WhyItMatters = "マルウェアがPCを深く支配するために使う、典型的な手口です。",
                RecommendedActions = new[]
                {
                    "記録されたコマンドが、自分で設定したものか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "最近入れたソフトや、開いた添付ファイルを確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["SYSMON_WDIGEST_ENABLED_13"] = new()
            {
                WhatHappened = "ログイン中のパスワードを、読み取れる形でメモリに残す設定が有効になりました。",
                WhyItMatters = "攻撃者がこの後にパスワードを盗み取るための準備として使われます。",
                RecommendedActions = new[]
                {
                    "古い社内システムのために、管理者が設定したものか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、別の安全なPCからパスワードを変更する。",
                    "セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SYSMON_RDP_ENABLED_13"] = new()
            {
                WhatHappened = "このPCへのリモートデスクトップ接続が許可されました。",
                WhyItMatters = "離れた場所からPCを操作できるようになります。攻撃者が、侵入した後の入口として有効にすることもあります。",
                RecommendedActions = new[]
                {
                    "自分や管理者が有効にしたものか確認する。",
                    "使わない場合は、Windowsの設定でリモートデスクトップを無効に戻す。",
                    "心当たりがなければ、不審なログインがないかもあわせて確認する。",
                },
                Urgency = ResponseUrgency.Review,
            },
            ["SYSMON_ATTACK_PIPE_17"] = new()
            {
                WhatHappened = "攻撃ツールが使う名前の通信経路(名前付きパイプ)が作られました。",
                WhyItMatters = "侵入後の遠隔操作やパスワードの窃取に使われるツールが、動いている可能性があります。",
                RecommendedActions = new[]
                {
                    "セキュリティの検証や学習で、自分が使ったツールか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "記録されたプログラムの場所を控えておく。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SYSMON_PIPE_IMPERSONATION_17"] = new()
            {
                WhatHappened = "Windowsの機能になりすました通信経路(名前付きパイプ)が作られました。",
                WhyItMatters = "Windows自身の強い権限(SYSTEM)を奪い取る手口で使われます。",
                RecommendedActions = new[]
                {
                    "セキュリティの検証や学習で、自分が実行したものか確認する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "記録されたプログラムの場所を控えておく。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["SYSMON_REMOTE_EXEC_PIPE_17"] = new()
            {
                WhatHappened = "他のPCからこのPCのプログラムを動かすツール(PsExecなど)が使われました。",
                WhyItMatters = "管理作業で使う正規のツールですが、攻撃者が社内のPCへ侵入を広げるときにも使います。",
                RecommendedActions = new[]
                {
                    "システム管理者が、その時刻に作業していたか確認する。",
                    "心当たりがなければ、接続元のPCとアカウントを調べる。",
                    "不要な場合は、管理者用の共有へのアクセスを制限する。",
                },
                Urgency = ResponseUrgency.Review,
            },
            ["SID_HISTORY_ADDED_4765"] = new()
            {
                WhatHappened = "アカウントに、別のアカウントの権限を引き継ぐ情報(SID履歴)が追加されました。または、追加が試みられました。",
                WhyItMatters = "ドメインの移行作業以外で起きた場合は、管理者の権限をひそかに与える手口の可能性があります。",
                RecommendedActions = new[]
                {
                    "ドメインの移行作業中か確認する。",
                    "心当たりがなければ、対象のアカウントを無効にし、操作したアカウントを調べる。",
                    "セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["DSRM_PASSWORD_SET_4794"] = new()
            {
                WhatHappened = "ドメイン管理サーバーの、復旧用の管理者パスワードを設定する操作が行われました。",
                WhyItMatters = "攻撃者が変更すると、後からいつでもサーバーに入れる裏口になります。",
                RecommendedActions = new[]
                {
                    "サーバーの管理者が、意図して変更したものか確認する。",
                    "心当たりがなければ、操作したアカウントを無効にし、復旧用パスワードを設定し直す。",
                    "セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
        };

    // MITRE 技術 ID による説明 (rule_id 未登録時の主軸)。多数のルールを少数で網羅。
    private static readonly IReadOnlyDictionary<string, AlertExplanation> ByTechnique =
        new Dictionary<string, AlertExplanation>(StringComparer.OrdinalIgnoreCase)
        {
            ["T1486"] = new() // Data Encrypted for Impact
            {
                WhatHappened = "多数のファイルが短時間で書き換えられる、ランサムウェアの暗号化に似た活動が検出されました。",
                WhyItMatters = "ランサムウェアが実際にファイルを暗号化し始めている可能性があります。放置すると被害が急速に広がります。",
                RecommendedActions = new[]
                {
                    "このPCをただちにネットワークから切り離す。",
                    "電源は切らずにセキュリティ担当者へ連絡する。",
                    "共有フォルダやバックアップが影響を受けていないか確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["T1490"] = new() // Inhibit System Recovery
            {
                WhatHappened = "システムの復元・バックアップ機能を無効化する操作が検出されました。",
                WhyItMatters = "ランサムウェア攻撃の前段でよく行われる、復旧手段の破壊です。",
                RecommendedActions = new[]
                {
                    "このPCをネットワークから切り離す。",
                    "セキュリティ担当者に連絡する。",
                    "他のPCのバックアップが無事か確認する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["T1003"] = new() // OS Credential Dumping
            {
                WhatHappened = "PCに保存・保持されているパスワード情報を抜き取ろうとする活動が検出されました。",
                WhyItMatters = "盗まれたパスワードで他のPCやサーバーへ侵入が拡大する恐れがあります。",
                RecommendedActions = new[]
                {
                    "このPCをネットワークから切り離す。",
                    "このPCでログインしていた利用者・管理者のパスワードを変更する。",
                    "セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
            ["T1059.001"] = new() // PowerShell
            {
                WhatHappened = "PowerShellを使って、外部からの命令実行やファイルのダウンロードなど不審な操作が行われました。",
                WhyItMatters = "マルウェアは正規ツールのPowerShellを悪用して、ファイルを残さず攻撃を進めることがあります。",
                RecommendedActions = new[]
                {
                    "自分やシステム管理者が意図した操作(管理スクリプト等)かを確認する。",
                    "心当たりがなければPCをネットワークから切り離し、セキュリティ担当者に連絡する。",
                    "最近開いた添付ファイルやリンクを確認する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["T1558"] = new() // Steal or Forge Kerberos Tickets
            {
                WhatHappened = "社内認証(Kerberos)のチケットを狙う、パスワード解析につながる不審な要求が検出されました。",
                WhyItMatters = "サービスアカウントのパスワードが解析され、サーバーへの侵入に使われる恐れがあります。",
                RecommendedActions = new[]
                {
                    "この要求元のアカウント・PCが正規のものか確認する。",
                    "対象のサービスアカウントのパスワードを強固なものに変更する。",
                    "セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["T1548"] = new() // Abuse Elevation Control Mechanism
            {
                WhatHappened = "通常の確認を回避して管理者権限を得ようとする操作が検出されました。",
                WhyItMatters = "マルウェアがPCを深く支配するための手口に使われます。",
                RecommendedActions = new[]
                {
                    "自分が管理者向け操作をしたか確認する。",
                    "心当たりがなければPCを切り離し、セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Soon,
            },
            ["T1055"] = new() // Process Injection
            {
                WhatHappened = "あるプログラムが、別の正規プログラムの中に不正なコードを差し込もうとしました。",
                WhyItMatters = "マルウェアが正規プロセスに紛れて検知を逃れ、活動を続けるための手口です。",
                RecommendedActions = new[]
                {
                    "このPCをネットワークから切り離す。",
                    "セキュリティ担当者に連絡する。",
                },
                Urgency = ResponseUrgency.Immediate,
            },
        };

    // MITRE タクティック(攻撃段階)による説明。技術IDが未登録のとき使用。
    private static readonly IReadOnlyDictionary<string, AlertExplanation> ByTactic =
        new Dictionary<string, AlertExplanation>(StringComparer.OrdinalIgnoreCase)
        {
            ["Credential Access"] = Generic(
                "アカウントのパスワードや認証情報を盗もうとする活動が検出されました。",
                "盗まれると他のPC・サーバーへ侵入を広げられる恐れがあります。",
                ResponseUrgency.Soon),
            ["Impact"] = Generic(
                "データやシステムに直接的な被害を与えようとする活動が検出されました。",
                "ファイルの破壊・暗号化など、業務に影響する被害につながる可能性があります。",
                ResponseUrgency.Immediate),
            ["Privilege Escalation"] = Generic(
                "より強い権限(管理者権限など)を不正に得ようとする活動が検出されました。",
                "成功するとPC全体を支配され、被害が拡大しやすくなります。",
                ResponseUrgency.Soon),
            ["Persistence"] = Generic(
                "再起動後もマルウェアが残り続けるための仕掛け(自動起動の登録など)が検出されました。",
                "放置すると、駆除しても繰り返し復活する恐れがあります。",
                ResponseUrgency.Soon),
            ["Lateral Movement"] = Generic(
                "このPCから社内の別のPC・サーバーへ移動しようとする活動が検出されました。",
                "被害が1台から組織全体へ広がる段階の可能性があります。",
                ResponseUrgency.Soon),
            ["Defense Evasion"] = Generic(
                "セキュリティの監視やログを回避・消去しようとする活動が検出されました。",
                "攻撃の痕跡を隠すための操作で、より深刻な活動を伴うことがあります。",
                ResponseUrgency.Soon),
            ["Execution"] = Generic(
                "このPC上で不審なプログラムやコマンドが実行されました。",
                "マルウェア本体の実行や、攻撃の開始点である可能性があります。",
                ResponseUrgency.Soon),
            ["Discovery"] = Generic(
                "社内のPC・利用者・権限などの情報を探索する活動が検出されました。",
                "攻撃者が次の標的を探している偵察段階の可能性があります。",
                ResponseUrgency.Review),
            ["Command and Control"] = Generic(
                "外部の不審なサーバーと通信しようとする活動が検出されました。",
                "マルウェアが外部の指令元とつながっている可能性があります。",
                ResponseUrgency.Soon),
        };

    /// <summary>
    /// アラートの手がかりから平易な説明を解決する。必ず非nullを返す。
    /// </summary>
    public AlertExplanation Resolve(
        string? ruleId,
        IEnumerable<string>? mitreTechniqueIds,
        string? tactic,
        SeverityLevel severity)
    {
        if (!string.IsNullOrWhiteSpace(ruleId) && ByRuleId.TryGetValue(ruleId, out var byRule))
        {
            return WithBenignHint(byRule, severity);
        }

        if (mitreTechniqueIds is not null)
        {
            foreach (var raw in mitreTechniqueIds)
            {
                var tid = (raw ?? string.Empty).Trim();
                if (tid.Length == 0) continue;

                // "T1059.001" 完全一致 → 親技術 "T1059" の順に試す。
                if (ByTechnique.TryGetValue(tid, out var exact))
                {
                    return WithBenignHint(exact, severity);
                }
                var dot = tid.IndexOf('.');
                if (dot > 0 && ByTechnique.TryGetValue(tid[..dot], out var parent))
                {
                    return WithBenignHint(parent, severity);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(tactic) && ByTactic.TryGetValue(tactic.Trim(), out var byTactic))
        {
            return WithBenignHint(byTactic, severity);
        }

        return WithBenignHint(SeverityDefault(severity), severity);
    }

    // 低〜情報レベルでは「正常な操作でも起きうる」旨の安心材料を添える。
    private static AlertExplanation WithBenignHint(AlertExplanation e, SeverityLevel severity)
    {
        if (e.BenignHint is not null) return e;
        if (severity is SeverityLevel.Low or SeverityLevel.Info)
        {
            return e with
            {
                BenignHint = "重大度が低いため、正規のソフトや管理作業でも発生することがあります。" +
                             "身に覚えのある操作なら、多くの場合そのまま様子を見て問題ありません。",
            };
        }
        return e;
    }

    private static AlertExplanation Generic(string what, string why, ResponseUrgency urgency) => new()
    {
        WhatHappened = what,
        WhyItMatters = why,
        RecommendedActions = new[]
        {
            "直前に心当たりのある操作(ソフトのインストール、添付ファイルを開いた等)がないか確認する。",
            "心当たりがなければ、このPCをネットワークから切り離してセキュリティ担当者に連絡する。",
        },
        Urgency = urgency,
    };

    private static AlertExplanation SeverityDefault(SeverityLevel severity) => severity switch
    {
        SeverityLevel.Critical or SeverityLevel.High => Generic(
            "このPCで、攻撃の疑いがある重大なイベントが検出されました。",
            "重大度が高いため、実際の攻撃である可能性を想定した対応が必要です。",
            ResponseUrgency.Soon),
        SeverityLevel.Medium => Generic(
            "このPCで、注意すべきイベントが検出されました。",
            "ただちに危険とは限りませんが、内容の確認をおすすめします。",
            ResponseUrgency.Review),
        _ => new AlertExplanation
        {
            WhatHappened = "このPCで、監視対象のイベントが記録されました。",
            WhyItMatters = "重大度は低く、多くは正常な動作の範囲内です。",
            RecommendedActions = new[]
            {
                "特別な対応は不要な場合がほとんどです。",
                "同種のアラートが短時間に大量発生する場合のみ、担当者に相談してください。",
            },
            Urgency = ResponseUrgency.Informational,
        },
    };
}
