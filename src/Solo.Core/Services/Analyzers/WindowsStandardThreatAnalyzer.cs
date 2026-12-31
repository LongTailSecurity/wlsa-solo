using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// Sysmon 非導入環境の Windows 標準イベントログ（Security / System / Windows Defender）から
/// 代表的な侵入・永続化・防御回避・ランサムウェア兆候を検知するアナライザー。
/// </summary>
public sealed class WindowsStandardThreatAnalyzer : ICriticalEventAnalyzer
{
    private static readonly HashSet<int> SupportedIds = new()
    {
        104,  // System イベントログ消去
        1102, // Security 監査ログ消去
        7045, // 新規サービスインストール
        4728, // セキュリティ有効グローバルグループへのメンバー追加
        4732, // セキュリティ有効ローカルグループへのメンバー追加
        4756, // セキュリティ有効ユニバーサルグループへのメンバー追加
        4698, // スケジュールタスク作成
        4688, // プロセス作成
        5001, // Windows Defender リアルタイム保護無効化
        1116, // Windows Defender マルウェア検出
        1117, // Windows Defender マルウェア対処実施
        1118, // Windows Defender マルウェア対処失敗
        1119, // Windows Defender マルウェア対処失敗 (重大)
        4697, // サービスインストール (Security)
        4765, // SID 履歴の追加
        4766, // SID 履歴の追加の失敗
        4794, // ディレクトリサービス復元モードのパスワード設定
        5007, // Windows Defender 設定変更
        5010, // Windows Defender スパイウェア検査の無効化
        5012, // Windows Defender ウイルス検査の無効化
    };

    // 同じサービス登録が System 7045 と Security 4697 の両方に残るときの、時刻のずれの許容範囲。
    private static readonly TimeSpan ServiceDuplicateWindow = TimeSpan.FromMinutes(1);

    // ログは 1 ファイルずつ読むため、どちらが先に来ても結果が同じになるよう最後にまとめて照合する。
    private readonly List<(string Key, DateTimeOffset Time)> _services7045 = new();
    private readonly List<(string Key, Detection Detection)> _pending4697 = new();

    private static readonly string[] PrivilegedGroupNames =
    {
        "Administrators",
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Remote Desktop Users",
        "Backup Operators",
    };

    private static readonly string[] SuspiciousTaskTokens =
    {
        "powershell", "cmd.exe", "mshta", "rundll32", "regsvr32",
        "wscript", "certutil", "-enc", "http://", "https://",
        @"\users\", @"\temp\",
    };

    /// <inheritdoc />
    public IReadOnlySet<int> SupportedEventIds => SupportedIds;

    /// <inheritdoc />
    public IEnumerable<Detection> OnRecord(EvtxEventRecord record)
    {
        if (record is null)
        {
            yield break;
        }

        switch (record.EventId)
        {
            case 1102:
                yield return BuildDetection(
                    record,
                    ruleId: "AUDIT_LOG_CLEARED",
                    severity: DetectionSeverity.Critical,
                    description: "Security audit log was cleared (EventID 1102)",
                    mitre: new[] { "T1070.001" });
                break;

            case 104:
                // TerminalServices の接続イベント 104 を誤検知しないよう System チャンネル以外（TerminalServices等）を除外
                if (record.Channel is not null &&
                    record.Channel.Contains("TerminalServices", StringComparison.OrdinalIgnoreCase))
                {
                    yield break;
                }
                yield return BuildDetection(
                    record,
                    ruleId: "AUDIT_LOG_CLEARED",
                    severity: DetectionSeverity.Critical,
                    description: "Windows event log was cleared (EventID 104)",
                    mitre: new[] { "T1070.001" });
                break;

            case 7045:
                _services7045.Add((ServiceKey(record, "ImagePath"), record.TimeCreated));
                foreach (var d in AnalyzeServiceInstall(record))
                {
                    yield return d;
                }
                break;

            case 4728:
            case 4732:
            case 4756:
                foreach (var d in AnalyzePrivilegedGroupAdd(record))
                {
                    yield return d;
                }
                break;

            case 4698:
                foreach (var d in AnalyzeScheduledTask(record))
                {
                    yield return d;
                }
                break;

            case 4688:
                foreach (var d in AnalyzeProcessCreate4688(record))
                {
                    yield return d;
                }
                break;

            case 5001:
                yield return BuildDetection(
                    record,
                    ruleId: "DEFENDER_DISABLED_5001",
                    severity: DetectionSeverity.Critical,
                    description: "Windows Defender Real-Time Protection was disabled",
                    mitre: new[] { "T1562.001" });
                break;

            case 1116:
                yield return BuildDetection(
                    record,
                    ruleId: "DEFENDER_MALWARE_DETECTED_1116",
                    severity: DetectionSeverity.Critical,
                    description: "Windows Defender detected malware or suspicious software",
                    mitre: new[] { "T1204" });
                break;

            case 1117:
                yield return BuildDetection(
                    record,
                    ruleId: "DEFENDER_MALWARE_ACTION_1117",
                    severity: DetectionSeverity.High,
                    description: "Windows Defender took action against detected malware",
                    mitre: new[] { "T1204" });
                break;

            case 1118 or 1119 when IsDefender(record):
                yield return BuildDetection(
                    record,
                    ruleId: "DEFENDER_ACTION_FAILED_1118",
                    severity: DetectionSeverity.High,
                    description: $"Windows Defender failed to act on detected malware (EventID {record.EventId})",
                    mitre: new[] { "T1204" },
                    extraEvidence: Pick(record, "Threat Name", "Path", "Action Name", "Error Description"));
                break;

            case 5007 when IsDefender(record):
                if (DefenderExclusionRules.Evaluate(record.EventData.GetValueOrDefault("New Value")) is { } exclusion)
                {
                    yield return BuildDetection(
                        record,
                        ruleId: "DEFENDER_EXCLUSION_5007",
                        severity: exclusion.Severity,
                        description: $"Windows Defender exclusion added: {exclusion.Kind} '{exclusion.Target}'",
                        mitre: new[] { "T1562.001" },
                        extraEvidence: Pick(record, "Old Value", "New Value"));
                }
                break;

            case 5010 or 5012 when IsDefender(record):
                yield return BuildDetection(
                    record,
                    ruleId: "DEFENDER_SCAN_DISABLED_5010",
                    severity: DetectionSeverity.High,
                    description: $"Windows Defender malware scanning was disabled (EventID {record.EventId})",
                    mitre: new[] { "T1562.001" });
                break;

            case 4697 when IsSecurity(record):
                Hold4697(record);
                break;

            case 4765 or 4766 when IsSecurity(record):
                var target = record.EventData.GetValueOrDefault("TargetUserName");
                yield return BuildDetection(
                    record,
                    ruleId: "SID_HISTORY_ADDED_4765",
                    severity: DetectionSeverity.High,
                    description: record.EventId == 4765
                        ? $"SID history was added to account '{target}'"
                        : $"An attempt to add SID history to account '{target}' failed",
                    mitre: new[] { "T1134.005" },
                    extraEvidence: Pick(record, "SourceUserName", "TargetUserName", "SubjectUserName"));
                break;

            case 4794 when IsSecurity(record):
                yield return BuildDetection(
                    record,
                    ruleId: "DSRM_PASSWORD_SET_4794",
                    severity: DetectionSeverity.High,
                    description: "An attempt was made to set the Directory Services Restore Mode password",
                    mitre: new[] { "T1098" },
                    extraEvidence: Pick(record, "SubjectUserName", "Workstation", "Status"));
                break;
        }
    }

    /// <inheritdoc />
    public IEnumerable<Detection> Drain()
    {
        var remaining = _pending4697
            .Where(p => !_services7045.Any(s =>
                s.Key == p.Key && (s.Time - p.Detection.DetectedAt).Duration() <= ServiceDuplicateWindow))
            .Select(p => p.Detection)
            .ToList();
        Reset();
        return remaining;
    }

    /// <inheritdoc />
    public void Reset()
    {
        _services7045.Clear();
        _pending4697.Clear();
    }

    private void Hold4697(EvtxEventRecord record)
    {
        var serviceName = record.EventData.GetValueOrDefault("ServiceName") ?? "(unknown)";
        var imagePath = record.EventData.GetValueOrDefault("ServiceFileName") ?? string.Empty;
        var serviceType = record.EventData.GetValueOrDefault("ServiceType") ?? string.Empty;
        if (ServiceInstallRules.Evaluate(imagePath, serviceType) is not { } severity)
        {
            return;
        }

        _pending4697.Add((ServiceKey(record, "ServiceFileName"), BuildDetection(
            record,
            ruleId: "SUSPICIOUS_SERVICE_4697",
            severity: severity,
            description: $"Suspicious service '{serviceName}' installed ({imagePath})",
            mitre: new[] { "T1543.003" },
            extraEvidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["ServiceName"] = serviceName,
                ["ImagePath"] = imagePath,
                ["ServiceType"] = serviceType,
                ["Actor"] = record.EventData.GetValueOrDefault("SubjectUserName"),
            })));
    }

    private static string ServiceKey(EvtxEventRecord record, string pathField) =>
        ((record.EventData.GetValueOrDefault("ServiceName") ?? string.Empty).Trim() + "|" +
         (record.EventData.GetValueOrDefault(pathField) ?? string.Empty).Trim().Trim('"'))
        .ToUpperInvariant();

    // イベント ID は提供元ごとに別の意味を持つので、提供元かチャンネルを確かめる。
    private static bool IsDefender(EvtxEventRecord record) =>
        Mentions(record.Channel, "Windows Defender") || Mentions(record.Provider, "Windows Defender");

    private static bool IsSecurity(EvtxEventRecord record) =>
        string.Equals(record.Channel, "Security", StringComparison.OrdinalIgnoreCase) ||
        Mentions(record.Provider, "Security-Auditing");

    private static bool Mentions(string? text, string token) =>
        text is not null && text.Contains(token, StringComparison.OrdinalIgnoreCase);

    private static Dictionary<string, string?> Pick(EvtxEventRecord record, params string[] keys)
    {
        var picked = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            picked[key] = record.EventData.GetValueOrDefault(key);
        }
        return picked;
    }

    private static IEnumerable<Detection> AnalyzeServiceInstall(EvtxEventRecord record)
    {
        var serviceName = record.EventData.GetValueOrDefault("ServiceName") ?? "(unknown)";
        var imagePath = record.EventData.GetValueOrDefault("ImagePath") ?? string.Empty;
        var serviceType = record.EventData.GetValueOrDefault("ServiceType") ?? string.Empty;

        if (ServiceInstallRules.Evaluate(imagePath, serviceType) is not { } severity)
        {
            yield break;
        }

        var extra = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["ServiceName"] = serviceName,
            ["ImagePath"] = imagePath,
            ["ServiceType"] = serviceType,
        };

        yield return BuildDetection(
            record,
            ruleId: "SUSPICIOUS_SERVICE_7045",
            severity: severity,
            description: $"Suspicious service '{serviceName}' installed ({imagePath})",
            mitre: new[] { "T1543.003" },
            extraEvidence: extra);
    }

    private static IEnumerable<Detection> AnalyzePrivilegedGroupAdd(EvtxEventRecord record)
    {
        var groupName = record.EventData.GetValueOrDefault("TargetUserName") ?? string.Empty;
        var memberName = record.EventData.GetValueOrDefault("MemberName")
                         ?? record.EventData.GetValueOrDefault("MemberSid")
                         ?? "(unknown)";

        if (!MatchesPrivilegedGroup(groupName))
        {
            yield break;
        }

        var extra = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["GroupName"] = groupName,
            ["Member"] = memberName,
            ["Actor"] = record.EventData.GetValueOrDefault("SubjectUserName"),
        };

        yield return BuildDetection(
            record,
            ruleId: "PRIVILEGED_GROUP_ADD",
            severity: DetectionSeverity.High,
            description: $"Member '{memberName}' added to privileged group '{groupName}'",
            mitre: new[] { "T1098" },
            extraEvidence: extra);
    }

    private static IEnumerable<Detection> AnalyzeScheduledTask(EvtxEventRecord record)
    {
        var taskName = record.EventData.GetValueOrDefault("TaskName") ?? "(unknown)";
        var taskContent = record.EventData.GetValueOrDefault("TaskContent") ?? string.Empty;

        var matched = FindFirstToken(taskContent, SuspiciousTaskTokens);
        if (matched is null)
        {
            yield break;
        }

        var extra = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["TaskName"] = taskName,
            ["MatchedIndicator"] = matched,
        };

        yield return BuildDetection(
            record,
            ruleId: "SUSPICIOUS_SCHEDULED_TASK_4698",
            severity: DetectionSeverity.High,
            description: $"Suspicious scheduled task '{taskName}' created (indicator: {matched})",
            mitre: new[] { "T1053.005" },
            extraEvidence: extra);
    }

    private static IEnumerable<Detection> AnalyzeProcessCreate4688(EvtxEventRecord record)
    {
        var newProcess = record.EventData.GetValueOrDefault("NewProcessName") ?? string.Empty;
        var cmdLine = record.EventData.GetValueOrDefault("CommandLine") ?? string.Empty;
        var haystack = newProcess + " " + cmdLine;
        var threats = CommandLineRules.Evaluate(newProcess, cmdLine).ToHashSet();

        var extra = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["NewProcessName"] = newProcess,
            ["CommandLine"] = cmdLine,
            ["ParentProcessName"] = record.EventData.GetValueOrDefault("ParentProcessName"),
        };

        if (threats.Contains(CommandLineThreat.RecoveryInhibition))
        {
            yield return BuildDetection(
                record,
                ruleId: "RANSOMWARE_SHADOW_COPY_4688",
                severity: DetectionSeverity.Critical,
                description: $"Volume Shadow Copy deletion / recovery inhibition attempted: {cmdLine}",
                mitre: new[] { "T1490" },
                extraEvidence: extra);
        }

        var namesDumpTool = haystack.Contains("mimikatz", StringComparison.OrdinalIgnoreCase) ||
                            haystack.Contains("sekurlsa", StringComparison.OrdinalIgnoreCase);
        if (namesDumpTool && CommandLineRules.IsMentionOnly(newProcess, cmdLine) &&
            !newProcess.Contains("mimikatz", StringComparison.OrdinalIgnoreCase))
        {
            // 検索語など、文章として出てくるだけ。
            yield return BuildDetection(
                record,
                ruleId: "CREDENTIAL_TOOL_MENTION_4688",
                severity: DetectionSeverity.Low,
                description: $"Credential dumping tool name appears only as text in a command: {newProcess}",
                mitre: new[] { "T1003" },
                extraEvidence: extra);
        }
        else if (namesDumpTool || threats.Contains(CommandLineThreat.LsassDump))
        {
            yield return BuildDetection(
                record,
                ruleId: "CREDENTIAL_DUMP_4688",
                severity: DetectionSeverity.Critical,
                description: $"Credential dumping tool executed: {newProcess}",
                mitre: new[] { "T1003.001" },
                extraEvidence: extra);
        }

        if ((newProcess.Contains("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
             newProcess.Contains("pwsh.exe", StringComparison.OrdinalIgnoreCase)) &&
            CommandLineRules.HasEncodedPowerShellPayload(cmdLine))
        {
            yield return BuildDetection(
                record,
                ruleId: "POWERSHELL_ENCODED_4688",
                severity: DetectionSeverity.High,
                description: "PowerShell executed with an encoded command payload",
                mitre: new[] { "T1059.001", "T1027" },
                extraEvidence: extra);
        }

        if (threats.Contains(CommandLineThreat.CredentialHiveDump))
        {
            yield return BuildDetection(
                record,
                ruleId: "CREDENTIAL_HIVE_DUMP_4688",
                severity: DetectionSeverity.High,
                description: $"Registry hive holding password hashes was exported: {cmdLine}",
                mitre: new[] { "T1003.002" },
                extraEvidence: extra);
        }

        if (threats.Contains(CommandLineThreat.LolbinDownload))
        {
            yield return BuildDetection(
                record,
                ruleId: "LOLBINS_ABUSE_4688",
                severity: DetectionSeverity.High,
                description: $"Living-off-the-land binary download/execution detected: {newProcess}",
                mitre: new[] { "T1218" },
                extraEvidence: extra);
        }
    }

    private static bool MatchesPrivilegedGroup(string groupName)
    {
        if (string.IsNullOrWhiteSpace(groupName))
        {
            return false;
        }
        foreach (var g in PrivilegedGroupNames)
        {
            if (groupName.Equals(g, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static string? FindFirstToken(string text, string[] tokens)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }
        foreach (var token in tokens)
        {
            if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return token;
            }
        }
        return null;
    }

    private static Detection BuildDetection(
        EvtxEventRecord record,
        string ruleId,
        DetectionSeverity severity,
        string description,
        IReadOnlyList<string> mitre,
        Dictionary<string, string?>? extraEvidence = null)
    {
        var evidence = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["RecordId"] = record.RecordId.ToString(CultureInfo.InvariantCulture),
            ["EventTimeUtc"] = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
            ["Channel"] = record.Channel,
        };
        if (extraEvidence is not null)
        {
            foreach (var kv in extraEvidence)
            {
                evidence[kv.Key] = kv.Value;
            }
        }

        return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: record.EventId,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: record.UserName,
            Description: description,
            MitreTechniques: mitre,
            Evidence: evidence);
    }
}
