using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// Sysmon 非導入環境の Windows 標準イベントログ（Security / System / Windows Defender）から
/// 代表的な侵入・永続化・防御回避・ランサムウェア兆候を検知するアナライザー。
/// </summary>
public sealed partial class WindowsStandardThreatAnalyzer : ICriticalEventAnalyzer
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
    };

    private static readonly string[] SuspiciousServiceTokens =
    {
        "powershell", "pwsh", "cmd.exe", "mshta", "rundll32",
        "regsvr32", "wscript", "cscript", "certutil", "bitsadmin",
        "psexec", @"\users\", @"\temp\", @"\programdata\", @"\appdata\",
    };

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

    private static readonly string[] ShadowCopyTokens =
    {
        "vssadmin delete shadows",
        "wmic shadowcopy delete",
        "bcdedit /set recoveryenabled no",
        "wbadmin delete catalog",
    };

    private static readonly Regex PowerShellEncodedRegex = PsEncodedRegex();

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
        }
    }

    /// <inheritdoc />
    public IEnumerable<Detection> Drain() => Array.Empty<Detection>();

    private static IEnumerable<Detection> AnalyzeServiceInstall(EvtxEventRecord record)
    {
        var serviceName = record.EventData.GetValueOrDefault("ServiceName") ?? "(unknown)";
        var imagePath = record.EventData.GetValueOrDefault("ImagePath") ?? string.Empty;
        var serviceType = record.EventData.GetValueOrDefault("ServiceType") ?? string.Empty;

        var isKernel = serviceType.Contains("kernel", StringComparison.OrdinalIgnoreCase);
        var matchedToken = FindFirstToken(imagePath, SuspiciousServiceTokens);
        if (!isKernel && matchedToken is null)
        {
            yield break;
        }

        var severity = isKernel || matchedToken is "powershell" or "pwsh" or "cmd.exe" or "mshta" or "psexec"
            ? DetectionSeverity.Critical
            : DetectionSeverity.High;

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

        var extra = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["NewProcessName"] = newProcess,
            ["CommandLine"] = cmdLine,
            ["ParentProcessName"] = record.EventData.GetValueOrDefault("ParentProcessName"),
        };

        if (FindFirstToken(cmdLine, ShadowCopyTokens) is not null)
        {
            yield return BuildDetection(
                record,
                ruleId: "RANSOMWARE_SHADOW_COPY_4688",
                severity: DetectionSeverity.Critical,
                description: $"Volume Shadow Copy deletion / recovery inhibition attempted: {cmdLine}",
                mitre: new[] { "T1490" },
                extraEvidence: extra);
        }

        if (haystack.Contains("mimikatz", StringComparison.OrdinalIgnoreCase) ||
            haystack.Contains("sekurlsa", StringComparison.OrdinalIgnoreCase) ||
            (haystack.Contains("procdump", StringComparison.OrdinalIgnoreCase) &&
             cmdLine.Contains("lsass", StringComparison.OrdinalIgnoreCase)))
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
            PowerShellEncodedRegex.IsMatch(cmdLine))
        {
            yield return BuildDetection(
                record,
                ruleId: "POWERSHELL_ENCODED_4688",
                severity: DetectionSeverity.High,
                description: "PowerShell executed with an encoded command payload",
                mitre: new[] { "T1059.001", "T1027" },
                extraEvidence: extra);
        }

        if ((newProcess.Contains("certutil", StringComparison.OrdinalIgnoreCase) &&
             cmdLine.Contains("-urlcache", StringComparison.OrdinalIgnoreCase)) ||
            (newProcess.Contains("mshta", StringComparison.OrdinalIgnoreCase) &&
             cmdLine.Contains("http", StringComparison.OrdinalIgnoreCase)) ||
            (newProcess.Contains("regsvr32", StringComparison.OrdinalIgnoreCase) &&
             cmdLine.Contains("/i:http", StringComparison.OrdinalIgnoreCase)) ||
            (newProcess.Contains("bitsadmin", StringComparison.OrdinalIgnoreCase) &&
             cmdLine.Contains("/transfer", StringComparison.OrdinalIgnoreCase)))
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

    [GeneratedRegex(
        @"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+['""]?[A-Za-z0-9+/=]{16,}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex PsEncodedRegex();
}
