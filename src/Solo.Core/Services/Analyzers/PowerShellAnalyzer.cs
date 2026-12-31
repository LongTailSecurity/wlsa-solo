using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// EventID 4104 (PowerShell script-block logging) analyzer. Looks for
/// well-known offensive idioms (Invoke-Expression / IEX / DownloadString /
/// EncodedCommand) and base64-encoded payloads. Plain script blocks without
/// suspicious markers are intentionally <b>not</b> reported, mirroring the
/// FP-aversion stance of the Python <c>solo_analyzer</c>.
/// </summary>
public sealed partial class PowerShellAnalyzer : ICriticalEventAnalyzer
{
    private const int ScriptBlockLoggingEventId = 4104;
    private const int Base64MinLength = 200;

    /// <inheritdoc />
    public IReadOnlySet<int> SupportedEventIds { get; } =
        new HashSet<int> { ScriptBlockLoggingEventId };

    private static readonly IReadOnlyList<string> Mitre = new[] { "T1059.001" };

    private static readonly string[] SuspiciousMarkers =
    {
        "Invoke-Expression",
        "DownloadString",
        "DownloadFile",
        "EncodedCommand",
        "FromBase64String",
        "[System.Reflection.Assembly]::Load",
        "Invoke-Mimikatz",
        "Add-Type -TypeDefinition",
    };

    private static readonly (Regex Pattern, string RuleId, string Description, string[] Mitre)[] TamperRules =
    {
        (DefenderOffRegex(), "PS_DEFENDER_DISABLED_4104",
            "PowerShell turned off Windows Defender protection", new[] { "T1562.001" }),
        (AmsiBypassRegex(), "PS_AMSI_BYPASS_4104",
            "PowerShell tried to bypass malware scanning (AMSI)", new[] { "T1562.001" }),
        (ShadowCopyRegex(), "PS_SHADOW_COPY_4104",
            "PowerShell deleted volume shadow copies", new[] { "T1490" }),
    };

    private static readonly Regex Base64Block = Base64Regex();
    private static readonly Regex IexWordPattern = IexRegex();

    /// <inheritdoc />
    public IEnumerable<Detection> OnRecord(EvtxEventRecord record)
    {
        if (record.EventId != ScriptBlockLoggingEventId)
        {
            yield break;
        }

        var script = record.EventData.GetValueOrDefault("ScriptBlockText");
        if (string.IsNullOrEmpty(script))
        {
            yield break;
        }

        foreach (var (pattern, ruleId, description, mitre) in TamperRules)
        {
            if (!pattern.IsMatch(script))
            {
                continue;
            }

            yield return new Detection(
                DetectionId: Guid.NewGuid().ToString("N"),
                RuleId: ruleId,
                Severity: DetectionSeverity.High,
                EventId: ScriptBlockLoggingEventId,
                DetectedAt: record.TimeCreated,
                ComputerName: record.Computer,
                UserName: record.UserName,
                Description: description,
                MitreTechniques: mitre,
                Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["RecordId"]      = record.RecordId.ToString(CultureInfo.InvariantCulture),
                    ["EventTimeUtc"]  = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                    ["Marker"]        = Truncate(pattern.Match(script).Value, 220),
                    ["ScriptSnippet"] = Truncate(script, 220),
                    ["ScriptBlockId"] = record.EventData.GetValueOrDefault("ScriptBlockId"),
                    ["Path"]          = record.EventData.GetValueOrDefault("Path"),
                });
        }

        var matchedMarker = FindMarker(script);
        var hasBase64 = Base64Block.IsMatch(script);

        if (matchedMarker is null && !hasBase64)
        {
            yield break;
        }

        var ts = record.TimeCreated;
        var snippet = Truncate(script, 220);

        if (matchedMarker is not null)
        {
            yield return new Detection(
                DetectionId: Guid.NewGuid().ToString("N"),
                RuleId: "SUSPICIOUS_PS_4104",
                Severity: DetectionSeverity.High,
                EventId: ScriptBlockLoggingEventId,
                DetectedAt: ts,
                ComputerName: record.Computer,
                UserName: record.UserName,
                Description: $"Suspicious PowerShell pattern '{matchedMarker}' in script block",
                MitreTechniques: Mitre,
                Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["RecordId"]      = record.RecordId.ToString(CultureInfo.InvariantCulture),
                    ["EventTimeUtc"]  = ts.ToString("O", CultureInfo.InvariantCulture),
                    ["Marker"]        = matchedMarker,
                    ["ScriptSnippet"] = snippet,
                    ["ScriptBlockId"] = record.EventData.GetValueOrDefault("ScriptBlockId"),
                    ["Path"]          = record.EventData.GetValueOrDefault("Path"),
                });
        }

        if (hasBase64)
        {
            yield return new Detection(
                DetectionId: Guid.NewGuid().ToString("N"),
                RuleId: "ENCODED_PS_4104",
                Severity: DetectionSeverity.High,
                EventId: ScriptBlockLoggingEventId,
                DetectedAt: ts,
                ComputerName: record.Computer,
                UserName: record.UserName,
                Description: "PowerShell script block contains a long base64-encoded blob",
                MitreTechniques: Mitre,
                Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["RecordId"]      = record.RecordId.ToString(CultureInfo.InvariantCulture),
                    ["EventTimeUtc"]  = ts.ToString("O", CultureInfo.InvariantCulture),
                    ["ScriptSnippet"] = snippet,
                    ["ScriptBlockId"] = record.EventData.GetValueOrDefault("ScriptBlockId"),
                    ["Path"]          = record.EventData.GetValueOrDefault("Path"),
                });
        }
    }

    /// <inheritdoc />
    public IEnumerable<Detection> Drain() => Array.Empty<Detection>();

    private static string? FindMarker(string script)
    {
        foreach (var marker in SuspiciousMarkers)
        {
            if (script.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return marker;
            }
        }
        // "IEX" は単純部分一致だと無関係な英単語に誤反応するため単語境界で照合する
        if (IexWordPattern.IsMatch(script))
        {
            return "IEX";
        }
        return null;
    }

    private static string Truncate(string s, int maxLen)
    {
        if (s.Length <= maxLen)
        {
            return s;
        }
        return s.Substring(0, maxLen) + "...";
    }

    // 引数の名前だけなら、設定の確認や説明文にも出てくる。無効にする値まで一致したときだけ対象にする。
    [GeneratedRegex(
        @"\bSet-MpPreference\b[^\r\n;|]{0,300}?-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|BlockAtFirstSeen|IntrusionPreventionSystem)[\s:]+(?:\$true|1)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex DefenderOffRegex();

    [GeneratedRegex(
        @"\bamsiInitFailed\b|\bAmsiScanBuffer\b|Management\.Automation\.AmsiUtils\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex AmsiBypassRegex();

    [GeneratedRegex(
        @"\bWin32_ShadowCopy\b[^\r\n]{0,200}?(?:\.Delete\(|\bRemove-(?:WmiObject|CimInstance)\b)|\bRemove-(?:WmiObject|CimInstance)\b[^\r\n]{0,200}?\bWin32_ShadowCopy\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex ShadowCopyRegex();

    // NOTE: keep the {200,} count in sync with Base64MinLength.
    [GeneratedRegex("[A-Za-z0-9+/=]{200,}", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex Base64Regex();

    [GeneratedRegex(@"\bIEX\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex IexRegex();
}
