using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 10 (ProcessAccess) sub-analyzer. Detects credential
/// dumping attempts that target <c>lsass.exe</c> with high-privilege access
/// masks (e.g. <c>0x1010</c>, <c>0x1438</c>, <c>0x1F1FFF</c>). Mirrors the
/// behaviour of the Python <c>_analyze_process_access()</c> reference.
/// </summary>
public sealed class ProcessAccessAnalyzer : ISysmonSubAnalyzer
{
    /// <summary>Access masks that are considered Critical when targeting LSASS.</summary>
    private static readonly HashSet<int> CriticalLsassMasks = new()
    {
        0x1010,   // PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
        0x1410,   // PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION
        0x1438,   // Full memory access
        0x143A,   // Full memory access with debug
        0x1FFFFF, // PROCESS_ALL_ACCESS
        0x1F1FFF, // PROCESS_ALL_ACCESS (alternative)
    };

    /// <summary>Access masks that are suspicious (High) but not catastrophic.</summary>
    private static readonly HashSet<int> HighLsassMasks = new()
    {
        0x1000, // PROCESS_QUERY_LIMITED_INFORMATION
        0x0410, // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    };

    private static readonly IReadOnlyList<string> Mitre = new[] { "T1003.001" };

    /// <inheritdoc />
    public int EventId => SysmonEventIds.ProcessAccess;

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var targetImage = SysmonEventData.Get(record.EventData, "TargetImage");
        var sourceImage = SysmonEventData.Get(record.EventData, "SourceImage");
        var grantedAccessRaw = SysmonEventData.Get(record.EventData, "GrantedAccess");
        var callTrace = SysmonEventData.Get(record.EventData, "CallTrace");

        var targetLower = SysmonEventData.Normalize(targetImage);
        if (!targetLower.Contains("lsass.exe", StringComparison.Ordinal))
        {
            // Phase C-2b only flags LSASS access; other inter-process access
            // is delegated to ProcessCreateAnalyzer / external rules.
            yield break;
        }

        var grantedAccess = ParseGrantedAccess(grantedAccessRaw);
        DetectionSeverity severity;
        string ruleId;

        if (CriticalLsassMasks.Contains(grantedAccess))
        {
            severity = DetectionSeverity.Critical;
            ruleId = "SYSMON_LSASS_FULL_ACCESS_10";
        }
        else if (HighLsassMasks.Contains(grantedAccess))
        {
            severity = DetectionSeverity.High;
            ruleId = "SYSMON_LSASS_PARTIAL_ACCESS_10";
        }
        else if (grantedAccess != 0)
        {
            // Unrecognised mask but still touches LSASS — treat as Medium.
            severity = DetectionSeverity.Medium;
            ruleId = "SYSMON_LSASS_ACCESS_10";
        }
        else
        {
            // Could not parse mask; emit a low-confidence Medium detection so
            // the analyst still sees the event without losing visibility.
            severity = DetectionSeverity.Medium;
            ruleId = "SYSMON_LSASS_ACCESS_10";
        }

        var sourceFile = SysmonEventData.FileName(sourceImage) ?? "(unknown)";
        var description =
            $"LSASS access by '{sourceFile}' with GrantedAccess={FormatHex(grantedAccess)}";

        yield return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: SysmonEventIds.ProcessAccess,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: SysmonEventData.Get(record.EventData, "SourceUser") ?? record.UserName,
            Description: description,
            MitreTechniques: Mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]      = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"]  = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["SourceImage"]   = sourceImage,
                ["TargetImage"]   = targetImage,
                ["GrantedAccess"] = grantedAccessRaw,
                ["GrantedAccessParsed"] = FormatHex(grantedAccess),
                ["CallTrace"]     = TruncateCallTrace(callTrace),
                ["SourceUser"]    = SysmonEventData.Get(record.EventData, "SourceUser"),
                ["TargetUser"]    = SysmonEventData.Get(record.EventData, "TargetUser"),
            });
    }

    private static int ParseGrantedAccess(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return 0;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed.Substring(2);
        }

        if (int.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var hex))
        {
            return hex;
        }

        return int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var dec)
            ? dec
            : 0;
    }

    private static string FormatHex(int value) =>
        "0x" + value.ToString("X", CultureInfo.InvariantCulture);

    private static string? TruncateCallTrace(string? callTrace)
    {
        if (string.IsNullOrEmpty(callTrace))
        {
            return null;
        }
        return callTrace.Length <= 512 ? callTrace : callTrace.Substring(0, 512) + "...";
    }
}
