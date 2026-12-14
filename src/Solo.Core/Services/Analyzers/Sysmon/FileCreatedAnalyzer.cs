using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 11 (FileCreate) sub-analyzer. Two main behaviours:
/// <list type="bullet">
///   <item>Executable / scripting payloads dropped into user-writable paths
///         (<c>%TEMP%</c>, <c>%APPDATA%</c>, <c>%PROGRAMDATA%</c>).</item>
///   <item>Any file written under a Startup folder (persistence).</item>
/// </list>
/// </summary>
public sealed class FileCreatedAnalyzer : ISysmonSubAnalyzer
{
    /// <inheritdoc />
    public int EventId => SysmonEventIds.FileCreate;

    private static readonly IReadOnlyList<string> MitrePersistence = new[] { "T1547.001" };
    private static readonly IReadOnlyList<string> MitreIngress = new[] { "T1105" };

    private static readonly string[] DangerousExtensions =
    {
        ".exe", ".dll", ".scr", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd",
    };

    private static readonly string[] WritablePathMarkers =
    {
        @"\appdata\local\temp\",
        @"\appdata\roaming\",
        @"\windows\temp\",
        @"\programdata\",
        @"\users\public\",
        @"\temp\",
    };

    private static readonly string[] StartupPathMarkers =
    {
        @"\start menu\programs\startup\",
        @"\microsoft\windows\start menu\programs\startup\",
    };

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var targetFilename = SysmonEventData.Get(record.EventData, "TargetFilename");
        var image = SysmonEventData.Get(record.EventData, "Image");

        if (string.IsNullOrEmpty(targetFilename))
        {
            yield break;
        }

        var lower = SysmonEventData.Normalize(targetFilename);

        // 1. Startup folder persistence — High regardless of extension.
        foreach (var marker in StartupPathMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                yield return Build(
                    record,
                    ruleId: "SYSMON_STARTUP_DROP_11",
                    severity: DetectionSeverity.High,
                    description: $"File written to Startup folder: {SysmonEventData.FileName(targetFilename)}",
                    mitre: MitrePersistence,
                    targetFilename: targetFilename,
                    image: image,
                    matchedPath: marker);
                yield break;
            }
        }

        // 2. Dangerous extension dropped into a writable directory → Medium.
        var dangerousExt = MatchExtension(lower);
        if (dangerousExt is null)
        {
            yield break;
        }

        foreach (var marker in WritablePathMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                yield return Build(
                    record,
                    ruleId: "SYSMON_TEMP_DROPPER_11",
                    severity: DetectionSeverity.Medium,
                    description:
                        $"{dangerousExt} payload dropped to {marker.Trim('\\')}: {SysmonEventData.FileName(targetFilename)}",
                    mitre: MitreIngress,
                    targetFilename: targetFilename,
                    image: image,
                    matchedPath: marker);
                yield break;
            }
        }
    }

    private static Detection Build(
        EvtxEventRecord record,
        string ruleId,
        DetectionSeverity severity,
        string description,
        IReadOnlyList<string> mitre,
        string? targetFilename,
        string? image,
        string matchedPath)
    {
        return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: SysmonEventIds.FileCreate,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: SysmonEventData.Get(record.EventData, "User") ?? record.UserName,
            Description: description,
            MitreTechniques: mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]       = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"]   = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["TargetFilename"] = targetFilename,
                ["Image"]          = image,
                ["MatchedPath"]    = matchedPath,
            });
    }

    private static string? MatchExtension(string lowerPath)
    {
        foreach (var ext in DangerousExtensions)
        {
            if (lowerPath.EndsWith(ext, StringComparison.Ordinal))
            {
                return ext;
            }
        }
        return null;
    }
}
