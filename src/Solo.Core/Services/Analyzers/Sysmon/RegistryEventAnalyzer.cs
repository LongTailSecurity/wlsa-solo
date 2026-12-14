using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 12 (key create/delete), 13 (value set), 14 (rename)
/// sub-analyzer. Recognises persistence and DLL-injection registry keys:
/// <list type="bullet">
///   <item><c>...\Run\</c> / <c>...\RunOnce\</c> → T1547.001 (Run Keys).</item>
///   <item><c>...\Image File Execution Options\</c> → T1546.012 (IFEO).</item>
///   <item><c>...\AppInit_DLLs</c> / <c>...\AppCertDlls</c> → T1546 (DLL injection).</item>
/// </list>
/// </summary>
public sealed class RegistryEventAnalyzer : ISysmonSubAnalyzer
{
    /// <inheritdoc />
    public int EventId => SysmonEventIds.RegistryValueSet;

    /// <summary>
    /// Sysmon emits three different EventIDs for registry events. We dispatch
    /// from the parent <see cref="SysmonAnalyzer"/> for all three but report
    /// the canonical 13 in detections to keep the dashboard's vocabulary stable.
    /// </summary>
    public static readonly IReadOnlySet<int> RegistryEventIds = new HashSet<int>
    {
        SysmonEventIds.RegistryEvent,
        SysmonEventIds.RegistryValueSet,
        SysmonEventIds.RegistryKeyRename,
    };

    private static readonly IReadOnlyList<string> MitreRunKey = new[] { "T1547.001" };
    private static readonly IReadOnlyList<string> MitreIfeo = new[] { "T1546.012" };
    private static readonly IReadOnlyList<string> MitreModifyRegistry = new[] { "T1112" };

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var targetObject = SysmonEventData.Get(record.EventData, "TargetObject");
        var details = SysmonEventData.Get(record.EventData, "Details");
        var image = SysmonEventData.Get(record.EventData, "Image");
        var newName = SysmonEventData.Get(record.EventData, "NewName");
        var eventType = SysmonEventData.Get(record.EventData, "EventType");

        if (string.IsNullOrEmpty(targetObject))
        {
            yield break;
        }

        var lower = SysmonEventData.Normalize(targetObject);

        // IFEO — debugger value or GlobalFlag in IFEO key → Critical.
        if (lower.Contains(@"\image file execution options\", StringComparison.Ordinal))
        {
            yield return Build(
                record,
                ruleId: "SYSMON_IFEO_HIJACK_12",
                severity: DetectionSeverity.Critical,
                description: "Registry write under Image File Execution Options key (debugger hijack)",
                mitre: MitreIfeo,
                targetObject: targetObject,
                details: details,
                image: image,
                newName: newName,
                eventType: eventType);
            yield break;
        }

        // Run / RunOnce keys → High.
        if (lower.Contains(@"\run\", StringComparison.Ordinal) ||
            lower.Contains(@"\runonce\", StringComparison.Ordinal))
        {
            yield return Build(
                record,
                ruleId: "SYSMON_RUN_KEY_13",
                severity: DetectionSeverity.High,
                description: "Persistence registry write under Run / RunOnce key",
                mitre: MitreRunKey,
                targetObject: targetObject,
                details: details,
                image: image,
                newName: newName,
                eventType: eventType);
            yield break;
        }

        // AppInit_DLLs / AppCertDlls → High (DLL injection persistence).
        if (lower.Contains(@"\appinit_dlls", StringComparison.Ordinal) ||
            lower.Contains(@"\appcertdlls", StringComparison.Ordinal))
        {
            yield return Build(
                record,
                ruleId: "SYSMON_APPINIT_DLLS_13",
                severity: DetectionSeverity.High,
                description: "Registry write to AppInit_DLLs / AppCertDlls (DLL injection persistence)",
                mitre: MitreModifyRegistry,
                targetObject: targetObject,
                details: details,
                image: image,
                newName: newName,
                eventType: eventType);
        }
    }

    private static Detection Build(
        EvtxEventRecord record,
        string ruleId,
        DetectionSeverity severity,
        string description,
        IReadOnlyList<string> mitre,
        string? targetObject,
        string? details,
        string? image,
        string? newName,
        string? eventType)
    {
        return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: record.EventId,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: SysmonEventData.Get(record.EventData, "User") ?? record.UserName,
            Description: description,
            MitreTechniques: mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]     = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"] = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["TargetObject"] = targetObject,
                ["Details"]      = details,
                ["Image"]        = image,
                ["NewName"]      = newName,
                ["EventType"]    = eventType,
            });
    }
}
