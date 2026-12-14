using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 7 (ImageLoad) sub-analyzer. Flags DLLs loaded from
/// user-writable directories (<c>%TEMP%</c>, <c>%APPDATA%</c>) and unsigned
/// DLLs loaded by trusted system binaries — the canonical DLL-side-loading
/// pattern (T1574.002).
/// </summary>
public sealed class ImageLoadedAnalyzer : ISysmonSubAnalyzer
{
    /// <inheritdoc />
    public int EventId => SysmonEventIds.ImageLoaded;

    private static readonly IReadOnlyList<string> Mitre = new[] { "T1574.002" };

    private static readonly string[] WritablePathMarkers =
    {
        @"\appdata\local\temp\",
        @"\appdata\roaming\",
        @"\users\public\",
        @"\programdata\",
        @"\windows\temp\",
        @"\temp\",
    };

    private static readonly string[] TrustedSystemBinaries =
    {
        "explorer.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "svchost.exe",
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
    };

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var image = SysmonEventData.Get(record.EventData, "Image");
        var imageLoaded = SysmonEventData.Get(record.EventData, "ImageLoaded");
        var signed = SysmonEventData.Get(record.EventData, "Signed");
        var signature = SysmonEventData.Get(record.EventData, "Signature");

        if (string.IsNullOrEmpty(imageLoaded))
        {
            yield break;
        }

        var loadedLower = SysmonEventData.Normalize(imageLoaded);
        var imageLower = SysmonEventData.Normalize(image);

        // Only DLL-style images interest us at this severity.
        if (!loadedLower.EndsWith(".dll", StringComparison.Ordinal))
        {
            yield break;
        }

        var fromWritable = false;
        foreach (var marker in WritablePathMarkers)
        {
            if (loadedLower.Contains(marker, StringComparison.Ordinal))
            {
                fromWritable = true;
                break;
            }
        }

        var loadedByTrusted = false;
        foreach (var trusted in TrustedSystemBinaries)
        {
            if (imageLower.EndsWith("\\" + trusted, StringComparison.Ordinal) ||
                imageLower.EndsWith("/" + trusted, StringComparison.Ordinal))
            {
                loadedByTrusted = true;
                break;
            }
        }

        var isUnsigned = string.Equals(signed, "false", StringComparison.OrdinalIgnoreCase);

        if (!fromWritable && !(loadedByTrusted && isUnsigned))
        {
            yield break;
        }

        var severity = (fromWritable && loadedByTrusted)
            ? DetectionSeverity.High
            : DetectionSeverity.Medium;

        var description = fromWritable
            ? $"DLL loaded from user-writable path: {SysmonEventData.FileName(imageLoaded)}"
            : $"Unsigned DLL loaded by trusted binary: {SysmonEventData.FileName(imageLoaded)}";

        yield return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: "SYSMON_DLL_SIDELOAD_7",
            Severity: severity,
            EventId: SysmonEventIds.ImageLoaded,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: SysmonEventData.Get(record.EventData, "User") ?? record.UserName,
            Description: description,
            MitreTechniques: Mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]     = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"] = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["Image"]        = image,
                ["ImageLoaded"]  = imageLoaded,
                ["Signed"]       = signed,
                ["Signature"]    = signature,
                ["FromWritable"] = fromWritable ? "true" : "false",
                ["LoadedByTrusted"] = loadedByTrusted ? "true" : "false",
            });
    }
}
