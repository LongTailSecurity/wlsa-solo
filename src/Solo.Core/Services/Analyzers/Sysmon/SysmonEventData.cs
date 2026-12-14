using System;
using System.Collections.Generic;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Helpers for reading <see cref="EvtxEventRecord.EventData"/> values used by
/// Sysmon analyzers. Sysmon emits keys in PascalCase (e.g. <c>TargetImage</c>)
/// but the <see cref="Solo.Core.Services.EvtxParser"/> stores them with the
/// case-sensitive <see cref="StringComparer.Ordinal"/>; some EVTX exporters
/// lower-case the keys, so all reads here go through case-insensitive lookup.
/// </summary>
internal static class SysmonEventData
{
    /// <summary>Read a value tolerantly (case-insensitive lookup, returns null when absent).</summary>
    public static string? Get(IReadOnlyDictionary<string, string?> data, string key)
    {
        if (data is null)
        {
            return null;
        }

        // Fast path: try the exact key first to avoid building a dictionary copy.
        if (data.TryGetValue(key, out var value) && !string.IsNullOrEmpty(value))
        {
            return value;
        }

        foreach (var kv in data)
        {
            if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(kv.Value))
            {
                return kv.Value;
            }
        }

        return null;
    }

    /// <summary>True when <paramref name="record"/> originated from Sysmon.</summary>
    public static bool IsSysmonRecord(EvtxEventRecord record)
    {
        if (record is null)
        {
            return false;
        }

        if (!string.IsNullOrEmpty(record.Provider) &&
            record.Provider.Contains("Sysmon", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrEmpty(record.Channel) &&
            record.Channel.Contains("Sysmon", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Normalise a Windows path-like value: returns the lower-cased absolute
    /// path, or the empty string if <paramref name="value"/> is null/blank.
    /// </summary>
    public static string Normalize(string? value) =>
        string.IsNullOrWhiteSpace(value) ? string.Empty : value.Trim().ToLowerInvariant();

    /// <summary>Extract the file name component (post last <c>\</c> or <c>/</c>).</summary>
    public static string FileName(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return string.Empty;
        }
        var slash = path.LastIndexOfAny(new[] { '\\', '/' });
        return slash >= 0 && slash < path.Length - 1
            ? path.Substring(slash + 1)
            : path;
    }
}
