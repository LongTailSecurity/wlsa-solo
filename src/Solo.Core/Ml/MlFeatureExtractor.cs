using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Ml;

/// <summary>
/// 24-dimensional feature extractor for the ONNX-exported sklearn ensemble.
///
/// Matches the 24-feature schema used during model training:
///   6 numeric:   EventID, ProcessId, ParentProcessId, LogonType, SourcePort, DestinationPort
///   7 frequency: Computer, ProviderName, ProcessName, SubjectUserName, TargetUserName,
///                LogonProcessName, AuthenticationPackageName  (hash-based 0..1)
///   4 binary:    is_system, is_admin, is_remote_logon, is_suspicious_process
///   4 cmdline:   length (capped 1000), has_encoded_cmd, has_download, has_execution
///   3 temporal:  hour, day_of_week, is_off_hours
///
/// Known limit: the Python frequency encoder uses CPython's <c>hash()</c>,
/// which is salted and differs from <c>String.GetHashCode()</c>. The C#
/// values therefore won't be byte-identical to the training distribution,
/// but the encoding is itself only an approximation in the Python code
/// (see the comment in <c>feature_extractor._get_frequency_score</c>) so
/// this is acceptable for Phase C-3 MVP. A future hardening task is to
/// retrain with a deterministic encoder (e.g. xxHash32) shared by both runtimes.
/// </summary>
public sealed class MlFeatureExtractor : IMlFeatureExtractor
{
    /// <summary>Hard cap on cmdline_length, matching Python.</summary>
    private const float MaxCommandLineLength = 1000.0f;

    private static readonly string[] SuspiciousProcessTokens =
    {
        "powershell", "cmd", "wscript", "cscript", "regsvr32",
        "rundll32", "mshta", "certutil", "bitsadmin",
    };

    private static readonly string[] EncodedCmdTokens =
    {
        "-enc", "-e ", "-EncodedCommand", "base64", "FromBase64String",
    };

    private static readonly string[] DownloadTokens =
    {
        "download", "wget", "curl", "iwr", "Invoke-WebRequest",
        "Net.WebClient", "DownloadFile", "DownloadString",
    };

    private static readonly string[] ExecutionTokens =
    {
        "exec", "invoke", "iex", "start-process", "Start-Job",
        "Invoke-Expression", "Invoke-Command",
    };

    private static readonly string[] FrequencyFields =
    {
        "Computer",
        "ProviderName",
        "ProcessName",
        "SubjectUserName",
        "TargetUserName",
        "LogonProcessName",
        "AuthenticationPackageName",
    };

    /// <summary>
    /// Stable, ordered feature names. Must match Python column order.
    /// </summary>
    private static readonly string[] FeatureNamesArray =
    {
        "EventID", "ProcessId", "ParentProcessId", "LogonType", "SourcePort", "DestinationPort",
        "Computer_freq", "ProviderName_freq", "ProcessName_freq", "SubjectUserName_freq",
        "TargetUserName_freq", "LogonProcessName_freq", "AuthenticationPackageName_freq",
        "is_system", "is_admin", "is_remote_logon", "is_suspicious_process",
        "cmdline_length", "has_encoded_cmd", "has_download", "has_execution",
        "hour", "day_of_week", "is_off_hours",
    };

    /// <inheritdoc />
    public int FeatureCount => FeatureNamesArray.Length;

    /// <inheritdoc />
    public IReadOnlyList<string> FeatureNames => FeatureNamesArray;

    /// <inheritdoc />
    public float[] Extract(EvtxEventRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var data = record.EventData;
        var features = new float[FeatureCount];
        var i = 0;

        // --- 6 numeric ---
        // Prefer the parser-level EventId field over the EventData bag, since
        // Sysmon records often omit "EventID" inside the payload.
        features[i++] = record.EventId;
        features[i++] = ParseNumeric(data, "ProcessId");
        features[i++] = ParseNumeric(data, "ParentProcessId");
        features[i++] = ParseNumeric(data, "LogonType");
        features[i++] = ParseNumeric(data, "SourcePort");
        features[i++] = ParseNumeric(data, "DestinationPort");

        // --- 7 frequency-encoded ---
        foreach (var field in FrequencyFields)
        {
            string value;
            if (TryGet(data, field, out var v) && !string.IsNullOrEmpty(v))
            {
                value = v;
            }
            else if (string.Equals(field, "Computer", StringComparison.Ordinal) && record.Computer is not null)
            {
                value = record.Computer;
            }
            else if (string.Equals(field, "ProviderName", StringComparison.Ordinal) && record.Provider is not null)
            {
                value = record.Provider;
            }
            else
            {
                value = "UNKNOWN";
            }
            features[i++] = FrequencyScore(value);
        }

        // --- 4 binary ---
        var subjectSid = TryGet(data, "SubjectUserSid", out var sid) ? sid ?? string.Empty : string.Empty;
        features[i++] = subjectSid.Contains("S-1-5-18", StringComparison.Ordinal) ? 1.0f : 0.0f;
        features[i++] = subjectSid.Contains("S-1-5-32-544", StringComparison.Ordinal) ? 1.0f : 0.0f;

        var logonType = ParseNumeric(data, "LogonType");
        features[i++] = (logonType == 3 || logonType == 10) ? 1.0f : 0.0f;

        var image = TryGet(data, "Image", out var img) ? (img ?? string.Empty) : string.Empty;
        features[i++] = ContainsAny(image, SuspiciousProcessTokens, ignoreCase: true) ? 1.0f : 0.0f;

        // --- 4 cmdline ---
        var cmdline = TryGet(data, "CommandLine", out var cl) ? (cl ?? string.Empty) : string.Empty;
        features[i++] = Math.Min(cmdline.Length, MaxCommandLineLength);
        // has_encoded_cmd is *case-sensitive* in Python (the patterns include "-EncodedCommand"
        // verbatim), so we keep that behaviour for parity.
        features[i++] = ContainsAny(cmdline, EncodedCmdTokens, ignoreCase: false) ? 1.0f : 0.0f;
        features[i++] = ContainsAny(cmdline, DownloadTokens, ignoreCase: true) ? 1.0f : 0.0f;
        features[i++] = ContainsAny(cmdline, ExecutionTokens, ignoreCase: true) ? 1.0f : 0.0f;

        // --- 3 temporal ---
        var ts = record.TimeCreated.UtcDateTime;
        features[i++] = ts.Hour;

        // Python's datetime.weekday() has Monday=0, Sunday=6. .NET's DayOfWeek
        // has Sunday=0, so re-base.
        var pyWeekday = ((int)ts.DayOfWeek + 6) % 7;
        features[i++] = pyWeekday;

        var isWeekend = pyWeekday >= 5;
        var isNight = ts.Hour < 6 || ts.Hour > 20;
        features[i] = (isWeekend || isNight) ? 1.0f : 0.0f;

        return features;
    }

    private static bool TryGet(IReadOnlyDictionary<string, string?> data, string key, out string? value)
    {
        // EventData keys are conventionally PascalCase but we accept any case
        // so analyzer-side tweaks (e.g. lowercase "computer") still work.
        if (data.TryGetValue(key, out value))
        {
            return true;
        }
        foreach (var kv in data)
        {
            if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                value = kv.Value;
                return true;
            }
        }
        value = null;
        return false;
    }

    private static float ParseNumeric(IReadOnlyDictionary<string, string?> data, string key)
    {
        if (!TryGet(data, key, out var s) || string.IsNullOrWhiteSpace(s))
        {
            return 0.0f;
        }
        if (float.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var v))
        {
            return v;
        }
        // 0xC000006D-style hex (FailureReason/Status fields) -> 0; numeric
        // ports / pids virtually never use that form so this is a safe default.
        return 0.0f;
    }

    private static bool ContainsAny(string haystack, string[] needles, bool ignoreCase)
    {
        if (string.IsNullOrEmpty(haystack))
        {
            return false;
        }
        var cmp = ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        foreach (var n in needles)
        {
            if (haystack.Contains(n, cmp))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Hash-based frequency approximation. Mirrors the Python implementation
    /// (<c>(abs(hash(value)) % 10000) / 10000</c>) but uses
    /// <see cref="string.GetHashCode(StringComparison)"/> with
    /// <see cref="StringComparison.Ordinal"/> for deterministic results on
    /// .NET. As noted in the class doc-comment, the absolute value differs
    /// from CPython's salted hash; the encoding is treated as an approximate
    /// "ordinal" feature by the trees so the ranking signal is preserved.
    /// </summary>
    public static float FrequencyScore(string value)
    {
        if (string.IsNullOrEmpty(value) || string.Equals(value, "UNKNOWN", StringComparison.Ordinal))
        {
            return 0.0f;
        }
        // Use Math.Abs on a long to safely handle int.MinValue.
        long hash = Math.Abs((long)value.GetHashCode(StringComparison.Ordinal));
        var bucket = hash % 10000;
        var score = bucket / 10000.0f;
        return score > 1.0f ? 1.0f : score;
    }
}
