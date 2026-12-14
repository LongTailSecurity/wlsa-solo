using System.Collections.Generic;

namespace Solo.Core.Models;

/// <summary>
/// Output of a single EVTX analysis run. Phase C-2a fills in the detection
/// and MITRE-coverage producers; later phases (C-2b/C-3) will add Sysmon
/// behavior analysis, ML scoring, and persistent storage.
/// </summary>
public sealed record EvtxAnalysisResult
{
    /// <summary>Identifier used to correlate logs, reports, and UI state.</summary>
    public required string JobId { get; init; }

    /// <summary>Absolute path of the analyzed EVTX file.</summary>
    public required string FilePath { get; init; }

    /// <summary>UTC timestamp when the analyzer began processing the file.</summary>
    public DateTimeOffset StartedAt { get; init; }

    /// <summary>UTC timestamp when the analyzer finished processing the file.</summary>
    public DateTimeOffset CompletedAt { get; init; }

    /// <summary>Total number of EVTX records parsed (including those without detections).</summary>
    public int RecordsParsed { get; init; }

    /// <summary>
    /// Number of records whose Event ID is mapped in
    /// <see cref="WLSA.Common.Mitre.EventIdToTechniques"/> (i.e. "interesting"
    /// from a security-monitoring perspective). Useful as a quick health metric.
    /// </summary>
    public int CriticalEvents { get; init; }

    /// <summary>Detections produced by the rule engine.</summary>
    public IReadOnlyList<Detection> Detections { get; init; } = Array.Empty<Detection>();

    /// <summary>
    /// MITRE ATT&amp;CK coverage histogram: technique ID → number of detections
    /// that referenced that technique. Empty if no detections were produced.
    /// </summary>
    public IReadOnlyDictionary<string, int> MitreCoverage { get; init; } =
        new Dictionary<string, int>(StringComparer.Ordinal);

    /// <summary>
    /// Per-detection ML inference scores keyed by <see cref="Detection.DetectionId"/>.
    /// Empty when ML scoring was disabled or unavailable.
    /// </summary>
    public IReadOnlyDictionary<string, MlScore> MlScores { get; init; } =
        new Dictionary<string, MlScore>(StringComparer.Ordinal);

    /// <summary>Convenience: end-to-end wall-clock duration of the analysis run.</summary>
    public TimeSpan Elapsed => CompletedAt - StartedAt;
}
