using System;

namespace Solo.Core.Models;

/// <summary>
/// Persistent record of a single analysis run. One row in
/// <c>analysis_jobs</c> per call to <see cref="Solo.Core.Services.IEvtxAnalyzer.AnalyzeAsync"/>.
/// </summary>
public sealed class AnalysisJob
{
    /// <summary>Globally unique job identifier (matches <see cref="EvtxAnalysisResult.JobId"/>).</summary>
    public required string JobId { get; init; }

    /// <summary>Absolute path of the analyzed EVTX file.</summary>
    public required string FilePath { get; init; }

    /// <summary>UTC timestamp when the run started.</summary>
    public DateTimeOffset StartedAt { get; init; }

    /// <summary>UTC timestamp when the run finished, or <c>null</c> while still running.</summary>
    public DateTimeOffset? CompletedAt { get; init; }

    /// <summary>Total number of records read from the EVTX file.</summary>
    public int RecordsParsed { get; init; }

    /// <summary>Number of records whose Event ID is mapped in <c>EventIdToTechniques</c>.</summary>
    public int CriticalEvents { get; init; }

    /// <summary>Number of <see cref="Detection"/>s emitted.</summary>
    public int DetectionCount { get; init; }

    /// <summary>End-to-end wall-clock duration. <see cref="TimeSpan.Zero"/> while running.</summary>
    public TimeSpan Elapsed { get; init; }

    /// <summary>Status string: <c>running</c>, <c>completed</c>, or <c>failed</c>.</summary>
    public string Status { get; init; } = "running";
}
