namespace Solo.UI.Services;

/// <summary>
/// Snapshot of the current analysis state, fired by
/// <see cref="IAnalysisJobRunner.ProgressChanged"/>. The runner does not
/// know the true byte-level progress of <c>EvtxAnalyzer</c>, so this
/// surfaces a coarse stage label plus best-effort counters.
/// </summary>
public sealed record AnalysisProgressEvent
{
    /// <summary>
    /// Coarse stage identifier. One of: <c>initializing</c>, <c>parsing</c>,
    /// <c>analyzing</c>, <c>scoring</c>, <c>saving</c>, <c>done</c>, <c>failed</c>.
    /// </summary>
    public string Stage { get; init; } = "initializing";

    /// <summary>Records read from the EVTX so far. <c>0</c> until completion.</summary>
    public int RecordsProcessed { get; init; }

    /// <summary>Detections produced so far. <c>0</c> until completion.</summary>
    public int DetectionsFound { get; init; }

    /// <summary>Optional human-readable message for the UI.</summary>
    public string? Message { get; init; }
}
