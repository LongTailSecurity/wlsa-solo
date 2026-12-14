namespace Solo.Core.Models;

/// <summary>
/// Input descriptor for an offline EVTX analysis run.
/// Phase C-1: placeholder. The full set of options (filters, time range,
/// MITRE coverage toggles) will be added in Phase C-2 alongside the real
/// analyzer implementation.
/// </summary>
public sealed record EvtxAnalysisRequest
{
    /// <summary>Absolute path to the .evtx file to analyze.</summary>
    public required string FilePath { get; init; }

    /// <summary>
    /// Directory where reports (HTML/CSV/JSON) will be written. Created on
    /// demand by the analyzer; callers do not need to pre-create it.
    /// </summary>
    public required string OutputDir { get; init; }

    /// <summary>
    /// When <c>true</c>, the ONNX Runtime ML stage scores each detection's
    /// underlying record and attaches the result as <c>ml_*</c> evidence keys.
    /// Phase C-3: wired to <c>OnnxThreatModelInference</c> when an
    /// <c>IThreatModelInference</c> is registered in DI; ignored otherwise.
    /// Defaults to <c>true</c> so callers opt out explicitly.
    /// </summary>
    public bool EnableMl { get; init; } = true;
}
