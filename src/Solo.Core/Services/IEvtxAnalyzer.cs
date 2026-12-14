using Solo.Core.Models;

namespace Solo.Core.Services;

/// <summary>
/// Contract for the offline EVTX analyzer used by Solo.UI.
/// Implementations live in Solo.Core (full) and a stub for Phase C-1.
/// </summary>
public interface IEvtxAnalyzer
{
    /// <summary>
    /// Analyze a single EVTX file and produce a result document.
    /// </summary>
    /// <param name="request">Input descriptor.</param>
    /// <param name="cancellationToken">Cancellation for long-running parses.</param>
    Task<EvtxAnalysisResult> AnalyzeAsync(
        EvtxAnalysisRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// 複数の EVTX ファイルを 1 つの診断ジョブとしてまとめて解析する。
    /// </summary>
    Task<EvtxAnalysisResult> AnalyzeBatchAsync(
        IReadOnlyList<string> filePaths,
        string displayName,
        bool enableMl,
        CancellationToken cancellationToken = default);
}
