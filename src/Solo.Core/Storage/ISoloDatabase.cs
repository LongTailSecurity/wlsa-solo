using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Solo.Core.Live;
using Solo.Core.Models;

namespace Solo.Core.Storage;

/// <summary>
/// Persistence boundary for Solo's analysis history. Backed by SQLite via
/// <see cref="SoloDatabase"/>. Implementations must be safe to call from
/// multiple analysis runs sequentially (the analyzer treats this as a
/// fire-and-forget side-effect after each <c>AnalyzeAsync</c> call).
/// </summary>
public interface ISoloDatabase
{
    /// <summary>Ensure all tables and indexes exist; idempotent.</summary>
    Task EnsureSchemaAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Persist an <see cref="AnalysisJob"/> together with its detections in a
    /// single transaction. Replaces any existing row with the same
    /// <see cref="AnalysisJob.JobId"/>.
    /// </summary>
    Task SaveAnalysisJobAsync(
        AnalysisJob job,
        IReadOnlyList<Detection> detections,
        CancellationToken cancellationToken);

    /// <summary>Look up a job by id, or <c>null</c> when absent.</summary>
    Task<AnalysisJob?> GetAnalysisJobAsync(string jobId, CancellationToken cancellationToken);

    /// <summary>Return all detections for a given job. Empty when the job is unknown.</summary>
    Task<IReadOnlyList<Detection>> GetDetectionsAsync(string jobId, CancellationToken cancellationToken);

    /// <summary>List the most recent <paramref name="limit"/> jobs (newest first).</summary>
    Task<IReadOnlyList<AnalysisJob>> ListAnalysisJobsAsync(int limit, CancellationToken cancellationToken);

    /// <summary>Remove a job and its detections. No-op if the job does not exist.</summary>
    Task DeleteAnalysisJobAsync(string jobId, CancellationToken cancellationToken);

    /// <summary>
    /// Phase C-3: persist ML scores for a job. Replaces any existing rows
    /// with the same <c>detection_id</c>. The dictionary key is the
    /// detection id; values are the scores produced by
    /// <c>IThreatModelInference</c>.
    /// </summary>
    Task SaveMlScoresAsync(
        string jobId,
        IReadOnlyDictionary<string, MlScore> scoresByDetectionId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Phase C-3: load ML scores for a previously persisted job. Returns
    /// an empty dictionary when the job has no ML rows (legacy v1 DBs).
    /// </summary>
    Task<IReadOnlyDictionary<string, MlScore>> GetMlScoresAsync(
        string jobId, CancellationToken cancellationToken);

    /// <summary>
    /// 「現在の状態チェック」の結果を保存する。同じジョブの既存の結果は置き換える。
    /// <see cref="SaveAnalysisJobAsync"/> は検出を消して入れ直し、突き合わせ結果も連動して消えるため、
    /// 必ずその後に呼ぶこと。
    /// </summary>
    Task SaveLiveCheckAsync(string jobId, LiveCheck check, CancellationToken cancellationToken);

    /// <summary>
    /// 「現在の状態チェック」の結果を読む。外部ファイルの解析や、この機能がない版のジョブでは <c>null</c>。
    /// </summary>
    Task<LiveCheck?> GetLiveCheckAsync(string jobId, CancellationToken cancellationToken);
}
