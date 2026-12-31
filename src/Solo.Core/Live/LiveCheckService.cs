using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Solo.Core.Models;
using Solo.Core.Storage;

namespace Solo.Core.Live;

/// <summary>
/// 「現在の状態チェック」の一連の流れ（取得 → 突き合わせ → 保存）。
/// 生の一覧は DB に書かず、直近 1 回分だけをメモリに保持する。
/// </summary>
public sealed class LiveCheckService
{
    private static readonly TimeSpan HashTimeLimit = TimeSpan.FromSeconds(10);

    private readonly ILiveStateCollector _collector;
    private readonly ILiveCorrelator _correlator;
    private readonly ISoloDatabase _database;
    private readonly ILogger<LiveCheckService> _logger;
    private volatile Retained? _latest;

    private sealed record Retained(string JobId, LiveSnapshot Snapshot);

    public LiveCheckService(
        ILiveStateCollector collector,
        ILiveCorrelator correlator,
        ISoloDatabase database,
        ILogger<LiveCheckService>? logger = null)
    {
        _collector = collector ?? throw new ArgumentNullException(nameof(collector));
        _correlator = correlator ?? throw new ArgumentNullException(nameof(correlator));
        _database = database ?? throw new ArgumentNullException(nameof(database));
        _logger = logger ?? NullLogger<LiveCheckService>.Instance;
    }

    /// <summary>現在の状態を取得する。イベントログのコピーより先に呼ぶ。</summary>
    public Task<LiveSnapshot> CollectAsync(CancellationToken cancellationToken) =>
        _collector.CollectAsync(cancellationToken);

    /// <summary>
    /// 検出と突き合わせて保存する。検出の保存がすべて終わった後に呼ぶこと。
    /// 失敗してもイベントログの診断結果は有効なので、例外は投げずに記録だけ残す。
    /// </summary>
    /// <param name="jobId">検出を保存したジョブ。</param>
    /// <param name="snapshot"><see cref="CollectAsync"/> の結果。</param>
    /// <param name="detections">保存した検出。</param>
    /// <param name="unreadLogs">読めなかったイベントログ。確認できなかった範囲に加える。</param>
    public async Task CompleteAsync(
        string jobId,
        LiveSnapshot snapshot,
        IReadOnlyList<Detection> detections,
        IReadOnlyList<LiveItem>? unreadLogs = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        // 突き合わせや保存に失敗しても、取り直せない生データは利用者が書き出せるように残す。
        _latest = new Retained(jobId, snapshot);
        try
        {
            var correlations = await AddHashesAsync(_correlator.Correlate(snapshot, detections)).ConfigureAwait(false);
            await _database.SaveLiveCheckAsync(
                jobId,
                new LiveCheck(
                    snapshot.CollectedAtUtc,
                    snapshot.OsBootTimeUtc,
                    snapshot.IsElevated,
                    snapshot.Omissions
                        .Concat((unreadLogs ?? Array.Empty<LiveItem>())
                            .Select(log => new LiveOmission(log, LiveOmissionReason.Failed, 0, 0)))
                        .ToList(),
                    correlations),
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Live check failed for job {JobId}", jobId);
        }
    }

    /// <summary>そのジョブの生データ。別の診断を行った後や、アプリを開き直した後は <c>null</c>。</summary>
    public LiveSnapshot? GetRetainedSnapshot(string jobId) =>
        _latest is { } latest && latest.JobId == jobId ? latest.Snapshot : null;

    /// <summary>突き合わせで一致した実行ファイルだけ SHA-256 を計算する。</summary>
    private async Task<IReadOnlyList<LiveCorrelation>> AddHashesAsync(IReadOnlyList<LiveCorrelation> correlations)
    {
        using var limit = new CancellationTokenSource(HashTimeLimit);
        var hashes = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var results = new List<LiveCorrelation>(correlations.Count);
        foreach (var correlation in correlations)
        {
            if (correlation.Facts.GetValueOrDefault("ProcessPath") is not { Length: > 0 } path)
            {
                results.Add(correlation);
                continue;
            }
            if (!hashes.TryGetValue(path, out var hash))
            {
                hashes[path] = hash = await TryHashAsync(path, limit.Token).ConfigureAwait(false);
            }
            results.Add(correlation with
            {
                Facts = new Dictionary<string, string?>(correlation.Facts, StringComparer.Ordinal) { ["Sha256"] = hash },
            });
        }
        return results;
    }

    private async Task<string?> TryHashAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            var stream = new FileStream(
                path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, useAsync: true);
            await using (stream.ConfigureAwait(false))
            {
                return Convert.ToHexString(
                    await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            _logger.LogInformation("Could not hash a matched executable: {Reason}", ex.GetType().Name);
            return null;
        }
    }
}
