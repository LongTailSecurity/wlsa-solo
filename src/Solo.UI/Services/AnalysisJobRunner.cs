using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Solo.Core.Live;
using Solo.Core.Models;
using Solo.Core.Services;
using Solo.Core.Storage;

namespace Solo.UI.Services;

/// <summary>
/// Thin orchestration layer over <see cref="IEvtxAnalyzer"/>. Responsible for:
/// <list type="bullet">
///   <item>Serialising access (one job at a time).</item>
///   <item>Surfacing coarse progress events the UI can display.</item>
///   <item>Persisting the completed run via <see cref="ISoloDatabase"/>.</item>
/// </list>
/// </summary>
public sealed class AnalysisJobRunner : IAnalysisJobRunner
{
    private readonly IEvtxAnalyzer _analyzer;
    private readonly ISoloDatabase _database;
    private readonly LiveCheckService _liveCheck;
    private readonly ILogger<AnalysisJobRunner> _logger;
    private readonly object _gate = new();
    private int _isRunning;

    public AnalysisJobRunner(
        IEvtxAnalyzer analyzer,
        ISoloDatabase database,
        LiveCheckService liveCheck,
        ILogger<AnalysisJobRunner> logger)
    {
        _analyzer = analyzer ?? throw new ArgumentNullException(nameof(analyzer));
        _database = database ?? throw new ArgumentNullException(nameof(database));
        _liveCheck = liveCheck ?? throw new ArgumentNullException(nameof(liveCheck));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public event EventHandler<AnalysisProgressEvent>? ProgressChanged;

    public bool IsRunning => Volatile.Read(ref _isRunning) == 1;

    public AnalysisProgressEvent? CurrentProgress { get; private set; }

    public async Task<EvtxAnalysisResult?> RunAsync(
        string filePath,
        bool enableMl,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("filePath is required", nameof(filePath));
        }

        var outputDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WLSA", "Solo", "reports");
        Directory.CreateDirectory(outputDir);

        return await ExecuteWithProgressAsync(
            enableMl,
            () => _analyzer.AnalyzeAsync(
                new EvtxAnalysisRequest
                {
                    FilePath = filePath,
                    OutputDir = outputDir,
                    EnableMl = enableMl,
                },
                cancellationToken),
            filePath,
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<LocalScanOutcome> RunLocalPcScanAsync(
        bool enableMl,
        CancellationToken cancellationToken)
    {
        if (Interlocked.CompareExchange(ref _isRunning, 1, 0) != 0)
        {
            throw new InvalidOperationException("A job is already running.");
        }

        try
        {
            Publish(new AnalysisProgressEvent
            {
                Stage = "initializing",
                Message = "この PC の現在の状態を確認中...",
            });

            // 通信やプロセスは時間とともに消えるため、ログのコピーより先に取得する。
            var liveSnapshot = await _liveCheck.CollectAsync(cancellationToken).ConfigureAwait(false);

            Publish(new AnalysisProgressEvent
            {
                Stage = "initializing",
                Message = "この PC のイベントログを収集中...",
            });

            using var snapshot = await Task.Run(
                () => LocalEventLogScanner.CreateSnapshots(),
                cancellationToken).ConfigureAwait(false);

            if (snapshot.Snapshots.Count == 0)
            {
                var reason = snapshot.SkippedForPermission.Count > 0
                    ? "読み取れるログがありませんでした。WLSA Solo を右クリック →「管理者として実行」で起動してください。"
                    : "診断対象の Windows イベントログが見つかりませんでした。";
                Publish(new AnalysisProgressEvent
                {
                    Stage = "failed",
                    Message = reason,
                });
                return new LocalScanOutcome
                {
                    SkippedForPermission = snapshot.SkippedForPermission,
                    ErrorMessage = reason,
                };
            }

            var scannedNames = snapshot.Snapshots.Select(s => s.DisplayName).ToList();
            var unreadLogs = new[] { ("System", LiveItem.SystemLog), ("Security", LiveItem.SecurityLog) }
                .Where(log => !scannedNames.Contains(log.Item1))
                .Select(log => log.Item2)
                .ToList();
            var snapshotPaths = snapshot.Snapshots.Select(s => s.SnapshotPath).ToList();
            var displayName = $"このPCの自動診断 ({string.Join(", ", scannedNames)})";

            var result = await RunCorePipelineAsync(
                enableMl,
                () => _analyzer.AnalyzeBatchAsync(snapshotPaths, displayName, enableMl, cancellationToken),
                displayName,
                cancellationToken,
                onSaved: r => _liveCheck.CompleteAsync(r.JobId, liveSnapshot, r.Detections, unreadLogs)).ConfigureAwait(false);

            return new LocalScanOutcome
            {
                Result = result,
                ScannedLogs = scannedNames,
                SkippedForPermission = snapshot.SkippedForPermission,
                ErrorMessage = result is null ? CurrentProgress?.Message : null,
            };
        }
        catch (OperationCanceledException)
        {
            Publish(new AnalysisProgressEvent
            {
                Stage = "failed",
                Message = "キャンセルされました",
            });
            return new LocalScanOutcome { ErrorMessage = "キャンセルされました" };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Local PC scan failed");
            Publish(new AnalysisProgressEvent
            {
                Stage = "failed",
                Message = $"エラー: {ex.Message}",
            });
            return new LocalScanOutcome { ErrorMessage = ex.Message };
        }
        finally
        {
            Interlocked.Exchange(ref _isRunning, 0);
        }
    }

    private async Task<EvtxAnalysisResult?> ExecuteWithProgressAsync(
        bool enableMl,
        Func<Task<EvtxAnalysisResult>> work,
        string label,
        CancellationToken cancellationToken)
    {
        if (Interlocked.CompareExchange(ref _isRunning, 1, 0) != 0)
        {
            throw new InvalidOperationException("A job is already running.");
        }

        try
        {
            Publish(new AnalysisProgressEvent
            {
                Stage = "initializing",
                Message = "ジョブを準備中...",
            });

            return await RunCorePipelineAsync(enableMl, work, label, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Exchange(ref _isRunning, 0);
        }
    }

    private async Task<EvtxAnalysisResult?> RunCorePipelineAsync(
        bool enableMl,
        Func<Task<EvtxAnalysisResult>> work,
        string label,
        CancellationToken cancellationToken,
        Func<EvtxAnalysisResult, Task>? onSaved = null)
    {
        var stagePulse = new[] { "parsing", "analyzing", "scoring" };
        var pulseIndex = 0;
        using var pulseTimer = new Timer(_ =>
        {
            try
            {
                var stage = stagePulse[pulseIndex % stagePulse.Length];
                pulseIndex++;
                Publish(new AnalysisProgressEvent
                {
                    Stage = stage,
                    Message = stage switch
                    {
                        "parsing" => "EVTX レコードを読み取り中...",
                        "analyzing" => "ルールエンジンを実行中...",
                        "scoring" => enableMl ? "ML 推論で評価中..." : "ルール検出を集計中...",
                        _ => null,
                    },
                });
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Progress timer tick failed (non-fatal).");
            }
        }, null, dueTime: TimeSpan.FromMilliseconds(250), period: TimeSpan.FromMilliseconds(750));

        try
        {
            await _database.EnsureSchemaAsync(cancellationToken).ConfigureAwait(false);

            var result = await Task.Run(work, cancellationToken).ConfigureAwait(false);

            await pulseTimer.DisposeAsync().ConfigureAwait(false);

            Publish(new AnalysisProgressEvent
            {
                Stage = "saving",
                RecordsProcessed = result.RecordsParsed,
                DetectionsFound = result.Detections.Count,
                Message = "結果を保存中...",
            });

            var job = new AnalysisJob
            {
                JobId = result.JobId,
                FilePath = result.FilePath,
                StartedAt = result.StartedAt,
                CompletedAt = result.CompletedAt,
                RecordsParsed = result.RecordsParsed,
                CriticalEvents = result.CriticalEvents,
                DetectionCount = result.Detections.Count,
                Elapsed = result.Elapsed,
                Status = "completed",
            };

            await _database.SaveAnalysisJobAsync(job, result.Detections, cancellationToken)
                .ConfigureAwait(false);
            if (result.MlScores.Count > 0)
            {
                await _database.SaveMlScoresAsync(job.JobId, result.MlScores, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (onSaved is not null)
            {
                await onSaved(result).ConfigureAwait(false);
            }

            Publish(new AnalysisProgressEvent
            {
                Stage = "done",
                RecordsProcessed = result.RecordsParsed,
                DetectionsFound = result.Detections.Count,
                Message = $"完了: {result.Detections.Count} 件の検出",
            });

            return result;
        }
        catch (OperationCanceledException)
        {
            Publish(new AnalysisProgressEvent
            {
                Stage = "failed",
                Message = "キャンセルされました",
            });
            return null;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Analysis job failed for {Label}", label);
            Publish(new AnalysisProgressEvent
            {
                Stage = "failed",
                Message = $"エラー: {ex.Message}",
            });
            return null;
        }
    }

    private void Publish(AnalysisProgressEvent evt)
    {
        lock (_gate)
        {
            CurrentProgress = evt;
        }

        try
        {
            ProgressChanged?.Invoke(this, evt);
        }
        catch (Exception ex)
        {
            // Subscribers should never crash the runner; swallow and log.
            _logger.LogWarning(ex, "ProgressChanged subscriber threw.");
        }
    }
}
