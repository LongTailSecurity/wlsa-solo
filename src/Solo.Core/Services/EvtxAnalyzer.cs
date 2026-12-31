using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Solo.Core.Ml;
using Solo.Core.Models;
using Solo.Core.Services.Analyzers;
using Solo.Core.Services.Analyzers.Sysmon;
using Solo.Core.Services.Context;
using Solo.Core.Storage;
using WLSA.Common.Mitre;

namespace Solo.Core.Services;

/// <summary>
/// Phase C-2a EVTX analyzer with Phase C-2b context enrichment, SQLite
/// persistence, and Phase C-3 ML scoring. Reads an EVTX file via
/// <see cref="EvtxParser"/>, dispatches each record to every registered
/// <see cref="ICriticalEventAnalyzer"/> whose <c>SupportedEventIds</c>
/// matches the record, optionally enriches the resulting detections with
/// ML scores, and persists the run to SQLite.
/// </summary>
public sealed class EvtxAnalyzer : IEvtxAnalyzer
{
    private readonly EvtxParser _parser;
    private readonly IReadOnlyList<ICriticalEventAnalyzer> _analyzers;
    private readonly ILogger<EvtxAnalyzer> _logger;
    private readonly ContextAwareEnricher? _enricher;
    private readonly ISoloDatabase? _database;
    private readonly IThreatModelInference? _mlInference;

    /// <summary>
    /// Construct with explicit analyzers. The DI registration in Solo.Hybrid
    /// uses this constructor to inject the full Phase C-2b set:
    /// (login failure, account creation, PowerShell, Sysmon) plus the
    /// optional context enricher, SQLite persistence, and ONNX ML inference.
    /// </summary>
    public EvtxAnalyzer(
        EvtxParser parser,
        IEnumerable<ICriticalEventAnalyzer> analyzers,
        ILogger<EvtxAnalyzer>? logger = null,
        ContextAwareEnricher? enricher = null,
        ISoloDatabase? database = null,
        IThreatModelInference? mlInference = null)
    {
        ArgumentNullException.ThrowIfNull(parser);
        ArgumentNullException.ThrowIfNull(analyzers);

        _parser = parser;
        _analyzers = analyzers as IReadOnlyList<ICriticalEventAnalyzer>
                     ?? analyzers.ToList();
        _logger = logger ?? NullLogger<EvtxAnalyzer>.Instance;
        _enricher = enricher;
        _database = database;
        _mlInference = mlInference;
    }

    /// <summary>
    /// Build an analyzer with the MVP analyzer set. Useful for the SoloBench
    /// CLI and for tests that don't want to wire up DI.
    /// </summary>
    public static EvtxAnalyzer CreateDefault(
        ILoggerFactory? loggerFactory = null,
        ISoloDatabase? database = null,
        IThreatModelInference? mlInference = null)
    {
        var lf = loggerFactory ?? NullLoggerFactory.Instance;
        var parser = new EvtxParser(lf.CreateLogger<EvtxParser>());
        var analyzers = CreateDefaultAnalyzers();
        var enricher = new ContextAwareEnricher(new ThreatContextProvider());
        return new EvtxAnalyzer(
            parser,
            analyzers,
            lf.CreateLogger<EvtxAnalyzer>(),
            enricher,
            database,
            mlInference);
    }

    /// <summary>標準の検出一式。アプリの登録と同じ中身になることを、テストで確かめている。</summary>
    internal static ICriticalEventAnalyzer[] CreateDefaultAnalyzers() =>
    [
        new LoginFailureAnalyzer(),
        new AccountCreationAnalyzer(),
        new PowerShellAnalyzer(),
        new SysmonAnalyzer(),
        new WindowsStandardThreatAnalyzer(),
    ];

    /// <inheritdoc />
    public Task<EvtxAnalysisResult> AnalyzeAsync(
        EvtxAnalysisRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return AnalyzeFilesCoreAsync(
            new[] { request.FilePath },
            request.FilePath,
            request.EnableMl,
            throwOnFileError: true,
            cancellationToken);
    }

    /// <inheritdoc />
    public Task<EvtxAnalysisResult> AnalyzeBatchAsync(
        IReadOnlyList<string> filePaths,
        string displayName,
        bool enableMl,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filePaths);
        if (filePaths.Count == 0)
        {
            throw new ArgumentException("At least one EVTX file is required.", nameof(filePaths));
        }

        return AnalyzeFilesCoreAsync(
            filePaths,
            string.IsNullOrWhiteSpace(displayName) ? "ローカル PC 診断" : displayName,
            enableMl,
            throwOnFileError: false,
            cancellationToken);
    }

    private async Task<EvtxAnalysisResult> AnalyzeFilesCoreAsync(
        IReadOnlyList<string> filePaths,
        string displayName,
        bool enableMl,
        bool throwOnFileError,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var sw = Stopwatch.StartNew();
        var jobId = Guid.NewGuid().ToString("N");
        var detections = new List<Detection>();

        var detectionToRecord = new Dictionary<string, EvtxEventRecord>(StringComparer.Ordinal);
        var recordsParsed = 0;
        var criticalEvents = 0;
        var mlEnabled = enableMl && _mlInference?.IsAvailable == true;
        var dispatch = BuildDispatch(_analyzers);
        foreach (var analyzer in _analyzers)
        {
            analyzer.Reset();
        }

        try
        {
            foreach (var filePath in filePaths)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    await foreach (var record in _parser.ReadAsync(filePath, cancellationToken).ConfigureAwait(false))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        recordsParsed++;

                        if (EventIdToTechniques.HasMapping(record.EventId))
                        {
                            criticalEvents++;
                        }

                        if (!dispatch.TryGetValue(record.EventId, out var targets))
                        {
                            continue;
                        }

                        foreach (var analyzer in targets)
                        {
                            foreach (var d in RunAnalyzer(analyzer, record))
                            {
                                detections.Add(d);
                                if (mlEnabled)
                                {
                                    detectionToRecord.TryAdd(d.DetectionId, record);
                                }
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (EvtxAnalysisException ex)
                {
                    if (throwOnFileError)
                    {
                        throw;
                    }
                    _logger.LogWarning(ex, "Skipping EVTX file during batch scan: {FilePath}", filePath);
                }
            }

            foreach (var analyzer in _analyzers)
            {
                foreach (var d in analyzer.Drain())
                {
                    detections.Add(d);
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (EvtxAnalysisException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new EvtxAnalysisException(
                $"Unexpected failure analyzing {displayName}: {ex.Message}",
                displayName,
                ex);
        }

        sw.Stop();
        var completedAt = DateTimeOffset.UtcNow;

        IReadOnlyList<Detection> finalDetections = detections;
        if (_enricher is not null && detections.Count > 0)
        {
            finalDetections = _enricher.Enrich(detections);
        }

        IReadOnlyDictionary<string, MlScore> mlScores = new Dictionary<string, MlScore>(StringComparer.Ordinal);
        if (mlEnabled && finalDetections.Count > 0)
        {
            var mlSw = Stopwatch.StartNew();
            (finalDetections, mlScores) = await ScoreDetectionsAsync(
                finalDetections, detectionToRecord, cancellationToken).ConfigureAwait(false);
            mlSw.Stop();
            _logger.LogInformation(
                "ML scored {Count} detections in {Ms} ms",
                mlScores.Count, mlSw.ElapsedMilliseconds);
        }

        var coverage = BuildCoverage(finalDetections);

        _logger.LogInformation(
            "Analyzed {File}: records={Records} critical={Critical} detections={Detections} ml={Ml} elapsed={ElapsedMs}ms",
            displayName,
            recordsParsed,
            criticalEvents,
            finalDetections.Count,
            mlScores.Count,
            sw.ElapsedMilliseconds);

        var result = new EvtxAnalysisResult
        {
            JobId = jobId,
            FilePath = displayName,
            StartedAt = startedAt,
            CompletedAt = completedAt,
            RecordsParsed = recordsParsed,
            CriticalEvents = criticalEvents,
            Detections = finalDetections,
            MitreCoverage = coverage,
            MlScores = mlScores,
        };

        if (_database is not null)
        {
            try
            {
                await _database.EnsureSchemaAsync(cancellationToken).ConfigureAwait(false);
                var job = new AnalysisJob
                {
                    JobId = jobId,
                    FilePath = displayName,
                    StartedAt = startedAt,
                    CompletedAt = completedAt,
                    RecordsParsed = recordsParsed,
                    CriticalEvents = criticalEvents,
                    DetectionCount = finalDetections.Count,
                    Elapsed = sw.Elapsed,
                    Status = "completed",
                };
                await _database.SaveAnalysisJobAsync(job, finalDetections, cancellationToken)
                    .ConfigureAwait(false);
                if (mlScores.Count > 0)
                {
                    await _database.SaveMlScoresAsync(jobId, mlScores, cancellationToken)
                        .ConfigureAwait(false);
                }
            }
            catch (Exception dbEx) when (dbEx is not OperationCanceledException)
            {
                _logger.LogWarning(dbEx, "Failed to persist analysis job {JobId}", jobId);
            }
        }

        return result;
    }

    /// <summary>
    /// Score every detection in <paramref name="detections"/> via
    /// <see cref="_mlInference"/>. Returns the (possibly new) detection list
    /// with <c>ml_*</c> evidence keys plus a side-table mapping detection id
    /// to the raw <see cref="MlScore"/> (used by SQLite persistence).
    /// </summary>
    private async Task<(IReadOnlyList<Detection> Updated, IReadOnlyDictionary<string, MlScore> Scores)>
        ScoreDetectionsAsync(
            IReadOnlyList<Detection> detections,
            IReadOnlyDictionary<string, EvtxEventRecord> detectionToRecord,
            CancellationToken cancellationToken)
    {
        Debug.Assert(_mlInference is not null);

        var updated = new Detection[detections.Count];
        var scores = new Dictionary<string, MlScore>(StringComparer.Ordinal);

        // Bound parallelism so we don't choke on tiny files. Each ScoreAsync
        // call is ~1ms, so 4-way parallelism keeps the work above the
        // task-scheduling overhead.
        var degree = Math.Min(Environment.ProcessorCount, 4);
        var indices = Enumerable.Range(0, detections.Count).ToArray();

        await Parallel.ForEachAsync(
            indices,
            new ParallelOptions
            {
                CancellationToken = cancellationToken,
                MaxDegreeOfParallelism = degree,
            },
            async (idx, ct) =>
            {
                var detection = detections[idx];
                var record = detectionToRecord.TryGetValue(detection.DetectionId, out var r)
                    ? r
                    : SyntheticRecordFor(detection);
                MlScore score;
                try
                {
                    score = await _mlInference!.ScoreAsync(record, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex,
                        "ML scoring threw for detection {DetectionId}; using neutral score",
                        detection.DetectionId);
                    score = new MlScore(0, 0, null, 0, 0, 0);
                }

                lock (scores)
                {
                    scores[detection.DetectionId] = score;
                }

                updated[idx] = AttachScore(detection, score);
            }).ConfigureAwait(false);

        return (updated, scores);
    }

    /// <summary>
    /// Synthesize a minimal <see cref="EvtxEventRecord"/> from a detection.
    /// Used for drained detections (e.g. brute-force aggregates) that don't
    /// keep a back-reference to a specific record. The synthetic record
    /// carries enough fields (event id, computer, user, time) for the ML
    /// extractor to produce a meaningful score.
    /// </summary>
    private static EvtxEventRecord SyntheticRecordFor(Detection d)
    {
        var bag = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["EventID"] = d.EventId.ToString(CultureInfo.InvariantCulture),
            ["Computer"] = d.ComputerName,
            ["TargetUserName"] = d.UserName,
            ["SubjectUserName"] = d.UserName,
        };

        // Inherit any evidence the analyzer left behind (process names,
        // command lines, etc.) so the feature extractor sees the strongest
        // signal it can.
        foreach (var kv in d.Evidence)
        {
            bag.TryAdd(kv.Key, kv.Value);
        }

        return new EvtxEventRecord(
            RecordId: 0,
            EventId: d.EventId,
            TimeCreated: d.DetectedAt,
            Computer: d.ComputerName,
            UserName: d.UserName,
            Channel: null,
            Provider: null,
            Level: 0,
            EventData: bag,
            RawXml: string.Empty);
    }

    /// <summary>
    /// Return a copy of <paramref name="detection"/> with ML evidence keys
    /// merged into <see cref="Detection.Evidence"/>. Existing keys are never
    /// overwritten — analyzer-supplied evidence takes precedence.
    /// </summary>
    private static Detection AttachScore(Detection detection, MlScore score)
    {
        var bag = new Dictionary<string, string?>(detection.Evidence, StringComparer.Ordinal);
        var inv = CultureInfo.InvariantCulture;

        bag["ml_anomaly_score"] = score.AnomalyScore.ToString("F4", inv);
        bag["ml_behavior_score"] = score.BehaviorScore.ToString("F4", inv);
        if (!string.IsNullOrEmpty(score.ThreatLabel))
        {
            bag["ml_threat_label"] = score.ThreatLabel;
        }
        bag["ml_threat_prob"] = score.ThreatProbability.ToString("F4", inv);
        bag["ml_risk_score"] = score.RiskScore.ToString("F4", inv);
        bag["ml_overall"] = score.OverallScore.ToString("F4", inv);

        return detection with { Evidence = bag };
    }

    /// <summary>
    /// 1 件の記録を判定する。正規表現の時間切れを起こすように作られた記録があっても、
    /// その記録だけを飛ばし、残りの解析を続ける。
    /// </summary>
    private List<Detection> RunAnalyzer(ICriticalEventAnalyzer analyzer, EvtxEventRecord record)
    {
        var found = new List<Detection>();
        try
        {
            foreach (var d in analyzer.OnRecord(record))
            {
                found.Add(d);
            }
        }
        catch (RegexMatchTimeoutException ex)
        {
            _logger.LogWarning(
                ex,
                "{Analyzer} timed out on record {RecordId} (EventID {EventId}); skipping this record",
                analyzer.GetType().Name,
                record.RecordId,
                record.EventId);
        }

        return found;
    }

    private static Dictionary<int, List<ICriticalEventAnalyzer>> BuildDispatch(
        IReadOnlyList<ICriticalEventAnalyzer> analyzers)
    {
        var map = new Dictionary<int, List<ICriticalEventAnalyzer>>();
        foreach (var a in analyzers)
        {
            foreach (var id in a.SupportedEventIds)
            {
                if (!map.TryGetValue(id, out var list))
                {
                    list = new List<ICriticalEventAnalyzer>(2);
                    map[id] = list;
                }
                list.Add(a);
            }
        }
        return map;
    }

    private static IReadOnlyDictionary<string, int> BuildCoverage(IReadOnlyList<Detection> detections)
    {
        var coverage = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var d in detections)
        {
            foreach (var t in d.MitreTechniques)
            {
                coverage[t] = coverage.TryGetValue(t, out var n) ? n + 1 : 1;
            }
        }
        return coverage;
    }
}
