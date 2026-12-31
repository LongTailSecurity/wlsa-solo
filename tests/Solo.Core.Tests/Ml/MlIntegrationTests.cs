using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Solo.Core.Ml;
using Solo.Core.Models;
using Solo.Core.Services;
using Solo.Core.Services.Analyzers;
using Solo.Core.Services.Context;
using Solo.Core.Storage;
using Xunit;

namespace Solo.Core.Tests.Ml;

/// <summary>
/// End-to-end integration tests that wire EvtxAnalyzer + OnnxThreatModelInference
/// + SoloDatabase together and verify ML evidence makes it to detections
/// (and through to SQLite).
/// </summary>
public class MlIntegrationTests
{
    private static string LocateModelDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(
                dir.FullName, "src", "Solo.Core", "Resources", "Models");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        return OnnxThreatModelInference.DefaultModelDirectory;
    }

    private static string? TryLocateAttackSamples()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "EVTX-ATTACK-SAMPLES");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        return null;
    }

    private static bool ModelsAvailable(string dir) =>
        File.Exists(Path.Combine(dir, "anomaly_detector.onnx"))
        && File.Exists(Path.Combine(dir, "behavior_analyzer.onnx"))
        && File.Exists(Path.Combine(dir, "threat_classifier.onnx"))
        && File.Exists(Path.Combine(dir, "risk_scorer.onnx"));

    private static EvtxAnalyzer BuildAnalyzer(IThreatModelInference? mlInference, ISoloDatabase? db = null)
    {
        var parser = new EvtxParser();
        ICriticalEventAnalyzer[] analyzers =
        {
            new LoginFailureAnalyzer(),
            new AccountCreationAnalyzer(),
            new PowerShellAnalyzer(),
            new Solo.Core.Services.Analyzers.Sysmon.SysmonAnalyzer(),
        };
        var enricher = new ContextAwareEnricher(new ThreatContextProvider(TimeZoneInfo.Utc));
        return new EvtxAnalyzer(parser, analyzers, logger: null,
            enricher: enricher, database: db, mlInference: mlInference);
    }

    /// <summary>
    /// Walk the EVTX-ATTACK-SAMPLES corpus until we find a file that
    /// produces at least one detection. Different commits / sub-analyzer
    /// thresholds change which file matches first, so the test is robust
    /// to that drift instead of pinning a specific path.
    /// </summary>
    private static async Task<(string FilePath, EvtxAnalysisResult Result)> FindSampleWithDetectionsAsync(
        EvtxAnalyzer analyzer,
        int maxFiles = 60)
    {
        var root = TryLocateAttackSamples();
        if (root is null)
        {
            return (string.Empty, new EvtxAnalysisResult
            {
                JobId = Guid.NewGuid().ToString("N"),
                FilePath = string.Empty,
            });
        }
        var sampled = 0;
        foreach (var path in Directory.EnumerateFiles(root, "*.evtx", SearchOption.AllDirectories))
        {
            if (sampled++ >= maxFiles)
            {
                break;
            }
            var fi = new FileInfo(path);
            if (fi.Length > 32L * 1024 * 1024)
            {
                continue; // skip huge files for the unit test budget
            }

            EvtxAnalysisResult result;
            try
            {
                result = await analyzer.AnalyzeAsync(new EvtxAnalysisRequest
                {
                    FilePath = path,
                    OutputDir = Path.GetTempPath(),
                    EnableMl = true,
                });
            }
            catch
            {
                continue; // some samples are intentionally malformed
            }

            if (result.Detections.Count > 0)
            {
                return (path, result);
            }
        }
        return (string.Empty, new EvtxAnalysisResult
        {
            JobId = Guid.NewGuid().ToString("N"),
            FilePath = string.Empty,
        });
    }

    [Fact]
    public async Task AnalyzeAsync_AddsMlEvidenceToDetections()
    {
        var modelDir = LocateModelDir();
        if (!ModelsAvailable(modelDir))
        {
            return; // skipped: ONNX models not exported in this environment
        }

        using var inference = new OnnxThreatModelInference(new MlFeatureExtractor(), modelDir);
        inference.IsAvailable.Should().BeTrue();

        var analyzer = BuildAnalyzer(inference);
        var (path, result) = await FindSampleWithDetectionsAsync(analyzer);

        if (string.IsNullOrEmpty(path))
        {
            return; // no sample produced detections in the budget; skip
        }

        result.Detections.Should().NotBeEmpty();
        var withMl = result.Detections.Where(d =>
            d.Evidence.ContainsKey("ml_overall")).ToList();
        withMl.Should().NotBeEmpty("ML inference should attach ml_* evidence");

        var first = withMl[0];
        first.Evidence.Should().ContainKey("ml_anomaly_score");
        first.Evidence.Should().ContainKey("ml_behavior_score");
        first.Evidence.Should().ContainKey("ml_threat_prob");
        first.Evidence.Should().ContainKey("ml_risk_score");
        first.Evidence.Should().ContainKey("ml_overall");

        var raw = first.Evidence["ml_overall"];
        raw.Should().NotBeNullOrEmpty();
        double.Parse(raw!, System.Globalization.CultureInfo.InvariantCulture)
            .Should().BeInRange(0.0, 1.0);
    }

    [Fact]
    public async Task AnalyzeAsync_NoMlInference_DoesNotAttachEvidence()
    {
        var analyzer = BuildAnalyzer(mlInference: null);
        var (path, result) = await FindSampleWithDetectionsAsync(analyzer);

        if (string.IsNullOrEmpty(path))
        {
            return; // skipped — no detection-producing sample available
        }

        foreach (var d in result.Detections)
        {
            d.Evidence.Should().NotContainKey("ml_overall");
        }
    }

    [Fact]
    public async Task AnalyzeAsync_PersistsMlScoresToSqlite()
    {
        var modelDir = LocateModelDir();
        if (!ModelsAvailable(modelDir))
        {
            return; // skipped
        }

        // In-memory SQLite shared across connections via a single open conn.
        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        var db = new SoloDatabase(conn);

        using var inference = new OnnxThreatModelInference(new MlFeatureExtractor(), modelDir);
        var analyzer = BuildAnalyzer(inference, db);

        var (path, result) = await FindSampleWithDetectionsAsync(analyzer);
        if (string.IsNullOrEmpty(path))
        {
            return; // skipped
        }

        var stored = await db.GetMlScoresAsync(result.JobId, CancellationToken.None);
        stored.Should().NotBeEmpty();
        stored.Count.Should().Be(result.Detections.Count);

        foreach (var kv in stored)
        {
            kv.Value.OverallScore.Should().BeInRange(0.0, 1.0);
        }
    }
}
