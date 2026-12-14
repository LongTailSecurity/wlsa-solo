using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Solo.Core.Ml;
using Solo.Core.Models;
using Xunit;

namespace Solo.Core.Tests.Ml;

/// <summary>
/// Inference tests against the bundled .onnx files in <c>Resources/Models</c>.
/// They are skipped gracefully when the model files are absent,
/// keeping the test suite green in minimal build environments.
/// </summary>
public class OnnxThreatModelInferenceTests
{
    private static string LocateModelDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        // Walk up to repo root and look at src/Solo.Core/Resources/Models.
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
        // Fallback: bin-local copy via Content/CopyToOutputDirectory.
        return OnnxThreatModelInference.DefaultModelDirectory;
    }

    private static bool ModelsAvailable(string dir) =>
        File.Exists(Path.Combine(dir, "anomaly_detector.onnx"))
        && File.Exists(Path.Combine(dir, "behavior_analyzer.onnx"))
        && File.Exists(Path.Combine(dir, "threat_classifier.onnx"))
        && File.Exists(Path.Combine(dir, "risk_scorer.onnx"));

    private static EvtxEventRecord BuildSampleRecord()
    {
        var data = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["ProcessId"] = "1234",
            ["ParentProcessId"] = "789",
            ["LogonType"] = "3",
            ["SourcePort"] = "443",
            ["DestinationPort"] = "8080",
            ["Computer"] = "WORKSTATION-1",
            ["ProviderName"] = "Microsoft-Windows-Security-Auditing",
            ["SubjectUserName"] = "alice",
            ["TargetUserName"] = "bob",
            ["SubjectUserSid"] = "S-1-5-21-1234-5678-9012-1001",
            ["Image"] = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ["CommandLine"] = "powershell.exe -enc SQBFAFgAIAA=",
        };
        return new EvtxEventRecord(
            RecordId: 100,
            EventId: 4624,
            TimeCreated: new DateTimeOffset(2025, 1, 11, 22, 0, 0, TimeSpan.Zero),
            Computer: "WORKSTATION-1",
            UserName: "alice",
            Channel: "Security",
            Provider: "Microsoft-Windows-Security-Auditing",
            Level: 0,
            EventData: data,
            RawXml: "<EventData/>");
    }

    [Fact]
    public async Task IsAvailable_True_WhenModelsExist()
    {
        var dir = LocateModelDir();
        if (!ModelsAvailable(dir))
        {
            // Models not present in this environment; skip via early return.
            return;
        }

        using var inference = new OnnxThreatModelInference(new MlFeatureExtractor(), dir);

        inference.IsAvailable.Should().BeTrue();
        inference.LoadedModels.Should().HaveCount(4);
    }

    [Fact]
    public void IsAvailable_False_WhenModelsMissing()
    {
        // Point at a directory that exists but has no .onnx files.
        var emptyDir = Path.Combine(Path.GetTempPath(), $"onnx-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(emptyDir);
        try
        {
            using var inference = new OnnxThreatModelInference(new MlFeatureExtractor(), emptyDir);

            inference.IsAvailable.Should().BeFalse();
        }
        finally
        {
            Directory.Delete(emptyDir, recursive: true);
        }
    }

    [Fact]
    public async Task ScoreAsync_NeutralScore_WhenInferenceUnavailable()
    {
        var emptyDir = Path.Combine(Path.GetTempPath(), $"onnx-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(emptyDir);
        try
        {
            using var inference = new OnnxThreatModelInference(new MlFeatureExtractor(), emptyDir);
            var rec = BuildSampleRecord();

            var score = await inference.ScoreAsync(rec, CancellationToken.None);

            score.Should().NotBeNull();
            score.OverallScore.Should().Be(0.0);
            score.ThreatLabel.Should().BeNull();
            score.ThreatProbability.Should().Be(0.0);
        }
        finally
        {
            Directory.Delete(emptyDir, recursive: true);
        }
    }

    [Fact]
    public async Task ScoreAsync_ReturnsValidScores_WhenModelsAvailable()
    {
        var dir = LocateModelDir();
        if (!ModelsAvailable(dir))
        {
            return; // skipped
        }

        using var inference = new OnnxThreatModelInference(new MlFeatureExtractor(), dir);
        inference.IsAvailable.Should().BeTrue();

        var rec = BuildSampleRecord();
        var score = await inference.ScoreAsync(rec, CancellationToken.None);

        // The IsolationForest decision_function is unbounded but in practice
        // falls in [-1, 1] for inputs the trees have seen. Reject NaN/Infinity.
        score.AnomalyScore.Should().BeInRange(-2.0, 2.0);
        score.BehaviorScore.Should().BeInRange(-2.0, 2.0);

        // Risk and threat_prob are normalized to [0, 1].
        score.RiskScore.Should().BeInRange(0.0, 1.0);
        score.ThreatProbability.Should().BeInRange(0.0, 1.0);

        // OverallScore must always be a valid normalized score.
        score.OverallScore.Should().BeInRange(0.0, 1.0);

        // The classifier should produce *some* label from our 8-class set.
        score.ThreatLabel.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task ScoreAsync_DifferentInputs_ProduceDifferentOverallScores()
    {
        var dir = LocateModelDir();
        if (!ModelsAvailable(dir))
        {
            return;
        }

        using var inference = new OnnxThreatModelInference(new MlFeatureExtractor(), dir);

        var benign = new EvtxEventRecord(
            RecordId: 1,
            EventId: 4624,
            TimeCreated: new DateTimeOffset(2025, 1, 8, 10, 0, 0, TimeSpan.Zero), // weekday morning
            Computer: "WORKSTATION-1",
            UserName: "alice",
            Channel: "Security",
            Provider: "Microsoft-Windows-Security-Auditing",
            Level: 0,
            EventData: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["LogonType"] = "2",
                ["Image"] = @"C:\Windows\explorer.exe",
            },
            RawXml: "<EventData/>");

        var suspicious = BuildSampleRecord();

        var benignScore = await inference.ScoreAsync(benign, CancellationToken.None);
        var suspiciousScore = await inference.ScoreAsync(suspicious, CancellationToken.None);

        // We don't assert directionality (the trained models are noisy on
        // synthetic samples), only that the model is actually consuming the
        // features rather than returning a constant.
        Math.Abs(benignScore.OverallScore - suspiciousScore.OverallScore)
            .Should().BeGreaterThan(0.0);
    }
}
