using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Solo.Core.Models;
using Solo.Core.Storage;
using Xunit;

namespace Solo.Core.Tests.Storage;

public class SoloDatabaseTests : IAsyncLifetime
{
    private readonly SqliteConnection _connection;
    private readonly SoloDatabase _database;

    public SoloDatabaseTests()
    {
        // Shared in-memory connection — closing it would drop the schema, so
        // we keep ownership at the test level via IAsyncLifetime.
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        _database = new SoloDatabase(_connection);
    }

    public async Task InitializeAsync()
    {
        await _database.EnsureSchemaAsync(CancellationToken.None);
    }

    public Task DisposeAsync()
    {
        _connection.Dispose();
        return Task.CompletedTask;
    }

    private static AnalysisJob MakeJob(string jobId = "job-001") => new()
    {
        JobId = jobId,
        FilePath = @"C:\samples\Security.evtx",
        StartedAt = new DateTimeOffset(2025, 6, 10, 14, 0, 0, TimeSpan.Zero),
        CompletedAt = new DateTimeOffset(2025, 6, 10, 14, 0, 12, TimeSpan.Zero),
        RecordsParsed = 1000,
        CriticalEvents = 25,
        DetectionCount = 3,
        Elapsed = TimeSpan.FromSeconds(12),
        Status = "completed",
    };

    private static List<Detection> MakeDetections() => new()
    {
        new Detection(
            DetectionId: "det-1",
            RuleId: "BRUTE_FORCE_4625",
            Severity: DetectionSeverity.High,
            EventId: 4625,
            DetectedAt: new DateTimeOffset(2025, 6, 10, 14, 0, 5, TimeSpan.Zero),
            ComputerName: "WORKSTATION-1",
            UserName: "alice",
            Description: "5 failed logons",
            MitreTechniques: new[] { "T1110.001" },
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["FailureCount"] = "5",
                ["SourceIp"]     = "10.0.0.5",
            }),
        new Detection(
            DetectionId: "det-2",
            RuleId: "SYSMON_LSASS_FULL_ACCESS_10",
            Severity: DetectionSeverity.Critical,
            EventId: 10,
            DetectedAt: new DateTimeOffset(2025, 6, 10, 14, 0, 10, TimeSpan.Zero),
            ComputerName: "WORKSTATION-1",
            UserName: null,
            Description: "Mimikatz LSASS access",
            MitreTechniques: new[] { "T1003.001" },
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["GrantedAccess"] = "0x1010",
            }),
    };

    [Fact]
    public async Task SaveAndLoadAnalysisJob_RoundTrip()
    {
        var job = MakeJob();
        var detections = MakeDetections();

        await _database.SaveAnalysisJobAsync(job, detections, CancellationToken.None);

        var loaded = await _database.GetAnalysisJobAsync(job.JobId, CancellationToken.None);
        loaded.Should().NotBeNull();
        loaded!.JobId.Should().Be(job.JobId);
        loaded.RecordsParsed.Should().Be(job.RecordsParsed);
        loaded.CriticalEvents.Should().Be(job.CriticalEvents);
        loaded.DetectionCount.Should().Be(job.DetectionCount);
        loaded.Status.Should().Be("completed");
        loaded.Elapsed.Should().BeCloseTo(job.Elapsed, TimeSpan.FromMilliseconds(1));

        var loadedDetections = await _database.GetDetectionsAsync(job.JobId, CancellationToken.None);
        loadedDetections.Should().HaveCount(2);
        loadedDetections[0].RuleId.Should().Be("BRUTE_FORCE_4625");
        loadedDetections[0].Severity.Should().Be(DetectionSeverity.High);
        loadedDetections[1].MitreTechniques.Should().Contain("T1003.001");
        loadedDetections[1].Evidence.Should().ContainKey("GrantedAccess");
    }

    [Fact]
    public async Task ListAnalysisJobs_ReturnsNewestFirst()
    {
        await _database.SaveAnalysisJobAsync(
            MakeJob("job-old"),
            MakeDetections(),
            CancellationToken.None);

        // Manually craft a newer job.
        var newer = new AnalysisJob
        {
            JobId = "job-new",
            FilePath = @"C:\samples\Sysmon.evtx",
            StartedAt = new DateTimeOffset(2025, 6, 11, 9, 0, 0, TimeSpan.Zero),
            CompletedAt = new DateTimeOffset(2025, 6, 11, 9, 0, 5, TimeSpan.Zero),
            RecordsParsed = 100,
            CriticalEvents = 1,
            DetectionCount = 1,
            Elapsed = TimeSpan.FromSeconds(5),
            Status = "completed",
        };
        await _database.SaveAnalysisJobAsync(newer, new List<Detection>(), CancellationToken.None);

        var jobs = await _database.ListAnalysisJobsAsync(10, CancellationToken.None);
        jobs.Should().HaveCount(2);
        jobs[0].JobId.Should().Be("job-new");
        jobs[1].JobId.Should().Be("job-old");
    }

    [Fact]
    public async Task DeleteAnalysisJob_RemovesDetectionsToo()
    {
        var job = MakeJob();
        await _database.SaveAnalysisJobAsync(job, MakeDetections(), CancellationToken.None);

        await _database.DeleteAnalysisJobAsync(job.JobId, CancellationToken.None);

        var loaded = await _database.GetAnalysisJobAsync(job.JobId, CancellationToken.None);
        loaded.Should().BeNull();

        var detections = await _database.GetDetectionsAsync(job.JobId, CancellationToken.None);
        detections.Should().BeEmpty();
    }

    [Fact]
    public async Task SaveAnalysisJob_IsIdempotent()
    {
        var job = MakeJob();
        var detections = MakeDetections();

        await _database.SaveAnalysisJobAsync(job, detections, CancellationToken.None);
        // Second save with same job id should overwrite, not duplicate.
        await _database.SaveAnalysisJobAsync(job, detections, CancellationToken.None);

        var loaded = await _database.GetDetectionsAsync(job.JobId, CancellationToken.None);
        loaded.Should().HaveCount(2);
    }

    [Fact]
    public async Task SaveMlScoresAfterJobOverwrite_PersistsScores()
    {
        var job = MakeJob();
        var detections = MakeDetections();
        var scores = new Dictionary<string, MlScore>(StringComparer.Ordinal)
        {
            ["det-1"] = new MlScore(-0.15, -0.05, "BRUTE_FORCE", 0.92, 0.85, 0.88),
            ["det-2"] = new MlScore(-0.25, -0.10, "CREDENTIAL_DUMP", 0.96, 0.94, 0.95),
        };

        await _database.SaveAnalysisJobAsync(job, detections, CancellationToken.None);
        await _database.SaveMlScoresAsync(job.JobId, scores, CancellationToken.None);

        // AnalysisJobRunner が再保存した後でも SaveMlScoresAsync を呼べばスコアが保持される。
        await _database.SaveAnalysisJobAsync(job, detections, CancellationToken.None);
        await _database.SaveMlScoresAsync(job.JobId, scores, CancellationToken.None);

        var loaded = await _database.GetMlScoresAsync(job.JobId, CancellationToken.None);
        loaded.Should().HaveCount(2);
        loaded["det-1"].OverallScore.Should().BeApproximately(0.88, 0.0001);
        loaded["det-2"].ThreatLabel.Should().Be("CREDENTIAL_DUMP");
    }
}
