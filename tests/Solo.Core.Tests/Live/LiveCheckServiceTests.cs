using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Solo.Core.Live;
using Solo.Core.Models;
using Solo.Core.Storage;
using Xunit;
using static Solo.Core.Tests.Live.LiveTestData;

namespace Solo.Core.Tests.Live;

public sealed class LiveCheckServiceTests : IAsyncLifetime
{
    private const string SecretCommand = @"C:\Users\Public\evil.exe --password=Secret123";
    private readonly SqliteConnection _connection = new("Data Source=:memory:");
    private readonly SoloDatabase _database;
    private readonly string _directory = Directory.CreateTempSubdirectory("solo_live_").FullName;

    public LiveCheckServiceTests()
    {
        _connection.Open();
        _database = new SoloDatabase(_connection);
    }

    public Task InitializeAsync() => _database.EnsureSchemaAsync(CancellationToken.None);

    public Task DisposeAsync()
    {
        _connection.Dispose();
        Directory.Delete(_directory, recursive: true);
        return Task.CompletedTask;
    }

    private sealed class FakeCollector : ILiveStateCollector
    {
        public Task<LiveSnapshot> CollectAsync(CancellationToken cancellationToken) => Task.FromResult(Snapshot());
    }

    private LiveCheckService Service() => new(new FakeCollector(), new LiveCorrelator(), _database);

    private Task SaveJobAsync(string jobId, params Detection[] detections) => _database.SaveAnalysisJobAsync(
        new AnalysisJob
        {
            JobId = jobId, FilePath = "x", StartedAt = Now, CompletedAt = Now,
            DetectionCount = detections.Length, Status = "completed",
        },
        detections,
        CancellationToken.None);

    private static LiveSnapshot RunningSnapshot(string? processPath = null) => Snapshot(
        new[] { LiveTestData.Service(command: SecretCommand) },
        new[] { Connection("198.51.100.7") },
        new[] { Process() with { CommandLine = SecretCommand, Path = processPath ?? @"C:\none\evil.exe" } },
        omissions: new[] { new LiveOmission(LiveItem.Processes, LiveOmissionReason.PartiallyUnreadable, 3, 10) });

    [Fact]
    public async Task Complete_SavesResult_AfterTheJobIsSavedTwice()
    {
        var detection = ServiceDetection(imagePath: SecretCommand);
        // 実際の診断と同じく、EvtxAnalyzer と AnalysisJobRunner の 2 回保存される。
        await SaveJobAsync("job", detection);
        await SaveJobAsync("job", detection);

        var exe = Path.Combine(_directory, "evil.exe");
        await File.WriteAllTextAsync(exe, "abc");
        var service = Service();
        await service.CompleteAsync(
            "job", RunningSnapshot(exe), new[] { detection }, new[] { LiveItem.SecurityLog });

        var check = await _database.GetLiveCheckAsync("job", CancellationToken.None);
        check.Should().NotBeNull();
        check!.CollectedAtUtc.Should().Be(Now);
        check.OsBootTimeUtc.Should().Be(Boot);
        check.IsElevated.Should().BeTrue();
        check.Omissions.Should().Equal(
            new LiveOmission(LiveItem.Processes, LiveOmissionReason.PartiallyUnreadable, 3, 10),
            new LiveOmission(LiveItem.SecurityLog, LiveOmissionReason.Failed, 0, 0));
        var correlation = check.Correlations.Should().ContainSingle().Subject;
        correlation.Status.Should().Be(LiveStatus.StillActive);
        correlation.SourceDetectionId.Should().Be("det-svc");
        correlation.Facts["Sha256"].Should().Be(Convert.ToHexString(SHA256.HashData("abc"u8)));

        service.GetRetainedSnapshot("job").Should().NotBeNull();
        service.GetRetainedSnapshot("other").Should().BeNull();
    }

    [Fact]
    public async Task ResavingTheJob_RemovesCorrelations_SoOrderMatters()
    {
        // この連動削除があるため、CompleteAsync は最後の保存の後に呼ばなければならない。
        var detection = ServiceDetection();
        await SaveJobAsync("job", detection);
        await Service().CompleteAsync("job", RunningSnapshot(), new[] { detection });
        await SaveJobAsync("job", detection);

        (await _database.GetLiveCheckAsync("job", CancellationToken.None))!.Correlations.Should().BeEmpty();
    }

    [Fact]
    public async Task Database_NeverStoresCommandLinesFromTheSnapshot()
    {
        var detection = ServiceDetection(imagePath: SecretCommand);
        await SaveJobAsync("job", detection);
        await Service().CompleteAsync("job", RunningSnapshot(), new[] { detection });

        using var command = _connection.CreateCommand();
        command.CommandText =
            "SELECT (SELECT group_concat(summary || facts) FROM live_correlations) || (SELECT group_concat(omissions) FROM live_checks)";
        ((string)command.ExecuteScalar()!).Should().NotContain("Secret123");
    }

    [Fact]
    public async Task Complete_DoesNotThrow_WhenSavingFails()
    {
        var service = Service(); // ジョブが未保存なので外部キー違反になる
        await service.CompleteAsync("missing", RunningSnapshot(), new[] { ServiceDetection() });

        (await _database.GetLiveCheckAsync("missing", CancellationToken.None)).Should().BeNull();
        service.GetRetainedSnapshot("missing").Should().NotBeNull("取り直せない生データは失わない");
    }

    [Fact]
    public async Task DeletingTheJob_DeletesTheCheck()
    {
        await SaveJobAsync("job", ServiceDetection());
        await Service().CompleteAsync("job", RunningSnapshot(), new[] { ServiceDetection() });
        await _database.DeleteAnalysisJobAsync("job", CancellationToken.None);

        (await _database.GetLiveCheckAsync("job", CancellationToken.None)).Should().BeNull();
    }

    [Fact]
    public async Task VersionTwoDatabase_IsUpgradedWithoutLosingHistory()
    {
        await SaveJobAsync("old", ServiceDetection());
        using (var command = _connection.CreateCommand())
        {
            command.CommandText = """
                DROP TABLE live_correlations; DROP TABLE live_checks;
                DELETE FROM schema_version; INSERT INTO schema_version VALUES (2);
                """;
            command.ExecuteNonQuery();
        }

        await _database.EnsureSchemaAsync(CancellationToken.None);

        (await _database.GetDetectionsAsync("old", CancellationToken.None)).Should().HaveCount(1);
        (await _database.GetLiveCheckAsync("old", CancellationToken.None)).Should().BeNull();
    }

    [Fact]
    public async Task Export_SeparatesSharedAndRaw_AndHashesMatch()
    {
        var detection = ServiceDetection(imagePath: SecretCommand);
        await SaveJobAsync("job", detection);
        await Service().CompleteAsync("job", RunningSnapshot(), new[] { detection });
        var check = await _database.GetLiveCheckAsync("job", CancellationToken.None);

        var path = await LiveSnapshotExporter.ExportAsync(
            _directory, RunningSnapshot(), check, new[] { detection }, "1.2.3", CancellationToken.None);
        var second = await LiveSnapshotExporter.ExportAsync(
            _directory, RunningSnapshot(), check, new[] { detection }, "1.2.3", CancellationToken.None);

        second.Should().NotBe(path, "前の記録を上書きしない");
        Directory.GetDirectories(_directory, "*作成中*").Should().BeEmpty();

        var raw = Path.Combine(path, LiveSnapshotExporter.RawDirectoryName, LiveSnapshotExporter.RawFileName);
        (await File.ReadAllTextAsync(raw)).Should().Contain("Secret123");

        // 原本フォルダ以外のどのファイルにも引数が入らない
        foreach (var file in Directory.GetFiles(path))
        {
            (await File.ReadAllTextAsync(file)).Should().NotContain("Secret123").And.NotContain("--password");
        }

        using var shared = JsonDocument.Parse(
            await File.ReadAllTextAsync(Path.Combine(path, LiveSnapshotExporter.SharedFileName)));
        foreach (var name in new[]
                 {
                     "schemaVersion", "toolVersion", "collectedAtUtc", "osBootTimeUtc",
                     "isElevated", "selfProcessIds", "omissions",
                 })
        {
            shared.RootElement.TryGetProperty(name, out _).Should().BeTrue(name);
        }
        shared.RootElement.GetProperty("processes")[0].GetProperty("hasCommandLine").GetBoolean().Should().BeTrue();
        shared.RootElement.GetProperty("correlations")[0].GetProperty("ruleId").GetString()
            .Should().Be("SUSPICIOUS_SERVICE_7045");

        using var manifest = JsonDocument.Parse(
            await File.ReadAllTextAsync(Path.Combine(path, LiveSnapshotExporter.ManifestFileName)));
        var entries = manifest.RootElement.GetProperty("files").EnumerateArray().ToList();
        entries.Should().HaveCount(3);
        foreach (var entry in entries)
        {
            var content = await File.ReadAllBytesAsync(Path.Combine(path, entry.GetProperty("path").GetString()!));
            entry.GetProperty("sha256").GetString().Should().Be(Convert.ToHexString(SHA256.HashData(content)));
        }
    }

    [Theory]
    [InlineData(@"C:\Users\a\OneDrive\Desktop", true)]
    [InlineData(@"c:\users\a\onedrive\", true)]
    [InlineData(@"C:\Users\a\OneDriveBackup", false)]
    [InlineData(@"E:\", false)]
    public void OneDriveCheck_ComparesWholeFolderNames(string path, bool expected)
    {
        if (OperatingSystem.IsWindows())
        {
            LiveSnapshotExporter.IsInside(path, new[] { null, "", @"C:\Users\a\OneDrive" }).Should().Be(expected);
        }
    }
}
