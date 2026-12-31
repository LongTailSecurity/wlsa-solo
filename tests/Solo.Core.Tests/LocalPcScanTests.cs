using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Solo.Core.Services;
using Xunit;

namespace Solo.Core.Tests;

public class LocalPcScanTests
{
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

    [Fact]
    public void CreateSnapshots_CopiesExistingStandardLogs_AndCleansUpOnDispose()
    {
        var fakeLogDir = Path.Combine(Path.GetTempPath(), $"solo_fakelogs_{Guid.NewGuid():N}");
        Directory.CreateDirectory(fakeLogDir);
        string? capturedTempDir = null;

        try
        {
            File.WriteAllText(Path.Combine(fakeLogDir, "System.evtx"), "dummy-system-evtx");
            File.WriteAllText(
                Path.Combine(fakeLogDir, "Microsoft-Windows-PowerShell%4Operational.evtx"),
                "dummy-ps-evtx");

            using (var snapshot = LocalEventLogScanner.CreateSnapshots(fakeLogDir))
            {
                capturedTempDir = snapshot.TempDirectory;
                Directory.Exists(capturedTempDir).Should().BeTrue();
                snapshot.Snapshots.Should().HaveCount(2);
                snapshot.Snapshots.Should().Contain(s => s.DisplayName == "System");
                snapshot.Snapshots.Should().Contain(s => s.DisplayName == "PowerShell");
                snapshot.MissingLogs.Should().Contain("Security");
                snapshot.MissingLogs.Should().Contain("Sysmon");

                foreach (var item in snapshot.Snapshots)
                {
                    File.Exists(item.SnapshotPath).Should().BeTrue();
                }
            }

            Directory.Exists(capturedTempDir!).Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(fakeLogDir))
            {
                Directory.Delete(fakeLogDir, recursive: true);
            }
        }
    }

    [Fact]
    public void DeleteLeftoverSnapshots_RemovesOnlySnapshotsNobodyIsUsing()
    {
        var root = Directory.CreateTempSubdirectory("solo_leftover_").FullName;
        string Make(string name, bool withLock, int ageDays = 0)
        {
            var dir = Path.Combine(root, name);
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "Security.evtx"), "x");
            if (withLock) File.WriteAllText(Path.Combine(dir, "in-use.lock"), "");
            Directory.SetLastWriteTimeUtc(dir, DateTime.UtcNow.AddDays(-ageDays));
            return dir;
        }
        string Name() => $"WLSA_Solo_Scan_{Guid.NewGuid():N}";

        try
        {
            var crashed = Make(Name(), withLock: true);
            var inUse = Make(Name(), withLock: true, ageDays: 3);
            var oldVersion = Make(Name(), withLock: false, ageDays: 2);
            var oldVersionMaybeInUse = Make(Name(), withLock: false);
            var notOurs = Make("WLSA_Solo_Scan_backup", withLock: true, ageDays: 9);
            var withUnknownFile = Make(Name(), withLock: true);
            var unknownFile = Path.Combine(withUnknownFile, "memo.txt");
            File.WriteAllText(unknownFile, "x");

            using (new FileStream(Path.Combine(inUse, "in-use.lock"), FileMode.Open, FileAccess.Read, FileShare.None))
            {
                LocalEventLogScanner.DeleteLeftoverSnapshots(root).Should().Be(2);
            }

            Directory.Exists(crashed).Should().BeFalse();
            Directory.Exists(oldVersion).Should().BeFalse();
            File.Exists(Path.Combine(inUse, "Security.evtx")).Should().BeTrue();
            File.Exists(Path.Combine(oldVersionMaybeInUse, "Security.evtx")).Should().BeTrue();
            File.Exists(Path.Combine(notOurs, "Security.evtx")).Should().BeTrue();
            File.Exists(unknownFile).Should().BeTrue();

            LocalEventLogScanner.DeleteLeftoverSnapshots(root).Should().Be(1, "使い終わった写しは次の機会に消える");
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void DeleteLeftoverSnapshots_KeepsARunningSnapshot_AndIgnoresAMissingRoot()
    {
        using var logs = new LockedLogDirectory("System.evtx");
        using var snapshot = LocalEventLogScanner.CreateSnapshots(logs.Path);

        LocalEventLogScanner.DeleteLeftoverSnapshots();
        Directory.Exists(snapshot.TempDirectory).Should().BeTrue();

        LocalEventLogScanner.DeleteLeftoverSnapshots(Path.Combine(logs.Path, "none")).Should().Be(0);
    }

    [Fact]
    public void CreateSnapshots_WhenFileCopyIsDenied_FallsBackToChannelExport()
    {
        using var logs = new LockedLogDirectory(
            "System.evtx",
            "Security.evtx",
            "Microsoft-Windows-PowerShell%4Operational.evtx");
        var requestedChannels = new List<string>();

        using var snapshot = LocalEventLogScanner.CreateSnapshots(
            logs.Path,
            (channel, destination) =>
            {
                requestedChannels.Add(channel);
                if (channel == "Security")
                {
                    return false; // API でも権限不足
                }
                File.Exists(destination).Should().BeFalse("書き出し先が残っていると API が失敗する");
                File.WriteAllText(destination, "exported:" + channel);
                return true;
            });

        requestedChannels.Should().BeEquivalentTo(
            "System", "Security", "Microsoft-Windows-PowerShell/Operational");
        snapshot.Snapshots.Select(s => s.DisplayName).Should().BeEquivalentTo("System", "PowerShell");
        snapshot.SkippedForPermission.Should().Equal("Security");
        snapshot.MissingLogs.Should().BeEquivalentTo("Windows Defender", "Sysmon");
        File.ReadAllText(snapshot.Snapshots.Single(s => s.DisplayName == "PowerShell").SnapshotPath)
            .Should().Be("exported:Microsoft-Windows-PowerShell/Operational");
    }

    [Fact]
    public void CreateSnapshots_WhenFileCopySucceeds_DoesNotUseChannelExport()
    {
        using var logs = new LockedLogDirectory();
        File.WriteAllText(Path.Combine(logs.Path, "System.evtx"), "copied");

        using var snapshot = LocalEventLogScanner.CreateSnapshots(
            logs.Path,
            (_, _) => throw new InvalidOperationException("コピーできるログで呼んではならない"));

        File.ReadAllText(snapshot.Snapshots.Single().SnapshotPath).Should().Be("copied");
    }

    [Fact]
    public void CreateSnapshots_WithExplicitDirectory_NeverReadsThisPcsLiveLogs()
    {
        // 別の PC から持ってきたフォルダを指定したとき、この PC のログにすり替わってはならない。
        using var logs = new LockedLogDirectory("System.evtx");

        using var snapshot = LocalEventLogScanner.CreateSnapshots(logs.Path);

        snapshot.Snapshots.Should().BeEmpty();
        snapshot.SkippedForPermission.Should().Equal("System");
    }

    [Fact]
    public async Task WindowsEventLogExporter_WritesFileTheParserCanRead()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Directory.CreateTempSubdirectory("solo_export_").FullName;
        try
        {
            var path = Path.Combine(dir, "System.evtx");
            // System は必ず記録があり、一般権限でも API 経由なら読める。
            WindowsEventLogExporter.TryExport("System", path).Should().BeTrue();

            var parsed = 0;
            await foreach (var record in new EvtxParser().ReadAsync(path, CancellationToken.None))
            {
                record.Channel.Should().Be("System");
                if (++parsed == 100)
                {
                    break;
                }
            }
            parsed.Should().BeGreaterThan(0);

            WindowsEventLogExporter
                .TryExport("WLSA-No-Such-Channel/Operational", Path.Combine(dir, "none.evtx"))
                .Should().BeFalse();
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>指定したログを排他ロックし、ファイルコピーが失敗する状況を作る。</summary>
    private sealed class LockedLogDirectory : IDisposable
    {
        private readonly List<FileStream> _locks = new();

        public LockedLogDirectory(params string[] lockedFiles)
        {
            Path = Directory.CreateTempSubdirectory("solo_lockedlogs_").FullName;
            foreach (var name in lockedFiles)
            {
                _locks.Add(new FileStream(
                    System.IO.Path.Combine(Path, name),
                    FileMode.CreateNew,
                    FileAccess.ReadWrite,
                    FileShare.None));
            }
        }

        public string Path { get; }

        public void Dispose()
        {
            _locks.ForEach(l => l.Dispose());
            Directory.Delete(Path, recursive: true);
        }
    }

    [Fact]
    public async Task AnalyzeBatchAsync_CombinesMultipleEvtxFilesIntoOneResult()
    {
        var samples = TryLocateAttackSamples();
        if (samples is null)
        {
            return; // EVTX-ATTACK-SAMPLES corpus not present in CI/standalone checkout
        }

        var evtx1 = Path.Combine(samples, "Credential Access", "CA_4624_4625_LogonType2_LogonProc_chrome.evtx");
        var evtx2 = Path.Combine(samples, "Credential Access", "sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx");
        if (!File.Exists(evtx1) || !File.Exists(evtx2))
        {
            return;
        }

        var analyzer = EvtxAnalyzer.CreateDefault();
        var single1 = await analyzer.AnalyzeAsync(new() { FilePath = evtx1, OutputDir = Path.GetTempPath() });
        var single2 = await analyzer.AnalyzeAsync(new() { FilePath = evtx2, OutputDir = Path.GetTempPath() });

        var batchAnalyzer = EvtxAnalyzer.CreateDefault();
        var batch = await batchAnalyzer.AnalyzeBatchAsync(
            new[] { evtx1, evtx2 },
            "このPCの自動診断 (テスト)",
            enableMl: false);

        batch.FilePath.Should().Be("このPCの自動診断 (テスト)");
        batch.RecordsParsed.Should().Be(single1.RecordsParsed + single2.RecordsParsed);
        batch.Detections.Count.Should().BeGreaterOrEqualTo(single2.Detections.Count);
    }
}
