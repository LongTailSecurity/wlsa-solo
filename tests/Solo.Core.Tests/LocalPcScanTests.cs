using System;
using System.IO;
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
