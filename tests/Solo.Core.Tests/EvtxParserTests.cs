using System.IO;
using System.Linq;
using System.Threading.Tasks;
using FluentAssertions;
using Solo.Core.Services;
using Xunit;

namespace Solo.Core.Tests;

public class EvtxParserTests
{
    /// <summary>
    /// Walk up from the test DLL until we find the EVTX-ATTACK-SAMPLES
    /// directory. This keeps tests portable across CI checkouts.
    /// </summary>
    private static string? TryLocateAttackSamples()
    {
        var dir = new DirectoryInfo(System.AppContext.BaseDirectory);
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
    public async Task ReadAsync_ParsesEvtxAttackSamples_ReturnsRecords()
    {
        var samplesRoot = TryLocateAttackSamples();
        if (samplesRoot is null)
        {
            return; // EVTX-ATTACK-SAMPLES corpus not present in CI/standalone checkout
        }

        var sample = Path.Combine(
            samplesRoot,
            "Credential Access",
            "CA_4624_4625_LogonType2_LogonProc_chrome.evtx");
        if (!File.Exists(sample))
        {
            return;
        }
        File.Exists(sample).Should().BeTrue($"sample file should exist at {sample}");

        var parser = new EvtxParser();
        var records = new System.Collections.Generic.List<Solo.Core.Models.EvtxEventRecord>();
        await foreach (var rec in parser.ReadAsync(sample))
        {
            records.Add(rec);
        }

        records.Should().NotBeEmpty();
        records.Should().Contain(r => r.EventId == 4625, "the sample contains a known failed-logon record");

        var failed = records.First(r => r.EventId == 4625);
        failed.EventData.Should().ContainKey("TargetUserName");
        failed.Computer.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ReadAsync_ThrowsFileNotFound_WhenPathMissing()
    {
        var parser = new EvtxParser();

        Func<Task> act = async () =>
        {
            await foreach (var _ in parser.ReadAsync(Path.Combine(Path.GetTempPath(), "does-not-exist.evtx")))
            {
                // exhaust
            }
        };

        await act.Should().ThrowAsync<FileNotFoundException>();
    }
}
