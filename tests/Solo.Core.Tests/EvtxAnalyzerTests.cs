using System.IO;
using System.Threading.Tasks;
using FluentAssertions;
using Solo.Core.Models;
using Solo.Core.Services;
using Xunit;

namespace Solo.Core.Tests;

public class EvtxAnalyzerTests
{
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
    public async Task AnalyzeAsync_OnAttackSample_ReturnsResultWithMetadata()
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

        var analyzer = EvtxAnalyzer.CreateDefault();
        var result = await analyzer.AnalyzeAsync(new EvtxAnalysisRequest
        {
            FilePath = sample,
            OutputDir = Path.GetTempPath(),
        });

        result.Should().NotBeNull();
        result.JobId.Should().NotBeNullOrEmpty();
        result.RecordsParsed.Should().BeGreaterThan(0);
        result.FilePath.Should().Be(sample);
        result.Elapsed.Should().BeGreaterThan(System.TimeSpan.Zero);
    }
}
