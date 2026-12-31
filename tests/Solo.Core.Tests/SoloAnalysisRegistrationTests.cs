using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Solo.Core.Models;
using Solo.Core.Services;
using Solo.Core.Services.Analyzers;
using Solo.Core.Services.Analyzers.Sysmon;
using Xunit;

namespace Solo.Core.Tests;

/// <summary>
/// アプリと同じ登録で組み立てたときに、すべての検出が動くことを確かめる。
/// v0.1.0-beta.3 までは、アプリで組み立てた SysmonAnalyzer だけが空になり、
/// Sysmon の検出が 1 件も出なかった。
/// </summary>
public sealed class SoloAnalysisRegistrationTests
{
    private static ServiceProvider BuildProvider()
        => new ServiceCollection().AddLogging().AddSoloAnalysis().BuildServiceProvider();

    [Fact]
    public void App_registration_has_the_same_analyzers_as_the_default_set()
    {
        using var provider = BuildProvider();

        var app = provider.GetServices<ICriticalEventAnalyzer>()
            .ToDictionary(a => a.GetType().Name, a => a.SupportedEventIds.Order().ToArray());
        var standard = EvtxAnalyzer.CreateDefaultAnalyzers()
            .ToDictionary(a => a.GetType().Name, a => a.SupportedEventIds.Order().ToArray());

        app.Should().BeEquivalentTo(standard);
        app.Values.Should().OnlyContain(ids => ids.Length > 0);
    }

    [Fact]
    public void App_registration_detects_sysmon_events()
    {
        using var provider = BuildProvider();
        var sysmon = provider.GetServices<ICriticalEventAnalyzer>().OfType<SysmonAnalyzer>().Single();

        var detections = sysmon.OnRecord(new EvtxEventRecord(
            RecordId: 1,
            EventId: SysmonEventIds.RegistryValueSet,
            TimeCreated: DateTimeOffset.UtcNow,
            Computer: "PC-01",
            Channel: "Microsoft-Windows-Sysmon/Operational",
            Provider: "Microsoft-Windows-Sysmon",
            UserName: null,
            Level: 4,
            EventData: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["EventType"] = "SetValue",
                ["TargetObject"] = @"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\updater",
                ["Details"] = @"C:\Users\Public\updater.exe",
                ["Image"] = @"C:\Windows\System32\reg.exe",
            },
            RawXml: string.Empty)).ToList();

        detections.Should().Contain(d => d.RuleId == "SYSMON_RUN_KEY_13");
    }

    [Fact]
    public void App_registration_builds_the_analyzer()
    {
        using var provider = BuildProvider();

        provider.GetRequiredService<IEvtxAnalyzer>().Should().BeOfType<EvtxAnalyzer>();
    }
}
