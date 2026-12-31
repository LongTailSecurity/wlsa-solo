using System.Linq;
using FluentAssertions;
using Solo.Core.Models;
using Solo.Core.Services.Analyzers.Sysmon;
using Xunit;

namespace Solo.Core.Tests.Sysmon;

public class ProcessCreateAnalyzerTests
{
    [Fact]
    public void DetectsMimikatz_InCommandLine()
    {
        var analyzer = new ProcessCreateAnalyzer();
        var record = SysmonTestHelpers.ProcessCreate(
            image: @"C:\Tools\mimikatz.exe",
            commandLine: @"C:\Tools\mimikatz.exe ""privilege::debug"" ""sekurlsa::logonpasswords""");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().Contain(d => d.RuleId == "SYSMON_MIMIKATZ_TOOL_1");
        detections.First(d => d.RuleId == "SYSMON_MIMIKATZ_TOOL_1").Severity
            .Should().Be(DetectionSeverity.Critical);
        detections.First(d => d.RuleId == "SYSMON_MIMIKATZ_TOOL_1").MitreTechniques
            .Should().Contain("T1003.001");
    }

    [Fact]
    public void DetectsProcDump_AsHigh_AndLsassDumpAsCritical()
    {
        var analyzer = new ProcessCreateAnalyzer();
        var record = SysmonTestHelpers.ProcessCreate(
            image: @"C:\Sysinternals\procdump.exe",
            commandLine: @"procdump.exe -accepteula -ma notepad.exe notepad.dmp");

        analyzer.Analyze(record).Should().ContainSingle()
            .Which.Severity.Should().Be(DetectionSeverity.High);

        var lsass = SysmonTestHelpers.ProcessCreate(
            image: @"C:\Sysinternals\procdump.exe",
            commandLine: @"procdump.exe -accepteula -ma lsass.exe lsass.dmp");

        analyzer.Analyze(lsass).Should().ContainSingle()
            .Which.Severity.Should().Be(DetectionSeverity.Critical);
    }

    [Fact]
    public void DetectsPowerShellEncodedCommand()
    {
        var analyzer = new ProcessCreateAnalyzer();
        var record = SysmonTestHelpers.ProcessCreate(
            image: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            commandLine: "powershell.exe -nop -w hidden -enc SQBFAFgAIAA=");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().Contain(d => d.RuleId == "SYSMON_PS_ENCODED_1");
        detections.First(d => d.RuleId == "SYSMON_PS_ENCODED_1").Severity
            .Should().Be(DetectionSeverity.High);
    }

    [Fact]
    public void DoesNotDetect_OnBenignNotepad()
    {
        var analyzer = new ProcessCreateAnalyzer();
        var record = SysmonTestHelpers.ProcessCreate(
            image: @"C:\Windows\System32\notepad.exe",
            commandLine: @"notepad.exe C:\users\alice\documents\note.txt");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().BeEmpty();
    }
}
