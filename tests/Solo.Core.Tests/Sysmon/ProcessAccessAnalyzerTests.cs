using System.Linq;
using FluentAssertions;
using Solo.Core.Models;
using Solo.Core.Services.Analyzers.Sysmon;
using Xunit;

namespace Solo.Core.Tests.Sysmon;

public class ProcessAccessAnalyzerTests
{
    [Fact]
    public void DetectsLsassAccess_WhenGrantedAccess0x1010()
    {
        var analyzer = new ProcessAccessAnalyzer();
        var record = SysmonTestHelpers.ProcessAccess(
            targetImage: @"C:\Windows\System32\lsass.exe",
            grantedAccess: "0x1010");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().HaveCount(1);
        detections[0].Severity.Should().Be(DetectionSeverity.Critical);
        detections[0].RuleId.Should().Be("SYSMON_LSASS_FULL_ACCESS_10");
        detections[0].MitreTechniques.Should().Contain("T1003.001");
        detections[0].Evidence.Should().ContainKey("GrantedAccess");
    }

    [Fact]
    public void DetectsLsassAccess_WhenGrantedAccess0x1438()
    {
        var analyzer = new ProcessAccessAnalyzer();
        var record = SysmonTestHelpers.ProcessAccess(
            targetImage: @"C:\Windows\System32\lsass.exe",
            grantedAccess: "0x1438");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().ContainSingle().Which.Severity
            .Should().Be(DetectionSeverity.Critical);
    }

    [Fact]
    public void DowngradesSeverity_WhenAccessMaskIsHighOnly()
    {
        var analyzer = new ProcessAccessAnalyzer();
        var record = SysmonTestHelpers.ProcessAccess(
            targetImage: @"C:\Windows\System32\lsass.exe",
            grantedAccess: "0x1000");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().ContainSingle().Which.Severity
            .Should().Be(DetectionSeverity.High);
    }

    [Fact]
    public void DoesNotDetect_WhenTargetIsNotLsass()
    {
        var analyzer = new ProcessAccessAnalyzer();
        var record = SysmonTestHelpers.ProcessAccess(
            targetImage: @"C:\Windows\System32\notepad.exe",
            grantedAccess: "0x1FFFFF");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().BeEmpty();
    }
}
