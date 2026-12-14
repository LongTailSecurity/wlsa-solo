using System.Linq;
using FluentAssertions;
using Solo.Core.Models;
using Solo.Core.Services.Analyzers.Sysmon;
using Xunit;

namespace Solo.Core.Tests.Sysmon;

public class DnsQueryAnalyzerTests
{
    [Fact]
    public void DetectsDga_WhenHighEntropyDomain()
    {
        var analyzer = new DnsQueryAnalyzer();
        // Long high-entropy label dominated by consonants and digits.
        var record = SysmonTestHelpers.DnsQuery("kx9p3qz7m2vh4nr8.com");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().ContainSingle();
        detections[0].RuleId.Should().Be("SYSMON_DGA_DOMAIN_22");
        detections[0].Severity.Should().Be(DetectionSeverity.Medium);
        detections[0].MitreTechniques.Should().Contain("T1568.002");
        detections[0].Evidence.Should().ContainKey("Entropy");
    }

    [Fact]
    public void DoesNotFalsePositive_OnGoogleDomain()
    {
        var analyzer = new DnsQueryAnalyzer();
        var record = SysmonTestHelpers.DnsQuery("www.google.com");

        var detections = analyzer.Analyze(record).ToList();

        detections.Should().BeEmpty();
    }

    [Fact]
    public void DoesNotFalsePositive_OnCommonDomains()
    {
        var analyzer = new DnsQueryAnalyzer();

        foreach (var domain in new[] { "microsoft.com", "github.com", "stackoverflow.com", "outlook.office365.com" })
        {
            var record = SysmonTestHelpers.DnsQuery(domain);
            var detections = analyzer.Analyze(record).ToList();
            detections.Should().BeEmpty($"because '{domain}' is not algorithmically generated");
        }
    }

    [Fact]
    public void EntropyHelper_ReturnsZeroForEmptyInput()
    {
        DgaDomainDetector.CalculateShannonEntropy(string.Empty).Should().Be(0);
    }

    [Fact]
    public void EvaluatesEntropy_AsPositiveForRandomLabel()
    {
        var entropy = DgaDomainDetector.CalculateShannonEntropy("kx9p3qz7m2vh4nr8");
        entropy.Should().BeGreaterThan(3.0);
    }
}
