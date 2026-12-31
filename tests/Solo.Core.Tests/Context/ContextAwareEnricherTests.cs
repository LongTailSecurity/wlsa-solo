using System;
using System.Collections.Generic;
using FluentAssertions;
using Solo.Core.Models;
using Solo.Core.Services.Context;
using Xunit;

namespace Solo.Core.Tests.Context;

public class ContextAwareEnricherTests
{
    private static Detection MakeDetection(
        DetectionSeverity severity,
        DateTimeOffset detectedAt,
        string? userName = "alice",
        string? computerName = "WORKSTATION-1")
    {
        return new Detection(
            DetectionId: "test-1",
            RuleId: "TEST_RULE",
            Severity: severity,
            EventId: 4625,
            DetectedAt: detectedAt,
            ComputerName: computerName,
            UserName: userName,
            Description: "test",
            MitreTechniques: new[] { "T1078" },
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal));
    }

    [Fact]
    public void PromotesSeverity_WhenOffHoursAdminLogin()
    {
        var enricher = new ContextAwareEnricher(new ThreatContextProvider(TimeZoneInfo.Utc));
        // Tuesday 2025-06-10 03:00 UTC → off hours.
        var detection = MakeDetection(
            DetectionSeverity.Medium,
            new DateTimeOffset(2025, 6, 10, 3, 0, 0, TimeSpan.Zero),
            userName: "DOMAIN\\Administrator");

        var result = enricher.EnrichOne(detection);

        result.Severity.Should().Be(DetectionSeverity.High);
        result.Evidence["time_context"].Should().Be("off_hours");
        result.Evidence["user_context"].Should().Be("admin_account");
        result.Evidence["severity_promoted"].Should().Be("true");
    }

    [Fact]
    public void DoesNotPromote_WhenBusinessHoursRegularUser()
    {
        var enricher = new ContextAwareEnricher(new ThreatContextProvider(TimeZoneInfo.Utc));
        // Tuesday 2025-06-10 14:00 UTC → business hours.
        var detection = MakeDetection(
            DetectionSeverity.Medium,
            new DateTimeOffset(2025, 6, 10, 14, 0, 0, TimeSpan.Zero),
            userName: "alice");

        var result = enricher.EnrichOne(detection);

        result.Severity.Should().Be(DetectionSeverity.Medium);
        result.Evidence["time_context"].Should().Be("business_hours");
        result.Evidence.Should().NotContainKey("severity_promoted");
    }

    [Fact]
    public void PromotesMediumOnDomainController()
    {
        var enricher = new ContextAwareEnricher(new ThreatContextProvider(TimeZoneInfo.Utc));
        var detection = MakeDetection(
            DetectionSeverity.Medium,
            new DateTimeOffset(2025, 6, 10, 14, 0, 0, TimeSpan.Zero),
            userName: "alice",
            computerName: "DC-01");

        var result = enricher.EnrichOne(detection);

        result.Severity.Should().Be(DetectionSeverity.High);
        result.Evidence["computer_context"].Should().Be("domain_controller");
    }

    [Fact]
    public void IdentifiesServiceAccount()
    {
        var enricher = new ContextAwareEnricher(new ThreatContextProvider(TimeZoneInfo.Utc));
        var detection = MakeDetection(
            DetectionSeverity.High,
            new DateTimeOffset(2025, 6, 10, 14, 0, 0, TimeSpan.Zero),
            userName: "NT AUTHORITY\\SYSTEM");

        var result = enricher.EnrichOne(detection);

        result.Evidence["user_context"].Should().Be("service_account");
    }

    [Fact]
    public void AssignsRiskScore_BetweenZeroAndHundred()
    {
        var enricher = new ContextAwareEnricher(new ThreatContextProvider(TimeZoneInfo.Utc));
        var detection = MakeDetection(
            DetectionSeverity.Critical,
            new DateTimeOffset(2025, 6, 7, 23, 0, 0, TimeSpan.Zero), // Saturday weekend
            userName: "Administrator",
            computerName: "DC-01");

        var result = enricher.EnrichOne(detection);

        var rawScore = result.Evidence["risk_score"];
        rawScore.Should().NotBeNull();
        var score = int.Parse(rawScore!, System.Globalization.CultureInfo.InvariantCulture);
        score.Should().BeGreaterOrEqualTo(0);
        score.Should().BeLessOrEqualTo(100);
        // Critical(80) + Weekend(5) + Admin(10) + DC(15) = 110, capped at 100.
        score.Should().Be(100);
    }
}
