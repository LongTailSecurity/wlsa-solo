using System;
using System.Collections.Generic;
using System.Linq;
using FluentAssertions;
using Solo.Core.Models;
using Solo.Core.Services.Analyzers;
using Xunit;

namespace Solo.Core.Tests;

public class LoginFailureAnalyzerTests
{
    [Fact]
    public void DetectsBruteForce_When5FailedLoginsIn5Minutes()
    {
        var analyzer = new LoginFailureAnalyzer();
        // Use 14:00 UTC so we don't trigger off-hours.
        var t0 = new DateTimeOffset(2025, 1, 15, 14, 0, 0, TimeSpan.Zero);

        var detections = new List<Detection>();
        for (var i = 0; i < 5; i++)
        {
            detections.AddRange(analyzer.OnRecord(
                TestHelpers.FailedLogon(t0.AddSeconds(i * 30), recordId: i)));
        }
        detections.AddRange(analyzer.Drain());

        detections.Should().Contain(d => d.RuleId == "BRUTE_FORCE_4625");
        detections.First(d => d.RuleId == "BRUTE_FORCE_4625").Severity.Should().Be(DetectionSeverity.High);
    }

    [Fact]
    public void DoesNotFalsePositive_WhenLoginsSpreadOverHours()
    {
        var analyzer = new LoginFailureAnalyzer();
        var t0 = new DateTimeOffset(2025, 1, 15, 14, 0, 0, TimeSpan.Zero);

        var detections = new List<Detection>();
        // 5 failures spread over an hour - well outside the 5 min window.
        for (var i = 0; i < 5; i++)
        {
            detections.AddRange(analyzer.OnRecord(
                TestHelpers.FailedLogon(t0.AddMinutes(i * 15), recordId: i)));
        }
        detections.AddRange(analyzer.Drain());

        detections.Should().NotContain(d => d.RuleId == "BRUTE_FORCE_4625");
    }

    [Fact]
    public void DetectsCredentialStuffing_When3DistinctUsersFromSameIpInWindow()
    {
        var analyzer = new LoginFailureAnalyzer();
        var t0 = new DateTimeOffset(2025, 1, 15, 14, 0, 0, TimeSpan.Zero);

        var detections = new List<Detection>();
        detections.AddRange(analyzer.OnRecord(TestHelpers.FailedLogon(t0,                user: "alice", sourceIp: "203.0.113.7")));
        detections.AddRange(analyzer.OnRecord(TestHelpers.FailedLogon(t0.AddSeconds(45),  user: "bob",   sourceIp: "203.0.113.7")));
        detections.AddRange(analyzer.OnRecord(TestHelpers.FailedLogon(t0.AddSeconds(90),  user: "carol", sourceIp: "203.0.113.7")));
        detections.AddRange(analyzer.Drain());

        detections.Should().Contain(d => d.RuleId == "CREDENTIAL_STUFFING_4625");
    }

    [Fact]
    public void DetectsOffHoursLogin_WhenTimestampIsAfter22Utc()
    {
        var analyzer = new LoginFailureAnalyzer(TimeZoneInfo.Utc);
        var t = new DateTimeOffset(2025, 1, 15, 23, 30, 0, TimeSpan.Zero);

        var detections = analyzer.OnRecord(TestHelpers.FailedLogon(t)).ToList();

        detections.Should().Contain(d => d.RuleId == "OFFHOURS_LOGIN_4625");
    }

    [Fact]
    public void DetectsOffHoursLogin_UsingConfiguredLocalTimezone()
    {
        var jst = TimeZoneInfo.CreateCustomTimeZone("JST", TimeSpan.FromHours(9), "JST", "JST");
        var analyzer = new LoginFailureAnalyzer(jst);

        // 13:30 JST (04:30 UTC) は昼の営業時間内のため OFFHOURS_LOGIN_4625 は発火しない
        var dayInJst = new DateTimeOffset(2025, 1, 15, 4, 30, 0, TimeSpan.Zero);
        analyzer.OnRecord(TestHelpers.FailedLogon(dayInJst))
            .Should().NotContain(d => d.RuleId == "OFFHOURS_LOGIN_4625");

        // 23:30 JST (14:30 UTC) は営業時間外のため発火する
        var nightInJst = new DateTimeOffset(2025, 1, 15, 14, 30, 0, TimeSpan.Zero);
        analyzer.OnRecord(TestHelpers.FailedLogon(nightInJst))
            .Should().Contain(d => d.RuleId == "OFFHOURS_LOGIN_4625");
    }

    [Fact]
    public void EmitsBruteForce_OnlyOncePerWindow()
    {
        var analyzer = new LoginFailureAnalyzer();
        var t0 = new DateTimeOffset(2025, 1, 15, 14, 0, 0, TimeSpan.Zero);

        var detections = new List<Detection>();
        for (var i = 0; i < 10; i++)
        {
            detections.AddRange(analyzer.OnRecord(
                TestHelpers.FailedLogon(t0.AddSeconds(i * 10), recordId: i)));
        }
        detections.AddRange(analyzer.Drain());

        detections.Count(d => d.RuleId == "BRUTE_FORCE_4625").Should().Be(1);
    }
}
