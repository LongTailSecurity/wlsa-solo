using FluentAssertions;
using Solo.Core.Models;
using Solo.Core.Services;
using Xunit;

namespace Solo.Core.Tests;

public sealed class DetectionRankingTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 31, 0, 0, 0, TimeSpan.Zero);

    private static Detection Make(string id, DetectionSeverity severity, int minutes = 0) =>
        new(id, "RULE", severity, 1, T0.AddMinutes(minutes), "PC", null, "text", [], new Dictionary<string, string?>());

    private static MlScore Score(double overall) => new(0, 0, null, 0, 0, overall);

    [Fact]
    public void Critical_comes_before_a_lower_severity_with_a_higher_ml_score()
    {
        var detections = Enumerable.Range(0, 12).Select(i => Make($"low{i}", DetectionSeverity.Low))
            .Append(Make("critical", DetectionSeverity.Critical))
            .Append(Make("high", DetectionSeverity.High))
            .ToList();
        var scores = detections.ToDictionary(
            d => d.DetectionId, d => Score(d.Severity == DetectionSeverity.Low ? 0.9 : 0.1));

        var top = DetectionRanking.TopRisks(detections, scores, 10);

        top.Should().HaveCount(10);
        top.Take(2).Select(x => x.Detection.DetectionId).Should().Equal("critical", "high");
    }

    [Fact]
    public void Same_severity_is_ordered_by_score_then_newest_and_missing_scores_come_last()
    {
        var detections = new[]
        {
            Make("none", DetectionSeverity.High, 9),
            Make("old", DetectionSeverity.High, 1),
            Make("new", DetectionSeverity.High, 2),
            Make("best", DetectionSeverity.High),
        };
        var scores = new Dictionary<string, MlScore>
        {
            ["old"] = Score(0.5), ["new"] = Score(0.5), ["best"] = Score(0.6),
        };

        DetectionRanking.TopRisks(detections, scores, 10)
            .Select(x => x.Detection.DetectionId).Should().Equal("best", "new", "old", "none");
    }
}
