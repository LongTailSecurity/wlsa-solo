using Solo.Core.Models;

namespace Solo.Core.Services.Context;

/// <summary>
/// Computes a contextual risk score (0–100) for a <see cref="Detection"/>.
/// The score is informational — the dashboard surfaces it next to severity
/// so analysts can sort by "scariest first" without us re-bucketing severity.
/// </summary>
public static class ThreatScoreCalculator
{
    /// <summary>Return a 0–100 risk score given the base detection and resolved context.</summary>
    public static int Calculate(
        Detection detection,
        TimeContext timeContext,
        UserContext userContext,
        ComputerContext computerContext)
    {
        if (detection is null)
        {
            return 0;
        }

        // Base score from severity.
        var score = detection.Severity switch
        {
            DetectionSeverity.Critical => 80,
            DetectionSeverity.High     => 60,
            DetectionSeverity.Medium   => 40,
            DetectionSeverity.Low      => 20,
            _                          => 10,
        };

        if (timeContext == TimeContext.OffHours) score += 10;
        else if (timeContext == TimeContext.Weekend) score += 5;

        if (userContext == UserContext.AdminAccount) score += 10;
        else if (userContext == UserContext.ServiceAccount) score += 3;
        else if (userContext == UserContext.Unknown) score += 5;

        if (computerContext == ComputerContext.DomainController) score += 15;
        else if (computerContext == ComputerContext.Server) score += 5;

        if (score > 100) score = 100;
        if (score < 0) score = 0;
        return score;
    }
}
