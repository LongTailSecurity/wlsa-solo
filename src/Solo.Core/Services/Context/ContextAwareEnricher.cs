using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Context;

/// <summary>
/// Enriches a list of <see cref="Detection"/> values with contextual evidence
/// (<c>time_context</c>, <c>user_context</c>, <c>computer_context</c>,
/// <c>risk_score</c>) and applies severity-promotion rules:
/// <list type="bullet">
///   <item>Off-hours <b>and</b> admin account → severity bumped one notch.</item>
///   <item>Weekend <b>and</b> unknown user → severity bumped one notch.</item>
///   <item>Domain controller target with Critical detection → already maxed; risk score reflects it.</item>
/// </list>
/// </summary>
public sealed class ContextAwareEnricher
{
    private readonly IThreatContextProvider _provider;

    /// <summary>Construct with the resolver used to answer context queries.</summary>
    public ContextAwareEnricher(IThreatContextProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        _provider = provider;
    }

    /// <summary>
    /// Apply context enrichment in-place by returning a new list of
    /// <see cref="Detection"/> values. Input list is not mutated.
    /// </summary>
    public IReadOnlyList<Detection> Enrich(IReadOnlyList<Detection> detections)
    {
        ArgumentNullException.ThrowIfNull(detections);

        if (detections.Count == 0)
        {
            return detections;
        }

        var enriched = new List<Detection>(detections.Count);
        foreach (var d in detections)
        {
            enriched.Add(EnrichOne(d));
        }
        return enriched;
    }

    /// <summary>Enrich a single detection — exposed for unit tests.</summary>
    public Detection EnrichOne(Detection detection)
    {
        ArgumentNullException.ThrowIfNull(detection);

        var timeContext = _provider.ResolveTimeContext(detection);
        var userContext = _provider.ResolveUserContext(detection);
        var computerContext = _provider.ResolveComputerContext(detection);

        var promoted = ApplyPromotionRules(detection.Severity, timeContext, userContext, computerContext);
        var riskScore = ThreatScoreCalculator.Calculate(detection, timeContext, userContext, computerContext);

        // Build the new evidence bag without mutating the input.
        var evidence = new Dictionary<string, string?>(detection.Evidence, StringComparer.Ordinal)
        {
            ["time_context"]     = ToToken(timeContext),
            ["user_context"]     = ToToken(userContext),
            ["computer_context"] = ToToken(computerContext),
            ["risk_score"]       = riskScore.ToString(CultureInfo.InvariantCulture),
            ["base_severity"]    = detection.Severity.ToString(),
        };

        if (promoted != detection.Severity)
        {
            evidence["severity_promoted"] = "true";
        }

        return detection with { Severity = promoted, Evidence = evidence };
    }

    private static DetectionSeverity ApplyPromotionRules(
        DetectionSeverity original,
        TimeContext timeContext,
        UserContext userContext,
        ComputerContext computerContext)
    {
        var bumps = 0;

        if (timeContext == TimeContext.OffHours && userContext == UserContext.AdminAccount)
        {
            bumps++;
        }

        if (timeContext == TimeContext.Weekend && userContext == UserContext.Unknown)
        {
            bumps++;
        }

        if (computerContext == ComputerContext.DomainController &&
            original == DetectionSeverity.Medium)
        {
            // DCs are sensitive enough that any Medium becomes High. Higher
            // severities are already loud enough.
            bumps++;
        }

        if (bumps == 0)
        {
            return original;
        }

        var promoted = (int)original + bumps;
        if (promoted > (int)DetectionSeverity.Critical)
        {
            promoted = (int)DetectionSeverity.Critical;
        }
        return (DetectionSeverity)promoted;
    }

    private static string ToToken(TimeContext context) => context switch
    {
        TimeContext.OffHours      => "off_hours",
        TimeContext.Weekend       => "weekend",
        TimeContext.BusinessHours => "business_hours",
        _                         => "unknown",
    };

    private static string ToToken(UserContext context) => context switch
    {
        UserContext.ServiceAccount => "service_account",
        UserContext.AdminAccount   => "admin_account",
        UserContext.Regular        => "regular",
        _                          => "unknown",
    };

    private static string ToToken(ComputerContext context) => context switch
    {
        ComputerContext.DomainController => "domain_controller",
        ComputerContext.Server           => "server",
        ComputerContext.Workstation      => "workstation",
        _                                => "unknown",
    };
}
