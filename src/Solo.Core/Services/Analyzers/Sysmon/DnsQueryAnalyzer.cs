using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 22 (DnsQuery) sub-analyzer. Uses
/// <see cref="DgaDomainDetector"/> to flag algorithmically generated host
/// labels (high entropy + consonant/digit ratio). ランダムなのがサブドメインだけの場合は、
/// 別のルール (Low) にして、<see cref="SysmonAnalyzer"/> が親ドメインごとに 1 件へまとめる。
/// </summary>
public sealed class DnsQueryAnalyzer : ISysmonSubAnalyzer
{
    /// <inheritdoc />
    public int EventId => SysmonEventIds.DnsQuery;

    internal const string RandomSubdomainRuleId = "SYSMON_RANDOM_SUBDOMAIN_22";

    private static readonly IReadOnlyList<string> Mitre = new[] { "T1568.002" };

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var queryName = SysmonEventData.Get(record.EventData, "QueryName");
        var queryStatus = SysmonEventData.Get(record.EventData, "QueryStatus");
        var queryResults = SysmonEventData.Get(record.EventData, "QueryResults");
        var image = SysmonEventData.Get(record.EventData, "Image");

        if (string.IsNullOrWhiteSpace(queryName))
        {
            yield break;
        }

        var evaluation = DgaDomainDetector.Evaluate(queryName);
        if (!evaluation.IsDga)
        {
            yield break;
        }

        var subdomainOnly = evaluation.ParentDomain is not null;
        yield return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: subdomainOnly ? RandomSubdomainRuleId : "SYSMON_DGA_DOMAIN_22",
            Severity: subdomainOnly ? DetectionSeverity.Low : DetectionSeverity.Medium,
            EventId: SysmonEventIds.DnsQuery,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: SysmonEventData.Get(record.EventData, "User") ?? record.UserName,
            Description: $"{(subdomainOnly ? "Random-looking subdomain" : "DGA-like domain")} queried: {queryName} (entropy={DgaDomainDetector.FormatValue(evaluation.Entropy)})",
            MitreTechniques: Mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]      = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"]  = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["QueryName"]     = queryName,
                ["QueryStatus"]   = queryStatus,
                ["QueryResults"]  = queryResults,
                ["Image"]         = image,
                ["ParentDomain"]  = evaluation.ParentDomain,
                ["EvaluatedLabel"] = evaluation.Label,
                ["Entropy"]       = DgaDomainDetector.FormatValue(evaluation.Entropy),
                ["ConsonantRatio"] = DgaDomainDetector.FormatValue(evaluation.ConsonantRatio),
                ["DigitRatio"]    = DgaDomainDetector.FormatValue(evaluation.DigitRatio),
            });
    }
}
