using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// EventID 4720 (user account created) analyzer. Emits one detection per
/// record. Account creations during off-hours (22:00–06:00 UTC) are escalated
/// to <see cref="DetectionSeverity.High"/> as they are a common precursor to
/// persistence techniques (T1136.001).
/// </summary>
public sealed class AccountCreationAnalyzer : ICriticalEventAnalyzer
{
    private const int AccountCreatedEventId = 4720;
    private readonly TimeZoneInfo _timeZone;

    /// <summary>既定はシステムローカルタイムゾーンを用いて営業時間外を判定する。</summary>
    public AccountCreationAnalyzer(TimeZoneInfo? timeZone = null)
    {
        _timeZone = timeZone ?? TimeZoneInfo.Local;
    }

    /// <inheritdoc />
    public IReadOnlySet<int> SupportedEventIds { get; } =
        new HashSet<int> { AccountCreatedEventId };

    private static readonly IReadOnlyList<string> Mitre = new[] { "T1136.001" };

    /// <inheritdoc />
    public IEnumerable<Detection> OnRecord(EvtxEventRecord record)
    {
        if (record.EventId != AccountCreatedEventId)
        {
            yield break;
        }

        var newUser = record.EventData.GetValueOrDefault("TargetUserName")
                      ?? record.UserName
                      ?? "(unknown)";
        var creator = record.EventData.GetValueOrDefault("SubjectUserName");
        var ts = record.TimeCreated;
        var offHours = IsOffHours(ts);
        var localTs = TimeZoneInfo.ConvertTime(ts, _timeZone);

        var ruleId = offHours ? "OFFHOURS_ACCOUNT_CREATION_4720" : "ACCOUNT_CREATION_4720";
        var severity = offHours ? DetectionSeverity.High : DetectionSeverity.Medium;

        var description = offHours
            ? $"Off-hours account creation: '{newUser}' created at {localTs:HH:mm} ({_timeZone.StandardName})"
            : $"New account '{newUser}' created";
        if (!string.IsNullOrEmpty(creator))
        {
            description += $" by '{creator}'";
        }

        yield return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: AccountCreatedEventId,
            DetectedAt: ts,
            ComputerName: record.Computer,
            UserName: newUser,
            Description: description,
            MitreTechniques: Mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]        = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"]    = ts.ToString("O", CultureInfo.InvariantCulture),
                ["NewAccount"]      = newUser,
                ["Creator"]         = creator,
                ["TargetDomain"]    = record.EventData.GetValueOrDefault("TargetDomainName"),
                ["TargetSid"]       = record.EventData.GetValueOrDefault("TargetSid"),
                ["OffHours"]        = offHours ? "true" : "false",
            });
    }

    /// <inheritdoc />
    public IEnumerable<Detection> Drain() => Array.Empty<Detection>();

    private bool IsOffHours(DateTimeOffset ts)
    {
        var hour = TimeZoneInfo.ConvertTime(ts, _timeZone).Hour;
        return hour >= 22 || hour < 6;
    }
}
