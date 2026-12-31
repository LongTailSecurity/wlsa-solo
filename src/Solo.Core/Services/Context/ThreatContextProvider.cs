using System;
using Solo.Core.Models;

namespace Solo.Core.Services.Context;

/// <summary>
/// Default deterministic implementation of <see cref="IThreatContextProvider"/>.
/// Mirrors the behaviour of the Python <c>ContextAwareThreatAnalyzer</c>:
/// time-of-day, well-known service accounts, simple host-name heuristics.
/// </summary>
public sealed class ThreatContextProvider : IThreatContextProvider
{
    /// <summary>Service accounts treated as <see cref="UserContext.ServiceAccount"/>.</summary>
    private static readonly string[] ServiceAccountNames =
    {
        "system",
        "local system",
        "networkservice",
        "network service",
        "localservice",
        "local service",
        "anonymous logon",
        "iusr",
        "iwam",
    };

    private static readonly string[] AdminMarkers =
    {
        "admin",
        "administrator",
        "domain admins",
    };

    private static readonly string[] DcPrefixes =
    {
        "dc-",
        "dc0",
        "dc1",
        "dc2",
        "dc3",
        "ad-",
        "ad0",
        "ad1",
    };

    private static readonly string[] ServerPrefixes =
    {
        "srv-",
        "srv0",
        "srv1",
        "sql-",
        "sql0",
        "web-",
        "app-",
        "exch-",
        "exchange",
        "fileserver",
        "fs-",
    };

    private readonly TimeZoneInfo _timeZone;

    /// <summary>既定では、この PC のタイムゾーンで営業時間外と週末を判定する。</summary>
    public ThreatContextProvider(TimeZoneInfo? timeZone = null)
    {
        _timeZone = timeZone ?? TimeZoneInfo.Local;
    }

    /// <inheritdoc />
    public TimeContext ResolveTimeContext(Detection detection)
    {
        if (detection is null)
        {
            return TimeContext.BusinessHours;
        }

        var ts = TimeZoneInfo.ConvertTime(detection.DetectedAt, _timeZone);
        if (ts.DayOfWeek == DayOfWeek.Saturday || ts.DayOfWeek == DayOfWeek.Sunday)
        {
            return TimeContext.Weekend;
        }

        // 現地時刻の 22:00〜05:59。各アナライザーの営業時間外の判定と同じ。
        return ts.Hour >= 22 || ts.Hour < 6
            ? TimeContext.OffHours
            : TimeContext.BusinessHours;
    }

    /// <inheritdoc />
    public UserContext ResolveUserContext(Detection detection)
    {
        var name = detection?.UserName;
        if (string.IsNullOrWhiteSpace(name))
        {
            return UserContext.Unknown;
        }

        var lower = name.Trim().ToLowerInvariant();

        // Strip domain prefix if present (DOMAIN\user, user@domain).
        var slash = lower.IndexOf('\\');
        if (slash >= 0 && slash < lower.Length - 1)
        {
            lower = lower.Substring(slash + 1);
        }
        var at = lower.IndexOf('@');
        if (at > 0)
        {
            lower = lower.Substring(0, at);
        }

        foreach (var svc in ServiceAccountNames)
        {
            if (lower == svc)
            {
                return UserContext.ServiceAccount;
            }
        }

        // Computer accounts end in '$'.
        if (lower.EndsWith("$", StringComparison.Ordinal))
        {
            return UserContext.ServiceAccount;
        }

        foreach (var marker in AdminMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                return UserContext.AdminAccount;
            }
        }

        return UserContext.Regular;
    }

    /// <inheritdoc />
    public ComputerContext ResolveComputerContext(Detection detection)
    {
        var name = detection?.ComputerName;
        if (string.IsNullOrWhiteSpace(name))
        {
            return ComputerContext.Unknown;
        }

        var lower = name.Trim().ToLowerInvariant();

        // FQDNs: take the host label only.
        var dot = lower.IndexOf('.');
        if (dot > 0)
        {
            lower = lower.Substring(0, dot);
        }

        foreach (var prefix in DcPrefixes)
        {
            if (lower.StartsWith(prefix, StringComparison.Ordinal))
            {
                return ComputerContext.DomainController;
            }
        }

        foreach (var prefix in ServerPrefixes)
        {
            if (lower.StartsWith(prefix, StringComparison.Ordinal))
            {
                return ComputerContext.Server;
            }
        }

        return ComputerContext.Workstation;
    }
}
