namespace Solo.Core.Services.Context;

/// <summary>Time-of-day bucket assigned by <see cref="IThreatContextProvider"/>.</summary>
public enum TimeContext
{
    /// <summary>Weekday 06:00–22:00 UTC (or local proxy).</summary>
    BusinessHours,

    /// <summary>Weekday 22:00–06:00 UTC.</summary>
    OffHours,

    /// <summary>Saturday or Sunday in UTC.</summary>
    Weekend,
}

/// <summary>User-account category assigned by <see cref="IThreatContextProvider"/>.</summary>
public enum UserContext
{
    /// <summary>The detection has no user name.</summary>
    Unknown,

    /// <summary>System service account (SYSTEM, NetworkService, LocalService, etc.).</summary>
    ServiceAccount,

    /// <summary>Heuristically detected administrator (name contains "admin" or ends in "$").</summary>
    AdminAccount,

    /// <summary>Any account that did not match the above categories.</summary>
    Regular,
}

/// <summary>Host role inferred from the computer name.</summary>
public enum ComputerContext
{
    /// <summary>The detection has no computer name.</summary>
    Unknown,

    /// <summary>Naming pattern suggests a domain controller (e.g. DC*).</summary>
    DomainController,

    /// <summary>Naming pattern suggests a server (e.g. SRV*, SQL*).</summary>
    Server,

    /// <summary>Default fallback; treated as an end-user workstation.</summary>
    Workstation,
}
