namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Canonical Sysmon Event ID constants used by Solo.Core's Phase C-2b
/// analyzers. Names mirror the official Sysmon schema; values are stable
/// across Sysmon versions.
/// </summary>
public static class SysmonEventIds
{
    /// <summary>Process creation (Sysmon EID 1).</summary>
    public const int ProcessCreate = 1;

    /// <summary>File creation time changed (Sysmon EID 2).</summary>
    public const int FileTimeChange = 2;

    /// <summary>Network connection initiated (Sysmon EID 3).</summary>
    public const int NetworkConnection = 3;

    /// <summary>Sysmon service state changed (Sysmon EID 4).</summary>
    public const int SysmonServiceState = 4;

    /// <summary>Process terminated (Sysmon EID 5).</summary>
    public const int ProcessTerminated = 5;

    /// <summary>Driver loaded (Sysmon EID 6).</summary>
    public const int DriverLoaded = 6;

    /// <summary>Image (DLL) loaded into a process (Sysmon EID 7).</summary>
    public const int ImageLoaded = 7;

    /// <summary>CreateRemoteThread observed (Sysmon EID 8).</summary>
    public const int CreateRemoteThread = 8;

    /// <summary>Raw access read of a file (Sysmon EID 9).</summary>
    public const int RawAccessRead = 9;

    /// <summary>Process accessed another process (Sysmon EID 10).</summary>
    public const int ProcessAccess = 10;

    /// <summary>File created (Sysmon EID 11).</summary>
    public const int FileCreate = 11;

    /// <summary>Registry object created or deleted (Sysmon EID 12).</summary>
    public const int RegistryEvent = 12;

    /// <summary>Registry value set (Sysmon EID 13).</summary>
    public const int RegistryValueSet = 13;

    /// <summary>Registry key or value renamed (Sysmon EID 14).</summary>
    public const int RegistryKeyRename = 14;

    /// <summary>Named pipe created (Sysmon EID 17).</summary>
    public const int PipeCreated = 17;

    /// <summary>DNS query observed (Sysmon EID 22).</summary>
    public const int DnsQuery = 22;

    /// <summary>The Sysmon provider name as published by Microsoft.</summary>
    public const string ProviderName = "Microsoft-Windows-Sysmon";

    /// <summary>Full operational channel name for Sysmon.</summary>
    public const string OperationalChannel = "Microsoft-Windows-Sysmon/Operational";
}
