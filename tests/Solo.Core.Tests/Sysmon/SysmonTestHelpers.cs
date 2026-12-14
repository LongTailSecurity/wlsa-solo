using System;
using System.Collections.Generic;
using Solo.Core.Models;

namespace Solo.Core.Tests.Sysmon;

/// <summary>
/// Synthetic Sysmon event factories used by the Phase C-2b analyzer tests.
/// Each method returns an <see cref="EvtxEventRecord"/> populated with the
/// minimum fields the corresponding sub-analyzer reads.
/// </summary>
internal static class SysmonTestHelpers
{
    private static readonly DateTimeOffset DefaultTime =
        new(2025, 6, 10, 14, 30, 0, TimeSpan.Zero);

    public static EvtxEventRecord ProcessAccess(
        string targetImage,
        string grantedAccess,
        string sourceImage = @"C:\Users\alice\AppData\Local\mimikatz.exe",
        string callTrace = "C:\\Windows\\SYSTEM32\\ntdll.dll+9c544|UNKNOWN(00007FF7FA0C1234)",
        DateTimeOffset? ts = null,
        long recordId = 1,
        string computer = "WORKSTATION-1")
    {
        var data = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["TargetImage"]   = targetImage,
            ["SourceImage"]   = sourceImage,
            ["GrantedAccess"] = grantedAccess,
            ["CallTrace"]     = callTrace,
            ["SourceUser"]    = "DOMAIN\\alice",
            ["TargetUser"]    = "NT AUTHORITY\\SYSTEM",
        };

        return new EvtxEventRecord(
            RecordId: recordId,
            EventId: 10,
            TimeCreated: ts ?? DefaultTime,
            Computer: computer,
            UserName: "alice",
            Channel: "Microsoft-Windows-Sysmon/Operational",
            Provider: "Microsoft-Windows-Sysmon",
            Level: 4,
            EventData: data,
            RawXml: "<EventData/>");
    }

    public static EvtxEventRecord ProcessCreate(
        string image,
        string commandLine,
        string parentImage = @"C:\Windows\System32\cmd.exe",
        DateTimeOffset? ts = null,
        long recordId = 1,
        string computer = "WORKSTATION-1",
        string user = "alice")
    {
        var data = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["Image"]             = image,
            ["CommandLine"]       = commandLine,
            ["ParentImage"]       = parentImage,
            ["ParentCommandLine"] = "cmd.exe /c something",
            ["User"]              = user,
            ["Hashes"]            = "SHA256=abc123",
        };

        return new EvtxEventRecord(
            RecordId: recordId,
            EventId: 1,
            TimeCreated: ts ?? DefaultTime,
            Computer: computer,
            UserName: user,
            Channel: "Microsoft-Windows-Sysmon/Operational",
            Provider: "Microsoft-Windows-Sysmon",
            Level: 4,
            EventData: data,
            RawXml: "<EventData/>");
    }

    public static EvtxEventRecord DnsQuery(
        string queryName,
        DateTimeOffset? ts = null,
        long recordId = 1,
        string computer = "WORKSTATION-1")
    {
        var data = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["QueryName"]    = queryName,
            ["QueryStatus"]  = "0",
            ["QueryResults"] = "type:  5 cdn.example.com.;",
            ["Image"]        = @"C:\Windows\System32\svchost.exe",
            ["User"]         = "NT AUTHORITY\\NetworkService",
        };

        return new EvtxEventRecord(
            RecordId: recordId,
            EventId: 22,
            TimeCreated: ts ?? DefaultTime,
            Computer: computer,
            UserName: "alice",
            Channel: "Microsoft-Windows-Sysmon/Operational",
            Provider: "Microsoft-Windows-Sysmon",
            Level: 4,
            EventData: data,
            RawXml: "<EventData/>");
    }
}
