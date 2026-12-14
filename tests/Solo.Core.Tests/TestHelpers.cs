using System;
using System.Collections.Generic;
using Solo.Core.Models;

namespace Solo.Core.Tests;

internal static class TestHelpers
{
    public static EvtxEventRecord FailedLogon(
        DateTimeOffset ts,
        string user = "alice",
        string sourceIp = "10.0.0.5",
        string computer = "WORKSTATION-1",
        long recordId = 0)
    {
        var data = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["TargetUserName"]  = user,
            ["IpAddress"]       = sourceIp,
            ["LogonType"]       = "3",
            ["FailureReason"]   = "%%2313",
            ["Status"]          = "0xC000006D",
            ["WorkstationName"] = computer,
        };
        return new EvtxEventRecord(
            RecordId: recordId,
            EventId: 4625,
            TimeCreated: ts,
            Computer: computer,
            UserName: user,
            Channel: "Security",
            Provider: "Microsoft-Windows-Security-Auditing",
            Level: 0,
            EventData: data,
            RawXml: "<EventData/>");
    }

    public static EvtxEventRecord PowerShellScript(
        string scriptBlockText,
        DateTimeOffset? ts = null,
        long recordId = 0)
    {
        var data = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["ScriptBlockText"] = scriptBlockText,
            ["ScriptBlockId"]   = "deadbeef-1111-2222-3333-444455556666",
            ["MessageNumber"]   = "1",
            ["MessageTotal"]    = "1",
        };
        return new EvtxEventRecord(
            RecordId: recordId,
            EventId: 4104,
            TimeCreated: ts ?? new DateTimeOffset(2025, 1, 1, 12, 0, 0, TimeSpan.Zero),
            Computer: "WORKSTATION-1",
            UserName: "alice",
            Channel: "Microsoft-Windows-PowerShell/Operational",
            Provider: "Microsoft-Windows-PowerShell",
            Level: 4,
            EventData: data,
            RawXml: "<EventData/>");
    }
}
