using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 3 (NetworkConnect) sub-analyzer. Flags well-known C2 ports
/// (Metasploit / Cobalt Strike defaults) and outbound RDP/SSH to public IPs.
/// </summary>
public sealed class NetworkConnectionAnalyzer : ISysmonSubAnalyzer
{
    /// <inheritdoc />
    public int EventId => SysmonEventIds.NetworkConnection;

    private static readonly IReadOnlyList<string> MitreC2 = new[] { "T1571" };
    private static readonly IReadOnlyList<string> MitreLateral = new[] { "T1071.001" };

    /// <summary>Ports often used by offensive tooling defaults.</summary>
    private static readonly HashSet<int> SuspiciousPorts = new()
    {
        4444,  // Metasploit default LHOST port
        4445,  // Metasploit alternative
        5555,  // Common backdoor
        8888,  // Cobalt Strike teamserver default
        31337, // Back Orifice / "elite"
        12345, // NetBus default
    };

    /// <summary>Remote-access protocols to watch when traversing the public Internet.</summary>
    private static readonly HashSet<int> RemoteAccessPorts = new() { 22, 3389 };

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var destIpRaw = SysmonEventData.Get(record.EventData, "DestinationIp");
        var destPortRaw = SysmonEventData.Get(record.EventData, "DestinationPort");
        var destHost = SysmonEventData.Get(record.EventData, "DestinationHostname");
        var image = SysmonEventData.Get(record.EventData, "Image");
        var protocol = SysmonEventData.Get(record.EventData, "Protocol");

        if (!int.TryParse(destPortRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var destPort))
        {
            destPort = 0;
        }

        // 1. Defaults of common offensive tooling.
        if (SuspiciousPorts.Contains(destPort))
        {
            yield return Build(
                record,
                ruleId: "SYSMON_C2_PORT_3",
                severity: DetectionSeverity.High,
                description: $"Outbound connection to suspicious offensive-tooling port {destPort}",
                mitre: MitreC2,
                destIpRaw: destIpRaw,
                destPort: destPort,
                destHost: destHost,
                image: image,
                protocol: protocol);
        }

        // 2. RDP / SSH to public IPs is usually suspicious from a workstation.
        if (RemoteAccessPorts.Contains(destPort) && IsPublicIp(destIpRaw))
        {
            yield return Build(
                record,
                ruleId: "SYSMON_REMOTE_ACCESS_PUBLIC_3",
                severity: DetectionSeverity.Medium,
                description: $"Remote-access port {destPort} reached on public IP {destIpRaw}",
                mitre: MitreLateral,
                destIpRaw: destIpRaw,
                destPort: destPort,
                destHost: destHost,
                image: image,
                protocol: protocol);
        }
    }

    private static Detection Build(
        EvtxEventRecord record,
        string ruleId,
        DetectionSeverity severity,
        string description,
        IReadOnlyList<string> mitre,
        string? destIpRaw,
        int destPort,
        string? destHost,
        string? image,
        string? protocol)
    {
        return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: SysmonEventIds.NetworkConnection,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: SysmonEventData.Get(record.EventData, "User") ?? record.UserName,
            Description: description,
            MitreTechniques: mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]        = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"]    = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["Image"]           = image,
                ["DestinationIp"]   = destIpRaw,
                ["DestinationPort"] = destPort.ToString(CultureInfo.InvariantCulture),
                ["DestinationHost"] = destHost,
                ["Protocol"]        = protocol,
            });
    }

    /// <summary>True when <paramref name="ip"/> is a routable public IPv4/IPv6 address.</summary>
    public static bool IsPublicIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip))
        {
            return false;
        }

        if (!IPAddress.TryParse(ip.Trim(), out var addr))
        {
            return false;
        }

        if (IPAddress.IsLoopback(addr))
        {
            return false;
        }

        var bytes = addr.GetAddressBytes();
        if (bytes.Length == 4)
        {
            // RFC 1918 ranges + link-local + CGNAT.
            int b0 = bytes[0], b1 = bytes[1];
            if (b0 == 10) return false;                                           // 10.0.0.0/8
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;                   // 172.16.0.0/12
            if (b0 == 192 && b1 == 168) return false;                              // 192.168.0.0/16
            if (b0 == 169 && b1 == 254) return false;                              // 169.254.0.0/16
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return false;                  // 100.64.0.0/10 (CGNAT)
            if (b0 == 127) return false;                                           // 127.0.0.0/8
            if (b0 == 0)   return false;                                           // 0.0.0.0/8
            if (b0 >= 224) return false;                                           // multicast / reserved
            return true;
        }

        // IPv6: filter loopback, link-local, ULA.
        if (addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal)
        {
            return false;
        }

        if (bytes.Length == 16)
        {
            // fc00::/7 = unique local
            if ((bytes[0] & 0xFE) == 0xFC) return false;
        }

        return true;
    }
}
