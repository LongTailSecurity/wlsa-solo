using System;
using System.Collections.Generic;
using Solo.Core.Live;
using Solo.Core.Models;

namespace Solo.Core.Tests.Live;

internal static class LiveTestData
{
    public static readonly DateTimeOffset Now = new(2026, 12, 30, 9, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset Boot = Now.AddHours(-5);
    public const string EvilCommand = @"C:\Users\Public\evil.exe -k run";

    public static LiveSnapshot Snapshot(
        IReadOnlyList<LiveService>? services = null,
        IReadOnlyList<LiveConnection>? connections = null,
        IReadOnlyList<LiveProcess>? processes = null,
        IReadOnlyList<LiveSession>? sessions = null,
        IReadOnlyList<LiveOmission>? omissions = null) => new(
            Now, Boot, IsElevated: true, new[] { 1 },
            processes ?? Array.Empty<LiveProcess>(),
            connections ?? Array.Empty<LiveConnection>(),
            sessions ?? Array.Empty<LiveSession>(),
            services ?? Array.Empty<LiveService>(),
            omissions ?? Array.Empty<LiveOmission>());

    public static LiveService Service(
        string name = "evilsvc",
        string displayName = "Evil Service",
        LiveServiceState state = LiveServiceState.Running,
        int pid = 500,
        LiveServiceStartType? start = LiveServiceStartType.Automatic,
        string? command = EvilCommand,
        bool driver = false,
        bool shared = false) => new(name, displayName, driver, shared, state, pid, start, command);

    public static LiveProcess Process(int pid = 500, DateTimeOffset? start = null, bool startKnown = true) => new(
        pid, 4, "evil.exe", @"C:\Users\Public\evil.exe",
        startKnown ? start ?? Now.AddHours(-1) : null, EvilCommand);

    public static LiveConnection Connection(
        string remote, int pid = 500, int localPort = 50000, bool established = true) =>
        new("192.168.1.10", localPort, remote, 443, established, pid);

    public static Detection ServiceDetection(
        string? name = "Evil Service", string? imagePath = EvilCommand, DateTimeOffset? at = null) => new(
            "det-svc", "SUSPICIOUS_SERVICE_7045", DetectionSeverity.High, 7045, at ?? Now.AddDays(-30),
            "PC", null, $"Suspicious service '{name}' installed ({imagePath})", new[] { "T1543.003" },
            new Dictionary<string, string?> { ["ServiceName"] = name, ["ImagePath"] = imagePath });

    public static Detection LogonDetection(
        string rule = "BRUTE_FORCE_4625", string? ip = "203.0.113.9", string? user = "alice", DateTimeOffset? at = null) => new(
            "det-logon", rule, DetectionSeverity.High, 4625, at ?? Now.AddHours(-2),
            "PC", user, "failed logons", new[] { "T1110" },
            new Dictionary<string, string?> { ["SourceIp"] = ip, ["TargetUser"] = user });
}
