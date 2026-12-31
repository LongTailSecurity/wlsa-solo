using System;
using System.Linq;
using FluentAssertions;
using Solo.Core.Live;
using Solo.Core.Models;
using Xunit;
using static Solo.Core.Tests.Live.LiveTestData;

namespace Solo.Core.Tests.Live;

public class LiveCorrelatorTests
{
    private static LiveCorrelation Single(LiveSnapshot snapshot, Detection detection) =>
        new LiveCorrelator().Correlate(snapshot, new[] { detection }).Should().ContainSingle().Subject;

    private static LiveOmission Failed(LiveItem item) => new(item, LiveOmissionReason.Failed, 0, 0);

    // ---- A. サービス ----

    [Theory]
    [InlineData("Evil Service")] // 表示名（実際の 7045 で最も多い）
    [InlineData("evilsvc")]      // キー名
    [InlineData("EVIL SERVICE")]
    public void RunningService_IsStillActive_EvenWhenInstalledBeforeBoot(string loggedName)
    {
        var result = Single(Snapshot(new[] { Service() }), ServiceDetection(loggedName, at: Boot.AddDays(-30)));

        result.Status.Should().Be(LiveStatus.StillActive);
        result.SourceDetectionId.Should().Be("det-svc");
        result.Summary.Should().Contain("今も動いています");
    }

    [Fact]
    public void RunningService_WithExternalConnection_SaysSo()
    {
        var result = Single(
            Snapshot(new[] { Service() }, new[] { Connection("198.51.100.7") }, new[] { Process() }),
            ServiceDetection());

        result.Status.Should().Be(LiveStatus.StillActive);
        result.Summary.Should().Contain("外部（198.51.100.7）と通信中");
    }

    [Theory]
    [InlineData("192.168.1.50")]
    [InlineData("::ffff:10.0.0.8")]
    [InlineData("fe80::1%12")]
    public void RunningService_WithLanConnection_IsNotCalledExternal(string remote)
    {
        var result = Single(
            Snapshot(new[] { Service() }, new[] { Connection(remote) }, new[] { Process() }),
            ServiceDetection());

        result.Summary.Should().Contain("同じネットワーク内の機器").And.NotContain("外部");
    }

    [Fact]
    public void Communication_IsNotClaimed_WhenOwnerIsUncertain()
    {
        var connections = new[] { Connection("198.51.100.7") };
        var uncertain = new[]
        {
            // 共有プロセス
            Snapshot(new[] { Service(shared: true) }, connections, new[] { Process() }),
            // 同じ PID のサービスが他にもある
            Snapshot(new[] { Service(), Service("other", "Other", command: "x") }, connections, new[] { Process() }),
            // 接続の取得後に始まったプロセス（PID の再利用）
            Snapshot(new[] { Service() }, connections, new[] { Process(start: Now.AddSeconds(1)) }),
            // 開始時刻が読めない
            Snapshot(new[] { Service() }, connections, new[] { Process(startKnown: false) }),
            // ループバックと、確立していない接続
            Snapshot(
                new[] { Service() },
                new[] { Connection("127.0.0.1"), Connection("198.51.100.7", established: false) },
                new[] { Process() }),
        };

        foreach (var snapshot in uncertain)
        {
            var result = Single(snapshot, ServiceDetection());
            result.Status.Should().Be(LiveStatus.StillActive);
            result.Summary.Should().NotContain("通信");
        }
    }

    [Theory]
    [InlineData(LiveServiceStartType.Automatic, LiveStatus.Possible, "次回の起動時にまた動く")]
    [InlineData(LiveServiceStartType.Manual, LiveStatus.NotObserved, "登録は残っています")]
    [InlineData(LiveServiceStartType.Disabled, LiveStatus.NotObserved, "登録は残っています")]
    public void StoppedService_DependsOnStartType(LiveServiceStartType start, LiveStatus expected, string text)
    {
        var result = Single(
            Snapshot(new[] { Service(state: LiveServiceState.Stopped, pid: 0, start: start) }), ServiceDetection());

        result.Status.Should().Be(expected);
        result.Summary.Should().Contain(text);
    }

    [Fact]
    public void SameNameWithDifferentCommand_IsChanged()
    {
        Single(Snapshot(new[] { Service(command: @"C:\Program Files\Good\good.exe") }), ServiceDetection())
            .Status.Should().Be(LiveStatus.Changed);

        // 実行ファイルが同じでも引数が違えば別物（cmd.exe /c ... の登録があるため）
        Single(
            Snapshot(new[] { Service(command: "cmd.exe /c good") }),
            ServiceDetection(imagePath: "cmd.exe /c evil")).Status.Should().Be(LiveStatus.Changed);
    }

    [Theory]
    [InlineData(LiveServiceState.Running, "今も動いています")]
    [InlineData(LiveServiceState.Stopped, "今は止まっています")]
    public void ChangedService_AlsoSaysWhetherItIsRunning(LiveServiceState state, string expected)
    {
        var result = Single(
            Snapshot(new[] { Service(command: "other.exe", state: state) }), ServiceDetection());

        result.Status.Should().Be(LiveStatus.Changed);
        result.Summary.Should().Contain(expected);
    }

    [Fact]
    public void OlderInstallsOfTheSameService_AreReportedAsReplaced()
    {
        var old = ServiceDetection(imagePath: "v1.exe", at: Now.AddDays(-9)) with { DetectionId = "old" };
        var latest = ServiceDetection("EVIL SERVICE", "v2.exe", Now.AddDays(-1)) with { DetectionId = "new" };

        LiveStatus[] With(string current) => new LiveCorrelator()
            .Correlate(Snapshot(new[] { Service(command: current) }), new[] { latest, old })
            .Select(c => c.Status).ToArray();

        With("v2.exe").Should().Equal(LiveStatus.StillActive, LiveStatus.NotObserved);
        With("v3.exe").Should().Equal(LiveStatus.Changed, LiveStatus.NotObserved);

        // 古い記録の内容に戻っている場合は、置き換え済みとせず、今の状態を伝える。
        With("v1.exe").Should().Equal(LiveStatus.Changed, LiveStatus.StillActive);
    }

    [Fact]
    public void MissingService_IsNotObserved_ButFailedReadIsUnknown()
    {
        Single(Snapshot(), ServiceDetection()).Status.Should().Be(LiveStatus.NotObserved);
        Single(Snapshot(omissions: new[] { Failed(LiveItem.Services) }), ServiceDetection())
            .Status.Should().Be(LiveStatus.Unknown);
    }

    [Fact]
    public void AmbiguousOrUnreadableService_IsUnknown()
    {
        var a = Service("a", "Evil Service", command: "one.exe");
        var b = Service("b", "Evil Service", command: "two.exe");

        Single(Snapshot(new[] { a, b }), ServiceDetection()).Status.Should().Be(LiveStatus.Unknown);
        Single(Snapshot(new[] { a, Service() }), ServiceDetection()).Status.Should().Be(LiveStatus.StillActive);
        Single(Snapshot(new[] { Service(command: null) }), ServiceDetection()).Status.Should().Be(LiveStatus.Unknown);
        Single(Snapshot(new[] { Service() }), ServiceDetection(name: null)).Status.Should().Be(LiveStatus.Unknown);
    }

    [Fact]
    public void Driver_ReportsRunningWithoutCommunication()
    {
        var driver = Service("evildrv", "Evil Driver", pid: 0, driver: true, command: @"\SystemRoot\System32\drivers\e.sys");
        var result = Single(
            Snapshot(new[] { driver }),
            ServiceDetection("Evil Driver", @"system32\DRIVERS\e.sys"));

        result.Status.Should().Be(LiveStatus.StillActive);
        result.Facts.Should().NotContainKey("ProcessId");
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\A\\a.exe\"  -x", @"c:\program files\a\A.EXE -x")]
    [InlineData(@"\??\C:\Temp\a.sys", @"C:\Temp\a.sys")]
    [InlineData(@"%SystemRoot%\System32\a.sys", @"\SystemRoot\system32\a.sys")]
    [InlineData(@"System32\drivers\a.sys", @"\SystemRoot\System32\drivers\a.sys")]
    public void NormalizeCommand_AbsorbsNotationDifferences(string left, string right)
    {
        LiveCorrelator.NormalizeCommand(left).Should().Be(LiveCorrelator.NormalizeCommand(right));
    }

    [Fact]
    public void Facts_NeverContainCommandArguments()
    {
        const string command = @"C:\Users\Public\evil.exe --password=Secret123";
        var result = Single(
            Snapshot(new[] { Service(command: command) }, processes: new[] { Process() }),
            ServiceDetection(imagePath: command));

        result.Status.Should().Be(LiveStatus.StillActive);
        (result.Summary + string.Join("|", result.Facts.Values)).Should().NotContain("Secret123");
    }

    // ---- B. ログイン失敗 ----

    private static readonly LiveService RemoteDesktop =
        Service("TermService", "Remote Desktop Services", pid: 900, command: "svchost", shared: true);

    private static LiveSession Session(
        string user = "alice", bool remote = true, bool active = true,
        DateTimeOffset? logon = null, DateTimeOffset? connect = null) =>
        new(3, user, "PC", active, remote, logon ?? Now.AddHours(-1), connect);

    [Fact]
    public void SameSourceAndLaterRemoteLogon_IsStillActive()
    {
        var result = Single(
            Snapshot(
                new[] { RemoteDesktop },
                new[] { Connection("::ffff:203.0.113.9", pid: 900, localPort: 3389) },
                sessions: new[] { Session("ALICE") }),
            LogonDetection(user: @"PC\alice"));

        result.Status.Should().Be(LiveStatus.StillActive);
        result.Summary.Should().Contain("可能性が高い");
    }

    [Fact]
    public void ReconnectingToAnOlderSession_IsStillActive()
    {
        // 既存のセッションに入り直すと、ログオン時刻は失敗より前のまま、接続時刻だけが新しくなる（実機で確認）。
        LiveStatus With(DateTimeOffset connect) => Single(
            Snapshot(
                new[] { RemoteDesktop },
                new[] { Connection("203.0.113.9", pid: 900, localPort: 3389) },
                sessions: new[] { Session(logon: Now.AddHours(-3), connect: connect) }),
            LogonDetection()).Status;

        With(Now.AddHours(-1)).Should().Be(LiveStatus.StillActive);
        With(Now.AddHours(-3)).Should().Be(LiveStatus.Possible, "失敗より前からつないだまま");
    }

    [Fact]
    public void ConnectionOnly_IsPossible_AndDoesNotClaimSuccess()
    {
        var result = Single(
            Snapshot(new[] { RemoteDesktop }, new[] { Connection("203.0.113.9", pid: 900, localPort: 3389) }),
            LogonDetection());

        result.Status.Should().Be(LiveStatus.Possible);
        result.Summary.Should().Contain("成功したとは限りません");
    }

    [Fact]
    public void NonRemoteDesktopConnection_PlusSession_StaysPossible()
    {
        Single(
            Snapshot(
                new[] { RemoteDesktop },
                new[] { Connection("203.0.113.9", pid: 4, localPort: 445) },
                sessions: new[] { Session() }),
            LogonDetection()).Status.Should().Be(LiveStatus.Possible);
    }

    [Fact]
    public void SessionOnly_IsPossible_OnlyWhenRemoteActiveAndLater()
    {
        LiveStatus With(LiveSession s) => Single(Snapshot(sessions: new[] { s }), LogonDetection()).Status;

        With(Session()).Should().Be(LiveStatus.Possible);
        With(Session(remote: false)).Should().Be(LiveStatus.NotObserved, "PC の前の本人を侵入者扱いしない");
        With(Session(active: false)).Should().Be(LiveStatus.NotObserved);
        With(Session(user: "bob")).Should().Be(LiveStatus.NotObserved);
        With(Session(logon: Now.AddHours(-3))).Should().Be(LiveStatus.NotObserved, "失敗より前からのログオン");
        With(Session() with { LogonTimeUtc = null }).Should().Be(LiveStatus.NotObserved, "時刻不明は一致としない");
    }

    [Fact]
    public void CredentialStuffing_UsesOnlyTheAddress()
    {
        var sessions = new[] { Session() };
        Single(Snapshot(sessions: sessions), LogonDetection("CREDENTIAL_STUFFING_4625"))
            .Status.Should().Be(LiveStatus.NotObserved);
        Single(
            Snapshot(connections: new[] { Connection("203.0.113.9") }, sessions: sessions),
            LogonDetection("CREDENTIAL_STUFFING_4625")).Status.Should().Be(LiveStatus.Possible);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("-")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void UnusableSourceAddress_IsUnknown(string? ip)
    {
        Single(Snapshot(connections: new[] { Connection("127.0.0.1") }), LogonDetection(ip: ip))
            .Status.Should().Be(LiveStatus.Unknown);
    }

    [Fact]
    public void LogonFailures_BeforeBootOrWithoutData_AreUnknown()
    {
        var connected = new[] { Connection("203.0.113.9") };
        Single(Snapshot(connections: connected), LogonDetection(at: Boot.AddMinutes(-1)))
            .Status.Should().Be(LiveStatus.Unknown);
        Single(Snapshot(omissions: new[] { Failed(LiveItem.Connections) }), LogonDetection())
            .Status.Should().Be(LiveStatus.Unknown);
        Single(Snapshot(omissions: new[] { Failed(LiveItem.Sessions) }), LogonDetection())
            .Status.Should().Be(LiveStatus.Unknown);
    }

    [Fact]
    public void OtherDetections_AreIgnored()
    {
        var snapshot = Snapshot(
            connections: new[] { Connection("203.0.113.9") }, sessions: new[] { Session() });
        new LiveCorrelator()
            .Correlate(snapshot, new[] { LogonDetection("OFFHOURS_LOGIN_4625"), LogonDetection("AUDIT_LOG_CLEARED") })
            .Should().BeEmpty();
    }

    [Fact]
    public void NoSummary_EverClaimsSafety()
    {
        var snapshots = new[] { Snapshot(), Snapshot(new[] { Service() }), Snapshot(sessions: new[] { Session() }) };
        snapshots
            .SelectMany(s => new LiveCorrelator().Correlate(s, new[] { ServiceDetection(), LogonDetection() }))
            .Should().OnlyContain(c => !c.Summary.Contains("安全") && !c.Summary.Contains("異常はありません"));
    }
}
