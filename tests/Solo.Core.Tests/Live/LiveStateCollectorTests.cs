using System;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Solo.Core.Live;
using Solo.Core.Live.Windows;
using Xunit;

namespace Solo.Core.Tests.Live;

public class LiveStateCollectorTests
{
    private sealed class FakeReader : ILiveStateReader
    {
        public Func<LiveReadResult<LiveConnection>> Connections { get; init; } =
            () => new(new[] { LiveTestData.Connection("203.0.113.9") }, 0);

        public Func<LiveReadResult<LiveProcess>> Processes { get; init; } =
            () => new(new[] { LiveTestData.Process() }, 0);

        public LiveReadResult<LiveConnection> ReadConnections() => Connections();

        public LiveReadResult<LiveProcess> ReadProcesses() => Processes();

        public LiveReadResult<LiveSession> ReadSessions() => new(Array.Empty<LiveSession>(), 0);

        public LiveReadResult<LiveService> ReadServices() => new(new[] { LiveTestData.Service() }, 1);
    }

    [Fact]
    public async Task OneFailure_DoesNotStopTheOthers()
    {
        var snapshot = await new LiveStateCollector(new FakeReader
        {
            Connections = () => throw new InvalidOperationException("boom"),
        }).CollectAsync(CancellationToken.None);

        snapshot.HasItem(LiveItem.Connections).Should().BeFalse();
        snapshot.Processes.Should().HaveCount(1);
        snapshot.HasItem(LiveItem.Services).Should().BeTrue("一部だけ読めない場合は取得できた扱い");
        snapshot.Omissions.Should().BeEquivalentTo(new[]
        {
            new LiveOmission(LiveItem.Connections, LiveOmissionReason.Failed, 0, 0),
            new LiveOmission(LiveItem.Services, LiveOmissionReason.PartiallyUnreadable, 1, 1),
        });
    }

    [Fact]
    public async Task Hang_IsCutOffAtTheTimeLimit()
    {
        using var release = new ManualResetEventSlim();
        var sw = Stopwatch.StartNew();
        var snapshot = await new LiveStateCollector(
            new FakeReader { Processes = () => { release.Wait(); return new(Array.Empty<LiveProcess>(), 0); } },
            timeLimit: TimeSpan.FromMilliseconds(300)).CollectAsync(CancellationToken.None);
        sw.Stop();
        release.Set();

        sw.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(5));
        snapshot.Connections.Should().HaveCount(1, "先に取れた分は残す");
        snapshot.Omissions.Should().Contain(o =>
            o.Item == LiveItem.Processes && o.Reason == LiveOmissionReason.TimedOut);
    }

    [Fact]
    public async Task UserCancellation_IsPropagated()
    {
        using var release = new ManualResetEventSlim();
        using var cts = new CancellationTokenSource(100);
        var act = () => new LiveStateCollector(new FakeReader
        {
            Processes = () => { release.Wait(); return new(Array.Empty<LiveProcess>(), 0); },
        }).CollectAsync(cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        release.Set();
    }

    [Fact]
    public void SelfProcessIds_FollowChildren_ButNotReusedParentIds()
    {
        var t = LiveTestData.Now;
        LiveProcess P(int id, int parent, int minute) =>
            new(id, parent, "p", null, t.AddMinutes(minute), null);

        LiveStateCollector.FindSelfProcessIds(
            new[] { P(12, 11, 3), P(10, 1, 0), P(11, 10, 1), P(20, 10, -5), P(30, 1, 2) }, 10)
            .Should().Equal(10, 11, 12);
    }

    /// <summary>実際の Windows API を呼ぶ。個人の環境に依存する値は検証しない。</summary>
    [Fact]
    public async Task WindowsReader_ReadsThisPc()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var before = DateTimeOffset.UtcNow;
        var snapshot = await new LiveStateCollector(new WindowsLiveStateReader()).CollectAsync(CancellationToken.None);

        foreach (var item in Enum.GetValues<LiveItem>())
        {
            snapshot.HasItem(item).Should().BeTrue($"{item} を取得できること");
        }

        using var self = Process.GetCurrentProcess();
        var me = snapshot.Processes.Should().ContainSingle(p => p.ProcessId == self.Id).Subject;
        me.Path.Should().Be(self.MainModule!.FileName);
        me.StartTimeUtc!.Value.Should().BeCloseTo(self.StartTime.ToUniversalTime(), TimeSpan.FromSeconds(1));
        me.CommandLine.Should().NotBeNullOrEmpty();
        snapshot.SelfProcessIds.Should().Contain(self.Id);

        snapshot.Processes.Select(p => p.ProcessId).Should().OnlyHaveUniqueItems();
        snapshot.Processes.Count(p => p.StartTimeUtc is null).Should().BeLessThan(5);
        snapshot.OsBootTimeUtc.Should().BeBefore(before);

        var eventLog = snapshot.Services.Should().ContainSingle(s => s.Name == "EventLog").Subject;
        eventLog.State.Should().Be(LiveServiceState.Running);
        eventLog.ProcessId.Should().BePositive();
        eventLog.CommandLine.Should().Contain("svchost");
        snapshot.Services.Should().Contain(s => s.IsDriver && s.State == LiveServiceState.Running);
    }

    [Fact]
    public async Task WindowsReader_ReportsOwnTcpConnection_WithCorrectEndpoints()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        foreach (var address in new[] { System.Net.IPAddress.Loopback, System.Net.IPAddress.IPv6Loopback })
        {
            using var listener = new System.Net.Sockets.TcpListener(address, 0);
            listener.Start();
            using var client = new System.Net.Sockets.TcpClient(address.AddressFamily);
            await client.ConnectAsync(address, ((System.Net.IPEndPoint)listener.LocalEndpoint).Port);
            using var accepted = await listener.AcceptTcpClientAsync();
            var local = (System.Net.IPEndPoint)client.Client.LocalEndPoint!;
            var remote = (System.Net.IPEndPoint)client.Client.RemoteEndPoint!;

            var connections = new WindowsLiveStateReader().ReadConnections().Items;

            connections.Should().Contain(new LiveConnection(
                address.ToString(), local.Port, address.ToString(), remote.Port, true, Environment.ProcessId));
        }
    }
}
