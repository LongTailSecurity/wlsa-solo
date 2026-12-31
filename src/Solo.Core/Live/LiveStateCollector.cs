using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Solo.Core.Live;

/// <summary>この PC の現在の状態（電源を切ると消える情報）を取得する。</summary>
public interface ILiveStateCollector
{
    /// <summary>
    /// 取得する。一部または全部が失敗しても例外にせず <see cref="LiveSnapshot.Omissions"/> に記録する。
    /// 例外になるのは <paramref name="cancellationToken"/> によるキャンセルだけ。
    /// </summary>
    Task<LiveSnapshot> CollectAsync(CancellationToken cancellationToken);
}

/// <summary>読み取った項目と、そのうち内容を読めなかった件数。</summary>
public sealed record LiveReadResult<T>(IReadOnlyList<T> Items, int Unreadable);

/// <summary>OS から種類ごとに読み取る処理。失敗は例外で知らせる。</summary>
public interface ILiveStateReader
{
    LiveReadResult<LiveConnection> ReadConnections();

    LiveReadResult<LiveProcess> ReadProcesses();

    LiveReadResult<LiveSession> ReadSessions();

    LiveReadResult<LiveService> ReadServices();
}

/// <summary>種類ごとに例外と時間切れを閉じ込めながら <see cref="LiveSnapshot"/> を組み立てる。</summary>
public sealed class LiveStateCollector : ILiveStateCollector
{
    /// <summary>全体の制限時間の既定値。</summary>
    public static readonly TimeSpan DefaultTimeLimit = TimeSpan.FromSeconds(10);

    private readonly ILiveStateReader _reader;
    private readonly ILogger<LiveStateCollector> _logger;
    private readonly TimeSpan _timeLimit;

    public LiveStateCollector(
        ILiveStateReader reader,
        ILogger<LiveStateCollector>? logger = null,
        TimeSpan? timeLimit = null)
    {
        _reader = reader ?? throw new ArgumentNullException(nameof(reader));
        _logger = logger ?? NullLogger<LiveStateCollector>.Instance;
        _timeLimit = timeLimit ?? DefaultTimeLimit;
    }

    /// <inheritdoc />
    public async Task<LiveSnapshot> CollectAsync(CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + _timeLimit;
        var bootTime = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        var omissions = new List<LiveOmission>();

        // 最も早く消える接続から取る。CollectedAtUtc は接続を取り終えた時刻で、
        // これより後に始まったプロセスは接続の持ち主ではないと判断できる。
        var connections = await ReadAsync(LiveItem.Connections, _reader.ReadConnections).ConfigureAwait(false);
        var collectedAt = DateTimeOffset.UtcNow;
        var processes = await ReadAsync(LiveItem.Processes, _reader.ReadProcesses).ConfigureAwait(false);
        var sessions = await ReadAsync(LiveItem.Sessions, _reader.ReadSessions).ConfigureAwait(false);
        var services = await ReadAsync(LiveItem.Services, _reader.ReadServices).ConfigureAwait(false);

        return new LiveSnapshot(
            collectedAt,
            bootTime,
            Environment.IsPrivilegedProcess,
            FindSelfProcessIds(processes, Environment.ProcessId),
            processes,
            connections,
            sessions,
            services,
            omissions);

        async Task<IReadOnlyList<T>> ReadAsync<T>(LiveItem item, Func<LiveReadResult<T>> read)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var remaining = deadline - DateTime.UtcNow;
                if (remaining <= TimeSpan.Zero)
                {
                    throw new TimeoutException();
                }

                // OS の API は途中で止められないため、時間切れのときは待つのをやめて先へ進む。
                var result = await Task.Run(read, CancellationToken.None)
                    .WaitAsync(remaining, cancellationToken)
                    .ConfigureAwait(false);
                if (result.Unreadable > 0)
                {
                    omissions.Add(new LiveOmission(
                        item, LiveOmissionReason.PartiallyUnreadable, result.Unreadable, result.Items.Count));
                }
                return result.Items;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (TimeoutException)
            {
                _logger.LogWarning("Live state read timed out: {Item}", item);
                omissions.Add(new LiveOmission(item, LiveOmissionReason.TimedOut, 0, 0));
                return Array.Empty<T>();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Live state read failed: {Item}", item);
                omissions.Add(new LiveOmission(item, LiveOmissionReason.Failed, 0, 0));
                return Array.Empty<T>();
            }
        }
    }

    /// <summary>Solo 自身と、その子孫（WebView2 など）のプロセス ID。</summary>
    internal static IReadOnlyList<int> FindSelfProcessIds(IReadOnlyList<LiveProcess> processes, int selfId)
    {
        var known = new Dictionary<int, DateTimeOffset?>
        {
            [selfId] = processes.FirstOrDefault(p => p.ProcessId == selfId)?.StartTimeUtc,
        };

        bool added;
        do
        {
            added = false;
            foreach (var p in processes)
            {
                // 親 ID は使い回されるため、親より先に始まったプロセスは子とみなさない。
                if (!known.ContainsKey(p.ProcessId) &&
                    known.TryGetValue(p.ParentProcessId, out var parentStart) &&
                    p.StartTimeUtc >= parentStart)
                {
                    known[p.ProcessId] = p.StartTimeUtc;
                    added = true;
                }
            }
        }
        while (added);

        return known.Keys.Order().ToList();
    }
}
