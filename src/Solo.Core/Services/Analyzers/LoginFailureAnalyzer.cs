using System;
using System.Collections.Generic;
using System.Globalization;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// EventID 4625 (failed logon) / 4624 (successful logon) analyzer. Sub-rules:
/// <list type="bullet">
///   <item><c>BRUTE_FORCE_4625</c>:
///     ≥5 failures from the same source IP / user inside a 5-minute window.</item>
///   <item><c>OFFHOURS_LOGIN_4625</c>:
///     a single failed logon between 22:00 and 06:00 host-local equivalent UTC.</item>
///   <item><c>CREDENTIAL_STUFFING_4625</c>:
///     ≥3 distinct user names tried from the same source IP inside 5 minutes.</item>
///   <item><c>BRUTE_FORCE_SUCCESS_4624</c>:
///     a successful logon right after repeated failures from the same source.</item>
/// </list>
/// Brute force / credential stuffing are emitted at most once per
/// (key × window) so the dashboard does not see duplicate cards.
/// </summary>
public sealed class LoginFailureAnalyzer : ICriticalEventAnalyzer
{
    private const int FailedLogonEventId = 4625;
    private const int SuccessfulLogonEventId = 4624;
    private const int BruteForceThreshold = 5;
    private const int ManyFailuresThreshold = 10;
    private const int CredentialStuffingUserThreshold = 3;
    private static readonly TimeSpan WindowSize = TimeSpan.FromMinutes(5);

    /// <inheritdoc />
    public IReadOnlySet<int> SupportedEventIds { get; } =
        new HashSet<int> { FailedLogonEventId, SuccessfulLogonEventId };

    // 失敗がやんでから成功するまでの間も追えるよう、総当たりの 5 分より長く覚えておく。
    private static readonly TimeSpan SuccessWindowSize = TimeSpan.FromMinutes(15);

    // 対話・ネットワーク・ロック解除・平文・リモート・キャッシュ。サービスやバッチは対象外。
    private static readonly HashSet<string> UserLogonTypes = new(StringComparer.Ordinal)
    {
        "2", "3", "7", "8", "10", "11",
    };

    private static readonly IReadOnlyList<string> Mitre = new[] { "T1110.001", "T1078" };

    private readonly TimeZoneInfo _timeZone;
    private readonly Dictionary<string, FailureWindow> _userIpWindows = new(StringComparer.Ordinal);
    private readonly Dictionary<string, StuffingWindow> _ipWindows = new(StringComparer.Ordinal);

    private readonly Dictionary<string, FailureWindow> _recentByUserIp = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, StuffingWindow> _recentByIp = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>既定はシステムローカルタイムゾーンを用いて営業時間外を判定する。</summary>
    public LoginFailureAnalyzer(TimeZoneInfo? timeZone = null)
    {
        _timeZone = timeZone ?? TimeZoneInfo.Local;
    }

    /// <inheritdoc />
    public IEnumerable<Detection> OnRecord(EvtxEventRecord record)
    {
        if (record.EventId == SuccessfulLogonEventId)
        {
            if (EvaluateSuccess(record) is { } success)
            {
                yield return success;
            }
            yield break;
        }

        if (record.EventId != FailedLogonEventId)
        {
            yield break;
        }

        var sourceIp = NormalizeIp(record.EventData.GetValueOrDefault("IpAddress"));
        var userName = record.EventData.GetValueOrDefault("TargetUserName")
                       ?? record.UserName
                       ?? "(unknown)";
        var computer = record.Computer;
        var ts = record.TimeCreated;

        RememberFailure(userName, sourceIp, ts);

        // Off-hours: emit immediately, no aggregation needed.
        if (IsOffHours(ts))
        {
            var localTs = TimeZoneInfo.ConvertTime(ts, _timeZone);
            yield return new Detection(
                DetectionId: NewId(),
                RuleId: "OFFHOURS_LOGIN_4625",
                Severity: DetectionSeverity.Medium,
                EventId: FailedLogonEventId,
                DetectedAt: ts,
                ComputerName: computer,
                UserName: userName,
                Description:
                    $"Off-hours failed logon at {localTs:HH:mm} ({_timeZone.StandardName}) for user '{userName}'" +
                    (sourceIp is null ? string.Empty : $" from {sourceIp}"),
                MitreTechniques: Mitre,
                Evidence: BuildEvidence(record, sourceIp, count: null));
        }

        // Brute force: same (user, ip) ≥ N inside window.
        var userIpKey = (userName ?? "?") + "@" + (sourceIp ?? "?");
        if (!_userIpWindows.TryGetValue(userIpKey, out var window))
        {
            window = new FailureWindow();
            _userIpWindows[userIpKey] = window;
        }

        // 古い記録を先に捨てる。5 分間失敗がなければ空になり、次の攻撃をまた検出できる。
        // 追加した後に捨てると空にならず、同じ相手の 2 回目以降の攻撃を見逃す。
        window.Trim(ts - WindowSize);
        window.Add(ts);

        if (window.Count >= BruteForceThreshold && !window.AlreadyEmitted)
        {
            window.AlreadyEmitted = true;
            yield return new Detection(
                DetectionId: NewId(),
                RuleId: "BRUTE_FORCE_4625",
                Severity: DetectionSeverity.High,
                EventId: FailedLogonEventId,
                DetectedAt: ts,
                ComputerName: computer,
                UserName: userName,
                Description:
                    $"{window.Count} failed logons for '{userName}' from " +
                    $"{sourceIp ?? "unknown source"} within {WindowSize.TotalMinutes:0} minutes",
                MitreTechniques: Mitre,
                Evidence: BuildEvidence(record, sourceIp, window.Count));
        }

        // Credential stuffing: same source IP attempting ≥ M distinct users.
        if (sourceIp is not null)
        {
            if (!_ipWindows.TryGetValue(sourceIp, out var stuffing))
            {
                stuffing = new StuffingWindow();
                _ipWindows[sourceIp] = stuffing;
            }

            stuffing.Trim(ts - WindowSize);
            stuffing.Add(ts, userName ?? "(unknown)");

            if (stuffing.DistinctUserCount >= CredentialStuffingUserThreshold && !stuffing.AlreadyEmitted)
            {
                stuffing.AlreadyEmitted = true;
                yield return new Detection(
                    DetectionId: NewId(),
                    RuleId: "CREDENTIAL_STUFFING_4625",
                    Severity: DetectionSeverity.High,
                    EventId: FailedLogonEventId,
                    DetectedAt: ts,
                    ComputerName: computer,
                    UserName: null,
                    Description:
                        $"{stuffing.DistinctUserCount} distinct usernames tried from {sourceIp} " +
                        $"within {WindowSize.TotalMinutes:0} minutes",
                    MitreTechniques: Mitre,
                    Evidence: BuildEvidence(record, sourceIp, stuffing.DistinctUserCount));
            }
        }
    }

    /// <inheritdoc />
    public IEnumerable<Detection> Drain() => Array.Empty<Detection>();

    /// <inheritdoc />
    public void Reset()
    {
        _userIpWindows.Clear();
        _ipWindows.Clear();
        _recentByUserIp.Clear();
        _recentByIp.Clear();
    }

    private void RememberFailure(string userName, string? sourceIp, DateTimeOffset ts)
    {
        var cutoff = ts - SuccessWindowSize;
        var key = RecentKey(userName, sourceIp);
        if (!_recentByUserIp.TryGetValue(key, out var byUser))
        {
            _recentByUserIp[key] = byUser = new FailureWindow();
        }
        byUser.Trim(cutoff);
        byUser.Add(ts);

        if (IsRemote(sourceIp))
        {
            if (!_recentByIp.TryGetValue(sourceIp!, out var byIp))
            {
                _recentByIp[sourceIp!] = byIp = new StuffingWindow();
            }
            byIp.Trim(cutoff);
            byIp.Add(ts, userName);
        }
    }

    /// <summary>
    /// 失敗が続いた直後の成功を探す。本人の入力ミスでも起きるので、
    /// 1 人の 5〜9 回は High、本人では考えにくい回数や人数のときだけ Critical にする。
    /// </summary>
    private Detection? EvaluateSuccess(EvtxEventRecord record)
    {
        var userName = record.EventData.GetValueOrDefault("TargetUserName");
        if (string.IsNullOrEmpty(userName) ||
            userName.EndsWith('$') ||
            !UserLogonTypes.Contains(record.EventData.GetValueOrDefault("LogonType") ?? string.Empty))
        {
            return null;
        }

        var sourceIp = NormalizeIp(record.EventData.GetValueOrDefault("IpAddress"));
        var ts = record.TimeCreated;
        var cutoff = ts - SuccessWindowSize;
        var key = RecentKey(userName, sourceIp);

        var userFailures = 0;
        if (_recentByUserIp.TryGetValue(key, out var byUser))
        {
            byUser.Trim(cutoff);
            userFailures = byUser.Count;
        }

        var triedUsers = 0;
        if (IsRemote(sourceIp) && _recentByIp.TryGetValue(sourceIp!, out var byIp))
        {
            byIp.Trim(cutoff);
            triedUsers = byIp.DistinctUserCount;
        }

        var manyUsers = triedUsers >= CredentialStuffingUserThreshold;
        if (userFailures < BruteForceThreshold && !manyUsers)
        {
            return null;
        }

        // 1 回の攻撃につき 1 件だけ出す。
        _recentByUserIp.Remove(key);
        if (manyUsers)
        {
            _recentByIp.Remove(sourceIp!);
        }

        var evidence = new Dictionary<string, string?>(
            BuildEvidence(record, sourceIp, userFailures), StringComparer.Ordinal);
        if (manyUsers)
        {
            evidence["TriedUserCount"] = triedUsers.ToString(CultureInfo.InvariantCulture);
        }

        return new Detection(
            DetectionId: NewId(),
            RuleId: "BRUTE_FORCE_SUCCESS_4624",
            Severity: manyUsers || userFailures >= ManyFailuresThreshold
                ? DetectionSeverity.Critical
                : DetectionSeverity.High,
            EventId: SuccessfulLogonEventId,
            DetectedAt: ts,
            ComputerName: record.Computer,
            UserName: userName,
            Description:
                $"Successful logon for '{userName}' from {sourceIp ?? "this computer"} after " +
                (manyUsers
                    ? $"failures against {triedUsers} different accounts"
                    : $"{userFailures} failed attempts") +
                $" within {SuccessWindowSize.TotalMinutes:0} minutes",
            MitreTechniques: Mitre,
            Evidence: evidence);
    }

    private static string RecentKey(string userName, string? sourceIp) =>
        userName + "@" + (IsRemote(sourceIp) ? sourceIp : "local");

    private static bool IsRemote(string? sourceIp) =>
        sourceIp is not null && !sourceIp.StartsWith("127.", StringComparison.Ordinal);

    private static IReadOnlyDictionary<string, string?> BuildEvidence(
        EvtxEventRecord record,
        string? sourceIp,
        int? count)
    {
        var ev = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["RecordId"]      = record.RecordId.ToString(CultureInfo.InvariantCulture),
            ["EventTimeUtc"]  = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
            ["TargetUser"]    = record.EventData.GetValueOrDefault("TargetUserName"),
            ["SubjectUser"]   = record.EventData.GetValueOrDefault("SubjectUserName"),
            ["LogonType"]     = record.EventData.GetValueOrDefault("LogonType"),
            ["FailureReason"] = record.EventData.GetValueOrDefault("FailureReason"),
            ["Status"]        = record.EventData.GetValueOrDefault("Status"),
            ["WorkstationName"] = record.EventData.GetValueOrDefault("WorkstationName"),
            ["SourceIp"]      = sourceIp,
        };
        if (count is int c)
        {
            ev["FailureCount"] = c.ToString(CultureInfo.InvariantCulture);
        }
        return ev;
    }

    private bool IsOffHours(DateTimeOffset ts)
    {
        // ローカル時刻（既定は実行PCのタイムゾーン）の 22:00〜05:59 を営業時間外とする
        var hour = TimeZoneInfo.ConvertTime(ts, _timeZone).Hour;
        return hour >= 22 || hour < 6;
    }

    private static string? NormalizeIp(string? raw)
    {
        if (string.IsNullOrEmpty(raw) || raw == "-" || raw == "::1")
        {
            return null;
        }
        return raw;
    }

    private static string NewId() => Guid.NewGuid().ToString("N");

    private sealed class FailureWindow
    {
        private readonly Queue<DateTimeOffset> _events = new();
        public bool AlreadyEmitted { get; set; }
        public int Count => _events.Count;

        public void Add(DateTimeOffset ts) => _events.Enqueue(ts);

        public void Trim(DateTimeOffset cutoff)
        {
            while (_events.Count > 0 && _events.Peek() < cutoff)
            {
                _events.Dequeue();
            }
            if (_events.Count == 0)
            {
                AlreadyEmitted = false;
            }
        }
    }

    private sealed class StuffingWindow
    {
        private readonly LinkedList<(DateTimeOffset Ts, string User)> _events = new();
        private readonly Dictionary<string, int> _userCounts = new(StringComparer.OrdinalIgnoreCase);

        public bool AlreadyEmitted { get; set; }
        public int DistinctUserCount => _userCounts.Count;

        public void Add(DateTimeOffset ts, string user)
        {
            _events.AddLast((ts, user));
            _userCounts[user] = _userCounts.TryGetValue(user, out var n) ? n + 1 : 1;
        }

        public void Trim(DateTimeOffset cutoff)
        {
            while (_events.First is { } first && first.Value.Ts < cutoff)
            {
                var u = first.Value.User;
                _events.RemoveFirst();
                if (_userCounts.TryGetValue(u, out var n))
                {
                    if (n <= 1)
                    {
                        _userCounts.Remove(u);
                    }
                    else
                    {
                        _userCounts[u] = n - 1;
                    }
                }
            }
            if (_events.Count == 0)
            {
                AlreadyEmitted = false;
            }
        }
    }
}
