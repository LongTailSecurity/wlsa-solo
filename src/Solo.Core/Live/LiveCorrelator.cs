using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using Solo.Core.Models;

namespace Solo.Core.Live;

/// <summary>イベントログの検出と現在の状態を突き合わせる。</summary>
public interface ILiveCorrelator
{
    /// <summary>対象の検出 1 件につき 1 件の結果を返す。対象外の検出は結果に含めない。</summary>
    IReadOnlyList<LiveCorrelation> Correlate(LiveSnapshot snapshot, IReadOnlyList<Detection> detections);
}

/// <summary>
/// 突き合わせの判定。OS の API を呼ばず、入力だけで結果が決まる。
/// 判断材料が欠けているときは「続いている」にも「見当たらない」にも倒さず
/// <see cref="LiveStatus.Unknown"/> を返す。
/// </summary>
public sealed class LiveCorrelator : ILiveCorrelator
{
    private const string ServiceInstallRuleId = "SUSPICIOUS_SERVICE_7045";
    private const string RemoteDesktopServiceName = "TermService";
    private const int MaxNameLength = 80;
    private const int MaxAddressesInSummary = 3;

    /// <summary>ログとセッション情報の時刻のずれの許容幅。</summary>
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromSeconds(2);

    /// <inheritdoc />
    public IReadOnlyList<LiveCorrelation> Correlate(
        LiveSnapshot snapshot,
        IReadOnlyList<Detection> detections)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(detections);

        var latestInstalls = detections
            .Where(d => d.RuleId == ServiceInstallRuleId)
            .GroupBy(LoggedServiceName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Max(d => d.DetectedAt), StringComparer.OrdinalIgnoreCase);

        var results = new List<LiveCorrelation>();
        foreach (var detection in detections)
        {
            // OFFHOURS_LOGIN_4625 は 1 回の失敗でも出る。本人が打ち間違えて入り直しただけの
            // 状況を「侵入中」と示してしまうため、意図的に対象外とする。
            var verdict = detection.RuleId switch
            {
                ServiceInstallRuleId => CorrelateService(
                    snapshot, detection, latestInstalls[LoggedServiceName(detection)]),
                "BRUTE_FORCE_4625" => CorrelateLogonFailures(snapshot, detection, matchUser: true),
                "CREDENTIAL_STUFFING_4625" => CorrelateLogonFailures(snapshot, detection, matchUser: false),
                _ => null,
            };

            if (verdict is not null)
            {
                results.Add(new LiveCorrelation(
                    Guid.NewGuid().ToString("N"),
                    detection.DetectionId,
                    verdict.Status,
                    verdict.Summary,
                    verdict.Facts));
            }
        }
        return results;
    }

    private sealed record Verdict(LiveStatus Status, string Summary, Dictionary<string, string?> Facts);

    // ---- A. 不審なサービス ------------------------------------------------

    private static string LoggedServiceName(Detection detection) =>
        detection.Evidence.GetValueOrDefault("ServiceName")?.Trim() ?? string.Empty;

    private static Verdict CorrelateService(
        LiveSnapshot snapshot,
        Detection detection,
        DateTimeOffset latestInstall)
    {
        var facts = new Dictionary<string, string?>(StringComparer.Ordinal);
        var loggedName = detection.Evidence.GetValueOrDefault("ServiceName");
        var label = $"サービス「{Shorten(loggedName)}」";

        if (!snapshot.HasItem(LiveItem.Services))
        {
            return new Verdict(LiveStatus.Unknown, $"{label}の今の状態を取得できませんでした。", facts);
        }
        if (string.IsNullOrWhiteSpace(loggedName) || loggedName == "(unknown)")
        {
            return new Verdict(LiveStatus.Unknown, "ログにサービス名がないため、今の状態を確認できませんでした。", facts);
        }

        // 7045 の ServiceName には、実際には表示名が入ることが多い。キー名と両方で探す。
        // サービスは再起動後も残るので、検出が今回の起動より前でも対象にする。
        var candidates = snapshot.Services
            .Where(s => Same(s.DisplayName, loggedName) || Same(s.Name, loggedName))
            .ToList();
        if (candidates.Count == 0)
        {
            return new Verdict(
                LiveStatus.NotObserved,
                $"{label}は、今は登録が見つかりません。削除された可能性があります。",
                facts);
        }

        var loggedCommand = NormalizeCommand(detection.Evidence.GetValueOrDefault("ImagePath"));
        var matches = candidates
            .Where(s => loggedCommand.Length > 0 && NormalizeCommand(s.CommandLine) == loggedCommand)
            .ToList();

        if (matches.Count > 1 || (matches.Count == 0 && candidates.Count > 1))
        {
            return new Verdict(
                LiveStatus.Unknown,
                $"{label}と同じ名前のサービスが複数あり、どれか特定できませんでした。",
                facts);
        }

        var service = matches.Count == 1 ? matches[0] : candidates[0];
        facts["ServiceKeyName"] = service.Name;
        facts["ServiceState"] = service.State.ToString();
        facts["StartType"] = service.StartType?.ToString();

        if (matches.Count == 0)
        {
            if (loggedCommand.Length == 0 || string.IsNullOrWhiteSpace(service.CommandLine))
            {
                return new Verdict(
                    LiveStatus.Unknown,
                    $"{label}と同じ名前の登録はありますが、内容を確認できませんでした。",
                    facts);
            }
            if (detection.DetectedAt < latestInstall)
            {
                // 更新のたびに登録し直すソフトでは、古い記録がすべて「内容が違う」になる。
                // 今の登録と比べる意味があるのは最新の記録だけなので、古い記録は置き換え済みとする。
                return new Verdict(
                    LiveStatus.NotObserved,
                    $"{label}は、この記録より後に登録し直されています。この記録の内容は今は使われていません。",
                    facts);
            }
            return new Verdict(
                LiveStatus.Changed,
                $"{label}と同じ名前の登録がありますが、ログに残る登録時と内容が違います。"
                + (IsRunning(service) ? "このサービスは今も動いています。" : "このサービスは今は止まっています。"),
                facts);
        }

        if (IsRunning(service))
        {
            return DescribeRunningService(snapshot, service, label, facts);
        }

        if (service.StartType is LiveServiceStartType.Boot
            or LiveServiceStartType.System
            or LiveServiceStartType.Automatic)
        {
            return new Verdict(
                LiveStatus.Possible,
                $"{label}は今は止まっていますが、次回の起動時にまた動く設定です。",
                facts);
        }

        return new Verdict(
            LiveStatus.NotObserved,
            $"{label}は今は止まっています。登録は残っています。",
            facts);
    }

    private static bool IsRunning(LiveService service) =>
        service.State is LiveServiceState.Running
            or LiveServiceState.StartPending
            or LiveServiceState.ContinuePending;

    private static Verdict DescribeRunningService(
        LiveSnapshot snapshot,
        LiveService service,
        string label,
        Dictionary<string, string?> facts)
    {
        if (service.ProcessId > 0)
        {
            facts["ProcessId"] = service.ProcessId.ToString(CultureInfo.InvariantCulture);
            facts["ProcessPath"] = snapshot.Processes
                .FirstOrDefault(p => p.ProcessId == service.ProcessId)?.Path;
        }

        var remotes = FindRemoteAddresses(snapshot, service);
        if (remotes.Count == 0)
        {
            return new Verdict(LiveStatus.StillActive, $"{label}は今も動いています。", facts);
        }

        facts["RemoteAddresses"] = string.Join(", ", remotes);
        var external = remotes.Where(a => !IsPrivateNetwork(a)).ToList();
        var where = external.Count > 0 ? "外部" : "同じネットワーク内の機器";
        return new Verdict(
            LiveStatus.StillActive,
            $"{label}は今も動いており、{where}（{JoinAddresses(external.Count > 0 ? external : remotes)}）と通信中です。",
            facts);
    }

    /// <summary>
    /// サービスのプロセスが持つ接続先。どのサービスの通信か断定できない場合は空を返す。
    /// </summary>
    private static List<IPAddress> FindRemoteAddresses(LiveSnapshot snapshot, LiveService service)
    {
        if (service.ProcessId <= 0 ||
            service.SharesProcess ||
            snapshot.Services.Count(s => s.ProcessId == service.ProcessId) > 1)
        {
            return new List<IPAddress>();
        }

        // 接続はプロセスより先に取得する。取得後に始まったプロセスは、PID が再利用された別物なので
        // 接続の持ち主とみなさない。開始時刻が分からない場合も同じ扱いにする。
        var process = snapshot.Processes.FirstOrDefault(p => p.ProcessId == service.ProcessId);
        if (process?.StartTimeUtc is not { } startedAt || startedAt > snapshot.CollectedAtUtc)
        {
            return new List<IPAddress>();
        }

        return snapshot.Connections
            .Where(c => c.IsEstablished && c.ProcessId == service.ProcessId)
            .Select(c => ParseUsableAddress(c.RemoteAddress))
            .OfType<IPAddress>()
            .Distinct()
            .ToList();
    }

    // ---- B. ログイン失敗の多発 ---------------------------------------------

    /// <summary>
    /// 最後にセッションへ入った時刻。既存のセッションに入り直すとログオン時刻は古いままなので、
    /// 接続した時刻と比べて新しいほうを使う。
    /// </summary>
    private static DateTimeOffset? LastEntered(LiveSession session) =>
        session.LogonTimeUtc is { } logon && session.ConnectTimeUtc is { } connect
            ? (logon > connect ? logon : connect)
            : session.LogonTimeUtc ?? session.ConnectTimeUtc;

    private static Verdict CorrelateLogonFailures(LiveSnapshot snapshot, Detection detection, bool matchUser)
    {
        var facts = new Dictionary<string, string?>(StringComparer.Ordinal);

        if (detection.DetectedAt < snapshot.OsBootTimeUtc)
        {
            return new Verdict(
                LiveStatus.Unknown,
                "PC を起動し直す前の記録のため、今の接続とは突き合わせていません。",
                facts);
        }

        var hasConnections = snapshot.HasItem(LiveItem.Connections);
        var source = ParseUsableAddress(detection.Evidence.GetValueOrDefault("SourceIp"));
        var fromSource = source is null || !hasConnections
            ? new List<LiveConnection>()
            : snapshot.Connections
                .Where(c => c.IsEstablished && source.Equals(ParseUsableAddress(c.RemoteAddress)))
                .ToList();

        var user = AccountName(detection.UserName ?? detection.Evidence.GetValueOrDefault("TargetUser"));
        var remoteSession = matchUser && user.Length > 0
            ? snapshot.Sessions.FirstOrDefault(s =>
                s.IsRemote &&
                s.IsActive &&
                Same(AccountName(s.UserName), user) &&
                LastEntered(s) is { } entered &&
                entered >= detection.DetectedAt - ClockTolerance)
            : null;

        if (source is not null)
        {
            facts["SourceIp"] = source.ToString();
        }
        if (fromSource.Count > 0)
        {
            facts["ConnectedLocalPorts"] = string.Join(", ", fromSource.Select(c => c.LocalPort).Distinct().Order());
        }
        if (remoteSession is not null)
        {
            facts["SessionUser"] = remoteSession.UserName;
            facts["SessionLogonTimeUtc"] = remoteSession.LogonTimeUtc?.ToString("O", CultureInfo.InvariantCulture);
            facts["SessionConnectTimeUtc"] = remoteSession.ConnectTimeUtc?.ToString("O", CultureInfo.InvariantCulture);
        }

        if (fromSource.Count > 0)
        {
            var remoteDesktopPid = snapshot.Services
                .FirstOrDefault(s => Same(s.Name, RemoteDesktopServiceName))?.ProcessId ?? 0;
            var isRemoteDesktop = remoteDesktopPid > 0 &&
                                  fromSource.Any(c => c.ProcessId == remoteDesktopPid);
            if (remoteSession is not null && isRemoteDesktop)
            {
                return new Verdict(
                    LiveStatus.StillActive,
                    $"ログインの失敗を繰り返した接続元（{source}）から、今ログオンしている可能性が高いです。",
                    facts);
            }
            return new Verdict(
                LiveStatus.Possible,
                $"ログインの失敗を繰り返した接続元（{source}）との通信が続いています。ログオンに成功したとは限りません。",
                facts);
        }

        if (remoteSession is not null)
        {
            return new Verdict(
                LiveStatus.Possible,
                $"利用者「{Shorten(remoteSession.UserName)}」のリモート接続があります。失敗を繰り返した接続元と同じかは確認できません。",
                facts);
        }

        if (source is null)
        {
            return new Verdict(
                LiveStatus.Unknown,
                "ログに接続元の記録がないため、今も続いているか確認できませんでした。",
                facts);
        }
        if (!hasConnections || (matchUser && !snapshot.HasItem(LiveItem.Sessions)))
        {
            return new Verdict(
                LiveStatus.Unknown,
                "今の接続の状態を取得できず、続いているか確認できませんでした。",
                facts);
        }

        return new Verdict(
            LiveStatus.NotObserved,
            $"ログインの失敗を繰り返した接続元（{source}）との通信は、今は確認できません。",
            facts);
    }

    // ---- 共通 --------------------------------------------------------------

    private static bool Same(string? left, string? right) =>
        string.Equals(left?.Trim(), right?.Trim(), StringComparison.OrdinalIgnoreCase);

    private static string Shorten(string? value)
    {
        var text = string.IsNullOrWhiteSpace(value) ? "名称不明" : value.Trim();
        return text.Length <= MaxNameLength ? text : text[..MaxNameLength] + "…";
    }

    /// <summary>"DOMAIN\user" と "user@domain" から利用者名だけを取り出す。</summary>
    private static string AccountName(string? value)
    {
        var name = value?.Trim() ?? string.Empty;
        name = name[(name.LastIndexOf('\\') + 1)..];
        var at = name.IndexOf('@', StringComparison.Ordinal);
        return at > 0 ? name[..at] : name;
    }

    /// <summary>
    /// 登録コマンドの表記ゆれ（引用符、環境変数、NT 形式のパス、大文字小文字、空白）をそろえる。
    /// 引数も比較に含める。"cmd.exe /c ..." のような登録は、実行ファイル名だけでは区別できないため。
    /// </summary>
    internal static string NormalizeCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return string.Empty;
        }

        var windows = (Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows").TrimEnd('\\');
        var text = Environment.ExpandEnvironmentVariables(command.Replace("\"", string.Empty, StringComparison.Ordinal));
        text = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

        if (text.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            text = text[4..];
        }
        if (text.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            text = windows + text[@"\SystemRoot".Length..];
        }
        else if (text.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase))
        {
            text = windows + @"\" + text;
        }
        return text.ToUpperInvariant();
    }

    /// <summary>比較に使える IP アドレス。空、"-"、ループバック、未指定アドレスは <c>null</c>。</summary>
    private static IPAddress? ParseUsableAddress(string? value)
    {
        if (!IPAddress.TryParse(value?.Trim(), out var address))
        {
            return null;
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        else if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
        {
            address = new IPAddress(address.GetAddressBytes()); // "%12" などのゾーン ID を除く
        }
        return IPAddress.IsLoopback(address) ||
               address.Equals(IPAddress.Any) ||
               address.Equals(IPAddress.IPv6Any)
            ? null
            : address;
    }

    private static bool IsPrivateNetwork(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal || address.IsIPv6SiteLocal;
        }
        var b = address.GetAddressBytes();
        return b[0] == 10 ||
               (b[0] == 172 && b[1] is >= 16 and <= 31) ||
               (b[0] == 192 && b[1] == 168) ||
               (b[0] == 169 && b[1] == 254);
    }

    private static string JoinAddresses(List<IPAddress> addresses)
    {
        var shown = string.Join(", ", addresses.Take(MaxAddressesInSummary));
        return addresses.Count > MaxAddressesInSummary
            ? $"{shown} ほか{addresses.Count - MaxAddressesInSummary}件"
            : shown;
    }
}
