using System;
using System.Collections.Generic;
using System.Linq;

namespace Solo.Core.Live;

/// <summary>取得する情報の種類。</summary>
public enum LiveItem
{
    Connections,
    Processes,
    Sessions,
    Services,

    /// <summary>System ログ。読めないと不審なサービスの登録を突き合わせられない。</summary>
    SystemLog,

    /// <summary>Security ログ。読めないとログイン失敗の多発を突き合わせられない。</summary>
    SecurityLog,
}

/// <summary>確認できなかった理由。</summary>
public enum LiveOmissionReason
{
    /// <summary>一部の項目だけ読めなかった（主に権限不足）。</summary>
    PartiallyUnreadable,

    /// <summary>種類ごと取得に失敗した。</summary>
    Failed,

    /// <summary>制限時間内に終わらなかった。</summary>
    TimedOut,
}

/// <summary>確認できなかった範囲。<paramref name="Total"/> が 0 の場合は種類ごと取得できていない。</summary>
public sealed record LiveOmission(LiveItem Item, LiveOmissionReason Reason, int Missing, int Total);

/// <param name="Path">実行ファイルのパス。権限不足で読めない場合は <c>null</c>。</param>
/// <param name="CommandLine">引数を含む。秘密情報が入りうるため、DB や共有用ファイルに書き出してはならない。</param>
public sealed record LiveProcess(
    int ProcessId,
    int ParentProcessId,
    string Name,
    string? Path,
    DateTimeOffset? StartTimeUtc,
    string? CommandLine);

/// <summary>確立済み、または接続処理中の TCP 接続。待ち受けは含まない。</summary>
public sealed record LiveConnection(
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    bool IsEstablished,
    int ProcessId);

/// <param name="IsRemote">リモートデスクトップのセッションなら <c>true</c>。</param>
/// <param name="LogonTimeUtc">セッションを作ったときのログオン時刻。入り直しても更新されない。</param>
/// <param name="ConnectTimeUtc">最後に接続した時刻。既存のセッションに入り直すと更新される。</param>
public sealed record LiveSession(
    int SessionId,
    string UserName,
    string? Domain,
    bool IsActive,
    bool IsRemote,
    DateTimeOffset? LogonTimeUtc,
    DateTimeOffset? ConnectTimeUtc);

/// <summary>サービスの状態。値は Windows の SERVICE_STATUS と同じ。</summary>
public enum LiveServiceState
{
    Unknown = 0,
    Stopped = 1,
    StartPending = 2,
    StopPending = 3,
    Running = 4,
    ContinuePending = 5,
    PausePending = 6,
    Paused = 7,
}

/// <summary>サービスの起動種別。値は Windows の QUERY_SERVICE_CONFIG と同じ。</summary>
public enum LiveServiceStartType
{
    Boot = 0,
    System = 1,
    Automatic = 2,
    Manual = 3,
    Disabled = 4,
}

/// <param name="SharesProcess">1つのプロセスを複数のサービスで共有する型なら <c>true</c>。</param>
/// <param name="CommandLine">登録されたコマンド全体。引数を含むため、DB や共有用ファイルに書き出してはならない。</param>
public sealed record LiveService(
    string Name,
    string DisplayName,
    bool IsDriver,
    bool SharesProcess,
    LiveServiceState State,
    int ProcessId,
    LiveServiceStartType? StartType,
    string? CommandLine);

/// <summary>ある時点の PC の状態。<see cref="ILiveStateCollector"/> が作る。</summary>
public sealed record LiveSnapshot(
    DateTimeOffset CollectedAtUtc,
    DateTimeOffset OsBootTimeUtc,
    bool IsElevated,
    IReadOnlyList<int> SelfProcessIds,
    IReadOnlyList<LiveProcess> Processes,
    IReadOnlyList<LiveConnection> Connections,
    IReadOnlyList<LiveSession> Sessions,
    IReadOnlyList<LiveService> Services,
    IReadOnlyList<LiveOmission> Omissions)
{
    /// <summary>この種類が取得できているか（一部だけ読めなかった場合も <c>true</c>）。</summary>
    public bool HasItem(LiveItem item) =>
        !Omissions.Any(o => o.Item == item && o.Reason != LiveOmissionReason.PartiallyUnreadable);
}

/// <summary>突き合わせの判定。「安全」という判定は意図的に用意していない。</summary>
public enum LiveStatus
{
    /// <summary>確認できなかった。</summary>
    Unknown,

    /// <summary>見た範囲では動作を確認できない。</summary>
    NotObserved,

    /// <summary>同名だが、登録時と中身が違う。</summary>
    Changed,

    /// <summary>一部だけ一致し、続いている可能性がある。</summary>
    Possible,

    /// <summary>今も続いている。</summary>
    StillActive,
}

/// <summary>イベントログの検出 1 件に対する「今も続いているか」の答え。</summary>
/// <param name="Summary">画面に出す日本語の説明。</param>
/// <param name="Facts">判定の根拠。コマンドラインの引数を入れてはならない（DB に保存される）。</param>
public sealed record LiveCorrelation(
    string CorrelationId,
    string SourceDetectionId,
    LiveStatus Status,
    string Summary,
    IReadOnlyDictionary<string, string?> Facts);

/// <summary>1 回の診断での「現在の状態チェック」の結果。生の一覧は含まず、DB に保存できる。</summary>
public sealed record LiveCheck(
    DateTimeOffset CollectedAtUtc,
    DateTimeOffset OsBootTimeUtc,
    bool IsElevated,
    IReadOnlyList<LiveOmission> Omissions,
    IReadOnlyList<LiveCorrelation> Correlations);
