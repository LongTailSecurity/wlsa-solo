namespace Solo.UI.Services;

/// <summary>
/// 管理者権限の状態と、管理者としての開き直し。開き直しは OS の機能なのでホスト側が実装する。
/// </summary>
public interface IElevationService
{
    /// <summary>すでに管理者として動いているか。</summary>
    bool IsElevated { get; }

    /// <summary>このホストで開き直しができるか。</summary>
    bool CanRestart { get; }

    /// <summary>
    /// 管理者として開き直す。利用者が確認画面で断った場合は <c>false</c> を返し、今の画面を残す。
    /// </summary>
    bool RestartAsAdministrator();
}

/// <summary>開き直しに対応しない環境用の既定の実装。</summary>
public sealed class NoOpElevationService : IElevationService
{
    public bool IsElevated => System.Environment.IsPrivilegedProcess;

    public bool CanRestart => false;

    public bool RestartAsAdministrator() => false;
}
