using System;
using System.Runtime.InteropServices;

namespace Solo.Core.Services;

/// <summary>
/// Windows イベントログ API (<c>EvtExportLog</c>) でチャネルを .evtx ファイルに書き出す。
/// </summary>
/// <remarks>
/// <c>winevt\Logs</c> 配下のファイルは一般権限では直接開けないが、System / PowerShell /
/// Windows Defender などのチャネルは API 経由なら一般権限でも読み取れる。
/// Security / Sysmon は API でも管理者権限が必要。
/// </remarks>
internal static class WindowsEventLogExporter
{
    private const uint EvtExportLogChannelPath = 0x1;

    /// <summary>
    /// <paramref name="channelName"/> の全イベントを <paramref name="destinationPath"/> に書き出す。
    /// 権限不足などで書き出せない場合は例外を投げず <c>false</c> を返す。
    /// 書き出し先のファイルは事前に存在してはならない。
    /// </summary>
    public static bool TryExport(string channelName, string destinationPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return EvtExportLog(IntPtr.Zero, channelName, "*", destinationPath, EvtExportLogChannelPath);
    }

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtExportLog(
        IntPtr session,
        string path,
        string query,
        string targetFilePath,
        uint flags);
}
