using System;
using System.Collections.Generic;
using System.IO;

namespace Solo.Core.Services;

/// <summary>
/// 取得されたローカル EVTX スナップショット1件の情報。
/// </summary>
public sealed record LocalLogSnapshotItem(
    string DisplayName,
    string OriginalPath,
    string SnapshotPath);

/// <summary>
/// 一時スナップショット群の保持オブジェクト。Dispose 時に一時ディレクトリを削除する。
/// </summary>
public sealed class LocalLogSnapshot : IDisposable
{
    public LocalLogSnapshot(
        string tempDirectory,
        IReadOnlyList<LocalLogSnapshotItem> snapshots,
        IReadOnlyList<string> skippedForPermission,
        IReadOnlyList<string> missingLogs)
    {
        TempDirectory = tempDirectory;
        Snapshots = snapshots;
        SkippedForPermission = skippedForPermission;
        MissingLogs = missingLogs;
    }

    public string TempDirectory { get; }
    public IReadOnlyList<LocalLogSnapshotItem> Snapshots { get; }
    public IReadOnlyList<string> SkippedForPermission { get; }
    public IReadOnlyList<string> MissingLogs { get; }

    public void Dispose()
    {
        try
        {
            if (!string.IsNullOrEmpty(TempDirectory) && Directory.Exists(TempDirectory))
            {
                Directory.Delete(TempDirectory, recursive: true);
            }
        }
        catch
        {
            // 一時ファイル削除の失敗で診断結果自体を失敗させない
        }
    }
}

/// <summary>
/// この PC の Windows イベントログフォルダ（既定: %SystemRoot%\System32\winevt\Logs）から
/// 主要ログを検出し、ライブファイル競合を避けるため一時スナップショットとしてコピーする。
/// </summary>
public static class LocalEventLogScanner
{
    private static readonly (string DisplayName, string FileName)[] DefaultLogTargets =
    {
        ("Security", "Security.evtx"),
        ("System", "System.evtx"),
        ("PowerShell", "Microsoft-Windows-PowerShell%4Operational.evtx"),
        ("Windows Defender", "Microsoft-Windows-Windows Defender%4Operational.evtx"),
        ("Sysmon", "Microsoft-Windows-Sysmon%4Operational.evtx"),
    };

    /// <summary>Windows 標準のイベントログ保存ディレクトリを返す。</summary>
    public static string GetDefaultLogsDirectory() =>
        Path.Combine(Environment.SystemDirectory, "winevt", "Logs");

    /// <summary>
    /// 指定ディレクトリ（省略時はシステム標準ディレクトリ）から主要 EVTX ログを一時領域へスナップショットコピーする。
    /// 権限不足で読めないログは <see cref="LocalLogSnapshot.SkippedForPermission"/> に記録して続行する。
    /// </summary>
    public static LocalLogSnapshot CreateSnapshots(string? logsDirectory = null)
    {
        var baseDir = string.IsNullOrWhiteSpace(logsDirectory)
            ? GetDefaultLogsDirectory()
            : logsDirectory;

        var tempDir = Path.Combine(Path.GetTempPath(), $"WLSA_Solo_Scan_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        var snapshots = new List<LocalLogSnapshotItem>();
        var skippedForPermission = new List<string>();
        var missingLogs = new List<string>();

        foreach (var (displayName, fileName) in DefaultLogTargets)
        {
            var sourcePath = Path.Combine(baseDir, fileName);
            if (!File.Exists(sourcePath))
            {
                missingLogs.Add(displayName);
                continue;
            }

            var destPath = Path.Combine(tempDir, fileName);
            try
            {
                using var src = new FileStream(
                    sourcePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                using var dst = new FileStream(
                    destPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None);
                src.CopyTo(dst);

                snapshots.Add(new LocalLogSnapshotItem(displayName, sourcePath, destPath));
            }
            catch (UnauthorizedAccessException)
            {
                skippedForPermission.Add(displayName);
            }
            catch (IOException)
            {
                // ファイルロック等で読めない場合もスキップ扱いにして他のログの診断を継続
                skippedForPermission.Add(displayName);
            }
        }

        return new LocalLogSnapshot(tempDir, snapshots, skippedForPermission, missingLogs);
    }
}
