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

    /// <summary>この写しを使用中だと、ほかの Solo に示すファイル。開いている間は片付けの対象にならない。</summary>
    internal FileStream? UsageLock { get; init; }

    public void Dispose()
    {
        UsageLock?.Dispose();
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
/// 一般権限ではファイルを直接開けないため、その場合は Windows イベントログ API での書き出しに切り替える。
/// </summary>
public static class LocalEventLogScanner
{
    private const string TempDirectoryPrefix = "WLSA_Solo_Scan_";
    private const string UsageLockFileName = "in-use.lock";

    /// <summary>目印のない写し（v0.1.0-beta.2 以前が作ったもの）を、使用中ではないとみなすまでの時間。</summary>
    private static readonly TimeSpan UnmarkedLeftoverAge = TimeSpan.FromDays(1);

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
        // ディレクトリを明示された場合、その中身はこの PC の稼働中ログとは限らないため API に切り替えない。
        return CreateSnapshots(
            logsDirectory,
            string.IsNullOrWhiteSpace(logsDirectory) ? WindowsEventLogExporter.TryExport : null);
    }

    /// <param name="logsDirectory">ログの保存ディレクトリ。省略時はシステム標準。</param>
    /// <param name="exportChannel">
    /// ファイルを直接コピーできないときに呼ぶ書き出し処理 (チャネル名, 書き出し先) → 成否。
    /// <c>null</c> の場合は切り替えない。
    /// </param>
    internal static LocalLogSnapshot CreateSnapshots(
        string? logsDirectory,
        Func<string, string, bool>? exportChannel)
    {
        var baseDir = string.IsNullOrWhiteSpace(logsDirectory)
            ? GetDefaultLogsDirectory()
            : logsDirectory;

        var tempDir = Path.Combine(Path.GetTempPath(), $"{TempDirectoryPrefix}{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var usageLock = new FileStream(
            Path.Combine(tempDir, UsageLockFileName),
            FileMode.CreateNew,
            FileAccess.ReadWrite,
            FileShare.None);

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
            if (TryCopyFile(sourcePath, destPath) ||
                (exportChannel is not null && TryExportChannel(exportChannel, fileName, destPath)))
            {
                snapshots.Add(new LocalLogSnapshotItem(displayName, sourcePath, destPath));
            }
            else
            {
                // 権限不足やファイルロック等で読めないログは記録し、他のログの診断を継続
                skippedForPermission.Add(displayName);
            }
        }

        return new LocalLogSnapshot(tempDir, snapshots, skippedForPermission, missingLogs)
        {
            UsageLock = usageLock,
        };
    }

    /// <summary>
    /// 診断中に Solo が終了して一時領域に残ったログの写しを消す。ほかの Solo が使用中のものは消さない。
    /// 失敗しても例外は投げない（次の起動時にまた試す）。
    /// </summary>
    /// <param name="tempRoot">一時領域。省略時はシステムの一時ディレクトリ。</param>
    /// <returns>消したディレクトリの数。</returns>
    public static int DeleteLeftoverSnapshots(string? tempRoot = null)
    {
        var deleted = 0;
        try
        {
            var root = new DirectoryInfo(tempRoot ?? Path.GetTempPath());
            foreach (var directory in root.EnumerateDirectories(TempDirectoryPrefix + "*"))
            {
                if (TryDeleteLeftover(directory))
                {
                    deleted++;
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // 一時領域を読めないだけなら、診断には影響しない
        }
        return deleted;
    }

    private static bool TryDeleteLeftover(DirectoryInfo directory)
    {
        try
        {
            // 管理者で動くこともあるため、Solo が作った形のものだけを扱う。
            // リンクはたどらず、下位ディレクトリも消さず、消すのは Solo が作るファイル名だけにする。
            if (!Guid.TryParseExact(directory.Name[TempDirectoryPrefix.Length..], "N", out _) ||
                directory.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                IsInUse(directory))
            {
                return false;
            }

            foreach (var (_, fileName) in DefaultLogTargets)
            {
                File.Delete(Path.Combine(directory.FullName, fileName));
            }
            // 途中で失敗しても次回また片付けられるよう、目印は最後に消す。
            File.Delete(Path.Combine(directory.FullName, UsageLockFileName));
            directory.Delete(recursive: false);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    private static bool IsInUse(DirectoryInfo directory)
    {
        var lockPath = Path.Combine(directory.FullName, UsageLockFileName);
        if (!File.Exists(lockPath))
        {
            return DateTime.UtcNow - directory.LastWriteTimeUtc < UnmarkedLeftoverAge;
        }

        try
        {
            using var _ = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return false;
        }
        catch (IOException)
        {
            return true;
        }
    }

    private static bool TryCopyFile(string sourcePath, string destPath)
    {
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
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    private static bool TryExportChannel(
        Func<string, string, bool> exportChannel,
        string fileName,
        string destPath)
    {
        try
        {
            // コピーが途中で失敗した残骸があると、書き出し先が既に存在するとして API が失敗する。
            File.Delete(destPath);
            return exportChannel(ToChannelName(fileName), destPath) && File.Exists(destPath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    /// <summary>ログファイル名からチャネル名を得る（ファイル名では "/" が "%4" と表記される）。</summary>
    private static string ToChannelName(string fileName) =>
        Path.GetFileNameWithoutExtension(fileName).Replace("%4", "/", StringComparison.Ordinal);
}
