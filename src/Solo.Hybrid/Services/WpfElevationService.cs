using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Windows;
using Solo.UI.Services;

namespace Solo.Hybrid.Services;

/// <summary>Windows の確認画面 (UAC) を経由して、Solo を管理者として開き直す。</summary>
public sealed class WpfElevationService : IElevationService
{
    /// <summary>開き直した側が、元の Solo の終了を待つための引数。</summary>
    internal const string WaitForExitArgument = "--wait-for-exit";

    private const int ErrorCancelled = 1223;

    public bool IsElevated => Environment.IsPrivilegedProcess;

    public bool CanRestart => !IsElevated && !string.IsNullOrEmpty(Environment.ProcessPath);

    public bool RestartAsAdministrator()
    {
        var startInfo = new ProcessStartInfo(Environment.ProcessPath!)
        {
            UseShellExecute = true,
            Verb = "runas",
        };
        startInfo.ArgumentList.Add(WaitForExitArgument);
        startInfo.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));

        try
        {
            using var started = Process.Start(startInfo);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            return false;
        }

        Application.Current.Dispatcher.BeginInvoke(() => Application.Current.Shutdown());
        return true;
    }

    /// <summary>
    /// 元の Solo が終わるまで待つ。WebView2 の作業フォルダは権限の異なる 2 つの Solo で
    /// 同時に使えないため、画面を作る前に呼ぶ。
    /// </summary>
    internal static void WaitForPreviousInstance(string[] args)
    {
        if (args.Length != 2 ||
            args[0] != WaitForExitArgument ||
            !int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out var processId))
        {
            return;
        }

        try
        {
            using var previous = Process.GetProcessById(processId);
            previous.WaitForExit(TimeSpan.FromSeconds(10));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            // すでに終了している
        }
    }
}
