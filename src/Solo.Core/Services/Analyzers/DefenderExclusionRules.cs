using System;
using System.Linq;
using System.Text.RegularExpressions;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// Defender 5007 (設定変更) のうち、検査対象からの除外の追加だけを取り出す。
/// 5007 は定義の更新などでも大量に記録され、除外も開発用フォルダーなど正規の用途が多い。
/// マルウェアを隠せる広さの除外だけを High、残りは記録として Low にする。
/// </summary>
internal static partial class DefenderExclusionRules
{
    private static readonly string[] RiskyExtensions =
    {
        "exe", "dll", "scr", "com", "ps1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk",
    };

    private static readonly string[] RiskyProcesses =
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "explorer.exe", "svchost.exe",
    };

    public sealed record Finding(string Kind, string Target, DetectionSeverity Severity);

    /// <summary>変更後の値を判定する。除外の追加でなければ <c>null</c>。</summary>
    public static Finding? Evaluate(string? newValue)
    {
        if (string.IsNullOrEmpty(newValue))
        {
            return null;
        }

        var match = ExclusionRegex().Match(newValue);
        if (!match.Success)
        {
            return null;
        }

        var kind = match.Groups["kind"].Value;
        var target = match.Groups["target"].Value.Trim();
        var risky = kind.ToLowerInvariant() switch
        {
            "paths" => target == "*" ||
                       RiskyPathRegex().IsMatch(target.Replace('/', '\\').TrimEnd('\\', '*')),
            "extensions" => target == "*" ||
                            RiskyExtensions.Contains(target.TrimStart('*', '.'), StringComparer.OrdinalIgnoreCase),
            _ => target == "*" ||
                 RiskyProcesses.Contains(target[(target.LastIndexOf('\\') + 1)..], StringComparer.OrdinalIgnoreCase),
        };
        return new Finding(kind, target, risky ? DetectionSeverity.High : DetectionSeverity.Low);
    }

    [GeneratedRegex(
        @"\\Exclusions\\(?<kind>Paths|Extensions|Processes)\\(?<target>.+?)\s*=\s*\S+\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex ExclusionRegex();

    // ドライブ全体、Windows、ProgramData、利用者フォルダー全体、ダウンロード、一時フォルダー、AppData。
    // 利用者フォルダーの下でも、個別の作業フォルダーは対象にしない。
    [GeneratedRegex(
        @"^[a-z]:$|^[a-z]:\\(?:windows|programdata|users)$|^[a-z]:\\users\\[^\\]+$" +
        @"|^[a-z]:\\users\\(?:public\\.*|[^\\]+\\(?:downloads|appdata)(?:\\(?:local|roaming))?)$" +
        @"|\\te?mp(?:\\|$)|%(?:temp|tmp|appdata|localappdata|userprofile|systemdrive)%$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex RiskyPathRegex();
}
