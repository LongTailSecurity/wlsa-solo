using System;
using System.Linq;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// サービス登録の判定。System 7045 と Security 4697 で同じ条件を使う。
/// </summary>
internal static class ServiceInstallRules
{
    private static readonly string[] CriticalTokens =
    {
        "powershell", "pwsh", "cmd.exe", "%comspec%", "mshta", "psexec",
    };

    // PSEXESVC は PsExec が接続先に作るサービス。管理作業でも残るため、一段下げる。
    private static readonly string[] HighTokens =
    {
        "psexesvc", "rundll32", "regsvr32", "wscript", "cscript", "certutil", "bitsadmin",
        @"\admin$\", @"\users\", @"\temp\", @"\programdata\", @"\appdata\",
    };

    /// <summary>通常の利用者でもファイルを置ける場所。正規のドライバーは普通ここに置かれない。</summary>
    private static readonly string[] UserWritableTokens =
    {
        @"\users\", @"\temp\", @"\programdata\", @"\appdata\", @"\perflogs\",
        @"\windows\tasks\", @"\windows\tracing\",
    };

    // 管理者だけが書き込める場所。相対パスは Windows フォルダーが起点になる。
    private static readonly string[] StandardDriverTokens =
    {
        @"system32\drivers\", @"system32\driverstore\", @"\windows\", @"\systemroot\", @"\program files\", @"\program files (x86)\",
    };

    // Defender は更新のたびに、ここから自分のサービスとドライバーを登録し直す。
    private const string DefenderFolder = @"\programdata\microsoft\windows defender\";

    /// <summary>登録内容の重大度を返す。問題がなければ <c>null</c>。</summary>
    public static DetectionSeverity? Evaluate(string imagePath, string serviceType)
    {
        var path = imagePath.Replace('/', '\\').ToLowerInvariant();
        if (path.Contains(DefenderFolder, StringComparison.Ordinal) &&
            !path.Contains(@"\..\", StringComparison.Ordinal) &&
            !ContainsAny(path, CriticalTokens))
        {
            return null;
        }

        if (ContainsAny(path, CriticalTokens))
        {
            return DetectionSeverity.Critical;
        }

        if (IsKernelDriver(serviceType))
        {
            if (ContainsAny(path, UserWritableTokens))
            {
                return DetectionSeverity.Critical;
            }

            // 正規のドライバーも種類は同じなので、種類だけでは重大と判定しない。
            return ContainsAny(path, StandardDriverTokens) ? null : DetectionSeverity.Medium;
        }

        return ContainsAny(path, HighTokens) ? DetectionSeverity.High : null;
    }

    // 7045 は表示言語ごとの文字列、4697 は数値で記録される。
    private static bool IsKernelDriver(string serviceType) =>
        serviceType.Contains("kernel", StringComparison.OrdinalIgnoreCase) ||
        serviceType.Contains("カーネル", StringComparison.Ordinal) ||
        serviceType.Trim() is "0x1" or "1";

    private static bool ContainsAny(string text, string[] tokens) =>
        tokens.Any(t => text.Contains(t, StringComparison.Ordinal));
}
