using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// レジストリの値の書き込みのうち、安全設定を弱めるものと、UAC の確認を避けるものの判定。
/// </summary>
internal static partial class RegistryValueRules
{
    public sealed record Finding(
        string RuleId,
        DetectionSeverity Severity,
        string Description,
        IReadOnlyList<string> Mitre);

    private static readonly Finding WDigest = new(
        "SYSMON_WDIGEST_ENABLED_13", DetectionSeverity.High,
        "WDigest was configured to keep plaintext passwords in memory", new[] { "T1112" });

    private static readonly Finding UacDisabled = new(
        "SYSMON_UAC_DISABLED_13", DetectionSeverity.High,
        "User Account Control (UAC) was disabled", new[] { "T1548.002" });

    private static readonly Finding DefenderDisabled = new(
        "SYSMON_DEFENDER_DISABLED_13", DetectionSeverity.High,
        "Windows Defender protection was disabled through the registry", new[] { "T1562.001" });

    private static readonly Finding RdpEnabled = new(
        "SYSMON_RDP_ENABLED_13", DetectionSeverity.Medium,
        "Remote Desktop connections were enabled", new[] { "T1021.001" });

    private static readonly Finding UacBypass = new(
        "SYSMON_UAC_BYPASS_13", DetectionSeverity.High,
        "Per-user setting abused to run a command elevated without a UAC prompt", new[] { "T1548.002" });

    private static readonly string[] DefenderSwitches =
    {
        @"\disableantispyware",
        @"\disableantivirus",
        @"\disablerealtimemonitoring",
        @"\disablebehaviormonitoring",
        @"\disableonaccessprotection",
        @"\disableioavprotection",
    };

    /// <param name="target">小文字にした TargetObject。</param>
    /// <param name="details">書き込まれた値。</param>
    public static Finding? Evaluate(string target, string? details)
    {
        if (IsDword(details, 1))
        {
            if (target.EndsWith(@"\securityproviders\wdigest\uselogoncredential", StringComparison.Ordinal))
            {
                return WDigest;
            }

            if (target.Contains(@"\windows defender\", StringComparison.Ordinal) &&
                DefenderSwitches.Any(s => target.EndsWith(s, StringComparison.Ordinal)))
            {
                return DefenderDisabled;
            }
        }

        if (IsDword(details, 0))
        {
            if (target.EndsWith(@"\policies\system\enablelua", StringComparison.Ordinal))
            {
                return UacDisabled;
            }

            if (target.EndsWith(@"\terminal server\fdenytsconnections", StringComparison.Ordinal))
            {
                return RdpEnabled;
            }
        }

        if (string.IsNullOrWhiteSpace(details) ||
            details.Trim().Equals("(Empty)", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var hijack = UacHijackRegex().Match(target);
        if (!hijack.Success)
        {
            return null;
        }

        // Folder だけは、ファイル管理ソフトが既定の動作を変えるために使うことがある。
        return hijack.Groups["cls"].Value == "folder"
            ? UacBypass with { Severity = DetectionSeverity.Medium }
            : UacBypass;
    }

    private static bool IsDword(string? details, uint expected)
    {
        // Sysmon は "DWORD (0x00000001)" の形で記録する。
        var start = details?.IndexOf("0x", StringComparison.OrdinalIgnoreCase) ?? -1;
        return start >= 0 &&
               uint.TryParse(
                   details!.AsSpan(start + 2).Trim().TrimEnd(')'),
                   NumberStyles.HexNumber,
                   CultureInfo.InvariantCulture,
                   out var value) &&
               value == expected;
    }

    // 確認なしで管理者になる Windows 標準アプリが参照する、利用者ごとの設定。
    [GeneratedRegex(
        @"^(?:hku|hkcu)\\.*(?:_classes|\\software\\classes)\\(?<cls>ms-settings|mscfile|exefile|folder)\\shell\\(?:open|runas)\\command(?:\\|$)" +
        @"|^(?:hku|hkcu)\\(?:.*\\)?environment\\windir$",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex UacHijackRegex();
}
