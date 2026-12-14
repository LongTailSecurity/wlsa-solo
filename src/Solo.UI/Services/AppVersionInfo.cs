using System;
using System.IO;
using System.Linq;
using System.Reflection;

namespace Solo.UI.Services;

/// <summary>
/// エントリアセンブリ（WLSA.Solo.exe）から公開バージョンとビルド日時を解決するヘルパー。
/// Single-file 公開時でも正しく値を取得できるよう AssemblyMetadata と Environment.ProcessPath を参照する。
/// </summary>
public static class AppVersionInfo
{
    private static readonly Assembly TargetAssembly =
        Assembly.GetEntryAssembly() ?? Assembly.GetExecutingAssembly();

    /// <summary>
    /// ビルドメタデータから取得したバージョン文字列（例: "0.1.0-beta.1"）。
    /// </summary>
    public static string Version { get; } = ResolveVersion();

    /// <summary>
    /// ビルド日時の表示文字列（例: "2026-12-14 22:30"）。
    /// </summary>
    public static string BuildDateText { get; } = ResolveBuildDateText();

    private static string ResolveVersion()
    {
        var infoAttr = TargetAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
        if (!string.IsNullOrWhiteSpace(infoAttr?.InformationalVersion))
        {
            var raw = infoAttr.InformationalVersion.Trim();
            var plusIdx = raw.IndexOf('+', StringComparison.Ordinal);
            return plusIdx > 0 ? raw[..plusIdx] : raw;
        }

        return TargetAssembly.GetName().Version?.ToString(3) ?? "0.1.0";
    }

    private static string ResolveBuildDateText()
    {
        var buildMeta = TargetAssembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => string.Equals(a.Key, "BuildTimestamp", StringComparison.Ordinal));
        if (!string.IsNullOrWhiteSpace(buildMeta?.Value))
        {
            return buildMeta.Value.Trim();
        }

        try
        {
            var exePath = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            {
                return File.GetLastWriteTime(exePath).ToString("yyyy-MM-dd HH:mm");
            }
        }
        catch
        {
            // フォールバック
        }

        return DateTime.Now.ToString("yyyy-MM-dd HH:mm");
    }
}
