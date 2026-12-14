namespace WLSA.UI.Shared.Models;

/// <summary>
/// Helpers for <see cref="SeverityLevel"/>. Centralises Japanese display labels
/// and Material icon mappings so all components stay consistent.
/// </summary>
public static class SeverityLevelExtensions
{
    /// <summary>
    /// Japanese display label as shown in the UI (mirrors Strings.ja.resx).
    /// </summary>
    public static string ToJapaneseLabel(this SeverityLevel severity) => severity switch
    {
        SeverityLevel.Critical => "緊急",
        SeverityLevel.High => "高",
        SeverityLevel.Medium => "中",
        SeverityLevel.Low => "低",
        SeverityLevel.Info => "情報",
        _ => severity.ToString(),
    };

    /// <summary>
    /// Material icon identifier (string, matching MudBlazor's <c>Icons.Material.Filled.*</c> values).
    /// Returning the literal string avoids a hard dependency on MudBlazor in this assembly's models layer.
    /// </summary>
    public static string ToMaterialIconName(this SeverityLevel severity) => severity switch
    {
        SeverityLevel.Critical => "Error",
        SeverityLevel.High => "Warning",
        SeverityLevel.Medium => "Info",
        SeverityLevel.Low => "CheckCircle",
        SeverityLevel.Info => "HelpOutline",
        _ => "HelpOutline",
    };

    /// <summary>
    /// Lower-case identifier used in CSS class names (e.g. <c>wlsa-severity-critical</c>).
    /// </summary>
    public static string ToCssToken(this SeverityLevel severity)
        => severity.ToString().ToLowerInvariant();
}
