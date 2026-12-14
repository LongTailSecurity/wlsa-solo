using MudBlazor.Utilities;
using WLSA.UI.Shared.Models;

namespace WLSA.UI.Shared.Themes;

/// <summary>
/// Single source of truth for WLSA color tokens.
/// Mirrors <c>docs/design-system.md</c>. Razor files MUST NOT hard-code hex colors;
/// always reference these tokens (or the equivalent CSS custom properties).
/// </summary>
public static class WlsaPalette
{
    // -----------------------------------------------------------------------
    // Primary / Secondary
    // -----------------------------------------------------------------------

    /// <summary>Primary brand color (light mode).</summary>
    public const string PrimaryLight = "#1E40AF";

    /// <summary>Primary brand color (dark mode).</summary>
    public const string PrimaryDark = "#3B82F6";

    /// <summary>Primary hover (light mode).</summary>
    public const string PrimaryHoverLight = "#1D3A9F";

    /// <summary>Primary hover (dark mode).</summary>
    public const string PrimaryHoverDark = "#60A5FA";

    /// <summary>Primary active/pressed (light mode).</summary>
    public const string PrimaryActiveLight = "#1E3A8A";

    /// <summary>Primary active/pressed (dark mode).</summary>
    public const string PrimaryActiveDark = "#2563EB";

    /// <summary>Secondary (light mode).</summary>
    public const string SecondaryLight = "#0F766E";

    /// <summary>Secondary (dark mode).</summary>
    public const string SecondaryDark = "#14B8A6";

    // -----------------------------------------------------------------------
    // Severity
    // -----------------------------------------------------------------------

    /// <summary>Critical severity (light mode).</summary>
    public const string SeverityCriticalLight = "#DC2626";

    /// <summary>Critical severity (dark mode).</summary>
    public const string SeverityCriticalDark = "#EF4444";

    /// <summary>High severity (light mode).</summary>
    public const string SeverityHighLight = "#EA580C";

    /// <summary>High severity (dark mode).</summary>
    public const string SeverityHighDark = "#F97316";

    /// <summary>Medium severity (light mode).</summary>
    public const string SeverityMediumLight = "#CA8A04";

    /// <summary>Medium severity (dark mode).</summary>
    public const string SeverityMediumDark = "#EAB308";

    /// <summary>Low severity (light mode).</summary>
    public const string SeverityLowLight = "#16A34A";

    /// <summary>Low severity (dark mode).</summary>
    public const string SeverityLowDark = "#22C55E";

    /// <summary>Info severity (light mode).</summary>
    public const string SeverityInfoLight = "#0891B2";

    /// <summary>Info severity (dark mode).</summary>
    public const string SeverityInfoDark = "#06B6D4";

    // -----------------------------------------------------------------------
    // Status
    // -----------------------------------------------------------------------

    public const string StatusActiveLight = "#16A34A";
    public const string StatusActiveDark = "#22C55E";
    public const string StatusInactiveLight = "#6B7280";
    public const string StatusInactiveDark = "#9CA3AF";
    public const string StatusWarningLight = "#CA8A04";
    public const string StatusWarningDark = "#EAB308";
    public const string StatusErrorLight = "#DC2626";
    public const string StatusErrorDark = "#EF4444";
    public const string StatusPendingLight = "#0891B2";
    public const string StatusPendingDark = "#06B6D4";

    // -----------------------------------------------------------------------
    // Background / Surface
    // -----------------------------------------------------------------------

    public const string BackgroundLight = "#F9FAFB";
    public const string BackgroundDark = "#0F172A";
    public const string SurfaceLight = "#FFFFFF";
    public const string SurfaceDark = "#1E293B";
    public const string SurfaceHoverLight = "#F3F4F6";
    public const string SurfaceHoverDark = "#334155";
    public const string BorderLight = "#E5E7EB";
    public const string BorderDark = "#334155";
    public const string DividerLight = "#E5E7EB";
    public const string DividerDark = "#1E293B";

    // -----------------------------------------------------------------------
    // Text
    // -----------------------------------------------------------------------

    public const string TextPrimaryLight = "#111827";
    public const string TextPrimaryDark = "#F1F5F9";
    public const string TextSecondaryLight = "#4B5563";
    public const string TextSecondaryDark = "#94A3B8";
    public const string TextDisabledLight = "#9CA3AF";
    public const string TextDisabledDark = "#64748B";
    public const string TextInverse = "#FFFFFF";

    // -----------------------------------------------------------------------
    // Severity helpers
    // -----------------------------------------------------------------------

    /// <summary>
    /// Returns the hex string for the given severity in the requested mode.
    /// </summary>
    public static string SeverityColor(SeverityLevel severity, bool isDark = false) => severity switch
    {
        SeverityLevel.Critical => isDark ? SeverityCriticalDark : SeverityCriticalLight,
        SeverityLevel.High => isDark ? SeverityHighDark : SeverityHighLight,
        SeverityLevel.Medium => isDark ? SeverityMediumDark : SeverityMediumLight,
        SeverityLevel.Low => isDark ? SeverityLowDark : SeverityLowLight,
        SeverityLevel.Info => isDark ? SeverityInfoDark : SeverityInfoLight,
        _ => isDark ? SeverityInfoDark : SeverityInfoLight,
    };

    /// <summary>
    /// Returns the MudBlazor <see cref="MudColor"/> for the given severity in the requested mode.
    /// </summary>
    public static MudColor SeverityMudColor(SeverityLevel severity, bool isDark = false)
        => new(SeverityColor(severity, isDark));
}
