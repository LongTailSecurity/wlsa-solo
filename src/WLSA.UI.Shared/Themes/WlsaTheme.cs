using MudBlazor;

namespace WLSA.UI.Shared.Themes;

/// <summary>
/// WLSA's MudBlazor theme bundle. Exposes pre-built <see cref="Light"/> and
/// <see cref="Dark"/> themes that consume the tokens defined in
/// <see cref="WlsaPalette"/> and <see cref="WlsaTypography"/>.
///
/// Apps register a single instance of this class (DI singleton) and bind
/// <c>MudThemeProvider.Theme</c> to <see cref="Current"/> while toggling
/// <c>IsDarkMode</c> separately. <see cref="Light"/>/<see cref="Dark"/> are
/// also exposed as static getters for cases where DI isn't available
/// (e.g. design-time previews, the UI Catalog).
/// </summary>
public sealed class WlsaTheme
{
    private static readonly MudTheme _light = BuildLight();
    private static readonly MudTheme _dark = BuildDark();

    /// <summary>Pre-built light theme. Safe to use as a static reference.</summary>
    public static MudTheme Light => _light;

    /// <summary>Pre-built dark theme. Safe to use as a static reference.</summary>
    public static MudTheme Dark => _dark;

    /// <summary>
    /// Single theme instance whose Palette/PaletteDark are both populated, so
    /// MudBlazor can switch via <c>IsDarkMode</c> without rebuilding the theme.
    /// </summary>
    public MudTheme Current { get; } = BuildUnified();

    private static MudTheme BuildUnified()
    {
        return new MudTheme
        {
            Palette = BuildLightPalette(),
            PaletteDark = BuildDarkPalette(),
            Typography = WlsaTypography.Build(),
            LayoutProperties = BuildLayout(),
            ZIndex = new ZIndex(),
        };
    }

    private static MudTheme BuildLight()
    {
        return new MudTheme
        {
            Palette = BuildLightPalette(),
            Typography = WlsaTypography.Build(),
            LayoutProperties = BuildLayout(),
            ZIndex = new ZIndex(),
        };
    }

    private static MudTheme BuildDark()
    {
        return new MudTheme
        {
            // MudBlazor 6.x: assigning to Palette here applies the dark values
            // directly. PaletteDark is also populated to remain consistent
            // when the unified theme path is used.
            Palette = BuildDarkPalette(),
            PaletteDark = BuildDarkPalette(),
            Typography = WlsaTypography.Build(),
            LayoutProperties = BuildLayout(),
            ZIndex = new ZIndex(),
        };
    }

    private static PaletteLight BuildLightPalette()
    {
        return new PaletteLight
        {
            Primary = WlsaPalette.PrimaryLight,
            PrimaryContrastText = WlsaPalette.TextInverse,
            Secondary = WlsaPalette.SecondaryLight,
            SecondaryContrastText = WlsaPalette.TextInverse,

            Success = WlsaPalette.SeverityLowLight,
            SuccessContrastText = WlsaPalette.TextInverse,
            Info = WlsaPalette.SeverityInfoLight,
            InfoContrastText = WlsaPalette.TextInverse,
            Warning = WlsaPalette.SeverityMediumLight,
            WarningContrastText = WlsaPalette.TextInverse,
            Error = WlsaPalette.SeverityCriticalLight,
            ErrorContrastText = WlsaPalette.TextInverse,

            Background = WlsaPalette.BackgroundLight,
            Surface = WlsaPalette.SurfaceLight,
            AppbarBackground = WlsaPalette.SurfaceLight,
            AppbarText = WlsaPalette.TextPrimaryLight,
            DrawerBackground = WlsaPalette.SurfaceLight,
            DrawerText = WlsaPalette.TextPrimaryLight,
            DrawerIcon = WlsaPalette.TextSecondaryLight,

            TextPrimary = WlsaPalette.TextPrimaryLight,
            TextSecondary = WlsaPalette.TextSecondaryLight,
            TextDisabled = WlsaPalette.TextDisabledLight,

            ActionDefault = WlsaPalette.TextSecondaryLight,
            ActionDisabled = WlsaPalette.TextDisabledLight,
            ActionDisabledBackground = WlsaPalette.SurfaceHoverLight,

            DividerLight = WlsaPalette.DividerLight,
            LinesDefault = WlsaPalette.BorderLight,
            LinesInputs = WlsaPalette.BorderLight,
            TableLines = WlsaPalette.BorderLight,
            TableStriped = WlsaPalette.SurfaceHoverLight,
            TableHover = WlsaPalette.SurfaceHoverLight,
        };
    }

    private static PaletteDark BuildDarkPalette()
    {
        return new PaletteDark
        {
            Primary = WlsaPalette.PrimaryDark,
            PrimaryContrastText = WlsaPalette.TextInverse,
            Secondary = WlsaPalette.SecondaryDark,
            SecondaryContrastText = WlsaPalette.TextInverse,

            Success = WlsaPalette.SeverityLowDark,
            SuccessContrastText = WlsaPalette.TextInverse,
            Info = WlsaPalette.SeverityInfoDark,
            InfoContrastText = WlsaPalette.TextInverse,
            Warning = WlsaPalette.SeverityMediumDark,
            WarningContrastText = WlsaPalette.TextPrimaryLight, // dark text on light yellow
            Error = WlsaPalette.SeverityCriticalDark,
            ErrorContrastText = WlsaPalette.TextInverse,

            Background = WlsaPalette.BackgroundDark,
            Surface = WlsaPalette.SurfaceDark,
            AppbarBackground = WlsaPalette.SurfaceDark,
            AppbarText = WlsaPalette.TextPrimaryDark,
            DrawerBackground = WlsaPalette.SurfaceDark,
            DrawerText = WlsaPalette.TextPrimaryDark,
            DrawerIcon = WlsaPalette.TextSecondaryDark,

            TextPrimary = WlsaPalette.TextPrimaryDark,
            TextSecondary = WlsaPalette.TextSecondaryDark,
            TextDisabled = WlsaPalette.TextDisabledDark,

            ActionDefault = WlsaPalette.TextSecondaryDark,
            ActionDisabled = WlsaPalette.TextDisabledDark,
            ActionDisabledBackground = WlsaPalette.SurfaceHoverDark,

            DividerLight = WlsaPalette.DividerDark,
            LinesDefault = WlsaPalette.BorderDark,
            LinesInputs = WlsaPalette.BorderDark,
            TableLines = WlsaPalette.BorderDark,
            TableStriped = WlsaPalette.SurfaceHoverDark,
            TableHover = WlsaPalette.SurfaceHoverDark,
        };
    }

    private static LayoutProperties BuildLayout()
    {
        return new LayoutProperties
        {
            DefaultBorderRadius = "8px",
            AppbarHeight = "64px",
            DrawerWidthLeft = "260px",
            DrawerWidthRight = "260px",
        };
    }
}
