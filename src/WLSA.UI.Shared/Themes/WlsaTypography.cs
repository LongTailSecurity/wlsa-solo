using MudBlazor;

namespace WLSA.UI.Shared.Themes;

/// <summary>
/// Typography tokens. Inter is used for Latin, Noto Sans JP for Japanese,
/// JetBrains Mono for monospace contexts (logs, JSON, code preview).
/// Sizes/weights track the spec in <c>docs/design-system.md</c>.
/// </summary>
public static class WlsaTypography
{
    /// <summary>Primary UI font stack (sans-serif).</summary>
    public static readonly string[] PrimaryFontFamily = new[]
    {
        "Inter",
        "Noto Sans JP",
        "-apple-system",
        "BlinkMacSystemFont",
        "Segoe UI",
        "Helvetica Neue",
        "Arial",
        "sans-serif",
    };

    /// <summary>Monospace font stack (logs, JSON, code).</summary>
    public static readonly string[] MonospaceFontFamily = new[]
    {
        "JetBrains Mono",
        "Cascadia Code",
        "Consolas",
        "monospace",
    };

    /// <summary>
    /// Builds a fully populated MudBlazor <see cref="Typography"/>.
    /// Values match the type scale in the design system spec (px / line-height / weight).
    /// </summary>
    public static Typography Build()
    {
        return new Typography
        {
            Default = new Default
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "1rem", // 16px
                FontWeight = 400,
                LineHeight = 1.5,
                LetterSpacing = "normal",
            },
            H1 = new H1
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "2rem",       // 32px
                FontWeight = 700,
                LineHeight = 1.25,        // 40px
                LetterSpacing = "-0.01em",
            },
            H2 = new H2
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "1.5rem",     // 24px
                FontWeight = 700,
                LineHeight = 1.333,       // 32px
                LetterSpacing = "normal",
            },
            H3 = new H3
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "1.25rem",    // 20px
                FontWeight = 600,
                LineHeight = 1.4,         // 28px
                LetterSpacing = "normal",
            },
            H4 = new H4
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "1.125rem",   // 18px
                FontWeight = 600,
                LineHeight = 1.333,       // 24px
                LetterSpacing = "normal",
            },
            H5 = new H5
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "1rem",       // 16px
                FontWeight = 600,
                LineHeight = 1.5,
                LetterSpacing = "normal",
            },
            H6 = new H6
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "0.875rem",   // 14px
                FontWeight = 600,
                LineHeight = 1.428,
                LetterSpacing = "normal",
            },
            Subtitle1 = new Subtitle1
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "1rem",
                FontWeight = 500,
                LineHeight = 1.5,
                LetterSpacing = "normal",
            },
            Subtitle2 = new Subtitle2
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "0.875rem",
                FontWeight = 500,
                LineHeight = 1.428,
                LetterSpacing = "normal",
            },
            Body1 = new Body1
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "1rem",       // 16px
                FontWeight = 400,
                LineHeight = 1.5,
                LetterSpacing = "normal",
            },
            Body2 = new Body2
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "0.875rem",   // 14px
                FontWeight = 400,
                LineHeight = 1.428,
                LetterSpacing = "normal",
            },
            Button = new Button
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "0.875rem",
                FontWeight = 600,
                LineHeight = 1.5,
                LetterSpacing = "0.02em",
                TextTransform = "none",
            },
            Caption = new Caption
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "0.75rem",    // 12px
                FontWeight = 400,
                LineHeight = 1.333,
                LetterSpacing = "normal",
            },
            Overline = new Overline
            {
                FontFamily = PrimaryFontFamily,
                FontSize = "0.6875rem",  // 11px
                FontWeight = 600,
                LineHeight = 1.454,
                LetterSpacing = "0.08em",
                TextTransform = "uppercase",
            },
        };
    }
}
