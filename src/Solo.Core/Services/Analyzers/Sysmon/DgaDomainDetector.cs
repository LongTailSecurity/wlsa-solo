using System;
using System.Globalization;
using System.Linq;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Heuristic detector for Domain Generation Algorithm (DGA) domains. Mirrors
/// the Python <c>_is_dga_domain()</c> reference: combines Shannon entropy,
/// character-class ratios, and a length floor to flag algorithmically
/// generated host labels (e.g. <c>x9k2ph4q1l8z.com</c>).
/// </summary>
/// <remarks>
/// The detector is intentionally conservative: real-world C2 domains often
/// look like dictionary words, and we would rather miss a few than alert on
/// every CDN sub-domain. The thresholds below were calibrated against the
/// EVTX-ATTACK-SAMPLES corpus.
/// </remarks>
public static class DgaDomainDetector
{
    /// <summary>Minimum length of the inspected label before DGA scoring runs.</summary>
    public const int MinLabelLength = 12;

    /// <summary>Shannon entropy threshold (bits/char) above which a label is suspicious.</summary>
    public const double EntropyThreshold = 3.5;

    /// <summary>Maximum acceptable consonant ratio for a "human-looking" label.</summary>
    public const double ConsonantRatioThreshold = 0.75;

    /// <summary>Maximum acceptable digit ratio before the label is flagged.</summary>
    public const double DigitRatioThreshold = 0.30;

    /// <summary>Result of <see cref="Evaluate(string?)"/>.</summary>
    /// <param name="IsDga">True when the label matches all DGA heuristics.</param>
    /// <param name="Label">The label that was inspected (TLD stripped, lower-cased).</param>
    /// <param name="Entropy">Shannon entropy of the label, in bits per character.</param>
    /// <param name="ConsonantRatio">Fraction of consonants in the label.</param>
    /// <param name="DigitRatio">Fraction of digits in the label.</param>
    public readonly record struct DgaEvaluation(
        bool IsDga,
        string Label,
        double Entropy,
        double ConsonantRatio,
        double DigitRatio);

    /// <summary>
    /// Run all DGA heuristics against <paramref name="domain"/>. The TLD is
    /// stripped before scoring; <c>www.</c> is also removed because public
    /// suffixes are usually short, low-entropy, and would skew the ratios.
    /// </summary>
    public static DgaEvaluation Evaluate(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return new DgaEvaluation(false, string.Empty, 0, 0, 0);
        }

        var trimmed = domain.Trim().Trim('.').ToLowerInvariant();
        if (trimmed.StartsWith("www.", StringComparison.Ordinal))
        {
            trimmed = trimmed.Substring(4);
        }

        // Use the first label (left-most) — this is typically the part that
        // a DGA generates. We deliberately do not try to follow the public
        // suffix list; that would add a heavy dependency for marginal gain.
        var firstLabel = trimmed.Split('.')[0];

        if (firstLabel.Length < MinLabelLength)
        {
            return new DgaEvaluation(false, firstLabel, 0, 0, 0);
        }

        var entropy = CalculateShannonEntropy(firstLabel);
        var (consonantRatio, digitRatio) = CharacterRatios(firstLabel);

        var isDga = entropy >= EntropyThreshold
                    && (consonantRatio >= ConsonantRatioThreshold
                        || digitRatio >= DigitRatioThreshold);

        return new DgaEvaluation(isDga, firstLabel, entropy, consonantRatio, digitRatio);
    }

    /// <summary>
    /// Shannon entropy in bits per character. Returns <c>0</c> for empty input.
    /// </summary>
    public static double CalculateShannonEntropy(string s)
    {
        if (string.IsNullOrEmpty(s))
        {
            return 0;
        }

        var length = (double)s.Length;
        return -s
            .GroupBy(c => c)
            .Select(g => g.Count() / length)
            .Sum(p => p * Math.Log2(p));
    }

    /// <summary>
    /// Format a numeric heuristic value for inclusion in a Detection's evidence
    /// bag. Uses InvariantCulture so the value parses cleanly downstream.
    /// </summary>
    public static string FormatValue(double value) =>
        value.ToString("F3", CultureInfo.InvariantCulture);

    private static (double Consonant, double Digit) CharacterRatios(string label)
    {
        if (label.Length == 0)
        {
            return (0, 0);
        }

        var consonants = 0;
        var digits = 0;
        foreach (var c in label)
        {
            if (char.IsDigit(c))
            {
                digits++;
            }
            else if (IsConsonant(c))
            {
                consonants++;
            }
        }

        var len = (double)label.Length;
        return (consonants / len, digits / len);
    }

    private static bool IsConsonant(char c)
    {
        if (!char.IsLetter(c))
        {
            return false;
        }
        var lower = char.ToLowerInvariant(c);
        return lower is not ('a' or 'e' or 'i' or 'o' or 'u' or 'y');
    }
}
