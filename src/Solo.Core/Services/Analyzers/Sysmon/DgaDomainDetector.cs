using System;
using System.Collections.Generic;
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
    /// <param name="ParentDomain">
    /// ランダムなのがサブドメインだけのとき、その登録ドメイン (例: <c>amazonaws.com</c>)。
    /// 登録ドメイン自体がランダムなときは null。
    /// </param>
    public readonly record struct DgaEvaluation(
        bool IsDga,
        string Label,
        double Entropy,
        double ConsonantRatio,
        double DigitRatio,
        string? ParentDomain = null);

    /// <summary>国別ドメインの下で、組織の種類を表すラベル (co.jp、com.au など)。</summary>
    private static readonly HashSet<string> CountrySecondLevels = new(StringComparer.Ordinal)
    {
        "co", "com", "ne", "net", "or", "org", "ac", "edu", "ed", "go", "gov", "gob", "gr", "lg", "ad",
    };

    /// <summary>誰でもすぐに名前を取れるため、その下のラベルを登録ドメインと同じに扱うもの。</summary>
    private static readonly HashSet<string> FreeHostSuffixes = new(StringComparer.Ordinal)
    {
        "duckdns.org", "ddns.net", "no-ip.org", "no-ip.com", "no-ip.biz", "hopto.org", "zapto.org",
        "sytes.net", "dynu.net", "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok-free.dev",
        "localhost.run", "serveo.net", "loca.lt",
    };

    /// <summary>
    /// Run all DGA heuristics against <paramref name="domain"/>. 登録ドメインを先に見て、
    /// 当てはまらなければ左端のラベルを見る。DGA が作るのは登録ドメインで、クラウドの正規の
    /// サービスはサブドメインに長いランダムな名前を使うため、両者を区別して返す。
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

        var labels = trimmed.Split('.');
        var registered = RegisteredLabelIndex(labels);
        if (registered >= 0)
        {
            var own = EvaluateLabel(labels[registered]);
            if (own.IsDga || registered == 0)
            {
                return own;
            }
        }

        var first = EvaluateLabel(labels[0]);
        return first with { ParentDomain = registered > 0 ? string.Join('.', labels[registered..]) : "(local)" };
    }

    /// <summary>登録ドメインのラベルの位置。社内の名前など、登録ドメインがないときは -1。</summary>
    private static int RegisteredLabelIndex(string[] labels)
    {
        if (labels.Length < 2 || labels[^1] is "local" or "lan" or "home" or "internal" or "arpa")
        {
            return -1;
        }

        var suffixHasTwoLabels =
            (labels[^1].Length == 2 && CountrySecondLevels.Contains(labels[^2])) ||
            FreeHostSuffixes.Contains(labels[^2] + "." + labels[^1]);
        return Math.Max(0, labels.Length - (suffixHasTwoLabels ? 3 : 2));
    }

    private static DgaEvaluation EvaluateLabel(string label)
    {
        var firstLabel = DecodeInternationalized(label);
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

    /// <summary>日本語ドメインなどの表記 (xn--...) は、変換後の文字がランダムに見えるので元に戻す。</summary>
    private static string DecodeInternationalized(string label)
    {
        if (!label.StartsWith("xn--", StringComparison.Ordinal))
        {
            return label;
        }

        try
        {
            return new IdnMapping().GetUnicode(label);
        }
        catch (ArgumentException)
        {
            return label;
        }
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
