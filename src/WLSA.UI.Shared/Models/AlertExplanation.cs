namespace WLSA.UI.Shared.Models;

/// <summary>
/// 非専門家向けにアラートを説明するための表示用データ。
/// 「何が起きたか / なぜ注意が必要か / いま何をすべきか」の3点と、
/// 任意の「正常でも起きうる」補足、対応の緊急度を持つ。
/// </summary>
public sealed record AlertExplanation
{
    /// <summary>何が起きたか (平易な1〜2文)。</summary>
    public required string WhatHappened { get; init; }

    /// <summary>なぜ注意が必要か (放置した場合のリスク)。</summary>
    public required string WhyItMatters { get; init; }

    /// <summary>いま何をすべきか (具体的な行動の手順)。</summary>
    public required IReadOnlyList<string> RecommendedActions { get; init; }

    /// <summary>正常な操作でも起きうる場合の安心材料 (任意)。誤検知の不安を和らげる。</summary>
    public string? BenignHint { get; init; }

    /// <summary>対応の緊急度。</summary>
    public ResponseUrgency Urgency { get; init; } = ResponseUrgency.Review;
}

/// <summary>アラートへの対応の緊急度。UI のラベル/色分けに使う。</summary>
public enum ResponseUrgency
{
    /// <summary>情報。多くは正常。特別な対応は不要。</summary>
    Informational = 0,

    /// <summary>要確認。内容を確認して判断。</summary>
    Review = 1,

    /// <summary>早めに対応。24時間以内を目安に。</summary>
    Soon = 2,

    /// <summary>ただちに対応。隔離と連絡を最優先。</summary>
    Immediate = 3,
}

/// <summary>ResponseUrgency の表示用ヘルパー。</summary>
public static class ResponseUrgencyExtensions
{
    /// <summary>日本語ラベル。</summary>
    public static string ToJapaneseLabel(this ResponseUrgency urgency) => urgency switch
    {
        ResponseUrgency.Immediate => "ただちに対応",
        ResponseUrgency.Soon => "早めに対応",
        ResponseUrgency.Review => "要確認",
        _ => "情報",
    };
}
