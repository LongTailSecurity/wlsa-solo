using System;
using System.Collections.Generic;
using System.Linq;

namespace Solo.Core.Live;

/// <summary>
/// 「現在の状態チェック」の画面と PDF で共通に使う文言。
/// 「安全です」「異常はありません」のような、確認できないことを言い切る文は置かない。
/// </summary>
public static class LiveCheckText
{
    public const string Limitation =
        "この結果は診断した時点のものです。隠れて動くマルウェアは見つけられないことがあります。";

    /// <summary>何を突き合わせたかの説明。他の検出まで問題がないと誤解されないよう、常に示す。</summary>
    public const string Scope =
        "突き合わせたのは「不審なサービスの登録」と「ログイン失敗の多発」です。ほかの検出は、検出の一覧で確認してください。";

    /// <summary>1 つの判定につき画面や PDF に並べる行数。</summary>
    private const int MaxLinesPerStatus = 5;

    public static string StatusLabel(LiveStatus status) => status switch
    {
        LiveStatus.StillActive => "今も続いています",
        LiveStatus.Possible => "続いている可能性があります",
        LiveStatus.Changed => "登録内容が変わっています",
        LiveStatus.NotObserved => "今は動作を確認できません",
        _ => "確認できませんでした",
    };

    /// <summary>結果全体を 1 文で表す見出し。</summary>
    public static string Headline(LiveCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);

        var groups = Group(check);
        var active = groups.Count(g => g.Status == LiveStatus.StillActive);
        if (active > 0)
        {
            return $"ログで見つかった不審な項目のうち {active} 件が、今も続いています";
        }
        var possible = groups.Count(g => g.Status == LiveStatus.Possible);
        if (possible > 0)
        {
            return $"ログで見つかった不審な項目のうち {possible} 件は、今も続いている可能性があります";
        }
        var changed = groups.Count(g => g.Status == LiveStatus.Changed);
        if (changed > 0)
        {
            return $"ログに残る登録時と内容が変わっているサービスが {changed} 件あります";
        }
        if (groups.Any(g => g.Status == LiveStatus.Unknown))
        {
            return "今も続いているか、確認できなかった検出があります";
        }
        return groups.Count == 0
            ? "今の状態と突き合わせる対象の検出はありませんでした"
            : "今回確認した範囲では、ログで見つかった不審な項目が今も続いている様子は見つかりませんでした";
    }

    /// <summary>次に何をすべきか。勧めることがなければ <c>null</c>。</summary>
    public static string? Advice(LiveCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);

        if (check.Correlations.Any(c => c.Status == LiveStatus.StillActive))
        {
            return "心当たりがない場合は、LAN ケーブルを抜くか Wi-Fi を切って、PC をネットワークから切り離してください。"
                 + "電源は切らずに、セキュリティ担当者か専門業者へ連絡してください。";
        }
        return check.Correlations.Any(c => c.Status is LiveStatus.Possible or LiveStatus.Changed)
            ? "下の一覧で該当する検出を開き、心当たりがあるか確認してください。"
            : null;
    }

    /// <summary>同じ内容の結果をまとめ、注意が必要な順に並べる。</summary>
    public static IReadOnlyList<LiveCorrelationGroup> Group(LiveCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);

        return check.Correlations
            .GroupBy(c => (c.Status, c.Summary))
            .OrderByDescending(g => Rank(g.Key.Status))
            .Select(g => new LiveCorrelationGroup(g.Key.Status, g.Key.Summary, g.Count()))
            .ToList();
    }

    /// <summary>判定ごとに見出しと行をまとめる。行が多い場合は先頭だけを残し、残りは件数で示す。</summary>
    public static IReadOnlyList<LiveCorrelationSection> Sections(LiveCheck check) =>
        Group(check)
            .GroupBy(g => g.Status)
            .Select(s =>
            {
                var lines = s
                    .Take(MaxLinesPerStatus)
                    .Select(g => g.Count > 1 ? $"{g.Summary}（検出 {g.Count} 件）" : g.Summary)
                    .ToList();
                var hidden = s.Count() - lines.Count;
                if (hidden > 0)
                {
                    lines.Add($"ほか {hidden} 件（検出の一覧の印から確認できます）");
                }
                return new LiveCorrelationSection(s.Key, lines);
            })
            .ToList();

    /// <summary>確認できなかった範囲を 1 行ずつの文にする。</summary>
    public static IReadOnlyList<string> Omissions(LiveCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);

        return check.Omissions.Select(o =>
        {
            if (o.Item == LiveItem.SystemLog)
            {
                return "不審なサービスの登録（System ログを読めないため）";
            }
            if (o.Item == LiveItem.SecurityLog)
            {
                return "ログイン失敗の多発（Security ログを読めないため）";
            }

            var name = o.Item switch
            {
                LiveItem.Connections => "通信",
                LiveItem.Processes => "プロセス",
                LiveItem.Sessions => "ログオン中の利用者",
                _ => "サービス",
            };
            return o.Reason switch
            {
                LiveOmissionReason.PartiallyUnreadable =>
                    $"{name}: {o.Total:N0} 件中 {o.Missing:N0} 件の詳細"
                    + (check.IsElevated ? "（Windows が保護しているため）" : "（一般権限のため）"),
                LiveOmissionReason.TimedOut => $"{name}: 時間内に取得できませんでした",
                _ => $"{name}: 取得に失敗しました",
            };
        }).ToList();
    }

    private static int Rank(LiveStatus status) => status switch
    {
        LiveStatus.StillActive => 4,
        LiveStatus.Possible => 3,
        LiveStatus.Changed => 2,
        LiveStatus.NotObserved => 0,
        _ => 1,
    };
}

/// <summary>画面で 1 行にまとめた結果。<paramref name="Count"/> は元になった検出の件数。</summary>
public sealed record LiveCorrelationGroup(LiveStatus Status, string Summary, int Count);

/// <summary>同じ判定の結果をまとめた、画面や PDF の 1 区画。</summary>
public sealed record LiveCorrelationSection(LiveStatus Status, IReadOnlyList<string> Lines);
