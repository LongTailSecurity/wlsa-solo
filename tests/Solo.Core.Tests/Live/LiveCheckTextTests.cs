using System;
using System.Collections.Generic;
using System.Linq;
using FluentAssertions;
using Solo.Core.Live;
using Xunit;
using static Solo.Core.Tests.Live.LiveTestData;

namespace Solo.Core.Tests.Live;

public class LiveCheckTextTests
{
    private static LiveCheck Check(params LiveStatus[] statuses) => new(
        Now, Boot, false, Array.Empty<LiveOmission>(),
        statuses.Select((s, i) => new LiveCorrelation(
            $"c{i}", $"d{i}", s, s.ToString(), new Dictionary<string, string?>())).ToList());

    [Fact]
    public void Headline_ReflectsTheMostSeriousStatus()
    {
        LiveCheckText.Headline(Check(LiveStatus.NotObserved, LiveStatus.StillActive, LiveStatus.Possible))
            .Should().Contain("1 件が、今も続いています");
        LiveCheckText.Headline(Check(LiveStatus.Unknown, LiveStatus.Changed, LiveStatus.Possible))
            .Should().Contain("1 件は、今も続いている可能性");
        LiveCheckText.Headline(Check(LiveStatus.Unknown, LiveStatus.Changed))
            .Should().Contain("内容が変わっている").And.NotContain("続いている");
        LiveCheckText.Headline(Check()).Should().Contain("突き合わせる対象の検出はありませんでした");
    }

    [Fact]
    public void Headline_DoesNotSayNothingFound_WhenSomethingWasUnknown()
    {
        LiveCheckText.Headline(Check(LiveStatus.NotObserved, LiveStatus.Unknown))
            .Should().Contain("確認できなかった").And.NotContain("様子は見つかりませんでした");
    }

    [Fact]
    public void Group_MergesDuplicates_AndPutsSeriousFirst()
    {
        var groups = LiveCheckText.Group(Check(
            LiveStatus.NotObserved, LiveStatus.StillActive, LiveStatus.Unknown, LiveStatus.StillActive));

        groups.Select(g => (g.Status, g.Count)).Should().Equal(
            (LiveStatus.StillActive, 2), (LiveStatus.Unknown, 1), (LiveStatus.NotObserved, 1));
    }

    [Fact]
    public void Sections_LimitLongLists_AndSayHowManyAreHidden()
    {
        var check = Check() with
        {
            Correlations = Enumerable.Range(0, 9).Select(i => new LiveCorrelation(
                $"c{i}", $"d{i}", i == 8 ? LiveStatus.StillActive : LiveStatus.NotObserved,
                $"s{i}", new Dictionary<string, string?>())).ToList(),
        };

        var sections = LiveCheckText.Sections(check);

        sections.Select(s => s.Status).Should().Equal(LiveStatus.StillActive, LiveStatus.NotObserved);
        sections[1].Lines.Should().HaveCount(6);
        sections[1].Lines[^1].Should().Be("ほか 3 件（検出の一覧の印から確認できます）");
    }

    [Fact]
    public void Advice_KeepsPowerOn_OnlyForActiveProblems()
    {
        LiveCheckText.Advice(Check(LiveStatus.StillActive)).Should().Contain("電源は切らずに");
        LiveCheckText.Advice(Check(LiveStatus.Possible)).Should().NotContain("電源");
        LiveCheckText.Advice(Check(LiveStatus.NotObserved, LiveStatus.Unknown)).Should().BeNull();
    }

    [Fact]
    public void Omissions_CoverEveryItemAndReason()
    {
        var omissions =
            from item in Enum.GetValues<LiveItem>()
            from reason in Enum.GetValues<LiveOmissionReason>()
            select new LiveOmission(item, reason, 164, 401);
        var lines = LiveCheckText.Omissions(Check() with { Omissions = omissions.ToList() });

        lines.Should().OnlyContain(l => l.Length > 5);
        lines.Should().Contain("プロセス: 401 件中 164 件の詳細（一般権限のため）");
        lines.Should().Contain("ログイン失敗の多発（Security ログを読めないため）");
    }
}
