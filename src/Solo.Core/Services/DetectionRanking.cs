using Solo.Core.Models;

namespace Solo.Core.Services;

/// <summary>報告書で先に見せる検出の選び方。</summary>
public static class DetectionRanking
{
    /// <summary>
    /// 重大度の高い順、同じ重大度なら ML の点数の高い順、それも同じなら新しい順に選ぶ。
    /// ML の点数だけで選ぶと、クリティカルが 1 件も載らないことがある。
    /// </summary>
    public static IReadOnlyList<(Detection Detection, double? Score)> TopRisks(
        IReadOnlyList<Detection> detections,
        IReadOnlyDictionary<string, MlScore> mlScores,
        int count)
    {
        ArgumentNullException.ThrowIfNull(detections);
        ArgumentNullException.ThrowIfNull(mlScores);

        return detections
            .Select(d => (Detection: d, Score: mlScores.TryGetValue(d.DetectionId, out var s) ? s.OverallScore : (double?)null))
            .OrderByDescending(x => (int)x.Detection.Severity)
            .ThenByDescending(x => x.Score ?? -1.0)
            .ThenByDescending(x => x.Detection.DetectedAt)
            .Take(count)
            .ToList();
    }
}
