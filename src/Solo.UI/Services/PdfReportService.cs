using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;
using Solo.Core.Live;
using Solo.Core.Models;
using WLSA.Common.Mitre;

namespace Solo.UI.Services;

/// <summary>
/// Generates PDF analyst reports from a completed analysis run. Built on
/// QuestPDF (Community License — Solo is free-distribution so we comply).
///
/// The service is intentionally side-effect free: it returns the PDF as a
/// byte buffer. Persisting to disk is the caller's responsibility (typically
/// via <see cref="IFilePickerService.PickSaveLocationAsync"/>).
/// </summary>
public sealed class PdfReportService
{
    static PdfReportService()
    {
        // Required for QuestPDF >= 2023.x. Setting it once per process is
        // safe; reassignment is a no-op. Solo is free-distribution and
        // employs <10 people, so Community License is the correct choice.
        QuestPDF.Settings.License = LicenseType.Community;
    }

    /// <summary>
    /// Render a full analyst report to a PDF byte stream.
    /// </summary>
    /// <param name="job">Persisted job header (file path, timing, counters).</param>
    /// <param name="detections">All detections produced by the run.</param>
    /// <param name="mlScores">Per-detection ML scores; may be empty.</param>
    /// <param name="cancellationToken">Cancellation honored between sections.</param>
    /// <param name="liveCheck">「今も続いているか」の結果。無いジョブでは <c>null</c>。</param>
    public Task<byte[]> GenerateAsync(
        AnalysisJob job,
        IReadOnlyList<Detection> detections,
        IReadOnlyDictionary<string, MlScore> mlScores,
        CancellationToken cancellationToken = default,
        LiveCheck? liveCheck = null)
    {
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(detections);
        ArgumentNullException.ThrowIfNull(mlScores);

        cancellationToken.ThrowIfCancellationRequested();

        var version = AppVersionInfo.Version;
        var generatedAt = DateTimeOffset.Now;

        var document = Document.Create(container =>
        {
            container.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(40);
                page.PageColor(Colors.White);
                page.DefaultTextStyle(s => s
                    .FontFamily("Yu Gothic UI")
                    .Fallback(f => f.FontFamily("MS Gothic"))
                    .FontSize(10)
                    .FontColor(Colors.Grey.Darken4));

                page.Header().Element(c => ComposeHeader(c, job));
                page.Content().Element(c => ComposeContent(c, job, detections, mlScores, version, liveCheck));
                page.Footer().Element(c => ComposeFooter(c, generatedAt, version));
            });
        });

        cancellationToken.ThrowIfCancellationRequested();
        var bytes = document.GeneratePdf();
        return Task.FromResult(bytes);
    }

    private static void ComposeHeader(IContainer container, AnalysisJob job)
    {
        container.PaddingBottom(8).Column(col =>
        {
            col.Item().Text("WLSA Solo 解析レポート")
                .FontSize(16).Bold().FontColor(Colors.Blue.Darken3);
            col.Item().Text(Path.GetFileName(job.FilePath))
                .FontSize(11).FontColor(Colors.Grey.Darken2);
        });
    }

    private static void ComposeFooter(IContainer container, DateTimeOffset generatedAt, string version)
    {
        container.AlignCenter().Text(t =>
        {
            t.Span($"Generated {generatedAt:yyyy-MM-dd HH:mm}  /  WLSA Solo v{version}  /  ")
                .FontSize(8).FontColor(Colors.Grey.Darken1);
            t.CurrentPageNumber().FontSize(8).FontColor(Colors.Grey.Darken1);
            t.Span(" / ").FontSize(8).FontColor(Colors.Grey.Darken1);
            t.TotalPages().FontSize(8).FontColor(Colors.Grey.Darken1);
        });
    }

    private static void ComposeContent(
        IContainer container,
        AnalysisJob job,
        IReadOnlyList<Detection> detections,
        IReadOnlyDictionary<string, MlScore> mlScores,
        string version,
        LiveCheck? liveCheck)
    {
        container.PaddingVertical(8).Column(col =>
        {
            col.Spacing(14);

            col.Item().Element(c => RenderExecutiveSummary(c, job, detections));
            if (liveCheck is not null)
            {
                col.Item().Element(c => RenderLiveCheck(c, liveCheck));
            }
            col.Item().Element(c => RenderMitreCoverage(c, detections));
            col.Item().Element(c => RenderTopDetections(c, detections, mlScores));
            col.Item().Element(c => RenderFullTable(c, detections, mlScores));
        });
    }

    private static void RenderExecutiveSummary(
        IContainer container,
        AnalysisJob job,
        IReadOnlyList<Detection> detections)
    {
        var sevCounts = detections
            .GroupBy(d => d.Severity)
            .ToDictionary(g => g.Key, g => g.Count());

        var topMitre = detections
            .SelectMany(d => d.MitreTechniques)
            .GroupBy(t => t)
            .OrderByDescending(g => g.Count())
            .Take(5)
            .ToList();

        long fileSize = 0;
        try
        {
            if (File.Exists(job.FilePath))
            {
                fileSize = new FileInfo(job.FilePath).Length;
            }
        }
        catch
        {
            // File may have been moved/deleted after analysis — non-fatal.
        }

        container.Column(col =>
        {
            col.Spacing(6);
            col.Item().Text("1. エグゼクティブサマリ").FontSize(13).Bold();

            col.Item().Border(0.5f).BorderColor(Colors.Grey.Lighten2)
                .Padding(10).Column(inner =>
                {
                    inner.Spacing(4);
                    inner.Item().Row(row =>
                    {
                        row.RelativeItem().Text("ファイル").Bold();
                        row.RelativeItem(3).Text(job.FilePath);
                    });
                    if (fileSize > 0)
                    {
                        inner.Item().Row(row =>
                        {
                            row.RelativeItem().Text("サイズ").Bold();
                            row.RelativeItem(3).Text(FormatBytes(fileSize));
                        });
                    }
                    inner.Item().Row(row =>
                    {
                        row.RelativeItem().Text("解析時刻").Bold();
                        row.RelativeItem(3).Text($"{job.StartedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}");
                    });
                    inner.Item().Row(row =>
                    {
                        row.RelativeItem().Text("経過時間").Bold();
                        row.RelativeItem(3).Text($"{job.Elapsed.TotalSeconds:F2} 秒");
                    });
                    inner.Item().Row(row =>
                    {
                        row.RelativeItem().Text("解析レコード数").Bold();
                        row.RelativeItem(3).Text(job.RecordsParsed.ToString("N0"));
                    });
                    inner.Item().Row(row =>
                    {
                        row.RelativeItem().Text("検出件数").Bold();
                        row.RelativeItem(3).Text(detections.Count.ToString("N0"));
                    });
                });

            col.Item().PaddingTop(6).Text("検出件数 (重要度別)").Bold();
            col.Item().Table(t =>
            {
                t.ColumnsDefinition(c =>
                {
                    c.RelativeColumn(2);
                    c.RelativeColumn(1);
                });
                t.Header(h =>
                {
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(4).Text("重要度").Bold();
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(4).AlignRight().Text("件数").Bold();
                });
                foreach (var sev in new[]
                {
                    DetectionSeverity.Critical, DetectionSeverity.High,
                    DetectionSeverity.Medium, DetectionSeverity.Low, DetectionSeverity.Info,
                })
                {
                    sevCounts.TryGetValue(sev, out var count);
                    t.Cell().Padding(4).Text(text =>
                    {
                        text.Span("●  ").FontColor(SeverityHexColor(sev));
                        text.Span(SeverityLabel(sev));
                    });
                    t.Cell().Padding(4).AlignRight().Text(count.ToString("N0"));
                }
            });

            if (topMitre.Count > 0)
            {
                col.Item().PaddingTop(6).Text("上位 MITRE ATT&CK 技術 (Top 5)").Bold();
                col.Item().Table(t =>
                {
                    t.ColumnsDefinition(c =>
                    {
                        c.ConstantColumn(80);
                        c.RelativeColumn(3);
                        c.RelativeColumn(2);
                        c.RelativeColumn(1);
                    });
                    t.Header(h =>
                    {
                        h.Cell().Background(Colors.Grey.Lighten3).Padding(4).Text("ID").Bold();
                        h.Cell().Background(Colors.Grey.Lighten3).Padding(4).Text("名称").Bold();
                        h.Cell().Background(Colors.Grey.Lighten3).Padding(4).Text("Tactic").Bold();
                        h.Cell().Background(Colors.Grey.Lighten3).Padding(4).AlignRight().Text("件数").Bold();
                    });
                    foreach (var grp in topMitre)
                    {
                        var tech = MitreCatalog.Find(grp.Key);
                        t.Cell().Padding(4).Text(grp.Key);
                        t.Cell().Padding(4).Text(tech?.Name ?? "(未登録)");
                        t.Cell().Padding(4).Text(tech?.Tactic ?? "-");
                        t.Cell().Padding(4).AlignRight().Text(grp.Count().ToString("N0"));
                    }
                });
            }
        });
    }

    private static void RenderLiveCheck(IContainer container, LiveCheck check)
    {
        container.Column(col =>
        {
            col.Spacing(6);
            col.Item().Text("今も続いているか（診断時の状態）").FontSize(13).Bold();
            col.Item().Border(0.5f).BorderColor(Colors.Grey.Lighten2).Padding(10).Column(inner =>
            {
                inner.Spacing(4);
                inner.Item().Text(LiveCheckText.Headline(check)).Bold();
                foreach (var section in LiveCheckText.Sections(check))
                {
                    inner.Item().PaddingTop(2).Text($"■ {LiveCheckText.StatusLabel(section.Status)}").Bold();
                    foreach (var line in section.Lines)
                    {
                        inner.Item().PaddingLeft(12).Text(line);
                    }
                }
                if (LiveCheckText.Advice(check) is { } advice)
                {
                    inner.Item().Text(advice).FontColor(Colors.Red.Darken2);
                }

                var omissions = LiveCheckText.Omissions(check);
                if (omissions.Count > 0)
                {
                    inner.Item().PaddingTop(4).Text("確認できなかった範囲").Bold();
                    foreach (var line in omissions)
                    {
                        inner.Item().Text($"・{line}");
                    }
                }
                inner.Item().PaddingTop(4).Text(LiveCheckText.Scope);
                inner.Item().Text(
                        $"{check.CollectedAtUtc.LocalDateTime:yyyy-MM-dd HH:mm:ss} 時点。{LiveCheckText.Limitation}")
                    .FontSize(8).FontColor(Colors.Grey.Darken1);
            });
        });
    }

    private static void RenderMitreCoverage(IContainer container, IReadOnlyList<Detection> detections)
    {
        var coverage = detections
            .SelectMany(d => d.MitreTechniques)
            .GroupBy(t => t)
            .ToDictionary(g => g.Key, g => g.Count());

        if (coverage.Count == 0)
        {
            container.Column(col =>
            {
                col.Item().Text("2. MITRE ATT&CK カバレッジ").FontSize(13).Bold();
                col.Item().Text("検出に紐づく MITRE 技術はありませんでした。")
                    .Italic().FontColor(Colors.Grey.Darken1);
            });
            return;
        }

        // Group entries by tactic for the matrix view.
        var byTactic = coverage
            .Select(kv => (Id: kv.Key, Count: kv.Value, Tech: MitreCatalog.Find(kv.Key)))
            .GroupBy(x => x.Tech?.Tactic ?? "Unknown")
            .OrderBy(g => g.Key)
            .ToList();

        var maxCount = coverage.Values.Max();

        container.Column(col =>
        {
            col.Spacing(6);
            col.Item().Text("2. MITRE ATT&CK カバレッジ").FontSize(13).Bold();
            col.Item().Text($"検出された技術: {coverage.Count} 件 / カタログ全体: {MitreCatalog.All.Count} 件")
                .FontColor(Colors.Grey.Darken1);

            foreach (var tactic in byTactic)
            {
                col.Item().PaddingTop(4).Text(tactic.Key).Bold();
                col.Item().Table(t =>
                {
                    t.ColumnsDefinition(c =>
                    {
                        c.ConstantColumn(80);
                        c.RelativeColumn(3);
                        c.ConstantColumn(50);
                        c.RelativeColumn(2);
                    });
                    foreach (var entry in tactic.OrderByDescending(x => x.Count))
                    {
                        var heat = HeatColor(entry.Count, maxCount);
                        t.Cell().Padding(3).Text(entry.Id);
                        t.Cell().Padding(3).Text(entry.Tech?.Name ?? "(未登録)");
                        t.Cell().Padding(3).AlignRight().Text(entry.Count.ToString("N0"));
                        t.Cell().Padding(3).Background(heat).Height(14);
                    }
                });
            }
        });
    }

    private static void RenderTopDetections(
        IContainer container,
        IReadOnlyList<Detection> detections,
        IReadOnlyDictionary<string, MlScore> mlScores)
    {
        var top = detections
            .Select(d => (Det: d, Score: mlScores.TryGetValue(d.DetectionId, out var s) ? s.OverallScore : (double?)null))
            .OrderByDescending(x => x.Score ?? -1.0)
            .ThenByDescending(x => (int)x.Det.Severity)
            .Take(10)
            .ToList();

        container.Column(col =>
        {
            col.Spacing(6);
            col.Item().Text("3. 高リスク検出 (Top 10)").FontSize(13).Bold();
            if (top.Count == 0)
            {
                col.Item().Text("検出はありません。").Italic().FontColor(Colors.Grey.Darken1);
                return;
            }

            foreach (var item in top)
            {
                col.Item().Border(0.5f).BorderColor(Colors.Grey.Lighten2)
                    .Padding(8).Column(inner =>
                    {
                        inner.Spacing(2);
                        inner.Item().Row(row =>
                        {
                            row.RelativeItem().Text(text =>
                            {
                                text.Span($"[{SeverityLabel(item.Det.Severity)}] ").Bold()
                                    .FontColor(SeverityHexColor(item.Det.Severity));
                                text.Span(item.Det.RuleId).Bold();
                                text.Span($"  /  EID {item.Det.EventId}").FontColor(Colors.Grey.Darken1);
                            });
                            row.ConstantItem(80).AlignRight().Text(text =>
                            {
                                text.Span(item.Score is null ? "ML: N/A" : $"ML: {item.Score:F2}")
                                    .FontColor(Colors.Grey.Darken2);
                            });
                        });
                        inner.Item().Text(item.Det.Description).FontSize(9);
                        inner.Item().Text(text =>
                        {
                            text.Span($"検出時刻: {item.Det.DetectedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}  ")
                                .FontSize(8).FontColor(Colors.Grey.Darken1);
                            text.Span($"ホスト: {item.Det.ComputerName ?? "-"}  ")
                                .FontSize(8).FontColor(Colors.Grey.Darken1);
                            text.Span($"ユーザー: {item.Det.UserName ?? "-"}")
                                .FontSize(8).FontColor(Colors.Grey.Darken1);
                        });
                        if (item.Det.MitreTechniques.Count > 0)
                        {
                            inner.Item().Text(text =>
                            {
                                text.Span("MITRE: ").FontSize(8).Bold();
                                text.Span(string.Join(", ", item.Det.MitreTechniques)).FontSize(8);
                            });
                        }
                    });
            }
        });
    }

    private static void RenderFullTable(
        IContainer container,
        IReadOnlyList<Detection> detections,
        IReadOnlyDictionary<string, MlScore> mlScores)
    {
        if (detections.Count == 0)
        {
            return;
        }

        container.Column(col =>
        {
            col.Spacing(6);
            col.Item().Text($"4. 全検出一覧 ({detections.Count:N0} 件)").FontSize(13).Bold();

            col.Item().Table(t =>
            {
                t.ColumnsDefinition(c =>
                {
                    c.ConstantColumn(50);   // severity
                    c.RelativeColumn(3);    // rule id
                    c.ConstantColumn(40);   // event id
                    c.ConstantColumn(80);   // when
                    c.RelativeColumn(2);    // host/user
                    c.ConstantColumn(40);   // ML
                });

                t.Header(h =>
                {
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("Sev").Bold().FontSize(8);
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("Rule").Bold().FontSize(8);
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("EID").Bold().FontSize(8);
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("時刻 (Local)").Bold().FontSize(8);
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("ホスト/ユーザー").Bold().FontSize(8);
                    h.Cell().Background(Colors.Grey.Lighten3).Padding(3).AlignRight().Text("ML").Bold().FontSize(8);
                });

                foreach (var det in detections.OrderByDescending(d => (int)d.Severity)
                                              .ThenByDescending(d => d.DetectedAt))
                {
                    var sevColor = SeverityHexColor(det.Severity);
                    var ml = mlScores.TryGetValue(det.DetectionId, out var s) ? s.OverallScore : (double?)null;

                    t.Cell().Padding(3).Background(sevColor).AlignCenter()
                        .Text(SeverityShort(det.Severity)).FontSize(8).FontColor(Colors.White).Bold();
                    t.Cell().Padding(3).Text(det.RuleId).FontSize(8);
                    t.Cell().Padding(3).Text(det.EventId.ToString()).FontSize(8);
                    t.Cell().Padding(3).Text(det.DetectedAt.LocalDateTime.ToString("MM-dd HH:mm")).FontSize(8);
                    t.Cell().Padding(3).Text($"{det.ComputerName ?? "-"} / {det.UserName ?? "-"}").FontSize(8);
                    t.Cell().Padding(3).AlignRight()
                        .Text(ml is null ? "-" : ml.Value.ToString("F2")).FontSize(8);
                }
            });
        });
    }

    private static string FormatBytes(long bytes)
    {
        const double kb = 1024;
        const double mb = kb * 1024;
        const double gb = mb * 1024;
        if (bytes >= gb) return $"{bytes / gb:F2} GB";
        if (bytes >= mb) return $"{bytes / mb:F2} MB";
        if (bytes >= kb) return $"{bytes / kb:F2} KB";
        return $"{bytes} B";
    }

    private static string SeverityHexColor(DetectionSeverity sev) => sev switch
    {
        DetectionSeverity.Critical => Colors.Red.Darken2,
        DetectionSeverity.High => Colors.DeepOrange.Darken1,
        DetectionSeverity.Medium => Colors.Amber.Darken2,
        DetectionSeverity.Low => Colors.LightBlue.Darken2,
        DetectionSeverity.Info => Colors.Grey.Darken1,
        _ => Colors.Grey.Darken1,
    };

    private static string SeverityLabel(DetectionSeverity sev) => sev switch
    {
        DetectionSeverity.Critical => "クリティカル",
        DetectionSeverity.High => "ハイ",
        DetectionSeverity.Medium => "ミディアム",
        DetectionSeverity.Low => "ロー",
        DetectionSeverity.Info => "情報",
        _ => "-",
    };

    private static string SeverityShort(DetectionSeverity sev) => sev switch
    {
        DetectionSeverity.Critical => "C",
        DetectionSeverity.High => "H",
        DetectionSeverity.Medium => "M",
        DetectionSeverity.Low => "L",
        DetectionSeverity.Info => "I",
        _ => "?",
    };

    private static string HeatColor(int count, int max)
    {
        if (max <= 0) return Colors.Grey.Lighten3;
        var ratio = (double)count / max;
        return ratio switch
        {
            >= 0.8 => Colors.Red.Darken2,
            >= 0.6 => Colors.DeepOrange.Medium,
            >= 0.4 => Colors.Amber.Medium,
            >= 0.2 => Colors.Yellow.Lighten1,
            _ => Colors.Green.Lighten3,
        };
    }
}
