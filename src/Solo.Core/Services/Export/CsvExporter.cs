using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CsvHelper;
using CsvHelper.Configuration;
using Solo.Core.Models;

namespace Solo.Core.Services.Export;

/// <summary>
/// CsvHelper-backed implementation of <see cref="ICsvExporter"/>. Writes a
/// fixed schema regardless of which analyzers contributed detections so the
/// CSV remains parseable by external tooling.
/// </summary>
public sealed class CsvExporter : ICsvExporter
{
    /// <inheritdoc />
    public async Task<int> ExportAsync(
        IEnumerable<Detection> detections,
        string outputPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(detections);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);

        var fullPath = Path.GetFullPath(outputPath);
        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        // UTF-8 BOM so Excel auto-detects multi-byte characters.
        var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true);

        var config = new CsvConfiguration(CultureInfo.InvariantCulture)
        {
            HasHeaderRecord = true,
            ShouldQuote = static _ => true,
            Encoding = encoding,
            NewLine = "\r\n",
        };

        var rowCount = 0;

        await using var stream = new FileStream(
            fullPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None);
        await using var writer = new StreamWriter(stream, encoding);
        await using var csv = new CsvWriter(writer, config);

        // Header
        csv.WriteField("DetectionId");
        csv.WriteField("RuleId");
        csv.WriteField("Severity");
        csv.WriteField("EventId");
        csv.WriteField("DetectedAt");
        csv.WriteField("ComputerName");
        csv.WriteField("UserName");
        csv.WriteField("Description");
        csv.WriteField("MitreTechniques");
        await csv.NextRecordAsync().ConfigureAwait(false);

        foreach (var d in detections)
        {
            cancellationToken.ThrowIfCancellationRequested();

            csv.WriteField(SanitizeCsvCell(d.DetectionId));
            csv.WriteField(SanitizeCsvCell(d.RuleId));
            csv.WriteField(d.Severity.ToString());
            csv.WriteField(d.EventId.ToString(CultureInfo.InvariantCulture));
            csv.WriteField(d.DetectedAt.ToString("O", CultureInfo.InvariantCulture));
            csv.WriteField(SanitizeCsvCell(d.ComputerName));
            csv.WriteField(SanitizeCsvCell(d.UserName));
            csv.WriteField(SanitizeCsvCell(d.Description));
            csv.WriteField(SanitizeCsvCell(string.Join(';', d.MitreTechniques ?? (IReadOnlyList<string>)Array.Empty<string>())));
            await csv.NextRecordAsync().ConfigureAwait(false);
            rowCount++;
        }

        await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
        return rowCount;
    }

    /// <summary>
    /// Excel 等の表計算ソフトで開いた際の数式インジェクション (CWE-1236) を防止するため、
    /// 先頭が危険文字 (=, +, -, @, タブ, 復帰) で始まるセルにアポストロフィを付与して無害化する。
    /// </summary>
    public static string SanitizeCsvCell(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        // 先頭の空白を飛ばした最初の実質文字もチェック（" =CMD(...)" 等のバイパス防止）
        var firstChar = value[0];
        var trimmedStart = value.TrimStart(' ');
        var leadingDangerous =
            firstChar is '=' or '+' or '-' or '@' or '\t' or '\r' ||
            (trimmedStart.Length > 0 && trimmedStart[0] is '=' or '+' or '-' or '@' or '\t' or '\r');

        return leadingDangerous ? "'" + value : value;
    }
}
