using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Unicode;
using System.Threading;
using System.Threading.Tasks;
using Solo.Core.Models;

namespace Solo.Core.Live;

/// <summary>
/// 「専門家に渡すために保存」。引数を含まない共有用と、引数を含む原本を別々のフォルダに書き出す。
/// </summary>
public static class LiveSnapshotExporter
{
    public const string SharedFileName = "共有用_状態記録.json";
    public const string RawDirectoryName = "原本_外部に送らないでください";
    public const string RawFileName = "原本_状態記録.json";
    public const string ManifestFileName = "manifest.json";
    public const string ReadmeFileName = "はじめにお読みください.txt";

    private const int SchemaVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.All), // 日本語をそのまま読めるようにする
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>
    /// <paramref name="parentDirectory"/> の下に新しいフォルダを作って書き出し、そのパスを返す。
    /// 途中で失敗した場合は、作りかけのフォルダを残さない。
    /// </summary>
    public static async Task<string> ExportAsync(
        string parentDirectory,
        LiveSnapshot snapshot,
        LiveCheck? check,
        IReadOnlyList<Detection> detections,
        string toolVersion,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(parentDirectory);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(detections);

        var stamp = snapshot.CollectedAtUtc.LocalDateTime.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture);
        var finalPath = FindUnusedPath(
            Path.Combine(parentDirectory, $"WLSA-Solo_状態記録_{Environment.MachineName}_{stamp}"));
        var workPath = finalPath + ".作成中";
        Directory.CreateDirectory(workPath);

        try
        {
            var shared = BuildDocument(snapshot, check, detections, toolVersion, includeCommandLines: false);
            var raw = BuildDocument(snapshot, check, detections, toolVersion, includeCommandLines: true);
            var rawRelativePath = Path.Combine(RawDirectoryName, RawFileName);
            var files = new (string RelativePath, byte[] Content)[]
            {
                (SharedFileName, JsonSerializer.SerializeToUtf8Bytes(shared, JsonOptions)),
                (rawRelativePath, JsonSerializer.SerializeToUtf8Bytes(raw, JsonOptions)),
                (ReadmeFileName, BuildReadme(snapshot, toolVersion)),
            };

            Directory.CreateDirectory(Path.Combine(workPath, RawDirectoryName));
            foreach (var (relativePath, content) in files)
            {
                await File.WriteAllBytesAsync(Path.Combine(workPath, relativePath), content, cancellationToken)
                    .ConfigureAwait(false);
            }

            var manifest = new
            {
                schemaVersion = SchemaVersion,
                toolVersion,
                collectedAtUtc = snapshot.CollectedAtUtc,
                exportedAtUtc = DateTimeOffset.UtcNow,
                note = "SHA-256 で確認できるのは、保存した後に変わっていないことだけです。取得した内容の正しさは証明しません。",
                files = files.Select(f => new
                {
                    path = f.RelativePath.Replace('\\', '/'),
                    size = f.Content.Length,
                    sha256 = Convert.ToHexString(SHA256.HashData(f.Content)),
                }),
            };
            await File.WriteAllBytesAsync(
                Path.Combine(workPath, ManifestFileName),
                JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions),
                cancellationToken).ConfigureAwait(false);

            Directory.Move(workPath, finalPath);
            return finalPath;
        }
        catch
        {
            try
            {
                Directory.Delete(workPath, recursive: true);
            }
            catch (IOException)
            {
                // 元の例外を優先する
            }
            throw;
        }
    }

    /// <summary>OneDrive の同期対象フォルダの中かどうか。</summary>
    public static bool IsInsideOneDrive(string directory) =>
        IsInside(directory, new[] { "OneDrive", "OneDriveCommercial", "OneDriveConsumer" }
            .Select(Environment.GetEnvironmentVariable));

    internal static bool IsInside(string directory, IEnumerable<string?> roots)
    {
        static string WithSeparator(string path) =>
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)) + Path.DirectorySeparatorChar;

        var target = WithSeparator(directory);
        return roots.Any(root =>
            !string.IsNullOrWhiteSpace(root) &&
            target.StartsWith(WithSeparator(root), StringComparison.OrdinalIgnoreCase));
    }

    private static string FindUnusedPath(string path)
    {
        var candidate = path;
        for (var i = 2; Directory.Exists(candidate) || File.Exists(candidate); i++)
        {
            candidate = $"{path}_{i}";
        }
        return candidate;
    }

    private static object BuildDocument(
        LiveSnapshot snapshot,
        LiveCheck? check,
        IReadOnlyList<Detection> detections,
        string toolVersion,
        bool includeCommandLines)
    {
        var detectionById = detections
            .GroupBy(d => d.DetectionId, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        return new
        {
            schemaVersion = SchemaVersion,
            toolVersion,
            containsCommandLines = includeCommandLines,
            collectedAtUtc = snapshot.CollectedAtUtc,
            osBootTimeUtc = snapshot.OsBootTimeUtc,
            isElevated = snapshot.IsElevated,
            computerName = Environment.MachineName,
            selfProcessIds = snapshot.SelfProcessIds,
            omissions = snapshot.Omissions,
            correlations = check?.Correlations.Select(c =>
            {
                // 検出の説明文と Evidence には、ログに残ったコマンドが入っている。
                // 共有用に引数が混ざらないよう、ルールと時刻だけを載せる。
                var source = detectionById.GetValueOrDefault(c.SourceDetectionId);
                return new
                {
                    status = c.Status,
                    summary = c.Summary,
                    facts = c.Facts,
                    ruleId = source?.RuleId,
                    eventId = source?.EventId,
                    detectedAtUtc = source?.DetectedAt,
                };
            }),
            connections = snapshot.Connections,
            processes = snapshot.Processes.Select(p => new
            {
                p.ProcessId,
                p.ParentProcessId,
                p.Name,
                p.Path,
                p.StartTimeUtc,
                HasCommandLine = p.CommandLine is not null,
                CommandLine = includeCommandLines ? p.CommandLine : null,
            }),
            sessions = snapshot.Sessions,
            services = snapshot.Services.Select(s => new
            {
                s.Name,
                s.DisplayName,
                s.IsDriver,
                s.SharesProcess,
                s.State,
                s.ProcessId,
                s.StartType,
                HasCommandLine = s.CommandLine is not null,
                CommandLine = includeCommandLines ? s.CommandLine : null,
            }),
        };
    }

    private static byte[] BuildReadme(LiveSnapshot snapshot, string toolVersion)
    {
        var text = $"""
            WLSA Solo 状態記録
            ==================

            この PC の「ある時点の状態」を記録したものです。
              取得時刻 : {snapshot.CollectedAtUtc.LocalDateTime:yyyy-MM-dd HH:mm:ss}（この PC の時計）
              取得権限 : {(snapshot.IsElevated ? "管理者" : "一般（読み取れなかった項目があります）")}
              Solo の版 : {toolVersion}

            ■ 渡すときの注意
              まず「{SharedFileName}」だけを渡してください。
                プログラムに渡された引数は入っていません。
                PC 名、利用者名、フォルダ名、通信先は入っています。

              「{RawDirectoryName}」フォルダは、
              パスワードなどの秘密が含まれることがあります。
                メールやチャットで送らないでください。
                信頼できる専門業者に求められたときだけ、安全な方法で渡してください。
                このフォルダごと ZIP にして送ることも避けてください。

            ■ この記録の限界
              ・WLSA Solo を動かしたこと自体が、PC のメモリとディスクを変えています。
                裁判などで使う証拠の保全には、専門業者による作業が必要です。
              ・Windows が返した答えを記録しています。隠れて動くマルウェアは写らないことがあります。
              ・メモリの中身、待ち受けているポート、イベントログそのものは入っていません。
              ・{ManifestFileName} の SHA-256 で確認できるのは、
                保存した後に変わっていないことだけです。

            """;
        return Encoding.UTF8.GetPreamble()
            .Concat(Encoding.UTF8.GetBytes(text.ReplaceLineEndings("\r\n")))
            .ToArray();
    }
}
