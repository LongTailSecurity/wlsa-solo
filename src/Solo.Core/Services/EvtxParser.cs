using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Solo.Core.Models;
using EvtxLib = evtx;

namespace Solo.Core.Services;

/// <summary>
/// Streaming EVTX parser built on top of the <c>Evtx</c> NuGet package
/// (Eric Zimmerman, v1.5.x). Yields <see cref="EvtxEventRecord"/> values one
/// at a time, in file order. Chunks are decoded in parallel with a bounded
/// read-ahead, so memory stays flat regardless of file size.
/// </summary>
/// <remarks>
/// The Evtx library exposes records via <c>ChunkInfo.EventRecords</c>. We
/// flatten its <c>Payload</c> XML (which contains the inner
/// <c>&lt;EventData&gt;</c> / <c>&lt;UserData&gt;</c>) into a dictionary so
/// downstream analyzers do not depend on the parser library directly.
/// </remarks>
public sealed class EvtxParser
{
    private const int FileHeaderSize = 0x1000;
    private const int ChunkSize = 0x10000;

    private readonly ILogger<EvtxParser> _logger;
    private readonly int _maxDegreeOfParallelism;

    /// <summary>Construct with an injected logger (or use the no-op default).</summary>
    /// <param name="logger">Logger, or <c>null</c> for none.</param>
    /// <param name="maxDegreeOfParallelism">
    /// 同時に変換するチャンクの数。省略時は論理コア数の半分 (最大 4) で、PC の操作に余力を残す。
    /// </param>
    public EvtxParser(ILogger<EvtxParser>? logger = null, int? maxDegreeOfParallelism = null)
    {
        _maxDegreeOfParallelism = Math.Max(
            1, maxDegreeOfParallelism ?? Math.Min(Environment.ProcessorCount / 2, 4));
        _logger = logger ?? NullLogger<EvtxParser>.Instance;
    }

    /// <summary>
    /// Read all event records from an EVTX file. The enumeration honours
    /// <paramref name="cancellationToken"/> between records so long parses
    /// remain interruptible.
    /// </summary>
    /// <param name="filePath">Absolute path to the <c>.evtx</c> file.</param>
    /// <param name="cancellationToken">Cooperative cancellation token.</param>
    /// <exception cref="ArgumentException">Path is null/empty or extension is not <c>.evtx</c>.</exception>
    /// <exception cref="FileNotFoundException">The file does not exist.</exception>
    /// <exception cref="EvtxAnalysisException">Wrapped low-level parser failure.</exception>
    public async IAsyncEnumerable<EvtxEventRecord> ReadAsync(
        string filePath,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ValidatePath(filePath);

        FileStream stream;
        try
        {
            // OSが書き込み中のライブ EVTX ログでも共有違反を起こさず安全に開く
            stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new EvtxAnalysisException(
                $"ファイルへのアクセス権限がありません（{Path.GetFileName(filePath)}）。イベントビューアーからデスクトップ等へ保存した .evtx を選択するか、WLSA Solo を「管理者として実行」してください。",
                filePath,
                ex);
        }
        catch (IOException ex)
        {
            throw new EvtxAnalysisException(
                $"EVTX ファイルを開けません（別のプロセスが占有している可能性があります）: {filePath}",
                filePath,
                ex);
        }

        try
        {
            // ファイルの先頭が EVTX の形式かどうかを、ここで確かめる。
            _ = new EvtxLib.EventLog(stream);
        }
        catch (Exception ex)
        {
            stream.Dispose();
            throw new EvtxAnalysisException(
                $"EVTX header parse failed: {filePath}",
                filePath,
                ex);
        }

        await using (stream.ConfigureAwait(false))
        {
            // 1 チャンク (64 KB) は単独で読めるので、複数を同時に変換し、結果はファイルの順に返す。
            // 総当たりの検出などは順番に依存するため、並べ替えてはいけない。
            using var throttle = new SemaphoreSlim(_maxDegreeOfParallelism);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var pending = new Queue<Task<List<EvtxEventRecord>>>();
            var readAhead = _maxDegreeOfParallelism * 2;
            var nextChunk = 0;
            var endOfFile = false;

            try
            {
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    // 先読みに上限を付け、大きなログでもメモリの使用量を一定に保つ。
                    while (!endOfFile && pending.Count < readAhead)
                    {
                        var bytes = TryReadChunk(stream, nextChunk, filePath);
                        if (bytes is null)
                        {
                            endOfFile = true;
                            break;
                        }

                        var chunkNumber = nextChunk++;
                        if (HasChunkSignature(bytes))
                        {
                            pending.Enqueue(Task.Run(
                                () => ParseChunkAsync(bytes, chunkNumber, filePath, throttle, stop.Token),
                                CancellationToken.None));
                        }
                    }

                    if (pending.Count == 0)
                    {
                        yield break;
                    }

                    var records = await pending.Dequeue().ConfigureAwait(false);
                    foreach (var record in records)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        yield return record;
                    }
                }
            }
            finally
            {
                // 途中でやめたときも、残りの処理が終わってから throttle を破棄する。
                stop.Cancel();
                foreach (var task in pending)
                {
                    await ((Task)task).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                }
            }
        }
    }

    private byte[]? TryReadChunk(FileStream stream, int chunkNumber, string filePath)
    {
        try
        {
            stream.Position = FileHeaderSize + ((long)chunkNumber * ChunkSize);
            var bytes = new byte[ChunkSize];
            return stream.ReadAtLeast(bytes, ChunkSize, throwOnEndOfStream: false) == ChunkSize ? bytes : null;
        }
        catch (IOException ex)
        {
            _logger.LogWarning(ex, "EVTX read failed in {FilePath}; skipping rest of file", filePath);
            return null;
        }
    }

    private static bool HasChunkSignature(byte[] bytes) =>
        bytes.AsSpan().StartsWith("ElfChnk\0"u8);

    private async Task<List<EvtxEventRecord>> ParseChunkAsync(
        byte[] bytes,
        int chunkNumber,
        string filePath,
        SemaphoreSlim throttle,
        CancellationToken cancellationToken)
    {
        await throttle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var records = new List<EvtxEventRecord>();
            try
            {
                var chunk = new EvtxLib.ChunkInfo(
                    bytes, FileHeaderSize + ((long)chunkNumber * ChunkSize), chunkNumber);
                foreach (var raw in chunk.EventRecords)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        records.Add(MapRecord(raw));
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug(
                            ex,
                            "Skipping malformed EVTX record {RecordNumber} in {FilePath}",
                            raw.RecordNumber,
                            filePath);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // 壊れたチャンクだけを飛ばし、後ろのチャンクは読み続ける。
                _logger.LogWarning(
                    ex,
                    "EVTX chunk {ChunkNumber} could not be parsed in {FilePath}; skipping it",
                    chunkNumber,
                    filePath);
            }

            return records;
        }
        finally
        {
            throttle.Release();
        }
    }

    private static EvtxEventRecord MapRecord(EvtxLib.EventRecord raw)
    {
        var rawXml = raw.Payload ?? string.Empty;
        var data = ExtractEventData(rawXml);

        // Evtx exposes UserName from the System block; if the SID was unresolved
        // it returns an empty string. Fall back to the most common EventData
        // user fields so downstream rules see the effective subject.
        var user = string.IsNullOrEmpty(raw.UserName)
            ? PreferredUserFromEventData(data)
            : raw.UserName;

        return new EvtxEventRecord(
            RecordId: raw.RecordNumber,
            EventId: raw.EventId,
            TimeCreated: raw.TimeCreated.ToUniversalTime(),
            Computer: NullIfEmpty(raw.Computer),
            UserName: NullIfEmpty(user),
            Channel: NullIfEmpty(raw.Channel),
            Provider: NullIfEmpty(raw.Provider),
            Level: ParseLevel(raw.Level),
            EventData: data,
            RawXml: rawXml);
    }

    // 悪意ある細工済み XML による XXE / Billion Laughs / 大容量メモリ消費を防止
    private static readonly XmlReaderSettings SafeXmlSettings = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersFromEntities = 1024,
        MaxCharactersInDocument = 1_000_000,
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
    };

    private static IReadOnlyDictionary<string, string?> ExtractEventData(string payloadXml)
    {
        if (string.IsNullOrWhiteSpace(payloadXml))
        {
            return EmptyEventData;
        }

        XDocument doc;
        try
        {
            // The payload may have multiple top-level siblings (e.g. EventData +
            // UserData). Wrap so XDocument.Load accepts it via safe XmlReader.
            using var stringReader = new StringReader("<root>" + payloadXml + "</root>");
            using var xmlReader = XmlReader.Create(stringReader, SafeXmlSettings);
            doc = XDocument.Load(xmlReader);
        }
        catch (XmlException)
        {
            return EmptyEventData;
        }

        var dict = new Dictionary<string, string?>(StringComparer.Ordinal);
        var root = doc.Root;
        if (root is null)
        {
            return dict;
        }

        foreach (var data in root.Descendants())
        {
            // Strip namespace from the local name to be tolerant of providers
            // that emit qualified <Data Name="..."> nodes.
            if (data.Name.LocalName != "Data")
            {
                continue;
            }

            var nameAttr = data.Attribute("Name")?.Value;
            if (string.IsNullOrEmpty(nameAttr))
            {
                continue;
            }

            var value = data.Value;
            // Empty <Data Name="X" /> tags should map to null, not "".
            dict[nameAttr] = string.IsNullOrEmpty(value) ? null : DecodeEntities(value);
        }

        return dict;
    }

    /// <summary>
    /// Evtx ライブラリは値を二重にエスケープして返すため、XML として読んだ後も
    /// <c>&amp;gt;</c> などが残る。1 回だけ元の文字に戻す。
    /// </summary>
    internal static string DecodeEntities(string value)
    {
        if (!value.Contains('&', StringComparison.Ordinal))
        {
            return value;
        }

        // &amp; は最後に戻す。先に戻すと、元から "&lt;" と書かれた値まで変換してしまう。
        return value
            .Replace("&lt;", "<", StringComparison.Ordinal)
            .Replace("&gt;", ">", StringComparison.Ordinal)
            .Replace("&quot;", "\"", StringComparison.Ordinal)
            .Replace("&apos;", "'", StringComparison.Ordinal)
            .Replace("&amp;", "&", StringComparison.Ordinal);
    }

    private static readonly IReadOnlyDictionary<string, string?> EmptyEventData =
        new Dictionary<string, string?>(StringComparer.Ordinal);

    private static string? PreferredUserFromEventData(IReadOnlyDictionary<string, string?> data)
    {
        // Order matches what Sigma / SIEM rules conventionally inspect.
        foreach (var key in UserFieldOrder)
        {
            if (data.TryGetValue(key, out var v) && !string.IsNullOrEmpty(v) && v != "-")
            {
                return v;
            }
        }
        return null;
    }

    private static readonly string[] UserFieldOrder =
    {
        "TargetUserName",
        "SubjectUserName",
        "UserName",
        "User",
    };

    private static int ParseLevel(string? raw)
    {
        // Evtx returns string labels (e.g. "LogAlways", "Error", "Information").
        if (string.IsNullOrEmpty(raw))
        {
            return 0;
        }

        if (int.TryParse(raw, out var n))
        {
            return n;
        }

        return raw.ToLowerInvariant() switch
        {
            "logalways" => 0,
            "critical"  => 1,
            "error"     => 2,
            "warning"   => 3,
            "informational" or "information" => 4,
            "verbose"   => 5,
            _ => 0,
        };
    }

    private static string? NullIfEmpty(string? s) => string.IsNullOrEmpty(s) ? null : s;

    private static void ValidatePath(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        // Normalize early so callers get a deterministic FileNotFound error
        // (rather than a NotSupportedException from the EVTX parser).
        var fullPath = Path.GetFullPath(filePath);

        if (!string.Equals(Path.GetExtension(fullPath), ".evtx", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                $"Expected an .evtx file but got: {fullPath}",
                nameof(filePath));
        }

        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException("EVTX file not found.", fullPath);
        }
    }
}
