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
/// at a time so analyzers can run in O(records) memory regardless of file size.
/// </summary>
/// <remarks>
/// The Evtx library exposes records via <c>EventLog.GetEventRecords()</c>. We
/// flatten its <c>Payload</c> XML (which contains the inner
/// <c>&lt;EventData&gt;</c> / <c>&lt;UserData&gt;</c>) into a dictionary so
/// downstream analyzers do not depend on the parser library directly.
/// </remarks>
public sealed class EvtxParser
{
    private readonly ILogger<EvtxParser> _logger;

    /// <summary>Construct with an injected logger (or use the no-op default).</summary>
    public EvtxParser(ILogger<EvtxParser>? logger = null)
    {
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
        EvtxLib.EventLog log;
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
            log = new EvtxLib.EventLog(stream);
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
            // Evtx's enumerator surfaces one chunk at a time and may throw on
            // corrupt records mid-iteration. We catch per-record so a single
            // bad chunk does not abort the whole file.
            using var enumerator = log.GetEventRecords().GetEnumerator();

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                bool hasNext;
                EvtxLib.EventRecord? raw = null;
                try
                {
                    hasNext = enumerator.MoveNext();
                    if (hasNext)
                    {
                        raw = enumerator.Current;
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(
                        ex,
                        "EVTX record enumeration failed in {FilePath}; skipping rest of stream",
                        filePath);
                    yield break;
                }

                if (!hasNext || raw is null)
                {
                    yield break;
                }

                EvtxEventRecord? mapped = null;
                try
                {
                    mapped = MapRecord(raw);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(
                        ex,
                        "Skipping malformed EVTX record {RecordNumber} in {FilePath}",
                        raw.RecordNumber,
                        filePath);
                }

                if (mapped is not null)
                {
                    yield return mapped;
                }
            }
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
            dict[nameAttr] = string.IsNullOrEmpty(value) ? null : value;
        }

        return dict;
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
