using System.Collections.Generic;

namespace Solo.Core.Models;

/// <summary>
/// Normalized representation of a single Windows event extracted from an
/// <c>.evtx</c> file. Decouples downstream analyzers from the underlying
/// EVTX parser library so the pipeline can be unit-tested with synthetic
/// records.
/// </summary>
/// <param name="RecordId">Sequential record number inside the EVTX file.</param>
/// <param name="EventId">Windows / Sysmon Event ID (e.g. 4625, 4720, 4104).</param>
/// <param name="TimeCreated">UTC timestamp from <c>&lt;TimeCreated SystemTime&gt;</c>.</param>
/// <param name="Computer">Source machine name, may be <c>null</c> if absent.</param>
/// <param name="UserName">
/// Effective user name, derived from the EventData payload when the record-level
/// field is empty. May be <c>null</c> for system events.
/// </param>
/// <param name="Channel">EVTX channel (Security, System, Microsoft-Windows-PowerShell/Operational, ...).</param>
/// <param name="Provider">Provider name, may be <c>null</c>.</param>
/// <param name="Level">
/// Numeric event level (1=Critical, 2=Error, 3=Warning, 4=Info, 5=Verbose).
/// 0 indicates "LogAlways" / unspecified.
/// </param>
/// <param name="EventData">
/// Flattened <c>&lt;Data Name="..."&gt;value&lt;/Data&gt;</c> payload. Keys are
/// case-sensitive; values can be <c>null</c> when the source element is empty.
/// </param>
/// <param name="RawXml">
/// Raw inner XML payload from the EVTX record. Useful for forensic export
/// and for analyzers that need fields outside the flattened EventData bag.
/// </param>
public sealed record EvtxEventRecord(
    long RecordId,
    int EventId,
    DateTimeOffset TimeCreated,
    string? Computer,
    string? UserName,
    string? Channel,
    string? Provider,
    int Level,
    IReadOnlyDictionary<string, string?> EventData,
    string RawXml);
