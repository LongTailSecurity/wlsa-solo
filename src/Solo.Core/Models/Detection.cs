using System.Collections.Generic;

namespace Solo.Core.Models;

/// <summary>
/// A single detection emitted by a <c>ICriticalEventAnalyzer</c>. Captures
/// enough context for the dashboard to render a triage card and for an
/// analyst to start an investigation without re-reading the EVTX file.
/// </summary>
/// <param name="DetectionId">Globally unique ID (used as the CSV row key).</param>
/// <param name="RuleId">
/// Stable identifier of the rule that fired (e.g. <c>BRUTE_FORCE_4625</c>,
/// <c>SUSPICIOUS_PS_4104</c>).
/// </param>
/// <param name="Severity">Triage severity, see <see cref="DetectionSeverity"/>.</param>
/// <param name="EventId">Windows / Sysmon Event ID that triggered the rule.</param>
/// <param name="DetectedAt">
/// UTC timestamp of the most recent contributing event. For aggregating rules
/// (e.g. brute force) this is the timestamp of the final event in the window.
/// </param>
/// <param name="ComputerName">Affected host (nullable when EVTX omits it).</param>
/// <param name="UserName">Affected user account (nullable for system events).</param>
/// <param name="Description">
/// Human-readable summary suitable for dashboard display. Should be a single line.
/// </param>
/// <param name="MitreTechniques">
/// MITRE ATT&amp;CK technique IDs associated with this detection. Sorted, de-duplicated.
/// </param>
/// <param name="Evidence">
/// Free-form key/value bag with details that justified the detection
/// (e.g. <c>SourceIp</c>, <c>FailureCount</c>, <c>ScriptBlockSnippet</c>).
/// Values may be <c>null</c>.
/// </param>
public sealed record Detection(
    string DetectionId,
    string RuleId,
    DetectionSeverity Severity,
    int EventId,
    DateTimeOffset DetectedAt,
    string? ComputerName,
    string? UserName,
    string Description,
    IReadOnlyList<string> MitreTechniques,
    IReadOnlyDictionary<string, string?> Evidence);
