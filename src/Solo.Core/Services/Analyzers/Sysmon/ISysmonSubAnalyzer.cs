using System.Collections.Generic;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sub-analyzer for a single Sysmon Event ID. Implementations are stateless
/// (one-shot per record) so they can be reused across analysis runs without
/// allocating per-job. The parent <see cref="SysmonAnalyzer"/> dispatches each
/// Sysmon record to the matching sub-analyzer based on
/// <see cref="EventId"/>.
/// </summary>
public interface ISysmonSubAnalyzer
{
    /// <summary>The Sysmon Event ID this analyzer handles.</summary>
    int EventId { get; }

    /// <summary>
    /// Inspect a single Sysmon record and yield zero or more detections.
    /// Implementations must be safe to call multiple times concurrently for
    /// distinct records (no shared mutable state).
    /// </summary>
    IEnumerable<Detection> Analyze(EvtxEventRecord record);
}
