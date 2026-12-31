using System.Collections.Generic;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers;

/// <summary>
/// Stateful detector that consumes a stream of <see cref="EvtxEventRecord"/>
/// values and emits <see cref="Detection"/>s. Implementations may keep
/// per-host / per-user windows internally; <see cref="Drain"/> is called once
/// at end-of-stream so they can flush any pending detections.
/// </summary>
/// <remarks>
/// Analyzers are <b>not</b> thread-safe by contract: the orchestrator feeds
/// them sequentially. One instance may serve several analysis runs, so the
/// orchestrator calls <see cref="Reset"/> before each run.
/// </remarks>
public interface ICriticalEventAnalyzer
{
    /// <summary>
    /// Event IDs the analyzer cares about. The orchestrator uses this to
    /// short-circuit dispatch and skip records the analyzer would ignore.
    /// </summary>
    IReadOnlySet<int> SupportedEventIds { get; }

    /// <summary>
    /// Feed one record into the analyzer. Detections produced "in the moment"
    /// should be yielded immediately; aggregating analyzers (brute force, etc.)
    /// may buffer state and yield nothing here.
    /// </summary>
    IEnumerable<Detection> OnRecord(EvtxEventRecord record);

    /// <summary>
    /// Called once after the last record. Flush any pending aggregates
    /// (e.g. brute-force windows) and yield their detections.
    /// </summary>
    IEnumerable<Detection> Drain();

    /// <summary>
    /// Forget everything learned from earlier runs. Stateful analyzers must
    /// override this; otherwise a second scan in the same session would treat
    /// an attack it has already reported as a duplicate and miss it.
    /// </summary>
    void Reset()
    {
    }
}
