using System;
using System.Threading;
using System.Threading.Tasks;
using Solo.Core.Models;

namespace Solo.Core.Ml;

/// <summary>
/// Phase C-3 ML scoring boundary. Producers of detections call
/// <see cref="ScoreAsync"/> with the underlying <see cref="EvtxEventRecord"/>
/// to obtain an <see cref="MlScore"/> they attach to the detection's
/// evidence bag.
///
/// Implementations are expected to be <em>thread-safe</em> (an analyzer may
/// score detections in parallel) and <em>fail-soft</em> — a corrupted model
/// or missing input field must not abort the analysis run, only suppress
/// the score for that record.
/// </summary>
public interface IThreatModelInference : IDisposable
{
    /// <summary>
    /// <c>true</c> when all required ONNX model files were loaded
    /// successfully. When <c>false</c>, <see cref="ScoreAsync"/> will return
    /// a neutral <see cref="MlScore"/> (overall=0.0) and callers should
    /// skip enrichment.
    /// </summary>
    bool IsAvailable { get; }

    /// <summary>
    /// Score a single record. Never throws on per-record errors — they are
    /// logged and converted into a neutral score. Honors
    /// <paramref name="cancellationToken"/> between model invocations.
    /// </summary>
    Task<MlScore> ScoreAsync(EvtxEventRecord record, CancellationToken cancellationToken);
}
