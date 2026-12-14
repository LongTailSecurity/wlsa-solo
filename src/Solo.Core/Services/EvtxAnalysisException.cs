using System;
using System.Runtime.Serialization;

namespace Solo.Core.Services;

/// <summary>
/// Wraps any low-level failure produced while parsing or analyzing an EVTX
/// file (I/O errors, malformed records, parser exceptions). Callers should
/// never catch the underlying parser exception types directly — those are
/// implementation details of <c>Solo.Core</c>.
/// </summary>
[Serializable]
public sealed class EvtxAnalysisException : Exception
{
    /// <summary>Path of the EVTX file that caused the failure, when known.</summary>
    public string? FilePath { get; }

    /// <inheritdoc />
    public EvtxAnalysisException()
    {
    }

    /// <inheritdoc />
    public EvtxAnalysisException(string message) : base(message)
    {
    }

    /// <inheritdoc />
    public EvtxAnalysisException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Construct with an explicit EVTX path for diagnostics.</summary>
    public EvtxAnalysisException(string message, string filePath, Exception innerException)
        : base(message, innerException)
    {
        FilePath = filePath;
    }

    private EvtxAnalysisException(SerializationInfo info, StreamingContext context)
        : base(info, context)
    {
        FilePath = info.GetString(nameof(FilePath));
    }

    /// <inheritdoc />
    public override void GetObjectData(SerializationInfo info, StreamingContext context)
    {
        ArgumentNullException.ThrowIfNull(info);
        base.GetObjectData(info, context);
        info.AddValue(nameof(FilePath), FilePath);
    }
}
