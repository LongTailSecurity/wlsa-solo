namespace Solo.Core.Ml;

/// <summary>
/// Diagnostic snapshot returned by <see cref="OnnxThreatModelInference"/>
/// once construction settles. Useful for logging "ML loaded N models from
/// path X" in startup hooks and tests.
/// </summary>
/// <param name="LogicalName">Stable identifier (e.g. <c>anomaly_detector</c>).</param>
/// <param name="FilePath">Absolute path the .onnx file was loaded from.</param>
/// <param name="FileSizeBytes">Size of the .onnx file in bytes.</param>
/// <param name="InputNames">Names of input tensors declared by the model.</param>
/// <param name="OutputNames">Names of output tensors declared by the model.</param>
public sealed record ModelMetadata(
    string LogicalName,
    string FilePath,
    long FileSizeBytes,
    IReadOnlyList<string> InputNames,
    IReadOnlyList<string> OutputNames);
