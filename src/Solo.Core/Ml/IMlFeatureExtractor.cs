using Solo.Core.Models;

namespace Solo.Core.Ml;

/// <summary>
/// Converts an <see cref="EvtxEventRecord"/> into the 24-dimensional float
/// vector consumed by the ONNX-exported sklearn models. The feature layout
/// MUST match the model training feature extractor or the trained models will produce
/// nonsense.
/// </summary>
public interface IMlFeatureExtractor
{
    /// <summary>
    /// Number of features returned by <see cref="Extract"/>. Constant 24.
    /// </summary>
    int FeatureCount { get; }

    /// <summary>
    /// Stable, ordered list of feature names matching the columns the
    /// Python trainer emitted. Useful for diagnostics and SHAP-style
    /// reporting if/when we add it.
    /// </summary>
    IReadOnlyList<string> FeatureNames { get; }

    /// <summary>
    /// Extract the 24 features for <paramref name="record"/>. The returned
    /// array is freshly allocated per call (callers may safely store / reuse it).
    /// </summary>
    float[] Extract(EvtxEventRecord record);
}
