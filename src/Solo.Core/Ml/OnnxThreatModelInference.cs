using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using Solo.Core.Models;

namespace Solo.Core.Ml;

/// <summary>
/// Microsoft.ML.OnnxRuntime-backed implementation of
/// <see cref="IThreatModelInference"/>. Loads four pre-trained ONNX models
/// and combines their outputs into an <see cref="MlScore"/>.
///
/// Construction is best-effort: if any model file is missing, the instance
/// reports <see cref="IsAvailable"/> = <c>false</c> instead of throwing,
/// so the analyzer pipeline degrades gracefully on machines that haven't
/// run the Python export step yet.
/// </summary>
public sealed class OnnxThreatModelInference : IThreatModelInference
{
    private const string AnomalyModelFile = "anomaly_detector.onnx";
    private const string BehaviorModelFile = "behavior_analyzer.onnx";
    private const string ThreatModelFile = "threat_classifier.onnx";
    private const string RiskModelFile = "risk_scorer.onnx";
    private const string LabelsFile = "threat_classifier_labels.json";

    private const int FeatureCount = 24;
    // The risk regressor was trained on a 0-100 scale; we normalize to 0-1.
    private const double RiskScoreScale = 100.0;

    /// <summary>Output tensor names produced by skl2onnx with <c>zipmap=False</c>.</summary>
    private const string IsolationForestScoreOutput = "scores";
    private const string ClassifierLabelOutput = "label";
    private const string ClassifierProbabilitiesOutput = "probabilities";
    private const string RegressorOutput = "variable";
    private const string InputName = "X";

    private readonly IMlFeatureExtractor _extractor;
    private readonly ILogger<OnnxThreatModelInference> _logger;

    private readonly InferenceSession? _anomaly;
    private readonly InferenceSession? _behavior;
    private readonly InferenceSession? _threat;
    private readonly InferenceSession? _risk;
    private readonly IReadOnlyList<string> _threatLabels;

    private readonly IReadOnlyList<ModelMetadata> _loadedModels;

    /// <summary>
    /// The default search root: the directory <see cref="AppContext.BaseDirectory"/>
    /// concatenated with <c>Resources/Models</c>. Tests and SoloBench can override
    /// this via the secondary constructor.
    /// </summary>
    public static string DefaultModelDirectory =>
        Path.Combine(AppContext.BaseDirectory, "Resources", "Models");

    /// <summary>
    /// Production constructor: searches <see cref="DefaultModelDirectory"/>
    /// for the four .onnx files. Use the overload to point at a custom location.
    /// </summary>
    public OnnxThreatModelInference(
        IMlFeatureExtractor extractor,
        ILogger<OnnxThreatModelInference>? logger = null)
        : this(extractor, DefaultModelDirectory, logger)
    {
    }

    /// <summary>
    /// Test-friendly constructor: loads from <paramref name="modelDirectory"/>.
    /// </summary>
    public OnnxThreatModelInference(
        IMlFeatureExtractor extractor,
        string modelDirectory,
        ILogger<OnnxThreatModelInference>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(extractor);
        ArgumentException.ThrowIfNullOrWhiteSpace(modelDirectory);

        _extractor = extractor;
        _logger = logger ?? NullLogger<OnnxThreatModelInference>.Instance;
        _threatLabels = Array.Empty<string>();

        if (!Directory.Exists(modelDirectory))
        {
            _logger.LogWarning(
                "ML inference disabled: models directory '{Dir}' does not exist", modelDirectory);
            _loadedModels = Array.Empty<ModelMetadata>();
            return;
        }

        var loaded = new List<ModelMetadata>(4);

        _anomaly = TryLoad(Path.Combine(modelDirectory, AnomalyModelFile), "anomaly_detector", loaded);
        _behavior = TryLoad(Path.Combine(modelDirectory, BehaviorModelFile), "behavior_analyzer", loaded);
        _threat = TryLoad(Path.Combine(modelDirectory, ThreatModelFile), "threat_classifier", loaded);
        _risk = TryLoad(Path.Combine(modelDirectory, RiskModelFile), "risk_scorer", loaded);

        _threatLabels = TryLoadLabels(Path.Combine(modelDirectory, LabelsFile));
        _loadedModels = loaded;

        if (IsAvailable)
        {
            _logger.LogInformation(
                "ML inference ready: {ModelCount} models loaded from {Dir}",
                loaded.Count, modelDirectory);
        }
        else
        {
            _logger.LogWarning(
                "ML inference partially loaded: {ModelCount}/4 models available from {Dir}",
                loaded.Count, modelDirectory);
        }
    }

    /// <inheritdoc />
    public bool IsAvailable => _anomaly is not null && _behavior is not null
                              && _threat is not null && _risk is not null;

    /// <summary>Loaded model metadata (diagnostic; empty when unavailable).</summary>
    public IReadOnlyList<ModelMetadata> LoadedModels => _loadedModels;

    /// <inheritdoc />
    public Task<MlScore> ScoreAsync(EvtxEventRecord record, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (!IsAvailable)
        {
            return Task.FromResult(NeutralScore());
        }

        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            var features = _extractor.Extract(record);
            if (features.Length != FeatureCount)
            {
                _logger.LogWarning(
                    "Feature extractor returned {Got} features (expected {Expected}); skipping ML score",
                    features.Length, FeatureCount);
                return Task.FromResult(NeutralScore());
            }

            // Each session.Run is independent and thread-safe. We run them
            // sequentially here because the per-record cost is dominated by
            // the threat_classifier (~1ms) and the bookkeeping for parallel
            // tasks would only add overhead.
            var anomaly = RunIsolationForest(_anomaly!, features);
            var behavior = RunIsolationForest(_behavior!, features);
            var (label, threatProb) = RunThreatClassifier(_threat!, features);
            var risk = RunRiskRegressor(_risk!, features);

            var overall = ComputeOverall(anomaly, behavior, threatProb, risk);

            return Task.FromResult(new MlScore(
                AnomalyScore: anomaly,
                BehaviorScore: behavior,
                ThreatLabel: label,
                ThreatProbability: threatProb,
                RiskScore: risk,
                OverallScore: overall));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "ML scoring failed for record {RecordId}; using neutral score",
                record.RecordId);
            return Task.FromResult(NeutralScore());
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _anomaly?.Dispose();
        _behavior?.Dispose();
        _threat?.Dispose();
        _risk?.Dispose();
    }

    // ------------ helpers ------------

    private static MlScore NeutralScore() => new(
        AnomalyScore: 0.0,
        BehaviorScore: 0.0,
        ThreatLabel: null,
        ThreatProbability: 0.0,
        RiskScore: 0.0,
        OverallScore: 0.0);

    private double RunIsolationForest(InferenceSession session, float[] features)
    {
        var tensor = ToTensor(features);
        var inputs = ToInputs(tensor);
        using var results = session.Run(inputs);

        // skl2onnx emits "scores" as a [N, 1] float tensor. Larger = more normal,
        // smaller (negative) = anomalous. We keep the raw value here and let
        // ComputeOverall normalize.
        var scoreOut = results.FirstOrDefault(r =>
            string.Equals(r.Name, IsolationForestScoreOutput, StringComparison.Ordinal))
            ?? results.Last(); // fall back to the last output if the name shifts

        var span = scoreOut.AsTensor<float>().ToArray();
        return span.Length == 0 ? 0.0 : span[0];
    }

    private (string? label, double probability) RunThreatClassifier(
        InferenceSession session, float[] features)
    {
        var tensor = ToTensor(features);
        var inputs = ToInputs(tensor);
        using var results = session.Run(inputs);

        var probsOut = results.FirstOrDefault(r =>
            string.Equals(r.Name, ClassifierProbabilitiesOutput, StringComparison.Ordinal));
        var labelOut = results.FirstOrDefault(r =>
            string.Equals(r.Name, ClassifierLabelOutput, StringComparison.Ordinal));

        if (probsOut is null)
        {
            return (null, 0.0);
        }

        var probs = probsOut.AsTensor<float>().ToArray();
        if (probs.Length == 0)
        {
            return (null, 0.0);
        }

        // Argmax — robust to label tensor type drift (some skl2onnx versions
        // emit int64, some int32, some string).
        var bestIdx = 0;
        var bestProb = probs[0];
        for (var i = 1; i < probs.Length; i++)
        {
            if (probs[i] > bestProb)
            {
                bestProb = probs[i];
                bestIdx = i;
            }
        }

        var label = ResolveLabel(bestIdx, labelOut);
        return (label, Math.Clamp((double)bestProb, 0.0, 1.0));
    }

    private string? ResolveLabel(int argmaxIdx, NamedOnnxValue? labelOut)
    {
        if (argmaxIdx >= 0 && argmaxIdx < _threatLabels.Count)
        {
            return _threatLabels[argmaxIdx];
        }

        // Fallback: read whatever the model emitted. Keeps the C# code working
        // even when threat_classifier_labels.json is missing.
        if (labelOut is null)
        {
            return null;
        }
        try
        {
            var asLong = labelOut.AsTensor<long>().ToArray();
            if (asLong.Length > 0)
            {
                return asLong[0].ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
        }
        catch (InvalidCastException)
        {
            // try string
        }
        try
        {
            var asString = labelOut.AsTensor<string>().ToArray();
            return asString.Length > 0 ? asString[0] : null;
        }
        catch (InvalidCastException)
        {
            return null;
        }
    }

    private double RunRiskRegressor(InferenceSession session, float[] features)
    {
        var tensor = ToTensor(features);
        var inputs = ToInputs(tensor);
        using var results = session.Run(inputs);

        var output = results.FirstOrDefault(r =>
            string.Equals(r.Name, RegressorOutput, StringComparison.Ordinal))
            ?? results.First();

        var arr = output.AsTensor<float>().ToArray();
        if (arr.Length == 0)
        {
            return 0.0;
        }

        // The shipped model emits 0..100; clamp to 0..1.
        var raw = (double)arr[0] / RiskScoreScale;
        return Math.Clamp(raw, 0.0, 1.0);
    }

    private static double ComputeOverall(double anomaly, double behavior, double threatProb, double risk)
    {
        // IsolationForest decision_function is unbounded but typically falls
        // in [-0.5, 0.5]. Map "low score = anomalous" to "high normalized = suspicious"
        // via 1 - sigmoid(score). Sigmoid keeps the value in (0,1) without
        // hard clipping outliers.
        var anomalyN = 1.0 - Sigmoid(anomaly);
        var behaviorN = 1.0 - Sigmoid(behavior);
        var threatN = Math.Clamp(threatProb, 0.0, 1.0);
        var riskN = Math.Clamp(risk, 0.0, 1.0);

        var overall = (0.25 * anomalyN) + (0.25 * behaviorN) + (0.30 * threatN) + (0.20 * riskN);
        return Math.Clamp(overall, 0.0, 1.0);
    }

    private static double Sigmoid(double x)
    {
        // Numerically stable form.
        if (x >= 0)
        {
            var z = Math.Exp(-x);
            return 1.0 / (1.0 + z);
        }
        else
        {
            var z = Math.Exp(x);
            return z / (1.0 + z);
        }
    }

    private static DenseTensor<float> ToTensor(float[] features)
    {
        var t = new DenseTensor<float>(new[] { 1, FeatureCount });
        for (var i = 0; i < FeatureCount; i++)
        {
            t[0, i] = features[i];
        }
        return t;
    }

    private static IReadOnlyCollection<NamedOnnxValue> ToInputs(DenseTensor<float> tensor)
    {
        return new[] { NamedOnnxValue.CreateFromTensor(InputName, tensor) };
    }

    private InferenceSession? TryLoad(string path, string logicalName, List<ModelMetadata> sink)
    {
        if (!File.Exists(path))
        {
            _logger.LogWarning("ML model '{Name}' not found at {Path}", logicalName, path);
            return null;
        }

        try
        {
            var options = new SessionOptions
            {
                GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
            };
            // ONNX Runtime's CPU EP picks sensible defaults; leave thread counts alone
            // so we don't fight the analyzer's parallelism.
            var session = new InferenceSession(path, options);

            var size = new FileInfo(path).Length;
            sink.Add(new ModelMetadata(
                LogicalName: logicalName,
                FilePath: path,
                FileSizeBytes: size,
                InputNames: session.InputMetadata.Keys.ToArray(),
                OutputNames: session.OutputMetadata.Keys.ToArray()));
            return session;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "Failed to load ML model '{Name}' from {Path}; ML inference will be disabled for this model",
                logicalName, path);
            return null;
        }
    }

    private IReadOnlyList<string> TryLoadLabels(string path)
    {
        if (!File.Exists(path))
        {
            _logger.LogInformation(
                "Threat classifier labels file not found at {Path}; will fall back to numeric labels", path);
            return Array.Empty<string>();
        }

        try
        {
            using var stream = File.OpenRead(path);
            var labels = JsonSerializer.Deserialize<List<string>>(stream);
            return labels ?? new List<string>();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read threat classifier labels from {Path}", path);
            return Array.Empty<string>();
        }
    }

}
