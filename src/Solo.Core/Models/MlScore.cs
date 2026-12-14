namespace Solo.Core.Models;

/// <summary>
/// ML-based threat score produced by <c>IThreatModelInference</c> for a single
/// EVTX record. Combines outputs from four sklearn models (anomaly detector,
/// behavior analyzer, threat classifier, risk scorer) into a normalized
/// 0.0 - 1.0 <see cref="OverallScore"/> the dashboard can sort / filter on.
/// </summary>
/// <param name="AnomalyScore">
/// Raw <c>decision_function</c> output from the IsolationForest anomaly model.
/// Larger values mean "more normal", smaller (negative) values mean
/// "anomalous". sklearn returns this in roughly [-0.5, 0.5] but it is not
/// strictly bounded.
/// </param>
/// <param name="BehaviorScore">
/// Raw <c>decision_function</c> output from the second IsolationForest
/// behavior model. Same scale and direction as <see cref="AnomalyScore"/>.
/// </param>
/// <param name="ThreatLabel">
/// Argmax label produced by the RandomForestClassifier. Examples
/// (depending on the trained model): <c>"benign"</c>, <c>"Lateral Movement"</c>,
/// <c>"Credential Access"</c>. <c>null</c> when the classifier is unavailable.
/// </param>
/// <param name="ThreatProbability">
/// Probability of <see cref="ThreatLabel"/> in [0.0, 1.0]. When the label is
/// <c>null</c> this is 0.0.
/// </param>
/// <param name="RiskScore">
/// Risk regressor output normalized to [0.0, 1.0]. The pre-trained model
/// emits values in 0-100 range; the inference layer divides by 100.0 and
/// clamps so downstream code can treat it as a probability.
/// </param>
/// <param name="OverallScore">
/// Convex combination of the four sub-scores in [0.0, 1.0]. Higher means
/// more suspicious. Computed as
/// <c>0.25*N(anomaly) + 0.25*N(behavior) + 0.30*threat_prob + 0.20*risk</c>
/// where <c>N()</c> maps the raw IsolationForest score into [0,1] with
/// <c>1 - sigmoid(score)</c>.
/// </param>
public sealed record MlScore(
    double AnomalyScore,
    double BehaviorScore,
    string? ThreatLabel,
    double ThreatProbability,
    double RiskScore,
    double OverallScore);
