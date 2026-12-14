namespace WLSA.Common.Mitre;

/// <summary>
/// Minimal MITRE ATT&amp;CK technique descriptor used by Solo.Core detections
/// and the WLSA dashboard.
/// </summary>
/// <param name="TechniqueId">
/// Canonical technique identifier (e.g. <c>T1110.001</c> for Password Guessing).
/// Matches the ID published on https://attack.mitre.org/.
/// </param>
/// <param name="Name">Human-readable technique name (e.g. <c>Password Guessing</c>).</param>
/// <param name="Tactic">
/// Primary tactic the technique falls under, expressed as the human-readable label
/// (e.g. <c>Credential Access</c>). A technique may map to multiple tactics in the
/// official catalog; we keep the most relevant one for Solo's MVP analyzer.
/// </param>
public sealed record MitreTechnique(string TechniqueId, string Name, string Tactic);
