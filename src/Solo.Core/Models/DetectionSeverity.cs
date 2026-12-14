namespace Solo.Core.Models;

/// <summary>
/// Severity classification for <see cref="Detection"/>. Standard five-level
/// triage scale from Info to Critical.
/// </summary>
public enum DetectionSeverity
{
    /// <summary>Informational only; does not require analyst action.</summary>
    Info = 0,

    /// <summary>Low-severity anomaly (e.g. off-hours but otherwise normal).</summary>
    Low = 1,

    /// <summary>
    /// Suspicious activity that warrants triage but is not an active attack.
    /// </summary>
    Medium = 2,

    /// <summary>
    /// Likely malicious (brute force, suspicious PowerShell, etc.) — investigate.
    /// </summary>
    High = 3,

    /// <summary>Confirmed-malicious or business-impacting incident.</summary>
    Critical = 4,
}
