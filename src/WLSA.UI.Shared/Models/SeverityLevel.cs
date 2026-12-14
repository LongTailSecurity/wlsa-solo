namespace WLSA.UI.Shared.Models;

/// <summary>
/// Severity classification for detection alerts.
/// Ordering reflects increasing impact: Info &lt; Low &lt; Medium &lt; High &lt; Critical.
/// </summary>
public enum SeverityLevel
{
    /// <summary>Informational. Auxiliary signals, ML scoring outputs, etc.</summary>
    Info = 0,

    /// <summary>Low severity. Baseline deviations, minor anomalies.</summary>
    Low = 1,

    /// <summary>Medium severity. Plan a response, no immediate action required.</summary>
    Medium = 2,

    /// <summary>High severity. Response recommended within 24 hours.</summary>
    High = 3,

    /// <summary>Critical severity. Immediate response required (credential leak, ransomware indicators, etc.).</summary>
    Critical = 4,
}
