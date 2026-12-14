using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;

namespace WLSA.Common.Mitre;

/// <summary>
/// Mapping from Windows / Sysmon Event IDs to the MITRE ATT&amp;CK technique IDs
/// that they typically support. Used by Solo.Core analyzers to enrich
/// detections with MITRE coverage metadata.
/// </summary>
/// <remarks>
/// The mapping is intentionally conservative: only techniques with strong
/// evidence-based correlation are included. Empty lookup results (unmapped
/// event IDs) are expected and handled gracefully.
/// </remarks>
public static class EventIdToTechniques
{
    private static readonly Dictionary<int, string[]> Map = new()
    {
        // Security log
        [4624] = new[] { "T1078" },                          // Successful logon
        [4625] = new[] { "T1110.001", "T1078" },             // Failed logon
        [4648] = new[] { "T1550" },                          // Explicit-credential logon
        [4672] = new[] { "T1078.003" },                      // Special privileges assigned
        [4673] = new[] { "T1078", "T1068" },                 // Privileged service called
        [4688] = new[] { "T1059" },                          // Process creation
        [4697] = new[] { "T1543.003" },                      // Service install
        [4698] = new[] { "T1053.005" },                      // Scheduled task created
        [4720] = new[] { "T1136.001" },                      // User account created
        [4732] = new[] { "T1098" },                          // Member added to security-enabled local group
        [4740] = new[] { "T1110" },                          // Account locked out
        [4756] = new[] { "T1098" },                          // Member added to universal group
        [5140] = new[] { "T1021.002" },                      // Network share accessed
        [5145] = new[] { "T1021.002" },                      // Detailed share access
        [7045] = new[] { "T1543.003" },                      // Service installed (System log)
        [1102] = new[] { "T1070.001" },                      // Audit log cleared
        // PowerShell operational log
        [4103] = new[] { "T1059.001" },                      // Module logging
        [4104] = new[] { "T1059.001" },                      // Script-block logging
        // Sysmon
        [1]    = new[] { "T1059" },                          // Sysmon process create
        [3]    = new[] { "T1071.001" },                      // Sysmon network connect
        [7]    = new[] { "T1574.002" },                      // Sysmon image loaded (DLL side-loading)
        [10]   = new[] { "T1003.001" },                      // Sysmon process access (LSASS memory)
        [11]   = new[] { "T1105" },                          // Sysmon file create (ingress tool transfer)
        [12]   = new[] { "T1112" },                          // Sysmon registry create/delete
        [13]   = new[] { "T1112" },                          // Sysmon registry value set
        [14]   = new[] { "T1112" },                          // Sysmon registry rename
        [22]   = new[] { "T1568.002" },                      // Sysmon DNS query
    };

    private static readonly IReadOnlyDictionary<int, IReadOnlyList<string>> Snapshot =
        new ReadOnlyDictionary<int, IReadOnlyList<string>>(
            Map.ToDictionary(kv => kv.Key, kv => (IReadOnlyList<string>)kv.Value));

    /// <summary>Read-only snapshot of the EventID → technique-id mapping.</summary>
    public static IReadOnlyDictionary<int, IReadOnlyList<string>> All => Snapshot;

    /// <summary>
    /// Return the MITRE technique IDs associated with <paramref name="eventId"/>.
    /// Returns an empty list if the event ID is not mapped.
    /// </summary>
    public static IReadOnlyList<string> Lookup(int eventId) =>
        Map.TryGetValue(eventId, out var ids) ? ids : Array.Empty<string>();

    /// <summary>True when <paramref name="eventId"/> has any associated technique.</summary>
    public static bool HasMapping(int eventId) => Map.ContainsKey(eventId);
}
