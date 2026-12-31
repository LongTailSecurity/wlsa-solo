using System.Collections.Generic;
using System.Collections.ObjectModel;

namespace WLSA.Common.Mitre;

/// <summary>
/// Static catalog of the MITRE ATT&amp;CK techniques referenced by Solo.Core's
/// MVP analyzers. Phase C-2a covers ~12 techniques; later phases extend the
/// catalog as more rules ship.
/// </summary>
/// <remarks>
/// All entries are derived from the public MITRE ATT&amp;CK Enterprise matrix
/// (https://attack.mitre.org/). Tactic names use the human-readable label so
/// they can be displayed directly in dashboards without a lookup.
/// </remarks>
public static class MitreCatalog
{
    private static readonly Dictionary<string, MitreTechnique> Entries = new(StringComparer.Ordinal)
    {
        ["T1078"]      = new("T1078",      "Valid Accounts",                          "Defense Evasion"),
        ["T1078.003"]  = new("T1078.003",  "Local Accounts",                          "Defense Evasion"),
        ["T1110"]      = new("T1110",      "Brute Force",                             "Credential Access"),
        ["T1110.001"]  = new("T1110.001",  "Password Guessing",                       "Credential Access"),
        ["T1059"]      = new("T1059",      "Command and Scripting Interpreter",       "Execution"),
        ["T1059.001"]  = new("T1059.001",  "PowerShell",                              "Execution"),
        ["T1136.001"]  = new("T1136.001",  "Local Account",                           "Persistence"),
        ["T1098"]      = new("T1098",      "Account Manipulation",                    "Persistence"),
        ["T1543.003"]  = new("T1543.003",  "Windows Service",                         "Persistence"),
        ["T1053.005"]  = new("T1053.005",  "Scheduled Task",                          "Persistence"),
        ["T1068"]      = new("T1068",      "Exploitation for Privilege Escalation",   "Privilege Escalation"),
        ["T1550"]      = new("T1550",      "Use Alternate Authentication Material",   "Defense Evasion"),
        ["T1070.001"]  = new("T1070.001",  "Clear Windows Event Logs",                "Defense Evasion"),
        ["T1021.002"]  = new("T1021.002",  "SMB/Windows Admin Shares",                "Lateral Movement"),
        ["T1071.001"]  = new("T1071.001",  "Web Protocols",                           "Command and Control"),
        // Phase C-2b additions: Sysmon-driven techniques.
        ["T1003"]      = new("T1003",      "OS Credential Dumping",                   "Credential Access"),
        ["T1003.001"]  = new("T1003.001",  "LSASS Memory",                            "Credential Access"),
        ["T1105"]      = new("T1105",      "Ingress Tool Transfer",                   "Command and Control"),
        ["T1112"]      = new("T1112",      "Modify Registry",                         "Defense Evasion"),
        ["T1218.011"]  = new("T1218.011",  "Rundll32",                                "Defense Evasion"),
        ["T1546.012"]  = new("T1546.012",  "Image File Execution Options Injection",  "Privilege Escalation"),
        ["T1547.001"]  = new("T1547.001",  "Registry Run Keys / Startup Folder",      "Persistence"),
        ["T1568.002"]  = new("T1568.002",  "Domain Generation Algorithms",            "Command and Control"),
        ["T1574.002"]  = new("T1574.002",  "DLL Side-Loading",                        "Persistence"),
        ["T1571"]      = new("T1571",      "Non-Standard Port",                       "Command and Control"),
        // Windows standard threat analyzer additions.
        ["T1027"]      = new("T1027",      "Obfuscated Files or Information",         "Defense Evasion"),
        ["T1204"]      = new("T1204",      "User Execution",                          "Execution"),
        ["T1218"]      = new("T1218",      "System Binary Proxy Execution",           "Defense Evasion"),
        ["T1490"]      = new("T1490",      "Inhibit System Recovery",                 "Impact"),
        ["T1546"]      = new("T1546",      "Event Triggered Execution",               "Privilege Escalation"),
        ["T1562.001"]  = new("T1562.001",  "Disable or Modify Tools",                 "Defense Evasion"),
        ["T1003.002"]  = new("T1003.002",  "Security Account Manager",                "Credential Access"),
        ["T1021.001"]  = new("T1021.001",  "Remote Desktop Protocol",                 "Lateral Movement"),
        ["T1134.001"]  = new("T1134.001",  "Token Impersonation/Theft",               "Privilege Escalation"),
        ["T1134.005"]  = new("T1134.005",  "SID-History Injection",                   "Privilege Escalation"),
        ["T1548.002"]  = new("T1548.002",  "Bypass User Account Control",             "Privilege Escalation"),
        ["T1559"]      = new("T1559",      "Inter-Process Communication",             "Execution"),
        ["T1569.002"]  = new("T1569.002",  "Service Execution",                       "Execution"),
    };

    /// <summary>
    /// Read-only catalog keyed by canonical technique ID.
    /// </summary>
    public static IReadOnlyDictionary<string, MitreTechnique> All { get; } =
        new ReadOnlyDictionary<string, MitreTechnique>(Entries);

    /// <summary>
    /// Look up a technique by ID, or <c>null</c> if not present in the MVP catalog.
    /// </summary>
    public static MitreTechnique? Find(string techniqueId) =>
        techniqueId is not null && Entries.TryGetValue(techniqueId, out var t) ? t : null;

    /// <summary>True when <paramref name="techniqueId"/> is registered in the catalog.</summary>
    public static bool Contains(string techniqueId) =>
        techniqueId is not null && Entries.ContainsKey(techniqueId);
}
