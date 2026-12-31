using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 1 (ProcessCreate) sub-analyzer. Detects three classes of
/// suspicious process launches:
/// <list type="bullet">
///   <item>Known credential-dumping tools (Mimikatz, ProcDump, GSecDump, etc.).</item>
///   <item>PowerShell with <c>-EncodedCommand</c> / <c>-enc</c> arguments.</item>
///   <item><c>rundll32.exe</c> launched with no arguments or empty DLL name.</item>
/// </list>
/// Mirrors the Python <c>_analyze_process_create()</c> reference.
/// </summary>
public sealed class ProcessCreateAnalyzer : ISysmonSubAnalyzer
{
    /// <inheritdoc />
    public int EventId => SysmonEventIds.ProcessCreate;

    private static readonly IReadOnlyList<string> MitreCredDump = new[] { "T1003.001" };
    private static readonly IReadOnlyList<string> MitreCredDumpGeneric = new[] { "T1003" };
    private static readonly IReadOnlyList<string> MitrePowerShell = new[] { "T1059.001" };
    private static readonly IReadOnlyList<string> MitreRundll = new[] { "T1218.011" };

    /// <summary>
    /// Tools whose presence in <c>Image</c> or <c>CommandLine</c> indicates
    /// LSASS-targeting credential theft. Must be lower-case.
    /// </summary>
    private static readonly string[] LsassToolMarkers =
    {
        "mimikatz",
        "sekurlsa",
        "logonpasswords",
        "mimilib",
        "invoke-mimikatz",
    };

    /// <summary>Generic credential-dumping tools (not LSASS-specific).</summary>
    private static readonly string[] GenericCredDumpTools =
    {
        "procdump.exe",
        "procdump64.exe",
        "gsecdump.exe",
        "wce.exe",
        "lazagne.exe",
        "pwdump",
        "fgdump",
    };

    /// <summary>PowerShell encoded-command flags.</summary>
    private static readonly string[] EncodedCommandFlags =
    {
        " -enc ",
        " -encodedcommand ",
        " -ec ",
    };

    private sealed record SharedRule(
        CommandLineThreat Threat,
        string RuleId,
        DetectionSeverity Severity,
        string Description,
        IReadOnlyList<string> Mitre);

    private static readonly SharedRule[] SharedRules =
    {
        new(CommandLineThreat.RecoveryInhibition, "SYSMON_RECOVERY_INHIBIT_1", DetectionSeverity.Critical,
            "Volume Shadow Copy deletion / recovery inhibition attempted", new[] { "T1490" }),
        new(CommandLineThreat.CredentialHiveDump, "SYSMON_CRED_HIVE_DUMP_1", DetectionSeverity.High,
            "Registry hive holding password hashes was exported", new[] { "T1003.002" }),
        new(CommandLineThreat.LolbinDownload, "SYSMON_LOLBIN_DOWNLOAD_1", DetectionSeverity.High,
            "Living-off-the-land binary download/execution detected", new[] { "T1218" }),
    };

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var image = SysmonEventData.Get(record.EventData, "Image");
        var commandLine = SysmonEventData.Get(record.EventData, "CommandLine");
        var parentImage = SysmonEventData.Get(record.EventData, "ParentImage");
        var parentCommandLine = SysmonEventData.Get(record.EventData, "ParentCommandLine");
        var user = SysmonEventData.Get(record.EventData, "User") ?? record.UserName;
        var hashes = SysmonEventData.Get(record.EventData, "Hashes");

        var imageLower = SysmonEventData.Normalize(image);
        var cmdLower = SysmonEventData.Normalize(commandLine);
        // 名前を変えて実行された標準ツールも見つけられるよう、元のファイル名も合わせて見る。
        var process = image + " " + SysmonEventData.Get(record.EventData, "OriginalFileName");
        var threats = CommandLineRules.Evaluate(process, commandLine ?? string.Empty).ToHashSet();
        // Use a single haystack to keep the keyword scan O(N) and case-insensitive.
        var program = SysmonEventData.Normalize(process);
        var haystack = program + " " + cmdLower;

        // 0. ツールの名前が文章として出てくるだけ (検索語など) → Low。プログラム自体の名前なら通常どおり扱う。
        if (CommandLineRules.IsMentionOnly(process, commandLine ?? string.Empty) &&
            MatchAny(program, LsassToolMarkers) is null && MatchAny(program, GenericCredDumpTools) is null)
        {
            var mentioned = MatchAny(cmdLower, LsassToolMarkers) ?? MatchAny(cmdLower, GenericCredDumpTools);
            if (mentioned is not null)
            {
                yield return BuildDetection(
                    record,
                    ruleId: "SYSMON_CRED_TOOL_MENTION_1",
                    severity: DetectionSeverity.Low,
                    description: $"Credential-dumping tool name '{mentioned}' appears only as text in a command",
                    mitre: MitreCredDumpGeneric,
                    image: image,
                    commandLine: commandLine,
                    parentImage: parentImage,
                    parentCommandLine: parentCommandLine,
                    user: user,
                    hashes: hashes,
                    marker: mentioned);
            }

            yield break;
        }

        // 1. LSASS-targeting tools (Mimikatz family) → Critical.
        var lsassTool = MatchAny(haystack, LsassToolMarkers);
        if (lsassTool is not null)
        {
            yield return BuildDetection(
                record,
                ruleId: "SYSMON_MIMIKATZ_TOOL_1",
                severity: DetectionSeverity.Critical,
                description: $"Credential-dumping tool '{lsassTool}' executed",
                mitre: MitreCredDump,
                image: image,
                commandLine: commandLine,
                parentImage: parentImage,
                parentCommandLine: parentCommandLine,
                user: user,
                hashes: hashes,
                marker: lsassTool);
            // Continue to also flag PowerShell-encoded if both apply.
        }

        // 2. Other credential-dumping tools → High, or Critical when aimed at LSASS.
        var dumpsLsass = threats.Contains(CommandLineThreat.LsassDump);
        var genericTool = MatchAny(haystack, GenericCredDumpTools) ?? (dumpsLsass ? "lsass dump" : null);
        if (genericTool is not null && lsassTool is null)
        {
            yield return BuildDetection(
                record,
                ruleId: "SYSMON_CRED_DUMP_TOOL_1",
                severity: dumpsLsass ? DetectionSeverity.Critical : DetectionSeverity.High,
                description: $"Credential-dumping tool '{genericTool}' executed",
                mitre: MitreCredDumpGeneric,
                image: image,
                commandLine: commandLine,
                parentImage: parentImage,
                parentCommandLine: parentCommandLine,
                user: user,
                hashes: hashes,
                marker: genericTool);
        }

        // 3. PowerShell with EncodedCommand → High.
        if (IsPowerShell(imageLower))
        {
            var encodedFlag = MatchAny(" " + cmdLower, EncodedCommandFlags)
                              ?? (CommandLineRules.HasEncodedPowerShellPayload(commandLine ?? string.Empty)
                                  ? "-EncodedCommand"
                                  : null);
            if (encodedFlag is not null)
            {
                yield return BuildDetection(
                    record,
                    ruleId: "SYSMON_PS_ENCODED_1",
                    severity: DetectionSeverity.High,
                    description: $"PowerShell launched with encoded command flag '{encodedFlag.Trim()}'",
                    mitre: MitrePowerShell,
                    image: image,
                    commandLine: commandLine,
                    parentImage: parentImage,
                    parentCommandLine: parentCommandLine,
                    user: user,
                    hashes: hashes,
                    marker: encodedFlag.Trim());
            }
        }

        // 4. rundll32 with empty / suspicious args → Medium.
        if (imageLower.EndsWith("rundll32.exe", StringComparison.Ordinal) &&
            IsSuspiciousRundll(cmdLower))
        {
            yield return BuildDetection(
                record,
                ruleId: "SYSMON_RUNDLL32_SUSPICIOUS_1",
                severity: DetectionSeverity.Medium,
                description: "rundll32.exe launched with empty or suspicious DLL argument",
                mitre: MitreRundll,
                image: image,
                commandLine: commandLine,
                parentImage: parentImage,
                parentCommandLine: parentCommandLine,
                user: user,
                hashes: hashes,
                marker: "rundll32-empty-args");
        }

        // 5. Security 4688 と共通の判定。
        foreach (var rule in SharedRules)
        {
            if (threats.Contains(rule.Threat))
            {
                yield return BuildDetection(
                    record,
                    ruleId: rule.RuleId,
                    severity: rule.Severity,
                    description: rule.Description,
                    mitre: rule.Mitre,
                    image: image,
                    commandLine: commandLine,
                    parentImage: parentImage,
                    parentCommandLine: parentCommandLine,
                    user: user,
                    hashes: hashes,
                    marker: rule.Threat.ToString());
            }
        }
    }

    private static Detection BuildDetection(
        EvtxEventRecord record,
        string ruleId,
        DetectionSeverity severity,
        string description,
        IReadOnlyList<string> mitre,
        string? image,
        string? commandLine,
        string? parentImage,
        string? parentCommandLine,
        string? user,
        string? hashes,
        string marker)
    {
        return new Detection(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: SysmonEventIds.ProcessCreate,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: user,
            Description: description,
            MitreTechniques: mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]          = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"]      = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["Image"]             = image,
                ["CommandLine"]       = commandLine,
                ["ParentImage"]       = parentImage,
                ["ParentCommandLine"] = parentCommandLine,
                ["Hashes"]            = hashes,
                ["Marker"]            = marker,
            });
    }

    private static bool IsPowerShell(string imageLower) =>
        imageLower.EndsWith("powershell.exe", StringComparison.Ordinal) ||
        imageLower.EndsWith("powershell_ise.exe", StringComparison.Ordinal) ||
        imageLower.EndsWith("pwsh.exe", StringComparison.Ordinal);

    private static bool IsSuspiciousRundll(string cmdLower)
    {
        // rundll32.exe alone (no DLL/function), or with only switches.
        if (string.IsNullOrWhiteSpace(cmdLower))
        {
            return false;
        }

        // Strip the executable token, then inspect the residue.
        var idx = cmdLower.IndexOf("rundll32.exe", StringComparison.Ordinal);
        if (idx < 0)
        {
            return false;
        }
        var rest = cmdLower.Substring(idx + "rundll32.exe".Length).Trim().Trim('"').Trim();

        if (rest.Length == 0)
        {
            return true;
        }

        // No comma usually means rundll32 was given a path with no exported function,
        // which is uncommon for legitimate launches.
        if (!rest.Contains(',', StringComparison.Ordinal))
        {
            return true;
        }

        return false;
    }

    private static string? MatchAny(string haystack, string[] needles)
    {
        foreach (var needle in needles)
        {
            if (haystack.Contains(needle, StringComparison.Ordinal))
            {
                return needle;
            }
        }
        return null;
    }
}
