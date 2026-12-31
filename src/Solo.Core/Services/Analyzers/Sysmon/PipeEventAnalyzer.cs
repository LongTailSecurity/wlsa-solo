using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Sysmon Event ID 17 (named pipe created) sub-analyzer.
/// 攻撃ツールの既定の名前と、権限昇格に使われる偽のパイプだけを対象にする。
/// 名前は変更できるため、検出がないことは安全の証明にはならない。
/// 接続 (18) は作成と対になるため、二重に出さないよう対象にしない。
/// </summary>
public sealed partial class PipeEventAnalyzer : ISysmonSubAnalyzer
{
    /// <inheritdoc />
    public int EventId => SysmonEventIds.PipeCreated;

    /// <inheritdoc />
    public IEnumerable<Detection> Analyze(EvtxEventRecord record)
    {
        var pipe = SysmonEventData.Get(record.EventData, "PipeName")?.Trim();
        if (string.IsNullOrEmpty(pipe))
        {
            yield break;
        }

        if (AttackToolRegex().IsMatch(pipe))
        {
            yield return Build(record, pipe, "SYSMON_ATTACK_PIPE_17", DetectionSeverity.High,
                $"Named pipe matching a known attack tool default: {pipe}", new[] { "T1559" });
        }
        else if (ImpersonationRegex().IsMatch(pipe))
        {
            yield return Build(record, pipe, "SYSMON_PIPE_IMPERSONATION_17", DetectionSeverity.High,
                $"Fake system named pipe used for privilege escalation: {pipe}", new[] { "T1134.001" });
        }
        else if (RemoteExecRegex().IsMatch(pipe))
        {
            yield return Build(record, pipe, "SYSMON_REMOTE_EXEC_PIPE_17", DetectionSeverity.Medium,
                $"Remote execution tool (PsExec family) was used: {pipe}", new[] { "T1569.002" });
        }
    }

    private static Detection Build(
        EvtxEventRecord record,
        string pipe,
        string ruleId,
        DetectionSeverity severity,
        string description,
        IReadOnlyList<string> mitre) =>
        new(
            DetectionId: Guid.NewGuid().ToString("N"),
            RuleId: ruleId,
            Severity: severity,
            EventId: record.EventId,
            DetectedAt: record.TimeCreated,
            ComputerName: record.Computer,
            UserName: SysmonEventData.Get(record.EventData, "User") ?? record.UserName,
            Description: description,
            MitreTechniques: mitre,
            Evidence: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["RecordId"]     = record.RecordId.ToString(CultureInfo.InvariantCulture),
                ["EventTimeUtc"] = record.TimeCreated.ToString("O", CultureInfo.InvariantCulture),
                ["PipeName"]     = pipe,
                ["Image"]        = SysmonEventData.Get(record.EventData, "Image"),
            });

    [GeneratedRegex(
        @"^\\(?:msagent_[0-9a-f]{2,}|MSSE-[0-9a-f]+-server|postex_(?:ssh_)?[0-9a-f]+|cachedumppipe|lsadump\w*|gsecdump\w*|wceservicepipe|RemCom_communicat\w*|kekeo_tsssp_endpoint|mimikatz\w*)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex AttackToolRegex();

    // 正規のパイプは "\srvsvc"。途中に "\pipe\" を挟んだ名前は、Windows のサービスを
    // 偽のパイプへ接続させて SYSTEM 権限を奪う手口 (Potato 系) で作られる。
    [GeneratedRegex(
        @"^\\.+\\pipe\\(?:srvsvc|spoolss|epmapper|lsarpc|efsrpc|netlogon|samr)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex ImpersonationRegex();

    [GeneratedRegex(
        @"^\\(?:PSEXESVC|PAExec)\w*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex RemoteExecRegex();
}
