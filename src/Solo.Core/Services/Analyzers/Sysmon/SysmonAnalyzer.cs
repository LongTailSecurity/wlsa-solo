using System;
using System.Collections.Generic;
using System.Linq;
using Solo.Core.Models;

namespace Solo.Core.Services.Analyzers.Sysmon;

/// <summary>
/// Top-level Sysmon analyzer. Implements <see cref="ICriticalEventAnalyzer"/>
/// so the existing Phase C-2a orchestrator can dispatch to it via the same
/// per-EventID lookup table. Internally fans out to <see cref="ISysmonSubAnalyzer"/>
/// implementations keyed by Sysmon EID.
/// </summary>
public sealed class SysmonAnalyzer : ICriticalEventAnalyzer
{
    private readonly Dictionary<int, ISysmonSubAnalyzer> _byEventId;
    private readonly HashSet<int> _supportedEventIds;

    /// <summary>Create the analyzer with the default Phase C-2b sub-analyzer set.</summary>
    public SysmonAnalyzer()
        : this(BuildDefaultSubAnalyzers())
    {
    }

    /// <summary>Create the analyzer with explicit sub-analyzers (for tests).</summary>
    public SysmonAnalyzer(IEnumerable<ISysmonSubAnalyzer> subAnalyzers)
    {
        ArgumentNullException.ThrowIfNull(subAnalyzers);

        _byEventId = new Dictionary<int, ISysmonSubAnalyzer>();
        _supportedEventIds = new HashSet<int>();

        foreach (var sub in subAnalyzers)
        {
            // Last-writer-wins per EventID; the registry analyzer also covers
            // 12 / 14 in addition to its primary 13 (handled below).
            _byEventId[sub.EventId] = sub;
            _supportedEventIds.Add(sub.EventId);
        }

        // Registry analyzer handles three EventIDs but only registers under
        // its primary one. Mirror it onto 12 / 14 so the dispatcher routes them.
        if (_byEventId.TryGetValue(SysmonEventIds.RegistryValueSet, out var registry))
        {
            _byEventId[SysmonEventIds.RegistryEvent] = registry;
            _byEventId[SysmonEventIds.RegistryKeyRename] = registry;
            _supportedEventIds.Add(SysmonEventIds.RegistryEvent);
            _supportedEventIds.Add(SysmonEventIds.RegistryKeyRename);
        }
    }

    /// <inheritdoc />
    public IReadOnlySet<int> SupportedEventIds => _supportedEventIds;

    /// <inheritdoc />
    public IEnumerable<Detection> OnRecord(EvtxEventRecord record)
    {
        if (record is null)
        {
            yield break;
        }

        if (!SysmonEventData.IsSysmonRecord(record))
        {
            // Sysmon EventIDs (1, 3, 7, 10, 11, 12, 13, 14, 22) overlap with
            // unrelated providers (e.g. Security 4625 ≠ Sysmon 22). Skip
            // anything that isn't actually from the Sysmon provider.
            yield break;
        }

        if (!_byEventId.TryGetValue(record.EventId, out var sub))
        {
            yield break;
        }

        foreach (var detection in sub.Analyze(record))
        {
            yield return detection;
        }
    }

    /// <inheritdoc />
    public IEnumerable<Detection> Drain() => Array.Empty<Detection>();

    private static IEnumerable<ISysmonSubAnalyzer> BuildDefaultSubAnalyzers() =>
        new ISysmonSubAnalyzer[]
        {
            new ProcessCreateAnalyzer(),
            new NetworkConnectionAnalyzer(),
            new ImageLoadedAnalyzer(),
            new ProcessAccessAnalyzer(),
            new FileCreatedAnalyzer(),
            new RegistryEventAnalyzer(),
            new DnsQueryAnalyzer(),
        };
}
