using System;
using System.Collections.Generic;
using System.Globalization;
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

    /// <summary>
    /// Create the analyzer with explicit sub-analyzers (for tests).
    /// public にしないこと。DI は引数の多い public コンストラクターを選び、未登録の
    /// <see cref="IEnumerable{T}"/> には空の一覧を渡すため、Sysmon の検出がすべて止まる。
    /// </summary>
    internal SysmonAnalyzer(IEnumerable<ISysmonSubAnalyzer> subAnalyzers)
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
            // Sysmon EventIDs (1, 3, 7, 10, 11, 12, 13, 14, 17, 22) overlap with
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
            if (detection.RuleId == DnsQueryAnalyzer.RandomSubdomainRuleId)
            {
                HoldRandomSubdomain(detection);
                continue;
            }

            yield return detection;
        }
    }

    /// <inheritdoc />
    public IEnumerable<Detection> Drain()
    {
        foreach (var group in _randomSubdomains.Values)
        {
            var many = group.Names.Count >= ManySubdomains;
            var evidence = new Dictionary<string, string?>(group.First.Evidence, StringComparer.Ordinal)
            {
                ["QueryCount"] = group.Count.ToString(CultureInfo.InvariantCulture),
                ["DistinctNames"] = group.Names.Count.ToString(CultureInfo.InvariantCulture) + (many ? "+" : string.Empty),
            };
            yield return group.First with
            {
                Severity = many ? DetectionSeverity.Medium : group.First.Severity,
                Description = $"{group.First.Description}, {group.Count} queries",
                Evidence = evidence,
            };
        }

        _randomSubdomains.Clear();
    }

    /// <inheritdoc />
    public void Reset() => _randomSubdomains.Clear();

    /// <summary>
    /// ランダムなサブドメインの検出を、プログラムと親ドメインごとに 1 件へまとめる。
    /// 正規のクラウドは同じ名前に何度もつなぐ。違う名前が次々に出るのは、DNS でデータを
    /// 持ち出す手口に近いので、その場合は Medium のままにする。
    /// </summary>
    private void HoldRandomSubdomain(Detection detection)
    {
        var key = (detection.ComputerName, detection.Evidence["Image"], detection.Evidence["ParentDomain"]);
        if (!_randomSubdomains.TryGetValue(key, out var group))
        {
            _randomSubdomains[key] = group = new RandomSubdomainGroup(detection);
        }

        group.Count++;
        if (group.Names.Count < ManySubdomains)
        {
            group.Names.Add(detection.Evidence["QueryName"] ?? string.Empty);
        }
    }

    private const int ManySubdomains = 20;

    private readonly Dictionary<(string? Computer, string? Image, string? Parent), RandomSubdomainGroup> _randomSubdomains = new();

    private sealed class RandomSubdomainGroup(Detection first)
    {
        public Detection First { get; } = first;

        public int Count { get; set; }

        public HashSet<string> Names { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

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
            new PipeEventAnalyzer(),
        };
}
