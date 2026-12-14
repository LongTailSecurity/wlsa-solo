using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Solo.Core.Ml;
using Solo.Core.Models;
using Solo.Core.Services;
using Solo.Core.Storage;

namespace SoloBench;

/// <summary>
/// Command-line benchmark for Solo.Core's EVTX analyzer. Walks a directory
/// recursively, analyzes every <c>.evtx</c> file, and prints aggregate
/// throughput / detection metrics. Used to sanity-check Phase C-2a/C-2b/C-3
/// against the EVTX-ATTACK-SAMPLES corpus (~67 MB / 278 files).
/// </summary>
internal static class Program
{
    private const int DefaultMaxFileSizeMb = 256;

    private static async Task<int> Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine(
                "Usage: SoloBench <evtx-root-directory> [--csv <output.csv>] " +
                "[--db <output.db>] [--ml | --no-ml]");
            return 64;
        }

        var root = Path.GetFullPath(args[0]);
        if (!Directory.Exists(root))
        {
            Console.Error.WriteLine($"[bench] Directory not found: {root}");
            return 66;
        }

        string? csvPath = null;
        string? dbPath = null;
        // ML default: enabled. Pass --no-ml to opt out.
        var enableMl = true;
        for (var i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--csv" when i + 1 < args.Length:
                    csvPath = Path.GetFullPath(args[++i]);
                    break;
                case "--db" when i + 1 < args.Length:
                    dbPath = Path.GetFullPath(args[++i]);
                    break;
                case "--ml":
                    enableMl = true;
                    break;
                case "--no-ml":
                    enableMl = false;
                    break;
            }
        }

        var files = Directory
            .EnumerateFiles(root, "*.evtx", SearchOption.AllDirectories)
            .Where(p => new FileInfo(p).Length <= DefaultMaxFileSizeMb * 1024L * 1024L)
            .ToList();
        var totalSize = files.Sum(p => new FileInfo(p).Length);

        Console.WriteLine($"[bench] Files: {files.Count}, Total size: {FormatMb(totalSize):F1} MB");

        // Phase C-3: optional ML inference. We construct it eagerly so we can
        // print a clean "enabled / disabled" line up front rather than after
        // the first detection. The instance is shared across all files.
        // Concrete type so we can access LoadedModels for diagnostics.
        OnnxThreatModelInference? mlInference = null;
        long mlInitMs = 0;
        if (enableMl)
        {
            var mlSw = Stopwatch.StartNew();
            mlInference = new OnnxThreatModelInference(new MlFeatureExtractor());
            mlSw.Stop();
            mlInitMs = mlSw.ElapsedMilliseconds;
            if (mlInference.IsAvailable)
            {
                Console.WriteLine(
                    $"[bench] ML inference: enabled ({mlInference.LoadedModels.Count} models loaded in {mlInitMs}ms)");
                foreach (var m in mlInference.LoadedModels)
                {
                    Console.WriteLine($"[bench]   {m.LogicalName}: {m.FileSizeBytes / 1024} KB");
                }
            }
            else
            {
                Console.WriteLine(
                    "[bench] ML inference: disabled (models not found in Resources/Models)");
                mlInference.Dispose();
                mlInference = null;
                enableMl = false;
            }
        }
        else
        {
            Console.WriteLine("[bench] ML inference: disabled (--no-ml)");
        }

        ISoloDatabase? database = null;
        if (dbPath is not null)
        {
            // Replace any pre-existing file so the bench reflects a clean run.
            if (File.Exists(dbPath))
            {
                File.Delete(dbPath);
            }
            Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);
            database = new SoloDatabase($"Data Source={dbPath}");
            await database.EnsureSchemaAsync(CancellationToken.None).ConfigureAwait(false);
            Console.WriteLine($"[bench] DB: {dbPath}");
        }

        var analyzer = EvtxAnalyzer.CreateDefault(database: database, mlInference: mlInference);
        var allDetections = new List<Detection>();
        long totalRecords = 0;
        var failures = 0;
        var jobIds = new List<string>();

        var sw = Stopwatch.StartNew();
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
            Console.WriteLine("[bench] Cancellation requested");
        };

        foreach (var file in files)
        {
            try
            {
                var result = await analyzer.AnalyzeAsync(
                    new EvtxAnalysisRequest
                    {
                        FilePath = file,
                        OutputDir = Path.GetTempPath(),
                        EnableMl = enableMl,
                    },
                    cts.Token).ConfigureAwait(false);

                totalRecords += result.RecordsParsed;
                allDetections.AddRange(result.Detections);
                jobIds.Add(result.JobId);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("[bench] Aborted by user");
                break;
            }
            catch (Exception ex)
            {
                failures++;
                Console.Error.WriteLine($"[bench] FAILED {Truncate(file, 80)}: {ex.GetType().Name}: {ex.Message}");
            }
        }
        sw.Stop();

        // ---- Aggregate metrics ----
        var coverage = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var d in allDetections)
        {
            foreach (var t in d.MitreTechniques)
            {
                coverage[t] = coverage.TryGetValue(t, out var n) ? n + 1 : 1;
            }
        }

        var bySeverity = allDetections
            .GroupBy(d => d.Severity)
            .ToDictionary(g => g.Key, g => g.Count());

        Console.WriteLine($"[bench] Records parsed: {totalRecords:N0}");
        Console.WriteLine($"[bench] Detections: {allDetections.Count:N0}");
        Console.WriteLine($"[bench]   Critical: {bySeverity.GetValueOrDefault(DetectionSeverity.Critical):N0}");
        Console.WriteLine($"[bench]   High:     {bySeverity.GetValueOrDefault(DetectionSeverity.High):N0}");
        Console.WriteLine($"[bench]   Medium:   {bySeverity.GetValueOrDefault(DetectionSeverity.Medium):N0}");
        Console.WriteLine($"[bench]   Low:      {bySeverity.GetValueOrDefault(DetectionSeverity.Low):N0}");
        Console.WriteLine($"[bench]   Info:     {bySeverity.GetValueOrDefault(DetectionSeverity.Info):N0}");

        if (coverage.Count > 0)
        {
            var topTen = coverage
                .OrderByDescending(kv => kv.Value)
                .Take(10)
                .Select(kv => $"{kv.Key}={kv.Value}");
            Console.WriteLine($"[bench] MITRE coverage (top 10): {string.Join(", ", topTen)}");
        }
        else
        {
            Console.WriteLine("[bench] MITRE coverage: (none)");
        }

        if (failures > 0)
        {
            Console.WriteLine($"[bench] Failures: {failures}");
        }

        var avgMs = files.Count == 0 ? 0 : sw.ElapsedMilliseconds / (double)files.Count;
        var throughputMbps = sw.Elapsed.TotalSeconds > 0
            ? FormatMb(totalSize) / sw.Elapsed.TotalSeconds
            : 0;
        Console.WriteLine($"[bench] Elapsed: {sw.Elapsed.TotalSeconds:F1} s (avg {avgMs:F0} ms/file)");
        Console.WriteLine($"[bench] Throughput: {throughputMbps:F2} MB/s");

        // ---- ML metrics (Phase C-3) ----
        if (enableMl && allDetections.Count > 0)
        {
            var withMl = allDetections.Count(d => d.Evidence.ContainsKey("ml_overall"));
            Console.WriteLine($"[bench] ML scored: {withMl} / {allDetections.Count} detections");

            var bins = new Dictionary<string, int>
            {
                [">0.8"] = 0,
                ["0.5-0.8"] = 0,
                ["0.2-0.5"] = 0,
                ["<0.2"] = 0,
            };
            var sumOverall = 0.0;
            foreach (var d in allDetections)
            {
                if (!d.Evidence.TryGetValue("ml_overall", out var raw) || raw is null)
                {
                    continue;
                }
                if (!double.TryParse(raw, System.Globalization.NumberStyles.Float,
                        System.Globalization.CultureInfo.InvariantCulture, out var s))
                {
                    continue;
                }
                sumOverall += s;
                if (s > 0.8) bins[">0.8"]++;
                else if (s >= 0.5) bins["0.5-0.8"]++;
                else if (s >= 0.2) bins["0.2-0.5"]++;
                else bins["<0.2"]++;
            }

            Console.WriteLine("[bench] ML overall score distribution:");
            foreach (var kv in bins)
            {
                Console.WriteLine($"[bench]   {kv.Key,-7}: {kv.Value}");
            }
            if (withMl > 0)
            {
                Console.WriteLine($"[bench] ML overall avg: {sumOverall / withMl:F3}");
            }

            // Top threat label distribution.
            var labels = allDetections
                .Where(d => d.Evidence.ContainsKey("ml_threat_label"))
                .GroupBy(d => d.Evidence["ml_threat_label"] ?? "(null)")
                .Select(g => (Label: g.Key, Count: g.Count()))
                .OrderByDescending(t => t.Count)
                .Take(5);
            Console.WriteLine("[bench] ML threat label top 5:");
            foreach (var (label, count) in labels)
            {
                Console.WriteLine($"[bench]   {label,-25} : {count}");
            }
        }

        if (csvPath is not null)
        {
            var exporter = new Solo.Core.Services.Export.CsvExporter();
            var rows = await exporter.ExportAsync(allDetections, csvPath, cts.Token).ConfigureAwait(false);
            Console.WriteLine($"[bench] CSV exported: {csvPath} ({rows} rows)");
        }

        if (database is not null)
        {
            var jobs = await database.ListAnalysisJobsAsync(int.MaxValue, CancellationToken.None).ConfigureAwait(false);
            Console.WriteLine($"[bench] DB jobs persisted: {jobs.Count}");

            // Aggregate ML rows across all jobs we ran.
            var totalMlRows = 0;
            foreach (var jid in jobIds)
            {
                var stored = await database.GetMlScoresAsync(jid, CancellationToken.None).ConfigureAwait(false);
                totalMlRows += stored.Count;
            }
            if (totalMlRows > 0)
            {
                Console.WriteLine($"[bench] DB detection_ml_scores rows: {totalMlRows}");
            }
            (database as IDisposable)?.Dispose();
        }

        mlInference?.Dispose();

        return failures > 0 ? 1 : 0;
    }

    private static double FormatMb(long bytes) => bytes / 1024.0 / 1024.0;

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : "..." + s.Substring(s.Length - max + 3);
}
