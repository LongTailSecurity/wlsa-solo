using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Dapper;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Solo.Core.Live;
using Solo.Core.Models;
using Solo.Core.Storage.Migrations;

namespace Solo.Core.Storage;

/// <summary>
/// SQLite-backed implementation of <see cref="ISoloDatabase"/>. Uses
/// <c>Microsoft.Data.Sqlite</c> for the driver and Dapper for parameter
/// mapping. A short-lived connection is opened per call to keep the
/// implementation thread-safe under WAL.
/// </summary>
/// <remarks>
/// In-memory mode (<c>"Data Source=:memory:"</c>) keeps the database alive only
/// while a single connection is open. To support test scenarios we accept a
/// pre-opened "shared" connection in addition to a connection string; the
/// production path uses the string overload.
/// </remarks>
public sealed class SoloDatabase : ISoloDatabase, IDisposable
{
    private readonly string _connectionString;
    private readonly ILogger<SoloDatabase> _logger;

    /// <summary>
    /// When non-null, all calls borrow this connection instead of opening a
    /// fresh one. Used by tests with <c>:memory:</c> to keep the schema alive.
    /// </summary>
    private readonly SqliteConnection? _sharedConnection;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
    };

    static SoloDatabase()
    {
        // Map snake_case column names (e.g. job_id) onto PascalCase properties (JobId).
        DefaultTypeMap.MatchNamesWithUnderscores = true;
    }

    /// <summary>Production constructor: opens a new connection per call.</summary>
    public SoloDatabase(string connectionString, ILogger<SoloDatabase>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        _connectionString = connectionString;
        _logger = logger ?? NullLogger<SoloDatabase>.Instance;
        _sharedConnection = null;
    }

    /// <summary>
    /// Test-friendly constructor: borrows <paramref name="sharedConnection"/>
    /// for every operation. The caller is responsible for keeping it open.
    /// </summary>
    public SoloDatabase(SqliteConnection sharedConnection, ILogger<SoloDatabase>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(sharedConnection);
        _sharedConnection = sharedConnection;
        _connectionString = sharedConnection.ConnectionString;
        _logger = logger ?? NullLogger<SoloDatabase>.Instance;
    }

    /// <inheritdoc />
    public async Task EnsureSchemaAsync(CancellationToken cancellationToken)
    {
        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await SchemaMigration.ApplyAsync(lease.Connection, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task SaveAnalysisJobAsync(
        AnalysisJob job,
        IReadOnlyList<Detection> detections,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(detections);

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);
        var connection = lease.Connection;

        await using var tx = (SqliteTransaction)await connection
            .BeginTransactionAsync(cancellationToken)
            .ConfigureAwait(false);

        try
        {
            // Upsert job row.
            const string upsertJobSql = @"
INSERT INTO analysis_jobs (
    job_id, file_path, started_at, completed_at,
    records_parsed, critical_events, detection_count, elapsed_ms, status)
VALUES (
    @JobId, @FilePath, @StartedAt, @CompletedAt,
    @RecordsParsed, @CriticalEvents, @DetectionCount, @ElapsedMs, @Status)
ON CONFLICT(job_id) DO UPDATE SET
    file_path = excluded.file_path,
    started_at = excluded.started_at,
    completed_at = excluded.completed_at,
    records_parsed = excluded.records_parsed,
    critical_events = excluded.critical_events,
    detection_count = excluded.detection_count,
    elapsed_ms = excluded.elapsed_ms,
    status = excluded.status;";

            await connection.ExecuteAsync(
                new CommandDefinition(
                    upsertJobSql,
                    new
                    {
                        job.JobId,
                        job.FilePath,
                        StartedAt = job.StartedAt.ToString("O", CultureInfo.InvariantCulture),
                        CompletedAt = job.CompletedAt?.ToString("O", CultureInfo.InvariantCulture),
                        job.RecordsParsed,
                        job.CriticalEvents,
                        job.DetectionCount,
                        ElapsedMs = (long)job.Elapsed.TotalMilliseconds,
                        job.Status,
                    },
                    transaction: tx,
                    cancellationToken: cancellationToken)).ConfigureAwait(false);

            // Replace existing detections for this job.
            await connection.ExecuteAsync(
                new CommandDefinition(
                    "DELETE FROM detections WHERE job_id = @JobId;",
                    new { job.JobId },
                    transaction: tx,
                    cancellationToken: cancellationToken)).ConfigureAwait(false);

            const string insertDetectionSql = @"
INSERT INTO detections (
    detection_id, job_id, rule_id, severity, event_id,
    detected_at, computer_name, user_name, description,
    mitre_techniques, evidence)
VALUES (
    @DetectionId, @JobId, @RuleId, @Severity, @EventId,
    @DetectedAt, @ComputerName, @UserName, @Description,
    @MitreTechniques, @Evidence);";

            foreach (var d in detections)
            {
                await connection.ExecuteAsync(
                    new CommandDefinition(
                        insertDetectionSql,
                        new
                        {
                            d.DetectionId,
                            JobId = job.JobId,
                            d.RuleId,
                            Severity = d.Severity.ToString(),
                            d.EventId,
                            DetectedAt = d.DetectedAt.ToString("O", CultureInfo.InvariantCulture),
                            d.ComputerName,
                            d.UserName,
                            d.Description,
                            MitreTechniques = JsonSerializer.Serialize(d.MitreTechniques, JsonOptions),
                            Evidence = JsonSerializer.Serialize(d.Evidence, JsonOptions),
                        },
                        transaction: tx,
                        cancellationToken: cancellationToken)).ConfigureAwait(false);
            }

            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
            _logger.LogDebug(
                "Persisted job {JobId} with {DetectionCount} detections",
                job.JobId,
                detections.Count);
        }
        catch
        {
            await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    /// <inheritdoc />
    public async Task<AnalysisJob?> GetAnalysisJobAsync(string jobId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);

        const string sql = @"
SELECT job_id, file_path, started_at, completed_at,
       records_parsed, critical_events, detection_count, elapsed_ms, status
FROM analysis_jobs
WHERE job_id = @JobId;";

        var row = await lease.Connection.QuerySingleOrDefaultAsync<JobRow>(
            new CommandDefinition(sql, new { JobId = jobId }, cancellationToken: cancellationToken))
            .ConfigureAwait(false);

        return row is null ? null : ToJob(row);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Detection>> GetDetectionsAsync(string jobId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);

        const string sql = @"
SELECT detection_id, rule_id, severity, event_id, detected_at,
       computer_name, user_name, description, mitre_techniques, evidence
FROM detections
WHERE job_id = @JobId
ORDER BY detected_at ASC;";

        var rows = await lease.Connection.QueryAsync<DetectionRow>(
            new CommandDefinition(sql, new { JobId = jobId }, cancellationToken: cancellationToken))
            .ConfigureAwait(false);

        var result = new List<Detection>();
        foreach (var r in rows)
        {
            result.Add(ToDetection(r));
        }
        return result;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AnalysisJob>> ListAnalysisJobsAsync(int limit, CancellationToken cancellationToken)
    {
        if (limit <= 0)
        {
            limit = 50;
        }

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);

        const string sql = @"
SELECT job_id, file_path, started_at, completed_at,
       records_parsed, critical_events, detection_count, elapsed_ms, status
FROM analysis_jobs
ORDER BY started_at DESC
LIMIT @Limit;";

        var rows = await lease.Connection.QueryAsync<JobRow>(
            new CommandDefinition(sql, new { Limit = limit }, cancellationToken: cancellationToken))
            .ConfigureAwait(false);

        var result = new List<AnalysisJob>();
        foreach (var r in rows)
        {
            result.Add(ToJob(r));
        }
        return result;
    }

    /// <inheritdoc />
    public async Task DeleteAnalysisJobAsync(string jobId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);
        var connection = lease.Connection;

        await using var tx = (SqliteTransaction)await connection
            .BeginTransactionAsync(cancellationToken)
            .ConfigureAwait(false);

        try
        {
            await connection.ExecuteAsync(
                new CommandDefinition(
                    "DELETE FROM detections WHERE job_id = @JobId;",
                    new { JobId = jobId },
                    transaction: tx,
                    cancellationToken: cancellationToken)).ConfigureAwait(false);

            await connection.ExecuteAsync(
                new CommandDefinition(
                    "DELETE FROM analysis_jobs WHERE job_id = @JobId;",
                    new { JobId = jobId },
                    transaction: tx,
                    cancellationToken: cancellationToken)).ConfigureAwait(false);

            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    /// <inheritdoc />
    public async Task SaveMlScoresAsync(
        string jobId,
        IReadOnlyDictionary<string, MlScore> scoresByDetectionId,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);
        ArgumentNullException.ThrowIfNull(scoresByDetectionId);

        if (scoresByDetectionId.Count == 0)
        {
            return;
        }

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);
        var connection = lease.Connection;

        await using var tx = (SqliteTransaction)await connection
            .BeginTransactionAsync(cancellationToken)
            .ConfigureAwait(false);

        try
        {
            // Replace any rows from a previous run for the same job so
            // re-scoring doesn't leave stale entries behind.
            await connection.ExecuteAsync(
                new CommandDefinition(
                    "DELETE FROM detection_ml_scores WHERE job_id = @JobId;",
                    new { JobId = jobId },
                    transaction: tx,
                    cancellationToken: cancellationToken)).ConfigureAwait(false);

            const string insertSql = @"
INSERT INTO detection_ml_scores (
    detection_id, job_id, anomaly_score, behavior_score,
    threat_label, threat_probability, risk_score, overall_score, scored_at)
VALUES (
    @DetectionId, @JobId, @AnomalyScore, @BehaviorScore,
    @ThreatLabel, @ThreatProbability, @RiskScore, @OverallScore, @ScoredAt);";

            var scoredAt = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
            foreach (var kv in scoresByDetectionId)
            {
                var s = kv.Value;
                await connection.ExecuteAsync(
                    new CommandDefinition(
                        insertSql,
                        new
                        {
                            DetectionId = kv.Key,
                            JobId = jobId,
                            s.AnomalyScore,
                            s.BehaviorScore,
                            s.ThreatLabel,
                            s.ThreatProbability,
                            s.RiskScore,
                            s.OverallScore,
                            ScoredAt = scoredAt,
                        },
                        transaction: tx,
                        cancellationToken: cancellationToken)).ConfigureAwait(false);
            }

            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
            _logger.LogDebug(
                "Persisted {Count} ML scores for job {JobId}",
                scoresByDetectionId.Count, jobId);
        }
        catch
        {
            await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, MlScore>> GetMlScoresAsync(
        string jobId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);

        const string sql = @"
SELECT detection_id, anomaly_score, behavior_score,
       threat_label, threat_probability, risk_score, overall_score
FROM detection_ml_scores
WHERE job_id = @JobId;";

        var rows = await lease.Connection.QueryAsync<MlScoreRow>(
            new CommandDefinition(sql, new { JobId = jobId }, cancellationToken: cancellationToken))
            .ConfigureAwait(false);

        var dict = new Dictionary<string, MlScore>(StringComparer.Ordinal);
        foreach (var r in rows)
        {
            dict[r.DetectionId] = new MlScore(
                AnomalyScore: r.AnomalyScore,
                BehaviorScore: r.BehaviorScore,
                ThreatLabel: r.ThreatLabel,
                ThreatProbability: r.ThreatProbability,
                RiskScore: r.RiskScore,
                OverallScore: r.OverallScore);
        }
        return dict;
    }

    /// <inheritdoc />
    public async Task SaveLiveCheckAsync(string jobId, LiveCheck check, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);
        ArgumentNullException.ThrowIfNull(check);

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);
        var connection = lease.Connection;
        await using var tx = (SqliteTransaction)await connection
            .BeginTransactionAsync(cancellationToken)
            .ConfigureAwait(false);

        // 途中で失敗した場合は、コミットされないまま tx が破棄されてロールバックする。
        const string upsertCheckSql = @"
DELETE FROM live_correlations WHERE job_id = @JobId;
INSERT INTO live_checks (job_id, collected_at, os_boot_time, is_elevated, omissions)
VALUES (@JobId, @CollectedAt, @OsBootTime, @IsElevated, @Omissions)
ON CONFLICT(job_id) DO UPDATE SET
    collected_at = excluded.collected_at,
    os_boot_time = excluded.os_boot_time,
    is_elevated = excluded.is_elevated,
    omissions = excluded.omissions;";
        await connection.ExecuteAsync(new CommandDefinition(
            upsertCheckSql,
            new
            {
                JobId = jobId,
                CollectedAt = check.CollectedAtUtc.ToString("O", CultureInfo.InvariantCulture),
                OsBootTime = check.OsBootTimeUtc.ToString("O", CultureInfo.InvariantCulture),
                IsElevated = check.IsElevated ? 1 : 0,
                Omissions = JsonSerializer.Serialize(check.Omissions, JsonOptions),
            },
            transaction: tx,
            cancellationToken: cancellationToken)).ConfigureAwait(false);

        const string insertCorrelationSql = @"
INSERT INTO live_correlations (correlation_id, job_id, source_detection_id, status, summary, facts)
VALUES (@CorrelationId, @JobId, @SourceDetectionId, @Status, @Summary, @Facts);";
        foreach (var c in check.Correlations)
        {
            await connection.ExecuteAsync(new CommandDefinition(
                insertCorrelationSql,
                new
                {
                    c.CorrelationId,
                    JobId = jobId,
                    c.SourceDetectionId,
                    Status = c.Status.ToString(),
                    c.Summary,
                    Facts = JsonSerializer.Serialize(c.Facts, JsonOptions),
                },
                transaction: tx,
                cancellationToken: cancellationToken)).ConfigureAwait(false);
        }

        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<LiveCheck?> GetLiveCheckAsync(string jobId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);

        await using var lease = await OpenAsync(cancellationToken).ConfigureAwait(false);
        var row = await lease.Connection.QuerySingleOrDefaultAsync<LiveCheckRow>(new CommandDefinition(
            "SELECT collected_at, os_boot_time, is_elevated, omissions FROM live_checks WHERE job_id = @JobId;",
            new { JobId = jobId },
            cancellationToken: cancellationToken)).ConfigureAwait(false);
        if (row is null)
        {
            return null;
        }

        var correlations = await lease.Connection.QueryAsync<LiveCorrelationRow>(new CommandDefinition(
            @"SELECT correlation_id, source_detection_id, status, summary, facts
FROM live_correlations WHERE job_id = @JobId ORDER BY rowid;",
            new { JobId = jobId },
            cancellationToken: cancellationToken)).ConfigureAwait(false);

        return new LiveCheck(
            ParseDateTime(row.CollectedAt),
            ParseDateTime(row.OsBootTime),
            row.IsElevated != 0,
            JsonSerializer.Deserialize<List<LiveOmission>>(row.Omissions, JsonOptions) ?? new(),
            correlations.Select(c => new LiveCorrelation(
                c.CorrelationId,
                c.SourceDetectionId,
                Enum.TryParse<LiveStatus>(c.Status, out var status) ? status : LiveStatus.Unknown,
                c.Summary,
                JsonSerializer.Deserialize<Dictionary<string, string?>>(c.Facts, JsonOptions) ?? new())).ToList());
    }

    /// <inheritdoc />
    public void Dispose()
    {
        // We do not own the shared connection — the caller does.
    }

    private async Task<ConnectionLease> OpenAsync(CancellationToken cancellationToken)
    {
        if (_sharedConnection is not null)
        {
            if (_sharedConnection.State != System.Data.ConnectionState.Open)
            {
                await _sharedConnection.OpenAsync(cancellationToken).ConfigureAwait(false);
            }
            return new ConnectionLease(_sharedConnection, ownsConnection: false);
        }

        var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(cancellationToken).ConfigureAwait(false);
        // Foreign keys are off by default in SQLite. Turn them on per-connection.
        await using (var pragma = conn.CreateCommand())
        {
            pragma.CommandText = "PRAGMA foreign_keys=ON;";
            await pragma.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
        return new ConnectionLease(conn, ownsConnection: true);
    }

    private static AnalysisJob ToJob(JobRow row) => new()
    {
        JobId = row.JobId,
        FilePath = row.FilePath,
        StartedAt = ParseDateTime(row.StartedAt),
        CompletedAt = string.IsNullOrEmpty(row.CompletedAt) ? null : ParseDateTime(row.CompletedAt),
        RecordsParsed = row.RecordsParsed,
        CriticalEvents = row.CriticalEvents,
        DetectionCount = row.DetectionCount,
        Elapsed = TimeSpan.FromMilliseconds(row.ElapsedMs),
        Status = row.Status,
    };

    private static Detection ToDetection(DetectionRow row)
    {
        var mitre = JsonSerializer.Deserialize<List<string>>(row.MitreTechniques) ?? new List<string>();
        var evidence = JsonSerializer.Deserialize<Dictionary<string, string?>>(row.Evidence)
                       ?? new Dictionary<string, string?>(StringComparer.Ordinal);

        return new Detection(
            DetectionId: row.DetectionId,
            RuleId: row.RuleId,
            Severity: Enum.Parse<DetectionSeverity>(row.Severity, ignoreCase: true),
            EventId: row.EventId,
            DetectedAt: ParseDateTime(row.DetectedAt),
            ComputerName: row.ComputerName,
            UserName: row.UserName,
            Description: row.Description,
            MitreTechniques: mitre,
            Evidence: evidence);
    }

    private static DateTimeOffset ParseDateTime(string value) =>
        DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

    private sealed class JobRow
    {
        public string JobId { get; set; } = string.Empty;
        public string FilePath { get; set; } = string.Empty;
        public string StartedAt { get; set; } = string.Empty;
        public string? CompletedAt { get; set; }
        public int RecordsParsed { get; set; }
        public int CriticalEvents { get; set; }
        public int DetectionCount { get; set; }
        public long ElapsedMs { get; set; }
        public string Status { get; set; } = "completed";
    }

    private sealed class DetectionRow
    {
        public string DetectionId { get; set; } = string.Empty;
        public string RuleId { get; set; } = string.Empty;
        public string Severity { get; set; } = "Info";
        public int EventId { get; set; }
        public string DetectedAt { get; set; } = string.Empty;
        public string? ComputerName { get; set; }
        public string? UserName { get; set; }
        public string Description { get; set; } = string.Empty;
        public string MitreTechniques { get; set; } = "[]";
        public string Evidence { get; set; } = "{}";
    }

    private sealed class MlScoreRow
    {
        public string DetectionId { get; set; } = string.Empty;
        public double AnomalyScore { get; set; }
        public double BehaviorScore { get; set; }
        public string? ThreatLabel { get; set; }
        public double ThreatProbability { get; set; }
        public double RiskScore { get; set; }
        public double OverallScore { get; set; }
    }

    private sealed class LiveCheckRow
    {
        public string CollectedAt { get; set; } = string.Empty;
        public string OsBootTime { get; set; } = string.Empty;
        public long IsElevated { get; set; }
        public string Omissions { get; set; } = "[]";
    }

    private sealed class LiveCorrelationRow
    {
        public string CorrelationId { get; set; } = string.Empty;
        public string SourceDetectionId { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public string Summary { get; set; } = string.Empty;
        public string Facts { get; set; } = "{}";
    }

    private sealed class ConnectionLease : IAsyncDisposable
    {
        private readonly bool _ownsConnection;

        public ConnectionLease(SqliteConnection connection, bool ownsConnection)
        {
            Connection = connection;
            _ownsConnection = ownsConnection;
        }

        public SqliteConnection Connection { get; }

        public async ValueTask DisposeAsync()
        {
            if (_ownsConnection)
            {
                await Connection.DisposeAsync().ConfigureAwait(false);
            }
        }
    }
}
