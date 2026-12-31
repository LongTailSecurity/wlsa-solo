using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;

namespace Solo.Core.Storage.Migrations;

/// <summary>
/// SQLite schema bootstrap. Phase C-2b shipped v1
/// (<c>analysis_jobs</c>, <c>detections</c>, <c>schema_version</c>);
/// Phase C-3 adds v2 with the <c>detection_ml_scores</c> table for ONNX
/// inference results; v3 adds <c>live_checks</c> and <c>live_correlations</c> for
/// the "is it still going on?" check. <see cref="ApplyAsync"/> is idempotent and forward-only:
/// running it on an older database upgrades it in place.
/// </summary>
public static class SchemaMigration
{
    /// <summary>Current schema version produced by <see cref="ApplyAsync"/>.</summary>
    public const int CurrentVersion = 3;

    /// <summary>Phase C-2b base schema (v1).</summary>
    private const string CreateSchemaSql = @"
CREATE TABLE IF NOT EXISTS analysis_jobs (
  job_id TEXT PRIMARY KEY,
  file_path TEXT NOT NULL,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  records_parsed INTEGER NOT NULL DEFAULT 0,
  critical_events INTEGER NOT NULL DEFAULT 0,
  detection_count INTEGER NOT NULL DEFAULT 0,
  elapsed_ms INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS detections (
  detection_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  event_id INTEGER NOT NULL,
  detected_at TEXT NOT NULL,
  computer_name TEXT,
  user_name TEXT,
  description TEXT NOT NULL,
  mitre_techniques TEXT NOT NULL,
  evidence TEXT NOT NULL,
  FOREIGN KEY (job_id) REFERENCES analysis_jobs(job_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_detections_job_id ON detections(job_id);
CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
CREATE INDEX IF NOT EXISTS idx_jobs_started_at ON analysis_jobs(started_at);

CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY
);
";

    /// <summary>Phase C-3 ML scores table (v2 addition).</summary>
    private const string CreateMlScoresSql = @"
CREATE TABLE IF NOT EXISTS detection_ml_scores (
  detection_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  anomaly_score REAL NOT NULL,
  behavior_score REAL NOT NULL,
  threat_label TEXT,
  threat_probability REAL NOT NULL,
  risk_score REAL NOT NULL,
  overall_score REAL NOT NULL,
  scored_at TEXT NOT NULL,
  FOREIGN KEY (detection_id) REFERENCES detections(detection_id) ON DELETE CASCADE,
  FOREIGN KEY (job_id) REFERENCES analysis_jobs(job_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ml_scores_job_id ON detection_ml_scores(job_id);
CREATE INDEX IF NOT EXISTS idx_ml_scores_overall ON detection_ml_scores(overall_score);
";

    /// <summary>
    /// v3: 「現在の状態チェック」の結果。生の一覧やコマンドラインは保存しない。
    /// live_correlations は detections に連動して消えるため、ジョブを保存し直したら入れ直す必要がある。
    /// </summary>
    private const string CreateLiveCheckSql = @"
CREATE TABLE IF NOT EXISTS live_checks (
  job_id TEXT PRIMARY KEY,
  collected_at TEXT NOT NULL,
  os_boot_time TEXT NOT NULL,
  is_elevated INTEGER NOT NULL,
  omissions TEXT NOT NULL,
  FOREIGN KEY (job_id) REFERENCES analysis_jobs(job_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS live_correlations (
  correlation_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  source_detection_id TEXT NOT NULL,
  status TEXT NOT NULL,
  summary TEXT NOT NULL,
  facts TEXT NOT NULL,
  FOREIGN KEY (job_id) REFERENCES analysis_jobs(job_id) ON DELETE CASCADE,
  FOREIGN KEY (source_detection_id) REFERENCES detections(detection_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_live_correlations_job_id ON live_correlations(job_id);
CREATE INDEX IF NOT EXISTS idx_live_correlations_detection ON live_correlations(source_detection_id);
";

    /// <summary>
    /// Apply the schema (and any future migrations) on <paramref name="connection"/>.
    /// The connection must already be open. WAL mode is enabled here so
    /// concurrent readers (UI, tests) do not block the writer.
    /// </summary>
    public static async Task ApplyAsync(SqliteConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);

        // PRAGMAs first — they cannot run in a transaction.
        await ExecuteAsync(connection, "PRAGMA journal_mode=WAL;", cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, "PRAGMA foreign_keys=ON;", cancellationToken).ConfigureAwait(false);

        await using var tx = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // v1 base schema. CREATE IF NOT EXISTS keeps it safe to re-apply
            // on databases produced by older builds.
            await ExecuteAsync(connection, CreateSchemaSql, cancellationToken, tx).ConfigureAwait(false);

            // v2 (Phase C-3) addition. Idempotent for the same reason — old
            // DBs gain the table on first open without losing existing rows.
            await ExecuteAsync(connection, CreateMlScoresSql, cancellationToken, tx).ConfigureAwait(false);

            await ExecuteAsync(connection, CreateLiveCheckSql, cancellationToken, tx).ConfigureAwait(false);

            await ExecuteAsync(
                connection,
                $"INSERT OR IGNORE INTO schema_version (version) VALUES ({CurrentVersion});",
                cancellationToken,
                tx).ConfigureAwait(false);

            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    private static async Task ExecuteAsync(
        SqliteConnection connection,
        string sql,
        CancellationToken cancellationToken,
        SqliteTransaction? tx = null)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = sql;
        if (tx is not null)
        {
            cmd.Transaction = tx;
        }
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }
}
