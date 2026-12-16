using System.Globalization;
using Microsoft.Data.Sqlite;
using WPShield.Evidence;

namespace WPShield.Analyst;

/// <summary>How a run ended. Every one except <see cref="Completed"/> says the report is not a complete analysis.</summary>
internal static class ReportStatus
{
    public const string Running = "running";
    public const string Completed = "completed";
    /// <summary>
    /// The run used all its tool calls, so the answer comes from one last turn without tools (ADR 0010, amendment 6).
    /// Every view shows it under WPShield's own notice, never as a complete analysis.
    /// </summary>
    public const string Partial = "partial";
    /// <summary>The output cap cut the final answer.</summary>
    public const string Truncated = "truncated";
    /// <summary>The model declined (<c>stop_reason: refusal</c>).</summary>
    public const string Refused = "refused";
    /// <summary>A bound stopped the run and no answer was kept: the daily input tokens, the context, or a last turn that gave none.</summary>
    public const string Stopped = "stopped";
    public const string TimedOut = "timeout";
    public const string Cancelled = "cancelled";
    public const string Failed = "failed";
}

internal sealed record AnalystReportToolCall(int Sequence, string Name, string Arguments, bool IsError);

/// <summary>One stored report. <see cref="Text"/> is already cleaned and bounded.</summary>
internal sealed record AnalystReport(
    long Id,
    DateTimeOffset Started,
    DateTimeOffset? Finished,
    string Provider,
    bool OperatorPays,
    string Model,
    string? AnsweredBy,
    string Role,
    string? Subject,
    string? Question,
    string Language,
    string Status,
    string? StopReason,
    string? Bound,
    string? RefusalCategory,
    string? RefusalExplanation,
    bool FellBack,
    long InputTokens,
    long OutputTokens,
    string? Error,
    string Text,
    bool TextTruncated,
    IReadOnlyList<AnalystReportToolCall> ToolCalls,
    long ConversationId,
    int Turn)
{
    public bool Spanish => Language == "es";

    public IReadOnlyList<OllamaContextReading> OllamaContext { get; init; } = [];
}

/// <summary>The first retained question and start time, and the status of the latest retained turn.</summary>
internal sealed record AnalystConversationSummary(long Id, string? FirstQuestion, DateTimeOffset Started, int TurnCount,
    string LatestStatus, bool EarlierTurnsRemoved)
{
    /// <summary>The latest turn is a daily review that never got some of its readings (ADR 0010, amendment 15).</summary>
    public bool MissingReadings { get; init; }
}

/// <param name="Runs">Runs started this UTC day, on any provider, whatever their outcome.</param>
/// <param name="InputTokens">Input tokens spent this UTC day on providers the operator pays.</param>
internal sealed record AnalystUsage(int Runs, long InputTokens, DateTimeOffset DayStart);

/// <summary>What a run is started with.</summary>
internal sealed record ReportStart(DateTimeOffset Started, string Provider, bool OperatorPays, string Model, AnalystRole Role,
    string? Subject, string? Question, string Language);

/// <summary>How a run ended.</summary>
internal sealed record ReportEnd(DateTimeOffset Finished, string Status, string? StopReason = null, string? Bound = null,
    string? RefusalCategory = null, string? RefusalExplanation = null, string? Error = null, string? Text = null);

/// <summary>
/// The analyst's reports (ADR 0010, section 9), in their own SQLite file beside the evidence store:
/// the evidence store holds what was observed, this file holds what a model thought about it. Keeping
/// them apart also leaves the evidence store's one-writer rule intact.
/// </summary>
/// <remarks>
/// <para>
/// <b>Never creates the directory.</b> It lives in the evidence directory that <c>wpshield install</c>
/// creates with replaced permissions; a directory created here would inherit <c>ProgramData</c>'s, which
/// every local user can read. The message for a missing directory is the evidence store's own.
/// </para>
/// <para>
/// A run's row is written when it starts and updated as it goes, so a run that fails, times out or is
/// cancelled still counts against the day's budgets with every token it spent.
/// </para>
/// </remarks>
internal sealed class AnalystReportStore : IDisposable
{
    public const string FileName = "wpshield-analyst.db";
    public const int SchemaVersion = 3;
    public const int MaxReports = 1000;
    public const int MaxArgumentChars = 2000;
    public static readonly TimeSpan Retention = TimeSpan.FromDays(90);

    private readonly SqliteConnection connection;
    private long schemaVersion = SchemaVersion;

    private bool LegacySchema => schemaVersion == 1;

    private AnalystReportStore(SqliteConnection connection, bool readOnly)
    {
        this.connection = connection;
        ReadOnly = readOnly;
    }

    public bool ReadOnly { get; }

    /// <summary>The report file in the same directory as the evidence store at <paramref name="evidenceStorePath"/>.</summary>
    public static string PathBeside(string evidenceStorePath) =>
        Path.Combine(Path.GetDirectoryName(Path.GetFullPath(evidenceStorePath))!, FileName);

    /// <summary>Opens the store to write a report, creating the file (never the directory) the first time.</summary>
    public static AnalystReportStore Open(string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (directory is null || !Directory.Exists(directory))
            throw new DirectoryNotFoundException(EvidenceStore.MissingDirectoryMessage(directory));
        var store = new AnalystReportStore(Connect(path, SqliteOpenMode.ReadWriteCreate), readOnly: false);
        try
        {
            store.Migrate();
            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    /// <summary>Opens the store to read reports, or returns null when no report has ever been written.</summary>
    public static AnalystReportStore? OpenReadOnly(string path)
    {
        if (!File.Exists(path)) return null;
        var store = new AnalystReportStore(Connect(path, SqliteOpenMode.ReadOnly), readOnly: true);
        try
        {
            var version = store.Scalar<long>("PRAGMA user_version;");
            if (version is < 1 or > SchemaVersion)
                throw new InvalidDataException($"The analyst's report store has schema {version}; this build reads schemas 1 through {SchemaVersion}.");
            store.schemaVersion = version;
            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    private static SqliteConnection Connect(string path, SqliteOpenMode mode)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = mode,
            Cache = SqliteCacheMode.Private,
            Pooling = false,
            DefaultTimeout = 5
        }.ToString());
        try
        {
            connection.Open();
            using var pragma = connection.CreateCommand();
            pragma.CommandText = "PRAGMA busy_timeout = 5000;";
            pragma.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private void Migrate()
    {
        if (Scalar<long>("PRAGMA user_version;") == SchemaVersion) return;
        using var transaction = connection.BeginTransaction();
        var version = Scalar<long>("PRAGMA user_version;", transaction);
        if (version == SchemaVersion) return;
        if (version > SchemaVersion)
            throw new InvalidDataException($"The analyst's report store has schema {version}, newer than this build ({SchemaVersion}).");
        if (version < 2) MigrateConversations(transaction);
        Execute("""
            CREATE TABLE ollama_context (
                id INTEGER PRIMARY KEY,
                report_id INTEGER NOT NULL,
                estimated_tokens INTEGER NOT NULL,
                reported_tokens INTEGER NOT NULL,
                output_reserve INTEGER NOT NULL,
                thinking TEXT NOT NULL);
            CREATE INDEX ix_ollama_context_report ON ollama_context(report_id, id);
            PRAGMA user_version = 3;
            """, transaction);
        transaction.Commit();
    }

    private void MigrateConversations(SqliteTransaction transaction)
    {
        Execute("""
            CREATE TABLE IF NOT EXISTS reports(
                id INTEGER PRIMARY KEY,
                started_ts INTEGER NOT NULL,
                finished_ts INTEGER,
                provider TEXT NOT NULL,
                operator_pays INTEGER NOT NULL,
                model TEXT NOT NULL,
                answered_by TEXT,
                role TEXT NOT NULL,
                subject TEXT,
                question TEXT,
                language TEXT NOT NULL,
                status TEXT NOT NULL,
                stop_reason TEXT,
                bound TEXT,
                refusal_category TEXT,
                refusal_explanation TEXT,
                fell_back INTEGER NOT NULL DEFAULT 0,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                text TEXT NOT NULL DEFAULT '',
                text_truncated INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS ix_reports_started ON reports(started_ts);
            CREATE TABLE IF NOT EXISTS tool_calls(
                id INTEGER PRIMARY KEY,
                report_id INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                name TEXT NOT NULL,
                arguments TEXT NOT NULL,
                is_error INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_tool_calls_report ON tool_calls(report_id, seq);
            """, transaction);
        // Keep each old row and its tool calls. The sequence prevents a fully pruned conversation's ID
        // from being reused by a new report after SQLite would otherwise reuse the highest rowid.
        Execute("""
            ALTER TABLE reports ADD COLUMN conversation_id INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE reports ADD COLUMN turn INTEGER NOT NULL DEFAULT 1;
            UPDATE reports SET conversation_id = id;
            CREATE UNIQUE INDEX ix_reports_conversation ON reports(conversation_id, turn);
            CREATE TABLE conversations(id INTEGER PRIMARY KEY, last_turn INTEGER NOT NULL);
            INSERT INTO conversations(id, last_turn) SELECT id, 1 FROM reports;
            CREATE TABLE report_sequence(last_id INTEGER NOT NULL);
            INSERT INTO report_sequence(last_id) SELECT COALESCE(MAX(id), 0) FROM reports;
            """, transaction);
    }

    // ---------------------------------------------------------------------------------------------
    //  Writing a run
    // ---------------------------------------------------------------------------------------------

    /// <summary>Records a run as started, before anything is sent, then prunes so at most 1,000 reports remain.</summary>
    public long Begin(ReportStart start, long? conversationId = null)
    {
        ThrowIfReadOnly();
        using var transaction = connection.BeginTransaction();
        var id = Scalar<long>("UPDATE report_sequence SET last_id = last_id + 1 RETURNING last_id;", transaction);
        var turn = 1L;
        if (conversationId is { } existing)
        {
            // Pruning uses time. Retain the last allocated turn number even if timestamps arrived out of order.
            turn = Scalar<long>("""
                UPDATE conversations SET last_turn = last_turn + 1 WHERE id = $id AND EXISTS (
                    SELECT 1 FROM reports WHERE conversation_id = $id AND started_ts >= $cutoff)
                RETURNING last_turn;
                """, transaction, ("$id", existing), ("$cutoff", ToMs(start.Started - Retention)));
            if (turn == 0) throw new AnalystConversationUnavailableException(existing);
        }
        else
        {
            Execute("INSERT INTO conversations(id, last_turn) VALUES ($id, 1);", transaction, ("$id", id));
        }
        Execute("""
            INSERT INTO reports(id, started_ts, provider, operator_pays, model, role, subject, question, language, status, conversation_id, turn)
            VALUES ($id, $ts, $provider, $pays, $model, $role, $subject, $question, $language, $status, $conversation, $turn);
            """, transaction,
            ("$id", id), ("$ts", ToMs(start.Started)), ("$provider", ReportText.Line(start.Provider, 40)), ("$pays", start.OperatorPays ? 1 : 0),
            ("$model", ReportText.Line(start.Model, 100)), ("$role", AnalystPrompts.RoleName(start.Role)),
            ("$subject", start.Subject is null ? null : ReportText.Line(start.Subject, 100)),
            ("$question", start.Question is null ? null : ReportText.Line(start.Question, AnalystLimits.MaxQuestionChars)),
            ("$language", ReportText.Line(start.Language, 8)), ("$status", ReportStatus.Running),
            ("$conversation", conversationId ?? id), ("$turn", turn));
        Prune(start.Started, transaction);
        transaction.Commit();
        return id;
    }

    /// <summary>Adds one turn's tokens and the model that answered it, as soon as the turn returns.</summary>
    public void AddTurn(long id, ProviderTurn turn)
    {
        ThrowIfReadOnly();
        using var transaction = connection.BeginTransaction();
        Execute("""
            UPDATE reports SET input_tokens = input_tokens + $in, output_tokens = output_tokens + $out,
                answered_by = $model, fell_back = MAX(fell_back, $fell) WHERE id = $id;
            """, transaction, ("$in", turn.InputTokens), ("$out", turn.OutputTokens), ("$model", ReportText.Line(turn.Model, 100)),
            ("$fell", turn.FellBack ? 1 : 0), ("$id", id));
        if (turn.OllamaContext is { } context)
            Execute("""
                INSERT INTO ollama_context(report_id, estimated_tokens, reported_tokens, output_reserve, thinking)
                SELECT $id, $estimate, $reported, $reserve, $think FROM reports WHERE id = $id;
                """, transaction, ("$id", id), ("$estimate", context.EstimatedInputTokens), ("$reported", context.ReportedInputTokens),
                ("$reserve", context.OutputReserve), ("$think", ReportText.Line(context.Thinking, 80)));
        transaction.Commit();
    }

    public void AddToolCall(long id, int sequence, string name, string arguments, bool isError)
    {
        ThrowIfReadOnly();
        Execute("INSERT INTO tool_calls(report_id, seq, name, arguments, is_error) VALUES ($id, $seq, $name, $args, $err);", null,
            ("$id", id), ("$seq", sequence), ("$name", ReportText.Line(name, 64)), ("$args", ReportText.Line(arguments, MaxArgumentChars)),
            ("$err", isError ? 1 : 0));
    }

    public void Finish(long id, ReportEnd end)
    {
        ThrowIfReadOnly();
        var (text, truncated) = ReportText.Clean(end.Text);
        Execute("""
            UPDATE reports SET finished_ts = $ts, status = $status, stop_reason = $stop, bound = $bound,
                refusal_category = $category, refusal_explanation = $explanation, error = $error,
                text = $text, text_truncated = $truncated WHERE id = $id;
            """, null,
            ("$ts", ToMs(end.Finished)), ("$status", end.Status), ("$stop", end.StopReason is null ? null : ReportText.Line(end.StopReason, 40)),
            ("$bound", end.Bound is null ? null : ReportText.Line(end.Bound, 200)),
            ("$category", end.RefusalCategory is null ? null : ReportText.Line(end.RefusalCategory, 60)),
            ("$explanation", end.RefusalExplanation is null ? null : ReportText.Line(end.RefusalExplanation, 500)),
            ("$error", end.Error is null ? null : ReportText.Line(end.Error, 600)),
            ("$text", text), ("$truncated", truncated ? 1 : 0), ("$id", id));
    }

    /// <summary>Removes reports older than 90 days, then all but the newest 1,000, with their tool calls.</summary>
    public void Prune(DateTimeOffset now)
    {
        ThrowIfReadOnly();
        using var transaction = connection.BeginTransaction();
        Prune(now, transaction);
        transaction.Commit();
    }

    private void Prune(DateTimeOffset now, SqliteTransaction transaction)
    {
        Execute("DELETE FROM reports WHERE started_ts < $cutoff;", transaction, ("$cutoff", ToMs(now - Retention)));
        Execute("DELETE FROM reports WHERE id NOT IN (SELECT id FROM reports ORDER BY started_ts DESC, id DESC LIMIT $max);", transaction,
            ("$max", MaxReports));
        Execute("DELETE FROM tool_calls WHERE report_id NOT IN (SELECT id FROM reports);", transaction);
        Execute("DELETE FROM ollama_context WHERE report_id NOT IN (SELECT id FROM reports);", transaction);
        Execute("DELETE FROM conversations WHERE id NOT IN (SELECT conversation_id FROM reports);", transaction);
    }

    // ---------------------------------------------------------------------------------------------
    //  Reading
    // ---------------------------------------------------------------------------------------------

    /// <summary>Today's usage, by the UTC day, which is the day the budgets count.</summary>
    public AnalystUsage UsageOn(DateTimeOffset now)
    {
        var day = new DateTimeOffset(now.UtcDateTime.Date, TimeSpan.Zero);
        var from = ToMs(day);
        var to = ToMs(day.AddDays(1));
        var runs = Scalar<long>("SELECT COUNT(*) FROM reports WHERE started_ts >= $from AND started_ts < $to;", null, ("$from", from), ("$to", to));
        var tokens = Scalar<long>("SELECT COALESCE(SUM(input_tokens), 0) FROM reports WHERE operator_pays = 1 AND started_ts >= $from AND started_ts < $to;",
            null, ("$from", from), ("$to", to));
        return new AnalystUsage((int)runs, tokens, day);
    }

    public IReadOnlyList<AnalystReport> Recent(int count) =>
        ReadReports("SELECT id FROM reports ORDER BY started_ts DESC, id DESC LIMIT $n;", ("$n", Math.Clamp(count, 1, MaxReports)));

    public IReadOnlyList<AnalystConversationSummary> Conversations(int last)
    {
        var sql = LegacySchema
            ? """
                SELECT id, question, started_ts, 1, status, 1, id, role FROM reports
                ORDER BY started_ts DESC, id DESC LIMIT $n;
                """
            : """
                WITH ranked AS (
                    SELECT conversation_id, question, started_ts, turn,
                        FIRST_VALUE(status) OVER latest AS latest_status,
                        FIRST_VALUE(started_ts) OVER latest AS latest_started,
                        FIRST_VALUE(reports.id) OVER latest AS latest_id,
                        FIRST_VALUE(role) OVER latest AS latest_role,
                        COUNT(*) OVER conversation AS total,
                        last_turn,
                        ROW_NUMBER() OVER (PARTITION BY conversation_id ORDER BY turn) AS first
                    FROM reports JOIN conversations ON conversations.id = reports.conversation_id
                    WINDOW conversation AS (PARTITION BY conversation_id),
                        latest AS (PARTITION BY conversation_id ORDER BY turn DESC)
                )
                SELECT conversation_id, question, started_ts, total, latest_status, last_turn, latest_id, latest_role FROM ranked
                WHERE first = 1 ORDER BY latest_started DESC, latest_id DESC LIMIT $n;
                """;
        using var command = Command(sql, null, ("$n", Math.Clamp(last, 1, MaxReports)));
        using var reader = command.ExecuteReader();
        var list = new List<AnalystConversationSummary>();
        while (reader.Read())
        {
            var count = reader.GetInt32(3);
            var status = reader.GetString(4);
            list.Add(new(reader.GetInt64(0), reader.IsDBNull(1) ? null : reader.GetString(1), FromMs(reader.GetInt64(2)),
                count, status, reader.GetInt64(5) > count)
            {
                MissingReadings = status is ReportStatus.Completed or ReportStatus.Partial or ReportStatus.Truncated &&
                    MissesReadings(reader.GetInt64(6), reader.GetString(7), null)
            });
        }
        return list;
    }

    public IReadOnlyList<AnalystReport> Turns(long conversationId) => ReadReports(LegacySchema
        ? "SELECT id FROM reports WHERE id = $id LIMIT $n;"
        : "SELECT id FROM reports WHERE conversation_id = $id ORDER BY turn LIMIT $n;",
        ("$id", conversationId), ("$n", MaxReports));

    /// <summary>Reads only the text eligible for the next prompt. The extra row detects omitted turns.</summary>
    public AnalystConversationContext History(long conversationId, DateTimeOffset now)
    {
        var sql = LegacySchema
            ? "SELECT question, text, 1, 1, status, COALESCE(text_truncated, 0), id, role FROM reports WHERE id = $id AND started_ts >= $cutoff LIMIT $n;"
            : """
                SELECT question, text, COUNT(*) OVER (), last_turn, status, COALESCE(text_truncated, 0), reports.id, role
                FROM reports JOIN conversations ON conversations.id = reports.conversation_id
                WHERE conversation_id = $id AND started_ts >= $cutoff ORDER BY turn DESC LIMIT $n;
                """;
        using var command = Command(sql, null, ("$id", conversationId), ("$cutoff", ToMs(now - Retention)),
            ("$n", AnalystPrompts.MaxEarlierTurns + 1));
        using var reader = command.ExecuteReader();
        if (!reader.Read()) throw new AnalystConversationUnavailableException(conversationId);

        var earlierTurnsRemoved = reader.GetInt64(3) > reader.GetInt64(2);
        var turns = new List<AnalystConversationTurn>();
        do
        {
            turns.Add(new(reader.IsDBNull(0) ? null : reader.GetString(0), reader.GetString(1),
                // A text cut when it was stored, or a daily review that never got some of its readings, is as incomplete
                // as a run that reached a limit.
                reader.GetString(4) is ReportStatus.Partial or ReportStatus.Truncated || reader.GetInt64(5) != 0 ||
                MissesReadings(reader.GetInt64(6), reader.GetString(7), null)));
        } while (reader.Read());
        turns.Reverse();
        return new(conversationId, turns.AsReadOnly(), earlierTurnsRemoved);
    }

    private IReadOnlyList<AnalystReport> ReadReports(string sql, params (string Name, object? Value)[] parameters)
    {
        using var transaction = connection.BeginTransaction(deferred: true);
        var ids = new List<long>();
        using (var command = Command(sql, transaction, parameters))
        using (var reader = command.ExecuteReader())
            while (reader.Read()) ids.Add(reader.GetInt64(0));
        var reports = ids.Select(id => Get(id, transaction)!).ToArray();
        transaction.Commit();
        return reports;
    }

    public int Count() => (int)Scalar<long>("SELECT COUNT(*) FROM reports;");

    public DateTimeOffset? LatestStarted()
    {
        using var command = Command("SELECT started_ts FROM reports ORDER BY started_ts DESC, id DESC LIMIT 1;", null);
        return command.ExecuteScalar() is long timestamp ? FromMs(timestamp) : null;
    }

    /// <summary>The newest report of a role that holds an answer, even a partial or a cut one: a run that failed or was cancelled reviewed nothing.</summary>
    public (DateTimeOffset Started, bool Complete)? LatestAnswered(AnalystRole role)
    {
        using var command = Command("""
            SELECT started_ts, status, id FROM reports WHERE role = $role AND status IN ($completed, $partial, $truncated)
            ORDER BY started_ts DESC, id DESC LIMIT 1;
            """, null, ("$role", AnalystPrompts.RoleName(role)), ("$completed", ReportStatus.Completed), ("$partial", ReportStatus.Partial),
            ("$truncated", ReportStatus.Truncated));
        using var reader = command.ExecuteReader();
        if (!reader.Read()) return null;
        // A daily review that never got some of its readings is not complete, whatever the run's status says.
        return (FromMs(reader.GetInt64(0)), reader.GetString(1) == ReportStatus.Completed &&
            !MissesReadings(reader.GetInt64(2), AnalystPrompts.RoleName(role), null));
    }

    public (long Id, IReadOnlyList<OllamaContextReading> Readings)? LatestOllamaContext(string model)
    {
        if (schemaVersion < 3) return null;
        using var transaction = connection.BeginTransaction(deferred: true);
        var id = Scalar<long>("""
            SELECT id FROM reports WHERE provider = 'ollama' AND model = $model
                AND EXISTS (SELECT 1 FROM ollama_context WHERE report_id = reports.id)
            ORDER BY started_ts DESC, id DESC LIMIT 1;
            """, transaction, ("$model", model));
        return id == 0 ? null : (id, ReadOllamaContext(id, transaction));
    }

    private IReadOnlyList<OllamaContextReading> ReadOllamaContext(long id, SqliteTransaction? transaction)
    {
        if (schemaVersion < 3) return [];
        using var command = Command("""
            SELECT estimated_tokens, reported_tokens, output_reserve, thinking
            FROM ollama_context WHERE report_id = $id ORDER BY id LIMIT $max;
            """, transaction, ("$id", id), ("$max", AnalystSettings.ToolCallCeiling + 1));
        using var reader = command.ExecuteReader();
        var readings = new List<OllamaContextReading>();
        while (reader.Read()) readings.Add(new(reader.GetInt32(0), reader.GetInt64(1), reader.GetInt32(2), reader.GetString(3)));
        return readings;
    }

    public AnalystReport? Get(long id) => Get(id, null);

    private List<AnalystReportToolCall> ToolCalls(long id, SqliteTransaction? transaction)
    {
        var calls = new List<AnalystReportToolCall>();
        using var command = Command("SELECT seq, name, arguments, is_error FROM tool_calls WHERE report_id = $id ORDER BY seq;", transaction, ("$id", id));
        using var reader = command.ExecuteReader();
        while (reader.Read())
            calls.Add(new(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetInt64(3) != 0));
        return calls;
    }

    /// <summary>Whether a daily review never got some of its planned readings (ADR 0010, amendment 15). False for every other role.</summary>
    private bool MissesReadings(long id, string role, SqliteTransaction? transaction) =>
        role == AnalystPrompts.RoleName(AnalystRole.Daily) && DailyEvidence.Gaps(role, ToolCalls(id, transaction)).Count > 0;

    private AnalystReport? Get(long id, SqliteTransaction? transaction)
    {
        var calls = ToolCalls(id, transaction);
        const string fields = """
            SELECT id, started_ts, finished_ts, provider, operator_pays, model, answered_by, role, subject, question, language, status,
                stop_reason, bound, refusal_category, refusal_explanation, fell_back, input_tokens, output_tokens, error, text, text_truncated,
            """;
        var sql = LegacySchema
            ? fields + " id, 1 FROM reports WHERE id = $id;"
            : fields + " conversation_id, turn FROM reports WHERE id = $id;";
        using var select = Command(sql, transaction, ("$id", id));
        using var row = select.ExecuteReader();
        if (!row.Read()) return null;
        string? Text(int i) => row.IsDBNull(i) ? null : row.GetString(i);
        var report = new AnalystReport(
            row.GetInt64(0), FromMs(row.GetInt64(1)), row.IsDBNull(2) ? null : FromMs(row.GetInt64(2)), row.GetString(3), row.GetInt64(4) != 0,
            row.GetString(5), Text(6), row.GetString(7), Text(8), Text(9), row.GetString(10), row.GetString(11), Text(12), Text(13),
            Text(14), Text(15), row.GetInt64(16) != 0, row.GetInt64(17), row.GetInt64(18), Text(19), row.GetString(20), row.GetInt64(21) != 0,
            calls, row.GetInt64(22), row.GetInt32(23));
        row.Close();
        return report.Provider == OllamaProvider.ProviderName
            ? report with { OllamaContext = ReadOllamaContext(id, transaction) }
            : report;
    }

    private void ThrowIfReadOnly()
    {
        if (ReadOnly) throw new InvalidOperationException("The report store was opened read-only.");
    }

    private void Execute(string sql, SqliteTransaction? transaction = null, params (string Name, object? Value)[] parameters)
    {
        using var command = Command(sql, transaction, parameters);
        command.ExecuteNonQuery();
    }

    private T Scalar<T>(string sql, SqliteTransaction? transaction = null, params (string Name, object? Value)[] parameters)
    {
        using var command = Command(sql, transaction, parameters);
        var value = command.ExecuteScalar();
        if (value is null or DBNull) return default!;
        return (T)Convert.ChangeType(value, typeof(T), CultureInfo.InvariantCulture);
    }

    private SqliteCommand Command(string sql, SqliteTransaction? transaction, params (string Name, object? Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.Transaction = transaction;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }

    private static long ToMs(DateTimeOffset time) => time.ToUnixTimeMilliseconds();

    private static DateTimeOffset FromMs(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms);

    public void Dispose() => connection.Dispose();
}

/// <summary>Bounds on what the operator gives a run.</summary>
internal static class AnalystLimits
{
    public const int MaxQuestionChars = 2000;
}
