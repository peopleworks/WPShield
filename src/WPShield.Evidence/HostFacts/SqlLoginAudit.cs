using System.Globalization;
using System.Text.Json.Serialization;

namespace WPShield.Evidence;

/// <summary>
/// <c>sql_login_audit</c> (ADR 0013, amendment 2): whether each SQL Server instance on this host is set to write the failed
/// logins WPShield reads. An instance that does not writes no 18456, and to the sensor that looks like a quiet instance.
/// </summary>
/// <param name="Instances">Every Database Engine instance installed, running or not. Empty when there is none.</param>
public sealed record HostSqlAudit(IReadOnlyList<HostSqlInstance> Instances);

/// <param name="Name">The instance's name, <c>MSSQLSERVER</c> for the default one. A host detail.</param>
/// <param name="Auditing">
/// One of <see cref="SqlLoginAudit"/>'s settings. It is the setting <b>as configured</b>: SQL Server applies it when it starts.
/// </param>
/// <param name="Running">Whether its service was running, or <see langword="null"/> when that could not be read.</param>
public sealed record HostSqlInstance(string Name, string Auditing, bool? Running)
{
    /// <summary>Whether it is set to write failed logins; <see langword="null"/> when the setting is not known. Computed, never stored.</summary>
    [JsonIgnore]
    public bool? WritesFailures => Auditing switch
    {
        SqlLoginAudit.Failed or SqlLoginAudit.Both => true,
        SqlLoginAudit.Successful or SqlLoginAudit.Nothing => false,
        _ => null
    };
}

/// <summary>One instance as a reader found it.</summary>
/// <param name="Level">The raw <c>AuditLevel</c> value, or <see langword="null"/> when there is none.</param>
/// <param name="Problem">A fixed code when the setting could not be read, such as <c>access-denied</c>.</param>
public sealed record SqlInstanceReading(string Name, object? Level, bool? Running, string? Problem = null);

/// <summary>Builds <c>sql_login_audit</c> from what a reader found. Nothing here changes SQL Server or its registry.</summary>
/// <remarks>
/// The level is a set of two flags: 1 records successful logins and 2 failed ones, so 0 is neither and 3 both (SQL Server's
/// own <c>AuditLevel</c> enumeration; measured for 2, which writes 18456 and no 18453). <b>Anything else is unknown, never
/// off and never on:</b> a missing value, one that is not a number and one outside 0 to 3.
/// </remarks>
public static class SqlLoginAudit
{
    public const string Failed = "failed";
    public const string Both = "both";
    public const string Successful = "successful";
    public const string Nothing = "none";
    public const string Unknown = "unknown";

    /// <summary>What a person does about an instance that does not write its failed logins. WPShield never does it.</summary>
    public const string Remedy =
        "In SQL Server Management Studio, open the server's Properties > Security > Login auditing and choose 'Failed logins only' or " +
        "'Both failed and successful logins'. SQL Server applies it only when it restarts, which disconnects every application: choose a quiet moment.";

    /// <param name="instances">The instances found.</param>
    /// <param name="problem">Why the list of instances is missing or incomplete; <see langword="null"/> when it was read whole.</param>
    public static HostFactReading Read(IReadOnlyList<SqlInstanceReading> instances, string? problem, DateTimeOffset takenAt)
    {
        ArgumentNullException.ThrowIfNull(instances);
        if (instances.Count == 0 && problem is not null)
            return HostFactReading.Failed(HostFacts.SqlAudit, null, takenAt,
                problem == "access-denied" ? HostFactStatus.NeedsElevation : HostFactStatus.Unreadable, problem,
                "The list of SQL Server instances could not be read, so whether they record failed logins is unknown. Run 'wpshield host sql --live' elevated.");

        var problems = new List<string>();
        if (problem is not null) problems.Add(problem);
        if (instances.Count > HostFacts.MaxSqlInstances) problems.Add("instance-bound");
        var kept = instances.Take(HostFacts.MaxSqlInstances).Select(instance =>
        {
            var setting = instance.Problem is null ? Setting(instance.Level) : Unknown;
            // An instance known to be stopped is not judged, so its missing setting is not a gap: an uninstall leaves exactly that.
            if (setting == Unknown && instance.Running != false) problems.Add(instance.Problem ?? (instance.Level is null ? "audit-level-missing" : "audit-level-unexpected"));
            return new HostSqlInstance(HostFacts.Clean(instance.Name), setting, instance.Running);
        }).ToArray();
        var value = new HostSqlAudit(kept);
        return problems.Count == 0
            ? HostFactReading.Of(HostFacts.SqlAudit, null, takenAt, value)
            : HostFactReading.Of(HostFacts.SqlAudit, null, takenAt, value, HostFactStatus.Partial, string.Join(", ", problems.Distinct()),
                "Whether every SQL Server instance records failed logins is unknown, never yes. Look at it by hand: the server's Properties > " +
                "Security > Login auditing in SQL Server Management Studio.");
    }

    /// <summary>The setting a raw registry value means.</summary>
    public static string Setting(object? level) => level switch
    {
        0 => Nothing,
        1 => Successful,
        2 => Failed,
        3 => Both,
        _ => Unknown
    };
}

/// <summary>
/// What the newest <c>sql_login_audit</c> snapshot lets a reader say. Every surface asks here, so the desktop, the CLI and
/// the analyst cannot disagree about whether an empty list of SQL Server logins means anything.
/// </summary>
/// <remarks>
/// <b>Beside coverage, never inside it.</b> The sensor's own coverage (<c>sql-logons</c>) says the Application log was read.
/// This says whether SQL Server is set to write to it, and it speaks for <see cref="ReadAt"/> only: no past interval is
/// marked again by it.
/// </remarks>
/// <param name="State">One of the states below.</param>
/// <param name="ReadAt">When the setting was read; <see langword="null"/> when it never was.</param>
/// <param name="Running">
/// Instances judged: the ones not known to be stopped, which nobody can log in to. <see langword="null"/> when they were
/// never counted, so no reader can print a zero for a list nobody read.
/// </param>
/// <param name="Silent">The judged instances set not to write failed logins. Their names are host details.</param>
/// <param name="Unknown">Judged instances whose setting is not known; <see langword="null"/> like <paramref name="Running"/>.</param>
/// <param name="Stale">Whether the snapshot is older than three times its cadence.</param>
public sealed record SqlAuditState(string State, DateTimeOffset? ReadAt, int? Running, IReadOnlyList<HostSqlInstance> Silent, int? Unknown, bool Stale)
{
    /// <summary>Every running instance is set to write its failed logins, by a complete and current reading.</summary>
    public const string Written = "failures-written";

    /// <summary>At least one running instance is set not to write them: attempts on it are never seen.</summary>
    public const string NotWritten = "failures-not-written";

    /// <summary>No SQL Server instance runs on this host, by a complete and current reading.</summary>
    public const string NoInstance = "no-instance";

    /// <summary>Never read, not read whole, or read too long ago. Never shown as fine.</summary>
    public const string NotKnown = "unknown";

    public static readonly SqlAuditState Unread = new(NotKnown, null, null, [], null, false);

    /// <summary>How many judged instances are set not to write failed logins; <see langword="null"/> when they were never counted.</summary>
    public int? NotWriting => Running is null ? null : Silent.Count;

    /// <summary>Whether an empty list of SQL Server logins may be read as nobody trying, as far as this setting goes.</summary>
    public bool Vouches => State is Written or NoInstance;

    public static SqlAuditState ReadFrom(EvidenceStore store, DateTimeOffset now)
    {
        try
        {
            return From(new HostFactsQueries(store).Latest(HostFacts.SqlAudit), now);
        }
        catch (Microsoft.Data.Sqlite.SqliteException)
        {
            return Unread;
        }
    }

    public static SqlAuditState From(HostFactReading? reading, DateTimeOffset now)
    {
        if (reading is null) return Unread;
        var stale = HostFacts.IsStale(HostFacts.SqlAudit, reading.TakenAt, now);
        if (reading.Value<HostSqlAudit>() is not { } audit) return Unread with { ReadAt = reading.TakenAt, Stale = stale };
        var judged = audit.Instances.Where(instance => instance.Running != false).ToArray();
        var silent = judged.Where(instance => instance.WritesFailures == false).ToArray();
        var unknown = judged.Count(instance => instance.WritesFailures is null);
        // A silent instance is said even from an old or partial reading, with its time: the warning does not need the rest.
        // The good news does: one instance nobody could read, or a reading from yesterday, and it is not known.
        var state = silent.Length > 0 ? NotWritten
            : stale || unknown > 0 || reading.Status != HostFactStatus.Ok ? NotKnown
            : judged.Length == 0 ? NoInstance : Written;
        return new(state, reading.TakenAt, judged.Length, silent, unknown, stale);
    }

    /// <summary>When it was read, for a sentence: <c>2026-12-12 09:30 UTC</c>.</summary>
    public string ReadAtText => ReadAt is { } at ? at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC" : "never";
}
