using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net;
using WPShield.Evidence;

namespace WPShield.SecurityMonitor;

/// <summary>
/// Reads recent failed SQL Server logins and then follows new ones (ADR 0009, amendment 3): event 18456 of every
/// SQL Server instance on this host, from the Application log.
/// </summary>
/// <remarks>
/// <para>
/// <b>Insertion strings only.</b> The message is never rendered and the reason text is never kept. SQL Server writes
/// into it the database the client asked for ("Failed to open the explicitly specified database '...'"), which is text
/// the client chose. The login name and the client address are read; the reason becomes a stable code.
/// </para>
/// <para>
/// <b>Logins from the network only.</b> A login from the host itself - <c>&lt;local machine&gt;</c>, a named pipe, a
/// loopback address - is not read. It is an application on this host with a stale connection string far more often than
/// an attacker, it names one of the host's own logins, and there is no address a block could act on. Kept, it would head
/// the Attacks view and make a real login of this host its "most tried account".
/// </para>
/// <para>
/// <b>Every instance, checked here.</b> The default instance writes as <c>MSSQLSERVER</c> and a named one as
/// <c>MSSQL$NAME</c>. An event-log query cannot match a prefix, so it asks for event 18456 and each record's provider
/// is checked: an instance installed later is read without restarting anything.
/// </para>
/// <para>
/// <b>What SQL Server writes, and nothing else.</b> An instance whose login auditing is set to none, or to successful
/// logins only, writes no 18456, and nothing here can tell that apart from an instance nobody tried: the host fact
/// <c>sql_login_audit</c> reads the setting, and every reader of these records says it (<see cref="SqlAuditState"/>). A login the
/// password policy locked out answers with 18486, which is not read yet: there is no real record of it to read from.
/// </para>
/// </remarks>
public static class SqlLogonFeed
{
    /// <summary>The Windows log the records are in.</summary>
    public const string LogName = "Application";

    /// <summary>The channel the records and their coverage are reported under: the store's channel identifier.</summary>
    public const string Channel = AttemptPairing.SqlServerChannel;

    public const int EventId = 18456;

    private const string DefaultInstance = "MSSQLSERVER";
    private const string NamedInstancePrefix = "MSSQL$";
    private const string ReasonPrefix = "Reason: ";

    /// <summary>
    /// The reasons SQL Server writes in English that say something the rules use. Every other reason - a database that
    /// would not open, a server paused, a reason in another language - is <c>other</c>, which still counts as a failure
    /// but never as a name that exists or one that does not.
    /// </summary>
    private static readonly Dictionary<string, string> Reasons = new(StringComparer.Ordinal)
    {
        ["Password did not match that for the login provided."] = "bad-password",
        ["Could not find a login matching the name provided."] = "unknown-account",
        // A disabled login and a wrong password: measured against a disabled sa. The login exists.
        ["An error occurred while evaluating the password."] = "disabled",
        ["An attempt to login using SQL authentication failed. Server is configured for Windows authentication only."] = "sql-auth-off",
        ["An attempt to login using SQL authentication failed. Server is configured for Integrated authentication only."] = "sql-auth-off"
    };

    /// <summary>The records of <paramref name="window"/> before <paramref name="end"/>, newest first, bounded like the Windows channels.</summary>
    public static AuthFailureSnapshot ReadRecent(DateTimeOffset end, TimeSpan window,
        int maxRecords = AuthFailureFeed.MaxRecordsPerChannel, TimeSpan? budget = null)
    {
        var start = end - window;
        var limit = budget ?? TimeSpan.FromSeconds(10);
        var failures = new List<AuthFailure>();
        var timer = Stopwatch.StartNew();
        var coverage = AuthFailureFeed.OnceMore(
            () => AuthFailureFeed.Drain(Channel, () => new ApplicationLogReader(start), maxRecords, limit, timer, failures),
            () => timer.Elapsed < limit);
        failures.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));
        return new(start, end, failures, [coverage]);
    }

    /// <summary>Follows the Application log for new 18456 records. Errors are reported under <see cref="Channel"/> and never thrown.</summary>
    public static IDisposable Watch(Action<AuthFailure> onFailure, Action<string, string> onError)
    {
        ArgumentNullException.ThrowIfNull(onFailure);
        ArgumentNullException.ThrowIfNull(onError);
        EventLogWatcher? watcher = null;
        try
        {
            watcher = new EventLogWatcher(new EventLogQuery(LogName, PathType.LogName, $"*[System[(EventID={EventId})]]"));
            watcher.EventRecordWritten += (_, args) =>
            {
                if (args.EventException is { } error)
                {
                    onError(Channel, AuthFailureFeed.UnavailableReason(error) ?? "query-failed");
                    return;
                }
                using var record = args.EventRecord;
                if (record is not null && Project(record) is { } failure) onFailure(failure);
            };
            watcher.Enabled = true;
            return new Following(watcher);
        }
        catch (Exception ex) when (AuthFailureFeed.UnavailableReason(ex) is string reason)
        {
            watcher?.Dispose();
            onError(Channel, reason);
            return new Following(null);
        }
    }

    /// <summary>Whether an event was written by a SQL Server Database Engine instance.</summary>
    internal static bool IsSqlServer(string? provider) =>
        provider is not null && (provider.Equals(DefaultInstance, StringComparison.OrdinalIgnoreCase) ||
            provider.Length > NamedInstancePrefix.Length && provider.StartsWith(NamedInstancePrefix, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// An 18456 record's insertion strings, in the order SQL Server writes them: the login, <c>" Reason: ..."</c>,
    /// <c>" [CLIENT: ...]"</c>, then binary data that is not read. <see langword="null"/> for a login that did not come
    /// from the network.
    /// </summary>
    internal static AuthFailure? From18456(long recordId, DateTime timeCreated, IList<object?> properties)
    {
        if (properties.Count < 3 || Client(properties[2] as string) is not { } address) return null;
        return new(AuthFailureFeed.Utc(timeCreated), Channel, address, null,
            AuthFailureFeed.CleanAccount(properties[0] as string), Reason(properties[1] as string), null, recordId);
    }

    /// <summary>A stable code for the reason, never the text: the text can carry a database name the client chose.</summary>
    internal static string Reason(string? text)
    {
        var reason = text?.Trim() ?? "";
        return reason.StartsWith(ReasonPrefix, StringComparison.Ordinal) &&
            Reasons.TryGetValue(reason[ReasonPrefix.Length..].Trim(), out var code) ? code : "other";
    }

    /// <summary>
    /// The client's network address from <c>[CLIENT: 203.0.113.7]</c>, read after the first <c>": "</c> so a translated
    /// label reads the same. <c>&lt;local machine&gt;</c>, a named pipe, a loopback address or anything that is not an
    /// address gives none.
    /// </summary>
    internal static IPAddress? Client(string? text)
    {
        var value = text?.Trim();
        if (value is null || value.Length < 4 || value[0] != '[' || value[^1] != ']') return null;
        var separator = value.IndexOf(": ", StringComparison.Ordinal);
        if (separator < 0 || AuthFailureFeed.ParseAddress(value[(separator + 2)..^1]) is not { } address) return null;
        return IPAddress.IsLoopback(address) ? null : address;
    }

    private static AuthFailure? Project(EventRecord record)
    {
        if (record is not EventLogRecord native || native.RecordId is not long id || native.TimeCreated is not DateTime time ||
            native.Id != EventId || !IsSqlServer(native.ProviderName))
            return null;
        return From18456(id, time, record.Properties.Select(p => p.Value).ToArray());
    }

    /// <summary>The Application log's 18456 records since a start time, newest first.</summary>
    private sealed class ApplicationLogReader : AuthFailureFeed.IChannelReader
    {
        private readonly EventLogReader reader;

        internal ApplicationLogReader(DateTimeOffset start)
        {
            var since = start.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            var filter = $"*[System[(EventID={EventId}) and TimeCreated[@SystemTime >= '{since}']]]";
            reader = new EventLogReader(new EventLogQuery(LogName, PathType.LogName, filter) { ReverseDirection = true }) { BatchSize = 64 };
        }

        public DateTimeOffset? OldestInLog()
        {
            using var first = new EventLogReader(new EventLogQuery(LogName, PathType.LogName));
            using var record = first.ReadEvent(TimeSpan.FromSeconds(2));
            return record?.TimeCreated is DateTime time ? new DateTimeOffset(time.ToUniversalTime(), TimeSpan.Zero) : null;
        }

        public (bool End, AuthFailure? Failure) Next(TimeSpan timeout)
        {
            using var record = reader.ReadEvent(timeout);
            return record is null ? (true, null) : (false, Project(record));
        }

        public void Dispose() => reader.Dispose();
    }

    private sealed class Following(EventLogWatcher? watcher) : IDisposable
    {
        private EventLogWatcher? current = watcher;

        public void Dispose()
        {
            if (current is null) return;
            current.Enabled = false;
            current.Dispose();
            current = null;
        }
    }
}
