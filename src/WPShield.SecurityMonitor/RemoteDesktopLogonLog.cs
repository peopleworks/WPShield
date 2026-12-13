using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net;
using System.Security;
using WPShield.Evidence.Decisions;

namespace WPShield.SecurityMonitor;

/// <summary>One LocalSessionManager record: a logon (21), logoff (23), disconnection (24) or reconnection (25).</summary>
/// <param name="Address">A logon's or reconnection's address as written, or <c>LOCAL</c>. Never read from the other two.</param>
internal sealed record SessionLogRecord(int EventId, uint SessionId, string? Address, DateTimeOffset At);

/// <summary>The session log, as three questions, so every way it can fail is tested without Windows.</summary>
/// <param name="Enabled">Whether Windows is writing the log now.</param>
/// <param name="NewestFirst">
/// The records since a time, newest first; <see langword="null"/> for one that does not fit its template.
/// </param>
/// <param name="Oldest">When the oldest record of any kind was written; <see langword="null"/> for an empty log.</param>
internal sealed record SessionLogSource(Func<bool> Enabled, Func<DateTimeOffset, IEnumerable<SessionLogRecord?>> NewestFirst,
    Func<DateTimeOffset?> Oldest);

/// <summary>
/// Which addresses Windows recorded a Remote Desktop logon or reconnection from since it started, from
/// the LocalSessionManager log (ADR 0009, amendment 2).
/// </summary>
/// <remarks>
/// <para>
/// A live read for the decision, not the host-fact snapshot of ADR 0013, which never reaches the engine.
/// The user name is never read. The channel needs no administrator: Windows lets services and members
/// of Event Log Readers read it.
/// </para>
/// <para>
/// An answer that may be incomplete is unusable, never short. A log that is switched off, starts after
/// Windows did, holds too many records or takes too long could be missing the operator's own logon, and
/// "not recorded" would then be read as "never logged on".
/// </para>
/// </remarks>
internal static class RemoteDesktopLogonLog
{
    internal const string Channel = WindowsHostReaders.SessionLog;
    internal const int MaxRecords = 2_000;
    internal static readonly TimeSpan Budget = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Logons this long before the calculated start still count. The start is now minus the time since
    /// Windows started, and a clock corrected after a logon would otherwise place that logon before it.
    /// </summary>
    internal static readonly TimeSpan ClockMargin = TimeSpan.FromDays(1);

    internal static readonly SessionLogSource Windows = new(IsEnabled, ReadNewestFirst, ReadOldest);

    internal static RemoteDesktopLogons Read() =>
        Read(Windows, DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64), TimeProvider.System);

    internal static RemoteDesktopLogons Read(SessionLogSource source, DateTimeOffset started, TimeProvider time)
    {
        try
        {
            if (!source.Enabled()) return RemoteDesktopLogons.Unusable("log-disabled");
            var start = time.GetTimestamp();
            var records = new List<SessionLogRecord>();
            foreach (var record in source.NewestFirst(started - ClockMargin))
            {
                if (record is null) return RemoteDesktopLogons.Unusable("log-format");
                if (records.Count == MaxRecords || time.GetElapsedTime(start) > Budget) return Short("log-limit", records, records.LastOrDefault()?.At);
                records.Add(record);
            }
            // Asked after the read: if the log still starts before Windows did, nothing it needed rolled off meanwhile.
            var oldest = source.Oldest();
            return oldest is null || oldest > started ? Short("log-too-short", records, oldest) : Resolve(records, started);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or SecurityException)
        {
            return RemoteDesktopLogons.Unusable("access-denied");
        }
        catch (EventLogNotFoundException)
        {
            return RemoteDesktopLogons.Unusable("log-missing");
        }
        catch (EventLogException)
        {
            return RemoteDesktopLogons.Unusable("query-failed");
        }
    }

    /// <summary>
    /// Unusable for "since Windows started", and still complete since <paramref name="since"/>. An arrival that names neither
    /// an address nor the console could be anybody's, so with one of those there is no shorter answer either.
    /// </summary>
    private static RemoteDesktopLogons Short(string problem, List<SessionLogRecord> records, DateTimeOffset? since)
    {
        var addresses = new List<IPAddress>();
        foreach (var record in records.Where(record => record.EventId is 21 or 25))
        {
            if (IPAddress.TryParse(record.Address?.Trim(), out var address)) addresses.Add(address);
            else if (!IsConsole(record)) return RemoteDesktopLogons.Unusable(problem);
        }
        return since is { } from ? RemoteDesktopLogons.Short(problem, addresses, from) : RemoteDesktopLogons.Unusable(problem);
    }

    private static bool IsConsole(SessionLogRecord record) => string.Equals(record.Address?.Trim(), "LOCAL", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The addresses with a logon or reconnection, and where each open session last arrived from. A session
    /// is open when its newest record since Windows started is one of those two. Earlier records never
    /// open one, because a restart ends every session without writing that it did.
    /// </summary>
    internal static RemoteDesktopLogons Resolve(IEnumerable<SessionLogRecord> newestFirst, DateTimeOffset started)
    {
        var loggedOn = new List<IPAddress>();
        var open = new List<IPAddress>();
        var seen = new HashSet<uint>();
        foreach (var record in newestFirst)
        {
            var arrived = record.EventId is 21 or 25;
            var address = arrived && IPAddress.TryParse(record.Address?.Trim(), out var parsed) ? parsed : null;
            if (address is not null) loggedOn.Add(address);
            if (record.At < started || !seen.Add(record.SessionId) || !arrived) continue;
            if (address is not null) open.Add(address);
            // LOCAL is the console. Anything else that is not an address is an open session nobody can place.
            else if (!IsConsole(record))
                return RemoteDesktopLogons.Unusable("session-no-address");
        }
        return RemoteDesktopLogons.Of(loggedOn, open);
    }

    /// <summary>
    /// A record from its event ID, properties in template order and time, or <see langword="null"/> when it
    /// does not fit. Every template starts with the user and the session; 21 and 25 then name the address.
    /// </summary>
    internal static SessionLogRecord? Parse(int eventId, IReadOnlyList<object?> properties, DateTime? created)
    {
        var arrived = eventId is 21 or 25;
        if ((!arrived && eventId is not (23 or 24)) || created is not { } time) return null;
        if (properties.Count < (arrived ? 3 : 2) || properties[1] is not uint session) return null;
        if (arrived && properties[2] is not string) return null;
        return new(eventId, session, arrived ? (string?)properties[2] : null, new DateTimeOffset(time.ToUniversalTime(), TimeSpan.Zero));
    }

    private static bool IsEnabled()
    {
        using var configuration = new EventLogConfiguration(Channel);
        return configuration.IsEnabled;
    }

    private static IEnumerable<SessionLogRecord?> ReadNewestFirst(DateTimeOffset since)
    {
        var from = since.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var filter = $"*[System[(EventID=21 or EventID=23 or EventID=24 or EventID=25) and TimeCreated[@SystemTime >= '{from}']]]";
        using var reader = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, filter) { ReverseDirection = true }) { BatchSize = 64 };
        while (true)
        {
            using var record = reader.ReadEvent(Budget);
            if (record is null) yield break;
            yield return Parse(record.Id, record.Properties.Select(p => p.Value).ToArray(), record.TimeCreated);
        }
    }

    private static DateTimeOffset? ReadOldest()
    {
        using var reader = new EventLogReader(new EventLogQuery(Channel, PathType.LogName)) { BatchSize = 1 };
        using var record = reader.ReadEvent(Budget);
        return record?.TimeCreated is { } time ? new DateTimeOffset(time.ToUniversalTime(), TimeSpan.Zero) : null;
    }
}
