using System.Net;

namespace WPShield.Evidence;

/// <summary>One Remote Desktop logon or reconnection from an address, and the failed Windows logons from it the day before.</summary>
/// <param name="Logon">As the <c>rdp_sessions</c> snapshot holds it.</param>
/// <param name="Address">The logon's address, canonical as <c>auth_failures</c> keeps it.</param>
/// <param name="Failures">Failed Windows logons (4625 and 140) recorded from <paramref name="Address"/> in the
/// <see cref="LogonsAfterFailures.Window"/> before the logon. A lower bound when <paramref name="Recorded"/> is false.</param>
/// <param name="FirstFailure">The oldest of them, when there is one.</param>
/// <param name="Recorded">Whether failed logons were recorded for the whole window: without it, fewer than the threshold
/// says nothing.</param>
public sealed record LogonCheck(HostRdpLogon Logon, string Address, long Failures, DateTimeOffset? FirstFailure, bool Recorded)
{
    /// <summary>The address failed often enough before it logged on: somebody may have guessed the password.</summary>
    public bool AfterFailures => Failures >= LogonsAfterFailures.Threshold;

    /// <summary>Under the threshold over a window that was not recorded whole: neither after failures nor clean.</summary>
    public bool Unknown => !AfterFailures && !Recorded;
}

/// <summary>
/// Remote Desktop logons from an address that failed to log on many times in the day before (ADR 0013, amendment 3). Read
/// from the store, never from the host: the newest <c>rdp_sessions</c> snapshot and the failed Windows logons in
/// <c>auth_failures</c>. Evidence only: nothing here reaches the decision engine, the proposals or the web block list, and a
/// test says so.
/// </summary>
/// <param name="State"><see cref="Current"/>, or why the snapshot cannot speak for now: <c>missing</c>, <c>stale</c>, or the
/// snapshot's own status. Logons it holds are still checked, but only <see cref="Current"/> lets a reader say "none".</param>
/// <param name="Logons">Every logon with an address that the snapshot holds, newest first. Local logons are left out.</param>
/// <param name="Truncated">The snapshot holds as many logons as it may, so older ones of the 7 days may be missing.</param>
public sealed record LogonsAfterFailures(string State, string? Reason, DateTimeOffset? ReadAt, IReadOnlyList<LogonCheck> Logons,
    bool Truncated)
{
    /// <summary>A current and complete snapshot.</summary>
    public const string Current = "current";

    /// <summary>
    /// Failed logons from the same address, in the <see cref="Window"/> before, that make a logon suspect. A person who
    /// mistypes a password fails once or twice; guessing takes many more.
    /// </summary>
    public const int Threshold = 5;

    /// <summary>
    /// How far back the failures are counted. A day, not minutes: an attacker who paces the attempts stays under any short
    /// window, and a password found slowly is found all the same.
    /// </summary>
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);

    /// <summary>The Windows channels counted. SQL Server logins are not: a login to SQL Server is not a logon to Windows.</summary>
    internal static readonly string[] Channels = [AttemptPairing.SecurityChannel, AttemptPairing.RdpChannel];

    /// <summary>The logons after failures, newest first.</summary>
    public IReadOnlyList<LogonCheck> After => [.. Logons.Where(l => l.AfterFailures)];

    /// <summary>Whether "none" may be said: a current, complete snapshot whose every logon could be checked.</summary>
    public bool Complete => State == Current && !Truncated && Logons.All(l => !l.Unknown);

    /// <summary>The newest <c>rdp_sessions</c> snapshot, checked against the failed logons the store keeps.</summary>
    public static LogonsAfterFailures Read(EvidenceStore store, DateTimeOffset now) =>
        Read(store, new HostFactsQueries(store).Latest(HostFacts.Sessions), now);

    /// <summary>The same, for a snapshot the caller already read, so one answer speaks for one reading.</summary>
    public static LogonsAfterFailures Read(EvidenceStore store, HostFactReading? reading, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(store);
        if (reading is null)
            return new("missing", "Remote Desktop logons have not been read yet.", null, [], false);
        var sessions = reading.Value<HostSessions>();
        if (sessions is null)
            return new(reading.Status, reading.Reason, reading.TakenAt, [], false);
        var state = HostFacts.IsStale(HostFacts.Sessions, reading.TakenAt, now) ? "stale"
            : reading.Status == HostFactStatus.Ok ? Current : reading.Status;
        var reason = state == "stale" ? "The newest reading of Remote Desktop logons is older than three times its cadence." : reading.Reason;
        var truncated = sessions.Recent.Count >= HostFacts.MaxRecentLogons;
        var remote = sessions.Recent
            .Select(logon => (Logon: logon, Address: Canonical(logon.Address)))
            .Where(pair => pair.Address is not null)
            .OrderByDescending(pair => pair.Logon.At).ToArray();
        if (remote.Length == 0)
            return new(state, reason, reading.TakenAt, [], truncated);

        var from = remote[^1].Logon.At - Window;
        var to = remote[0].Logon.At;
        var coverage = Coverage(store, from, to.AddMilliseconds(1));
        var rawFrom = EvidenceQueries.RawPrunedBefore(store);
        var checks = remote.Select(pair =>
        {
            var start = pair.Logon.At - Window;
            var (failures, first) = Count(store, pair.Address!, start, pair.Logon.At);
            return new LogonCheck(pair.Logon, pair.Address!, failures, first, Recorded(coverage, start, pair.Logon.At, rawFrom));
        }).ToArray();
        return new(state, reason, reading.TakenAt, checks, truncated);
    }

    /// <summary>How many coverage rows one answer reads; at the bound, nothing is called recorded.</summary>
    internal const int MaxCoverageRows = 5_000;

    /// <summary>
    /// Whether every failed Windows logon of the span can be in the store: collected throughout, not pruned, and no channel
    /// missing. A channel the collector could not read leaves a <c>limited</c> mark at the start of its run, beside a
    /// collected interval that does not mention it; under NLA the records it misses are the ones that carry the address.
    /// </summary>
    private static bool Recorded(IReadOnlyList<EvidenceCoverage> coverage, DateTimeOffset from, DateTimeOffset to, DateTimeOffset? rawFrom)
    {
        if (coverage.Count >= MaxCoverageRows || (rawFrom is { } pruned && from < pruned)) return false;
        if (BlockFollowUp.Gaps(coverage, EvidenceWriter.RawSource, from, to)) return false;
        var runs = coverage.Where(c => c.Status == "collected" && c.To > from && c.From < to).ToArray();
        return !coverage.Any(c => c.Status == "limited" &&
            ((c.To > from && c.From < to) || runs.Any(run => c.From >= run.From && c.From <= run.To)));
    }

    /// <summary>
    /// The intervals that touch the span, and the limited marks of any run that does: a run that began before the span
    /// left its mark at its start, outside it.
    /// </summary>
    private static List<EvidenceCoverage> Coverage(EvidenceStore store, DateTimeOffset from, DateTimeOffset to)
    {
        using var command = store.Command("""
            SELECT source, from_ts, to_ts, status, reason FROM coverage
            WHERE source = $s AND from_ts <= $t AND (to_ts >= $f OR (status = 'limited' AND from_ts >= (
                SELECT MIN(from_ts) FROM coverage WHERE source = $s AND status = 'collected' AND to_ts >= $f AND from_ts <= $t)))
            ORDER BY from_ts LIMIT $n;
            """, null, ("$s", EvidenceWriter.RawSource), ("$f", EvidenceStore.ToMs(from)), ("$t", EvidenceStore.ToMs(to)),
            ("$n", MaxCoverageRows));
        using var reader = command.ExecuteReader();
        var result = new List<EvidenceCoverage>();
        while (reader.Read())
            result.Add(new(reader.GetString(0), EvidenceStore.FromMs(reader.GetInt64(1)), EvidenceStore.FromMs(reader.GetInt64(2)),
                reader.GetString(3), reader.IsDBNull(4) ? null : reader.GetString(4)));
        return result;
    }

    private static (long Failures, DateTimeOffset? First) Count(EvidenceStore store, string address, DateTimeOffset from, DateTimeOffset to)
    {
        using var command = store.Command("""
            SELECT COUNT(*), MIN(ts) FROM auth_failures
            WHERE address = $a AND ts >= $f AND ts < $t AND channel IN ($security, $rdp);
            """, null, ("$a", address), ("$f", EvidenceStore.ToMs(from)), ("$t", EvidenceStore.ToMs(to)),
            ("$security", Channels[0]), ("$rdp", Channels[1]));
        using var reader = command.ExecuteReader();
        reader.Read();
        var count = reader.GetInt64(0);
        return (count, count == 0 || reader.IsDBNull(1) ? null : EvidenceStore.FromMs(reader.GetInt64(1)));
    }

    private static string? Canonical(string? address) =>
        address is not null && IPAddress.TryParse(address.Trim(), out var ip) ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString() : null;
}
