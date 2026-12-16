using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace WPShield.Evidence;

/// <summary>
/// One address the operator's rules close today that the evidence saw again after the rules covered it (ADR 0014,
/// amendment 7). <paramref name="Since"/> is the oldest reading of an unbroken run in which a rule closed it on every
/// protocol, port and profile; <paramref name="SinceAtLeast"/> says that run reaches the oldest reading kept, so the
/// rule may be older. Counts are lower bounds: an hour that straddles a boundary counts once.
/// </summary>
public sealed record SeenAgain(string Address, string Rule, DateTimeOffset Since, bool SinceAtLeast,
    long Logons, DateTimeOffset? LastLogon, long WebRequests, DateTimeOffset? LastWeb);

/// <summary>Whether the operator's whole blocks hold, as far as the evidence can tell.</summary>
/// <param name="State">The newest reading's state, as <see cref="OperatorBlockIndex"/> gives it. Only <c>read</c> is judged.</param>
/// <param name="Judged">Rules closing every protocol, port and profile: the only ones the evidence can judge.</param>
/// <param name="NotJudged">Rules limited to some ports, protocols or profiles. The store does not record which local port
/// an attempt reached, so they are listed, never judged.</param>
/// <param name="LogonGaps">Whether failed logons went unrecorded for part of the span: quiet there proves nothing.</param>
/// <param name="WebGaps">The same for the IIS log sensor.</param>
/// <param name="Truncated">More evidence rows than one answer reads, newest hours first: the addresses are a lower bound,
/// and an empty list then says nothing.</param>
public sealed record BlockFollowUp(string State, string? Reason, DateTimeOffset? ReadAt, DateTimeOffset? OldestReading,
    IReadOnlyList<SeenAgain> Addresses, IReadOnlyList<string> Judged, IReadOnlyList<string> NotJudged,
    bool LogonGaps, bool WebGaps, bool Truncated)
{
    /// <summary>How many addresses one answer keeps, most seen first.</summary>
    public const int MaxAddresses = 200;

    /// <summary>
    /// Whether the readings kept span any time at all. With one reading - the collector has just started - nothing can
    /// have been seen again yet, so an empty list then means "not followed yet", never "nothing came back".
    /// </summary>
    public bool Followed => OldestReading is { } oldest && ReadAt is { } read && read > oldest;

    /// <summary>How many snapshot rows the history walk reads: a week at the 15-minute cadence, with room.</summary>
    internal const int MaxSnapshots = 1_000;

    /// <summary>How many hourly evidence rows one answer reads from each table.</summary>
    internal const int MaxEvidenceRows = 500_000;

    /// <summary>Readings further apart than this break the run: the collector was not reading in between.</summary>
    internal static readonly TimeSpan MaxReadingGap = 3 * HostFacts.BlocksCadence;

    private static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Reads the follow-up from the store, never from the host. Nothing is judged unless the newest reading is complete
    /// and current; a partial reading, a gap between readings or a truncated rule ends a run rather than extending it.
    /// </summary>
    public static BlockFollowUp Read(EvidenceStore store, DateTimeOffset now) => Read(store, now, MaxEvidenceRows);

    /// <summary>The same, with the evidence-row bound a test can make small.</summary>
    internal static BlockFollowUp Read(EvidenceStore store, DateTimeOffset now, int maxEvidenceRows)
    {
        ArgumentNullException.ThrowIfNull(store);
        var queries = new HostFactsQueries(store);
        var latest = queries.Latest(HostFacts.Blocks);
        var current = OperatorBlockIndex.From(latest, now);
        var blocks = latest?.Value<HostFirewallBlocks>();
        if (!current.Complete || blocks is null || latest is null)
            return new(current.State, current.Reason, current.TakenAt, null, [], [], [], false, false, false);

        var judged = blocks.Blocking.Where(Whole).Select(rule => rule.Name).Distinct(StringComparer.Ordinal).ToArray();
        var notJudged = blocks.Blocking.Where(rule => !Whole(rule)).Select(rule => rule.Name).Distinct(StringComparer.Ordinal).ToArray();
        var segments = Segments(store, latest.TakenAt, out var reachesOldest);
        var oldest = segments[^1].From;
        var until = latest.TakenAt;
        // One reading so far spans no time: there is nothing to follow yet, and the evidence is not read over an empty range.
        if (judged.Length == 0 || until <= oldest)
            return new(current.State, null, until, oldest, [], judged, notJudged, false, false, false);

        var sinceCache = new Dictionary<string, (DateTimeOffset Since, bool AtLeast, string Rule)?>(StringComparer.Ordinal);
        (DateTimeOffset Since, bool AtLeast, string Rule)? CoveredSince(string address)
        {
            if (sinceCache.TryGetValue(address, out var known)) return known;
            (DateTimeOffset, bool, string)? found = null;
            if (current.For(address) is { Done: true } mark)
            {
                var since = until;
                var index = 0;
                for (; index < segments.Count; index++)
                {
                    var segment = segments[index];
                    if (segment.Index?.For(address) is not { Done: true }) break;
                    since = segment.From;
                    if (!segment.JoinsOlder) { index++; break; }
                }
                var walkedToEnd = index >= segments.Count && segments[^1].Index?.For(address) is { Done: true };
                found = (since, walkedToEnd && reachesOldest, mark.Rule);
            }
            sinceCache[address] = found;
            return found;
        }

        var seen = new Dictionary<string, Tally>(StringComparer.Ordinal);
        var truncated = Tally.Read(store, """
            SELECT address, attempts, first_ts, last_ts FROM hourly_sources
            WHERE hour >= $h AND last_ts > $since ORDER BY hour DESC LIMIT $max;
            """, oldest, CoveredSince, until, seen, web: false, maxEvidenceRows);
        truncated |= Tally.Read(store, """
            SELECT address, requests, first_ts, last_ts FROM web_hourly_sources
            WHERE hour >= $h AND last_ts > $since AND protection IS NULL ORDER BY hour DESC LIMIT $max;
            """, oldest, CoveredSince, until, seen, web: true, maxEvidenceRows);

        var coverage = new EvidenceQueries(store).Coverage(oldest, until);
        var addresses = seen
            .Select(pair => new SeenAgain(pair.Key, pair.Value.Rule, pair.Value.Since, pair.Value.AtLeast,
                pair.Value.Logons, pair.Value.LastLogon, pair.Value.Web, pair.Value.LastWeb))
            .OrderByDescending(s => s.Logons + s.WebRequests).ThenBy(s => s.Address, StringComparer.Ordinal)
            .Take(MaxAddresses).ToArray();
        return new(current.State, null, until, oldest, addresses, judged, notJudged,
            Gaps(coverage, EvidenceWriter.RawSource, oldest, until), Gaps(coverage, WebEvidenceWriter.SensorSource, oldest, until),
            truncated || seen.Count > MaxAddresses);
    }

    /// <summary>A rule the evidence can judge: every protocol, every port, every profile.</summary>
    private static bool Whole(HostBlockRule rule) => rule.Protocol == 256 && !rule.PortLimited && (rule.Profiles & 7) == 7;

    /// <summary>
    /// The kept readings, newest first, merged into runs of identical payloads. A reading that is not ok, or holds a
    /// truncated rule, becomes a run with no index: it ends every walk, because what it left out is unknown.
    /// </summary>
    private static List<Segment> Segments(EvidenceStore store, DateTimeOffset latest, out bool reachesOldest)
    {
        var segments = new List<Segment>();
        string? previousPayload = null;
        DateTimeOffset? previousTs = null;
        var rows = 0;
        using (var command = store.Command("""
            SELECT ts, status, payload FROM host_snapshots
            WHERE fact = $f AND kind = '' AND ts <= $latest ORDER BY ts DESC, id DESC LIMIT $max;
            """, null, ("$f", HostFacts.Blocks), ("$latest", EvidenceStore.ToMs(latest)), ("$max", MaxSnapshots)))
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                rows++;
                var ts = EvidenceStore.FromMs(reader.GetInt64(0));
                var status = reader.GetString(1);
                var payload = reader.IsDBNull(2) ? null : reader.GetString(2);
                if (payload == HostFactsWriter.SameAsNext) payload = previousPayload;
                var joins = previousTs is { } newer && newer - ts <= MaxReadingGap;
                if (segments.Count > 0) segments[^1] = segments[^1] with { JoinsOlder = joins && segments[^1].Index is not null };
                if (joins && status == HostFactStatus.Ok && payload is not null && payload == previousPayload && segments[^1].Index is not null)
                {
                    segments[^1] = segments[^1] with { From = ts };
                }
                else
                {
                    segments.Add(new Segment(ts, IndexOf(status, payload, ts), false));
                }
                previousPayload = payload;
                previousTs = ts;
            }
        }
        // The oldest reading kept is the end of the history: a walk that reaches it may have started earlier.
        using var oldest = store.Command("SELECT MIN(ts) FROM host_snapshots WHERE fact = $f AND kind = '';", null, ("$f", HostFacts.Blocks));
        var first = oldest.ExecuteScalar();
        reachesOldest = rows >= MaxSnapshots
            || (first is long ms && segments.Count > 0 && EvidenceStore.ToMs(segments[^1].From) <= ms);
        return segments;
    }

    private static OperatorBlockIndex? IndexOf(string status, string? payload, DateTimeOffset ts)
    {
        if (status != HostFactStatus.Ok || payload is null) return null;
        var reading = new HostFactReading(HostFacts.Blocks, null, ts, status, null, null, JsonNode.Parse(payload) as JsonObject);
        var blocks = reading.Value<HostFirewallBlocks>();
        if (blocks is null || blocks.Rules.Any(rule => rule.Truncated)) return null;
        var index = OperatorBlockIndex.From(reading, ts);
        return index.Complete ? index : null;
    }

    /// <summary>Whether <paramref name="source"/> was not recorded for part of the span. Shared with <see cref="LogonsAfterFailures"/>.</summary>
    internal static bool Gaps(IReadOnlyList<EvidenceCoverage> coverage, string source, DateTimeOffset from, DateTimeOffset to)
    {
        var cursor = from;
        foreach (var interval in coverage.Where(c => c.Source == source && c.Status == "collected").OrderBy(c => c.From))
        {
            if (interval.From > cursor + Tolerance) return true;
            if (interval.To > cursor) cursor = interval.To;
        }
        return cursor + Tolerance < to;
    }

    private sealed record Segment(DateTimeOffset From, OperatorBlockIndex? Index, bool JoinsOlder);

    private sealed class Tally
    {
        public required string Rule { get; init; }
        public required DateTimeOffset Since { get; init; }
        public required bool AtLeast { get; init; }
        public long Logons { get; set; }
        public DateTimeOffset? LastLogon { get; set; }
        public long Web { get; set; }
        public DateTimeOffset? LastWeb { get; set; }

        /// <summary>
        /// Adds the hourly rows that fall after each address's cover time and up to the newest reading. A row wholly
        /// inside counts in full; a row that straddles either end counts once, because some of it may be from before.
        /// </summary>
        public static bool Read(EvidenceStore store, string sql, DateTimeOffset oldest,
            Func<string, (DateTimeOffset Since, bool AtLeast, string Rule)?> coveredSince, DateTimeOffset until,
            Dictionary<string, Tally> seen, bool web, int maxRows)
        {
            var rows = 0;
            var limit = EvidenceStore.ToMs(until);
            using var command = store.Command(sql, null, ("$h", EvidenceStore.ToMs(oldest) / 3_600_000),
                ("$since", EvidenceStore.ToMs(oldest)), ("$max", maxRows));
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                rows++;
                var address = reader.GetString(0);
                if (!IPAddress.TryParse(address, out _) || coveredSince(address) is not { } cover) continue;
                var since = EvidenceStore.ToMs(cover.Since);
                var count = reader.GetInt64(1);
                var firstTs = reader.GetInt64(2);
                var lastTs = reader.GetInt64(3);
                var lastInside = lastTs > since && lastTs <= limit;
                var firstInside = firstTs > since && firstTs <= limit;
                if (!lastInside && !firstInside) continue;
                var counted = firstInside && lastInside ? count : 1;
                var latest = EvidenceStore.FromMs(lastInside ? lastTs : firstTs);
                if (!seen.TryGetValue(address, out var tally))
                    seen[address] = tally = new Tally { Rule = cover.Rule, Since = cover.Since, AtLeast = cover.AtLeast };
                if (web)
                {
                    tally.Web += counted;
                    if (tally.LastWeb is null || latest > tally.LastWeb) tally.LastWeb = latest;
                }
                else
                {
                    tally.Logons += counted;
                    if (tally.LastLogon is null || latest > tally.LastLogon) tally.LastLogon = latest;
                }
            }
            return rows >= maxRows;
        }
    }
}
