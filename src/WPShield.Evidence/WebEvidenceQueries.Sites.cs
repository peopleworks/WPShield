using Microsoft.Data.Sqlite;

namespace WPShield.Evidence;

/// <summary>How much of a cell's period the sensor read in that site's log.</summary>
public enum WebCellCoverage
{
    /// <summary>The log was not read: nobody looked, which is not zero.</summary>
    None,

    /// <summary>Read for part of the period, so the counts are a minimum.</summary>
    Partial,

    /// <summary>Read for the whole period: a zero here is a real zero.</summary>
    Full
}

/// <summary>One site in one hour or one UTC day.</summary>
/// <param name="Observations"><c>WEB-OBS-001</c> answers, kept apart: an observation, not an attack signal.</param>
public sealed record WebSiteCell(long Findings, long LoginPosts, long XmlrpcPosts, long Observations, WebCellCoverage Coverage)
{
    /// <summary>Rule findings plus login and XML-RPC POSTs, as <see cref="WebEvidenceNetwork.Signals"/> counts them.</summary>
    public long Signals => Findings + LoginPosts + XmlrpcPosts;
}

/// <summary>One site of the attack map, over the same whole hours <see cref="WebSummary"/> counts.</summary>
/// <param name="Name">The site's name, or <see langword="null"/> when only its counts are left in the store.</param>
/// <param name="Status">The last reported state of its log, as in <see cref="WebSiteCoverage"/>; <see langword="null"/> with no name.</param>
/// <param name="Proxied">Its client addresses are a proxy's: who attacked it is not known from its log.</param>
/// <param name="Addresses">
/// Addresses that sent it a signal and that the evidence counts against, or <see langword="null"/> for a
/// proxied site, where every address is the proxy's.
/// </param>
/// <param name="ProtectedSignals">
/// How many of the signals came from addresses the evidence never counts against (the allow-list, this host, a
/// private range). They are inside the totals, so a site adds up to what its own view shows. <see langword="null"/>
/// for a proxied site.
/// </param>
public sealed record WebSiteAttacks(long SiteId, string? Name, string? Status, string? Reason, bool Proxied, long Requests,
    long ClientErrors, long Findings, long LoginPosts, long XmlrpcPosts, long Observations, long? Addresses, long? ProtectedSignals,
    IReadOnlyList<WebSiteCell> Cells)
{
    public long Signals => Findings + LoginPosts + XmlrpcPosts;

    /// <summary>What was read of this site over all the cells: none of it, part of it or all of it.</summary>
    public WebCellCoverage Coverage => Cells.All(c => c.Coverage == WebCellCoverage.Full) ? WebCellCoverage.Full
        : Cells.All(c => c.Coverage == WebCellCoverage.None) ? WebCellCoverage.None : WebCellCoverage.Partial;

    /// <summary>The cell with the most signals, or <see langword="null"/> when there was none.</summary>
    public int? Peak
    {
        get
        {
            int? peak = null;
            for (var i = 0; i < Cells.Count; i++)
                if (Cells[i].Signals > 0 && (peak is not { } at || Cells[i].Signals > Cells[at].Signals)) peak = i;
            return peak;
        }
    }
}

/// <summary>A column of the attack map: a whole hour, or a UTC day clipped to the hours counted.</summary>
public sealed record WebSitePeriod(DateTimeOffset Start, DateTimeOffset End);

/// <summary>Web attack signals by site and period: the sites that were attacked most come first.</summary>
/// <param name="Signals">Every site's signals, counted before the display limit.</param>
/// <param name="SiteCount">The sites known or counted, before the display limit.</param>
public sealed record WebSiteMap(DateTimeOffset HoursFrom, DateTimeOffset HoursTo, bool Daily, long Signals, int SiteCount,
    IReadOnlyList<WebSitePeriod> Periods, IReadOnlyList<WebSiteAttacks> Sites)
{
    public bool Truncated => SiteCount > Sites.Count;
}

public sealed partial class WebEvidenceQueries
{
    /// <summary>The most columns a map has: two days of hours, or that many days.</summary>
    public const int MaxSitePeriods = 48;
    public const int MaxMapSites = 500;
    private const int MaxSiteIntervals = 50_000;

    /// <summary>
    /// Which sites were attacked, and when. Counted from the hourly totals of each site, so a site's row adds up to
    /// what <see cref="Summary"/> says for that site alone, and no column is shorter than an hour: login and
    /// XML-RPC POSTs are counted per hour, never stored one by one.
    /// </summary>
    /// <remarks>
    /// A period is covered by the site's own log intervals, as <see cref="Timeline"/> decides for one site. A log
    /// the sensor caught up on later was read, even though the sensor was stopped in that hour.
    /// </remarks>
    public WebSiteMap SiteMap(DateTimeOffset from, DateTimeOffset to, bool daily, int limit = MaxMapSites)
    {
        var (f, t) = Hours(from, to);
        var unit = daily ? 24 : 1;
        var first = f / unit;
        var count = (t + unit - 1) / unit - first;
        if (count > MaxSitePeriods)
            throw new ArgumentOutOfRangeException(nameof(to), $"At most {MaxSitePeriods} periods.");
        var periods = Enumerable.Range(0, (int)count).Select(i => new WebSitePeriod(
            FromHour(Math.Max(f, (first + i) * unit)), FromHour(Math.Min(t, (first + i + 1) * unit)))).ToArray();

        // Hours older than the aggregates are kept were deleted: they are "no data", whatever the coverage says.
        var kept = to - TimeSpan.FromDays(new EvidenceSettings(store).Get<int>("retention.aggregate_days"));
        using var transaction = store.Connection.BeginTransaction(deferred: true);
        var known = Sites(transaction).ToDictionary(site => site.SiteId);
        var counts = known.Keys.ToDictionary(id => id, _ => new SiteCounts(periods.Length));
        using (var command = store.Command("""
            SELECT site_id, hour / $unit - $first, SUM(requests), SUM(client_errors), SUM(findings), SUM(login_posts),
                   SUM(xmlrpc_posts), SUM(observations)
            FROM web_hourly_sites WHERE hour >= $f AND hour < $t GROUP BY 1, 2;
            """, transaction, ("$unit", unit), ("$first", first), ("$f", f), ("$t", t)))
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                var id = reader.GetInt64(0);
                if (!counts.TryGetValue(id, out var site)) counts.Add(id, site = new SiteCounts(periods.Length));
                site.Requests += reader.GetInt64(2);
                site.ClientErrors += reader.GetInt64(3);
                site.Cells[reader.GetInt64(1)] = new(reader.GetInt64(4), reader.GetInt64(5), reader.GetInt64(6), reader.GetInt64(7),
                    WebCellCoverage.None);
            }
        }

        var sources = SiteSources(f, t, transaction);
        var intervals = SiteIntervals(kept > FromHour(f) ? kept : FromHour(f), to, transaction);
        var current = to - EvidenceQueries.CurrentAllowance;
        var rows = counts.Select(pair =>
        {
            var (id, site) = pair;
            var state = known.GetValueOrDefault(id);
            var read = intervals.GetValueOrDefault(id) ?? [];
            var cells = site.Cells.Select((cell, i) => cell with { Coverage = Covered(read, periods[i], current, cell) }).ToArray();
            var (addresses, protectedSignals) = sources.GetValueOrDefault(id);
            var proxied = state?.Proxied ?? false;
            return new WebSiteAttacks(id, state?.Name, state?.Status, state?.Reason, proxied, site.Requests, site.ClientErrors,
                cells.Sum(c => c.Findings), cells.Sum(c => c.LoginPosts), cells.Sum(c => c.XmlrpcPosts), cells.Sum(c => c.Observations),
                proxied ? null : addresses, proxied ? null : protectedSignals, cells);
        }).OrderByDescending(row => row.Signals).ThenByDescending(row => row.Observations).ThenBy(row => row.SiteId).ToArray();
        return new(FromHour(f), FromHour(t), daily, rows.Sum(row => row.Signals), rows.Length, periods,
            rows.Take(Math.Clamp(limit, 1, MaxMapSites)).ToArray());
    }

    private static WebCellCoverage Covered(List<(DateTimeOffset From, DateTimeOffset To)> read, WebSitePeriod period, DateTimeOffset current,
        WebSiteCell cell)
    {
        // The current period is complete up to the last minutes, which the sensor may not have read yet.
        var end = period.End <= current ? period.End : current > period.Start ? current : period.Start;
        if (read.Any(interval => interval.From <= period.Start && interval.To >= end)) return WebCellCoverage.Full;
        var any = cell.Signals > 0 || cell.Observations > 0 || read.Any(interval => interval.From < period.End && interval.To > period.Start);
        return any ? WebCellCoverage.Partial : WebCellCoverage.None;
    }

    private Dictionary<long, (long Addresses, long Protected)> SiteSources(long f, long t, SqliteTransaction transaction)
    {
        using var command = store.Command("""
            SELECT site_id, COUNT(DISTINCT address) FILTER (WHERE protection IS NULL),
                   COALESCE(SUM(findings + login_posts + xmlrpc_posts) FILTER (WHERE protection IS NOT NULL), 0)
            FROM web_hourly_sources WHERE hour >= $f AND hour < $t AND findings + login_posts + xmlrpc_posts > 0 GROUP BY site_id;
            """, transaction, ("$f", f), ("$t", t));
        using var reader = command.ExecuteReader();
        var result = new Dictionary<long, (long, long)>();
        while (reader.Read()) result.Add(reader.GetInt64(0), (reader.GetInt64(1), reader.GetInt64(2)));
        return result;
    }

    /// <summary>
    /// When each site's log was read, merged. The newest intervals are kept past the bound, so what is lost reads as
    /// "no data" in the oldest periods, never as a zero.
    /// </summary>
    private Dictionary<long, List<(DateTimeOffset From, DateTimeOffset To)>> SiteIntervals(DateTimeOffset from, DateTimeOffset to,
        SqliteTransaction transaction)
    {
        var prefix = WebEvidenceWriter.SiteSource(0)[..^1];
        using var command = store.Command("""
            SELECT source, from_ts, to_ts FROM (
                SELECT source, from_ts, to_ts FROM coverage
                WHERE status = 'collected' AND to_ts >= $f AND from_ts <= $t AND substr(source, 1, $length) = $prefix
                ORDER BY from_ts DESC LIMIT $n)
            ORDER BY from_ts;
            """, transaction, ("$f", EvidenceStore.ToMs(from)), ("$t", EvidenceStore.ToMs(to)), ("$length", prefix.Length),
            ("$prefix", prefix), ("$n", MaxSiteIntervals));
        using var reader = command.ExecuteReader();
        var result = new Dictionary<long, List<(DateTimeOffset From, DateTimeOffset To)>>();
        while (reader.Read())
        {
            if (!long.TryParse(reader.GetString(0).AsSpan(prefix.Length), System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out var id)) continue;
            if (!result.TryGetValue(id, out var merged)) result.Add(id, merged = []);
            var (start, end) = (EvidenceStore.FromMs(reader.GetInt64(1)), EvidenceStore.FromMs(reader.GetInt64(2)));
            if (start < from) start = from;
            if (merged.Count == 0 || start > merged[^1].To) merged.Add((start, end));
            else if (end > merged[^1].To) merged[^1] = (merged[^1].From, end);
        }
        return result;
    }

    private sealed class SiteCounts(int periods)
    {
        internal long Requests { get; set; }
        internal long ClientErrors { get; set; }
        internal WebSiteCell[] Cells { get; } = Enumerable.Repeat(new WebSiteCell(0, 0, 0, 0, WebCellCoverage.None), periods).ToArray();
    }
}
