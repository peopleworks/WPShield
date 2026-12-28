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

/// <summary>What one rule or observation stored on one site.</summary>
/// <param name="Score">The rule's own score; 0 for an observation.</param>
/// <param name="Answered">Requests the site answered with a 2xx status: noise got no answer.</param>
public sealed record WebSiteRule(long SiteId, string Id, int Score, long Requests, long Answered);

/// <summary>A PHP file that answered 2xx and is not a WordPress entry point (<c>WEB-OBS-001</c>). The path is attacker-chosen text.</summary>
/// <param name="Address">The address that asked for it, when only one did.</param>
/// <param name="Posts">How many of the requests were POSTs, which is how a webshell is driven.</param>
public sealed record WebAnsweredFile(long SiteId, string Path, long Requests, long Posts, long Addresses, string? Address,
    DateTimeOffset First, DateTimeOffset Last);

/// <summary>What was counted with no row of its own: an address that flooded a site in one hour, or rows already pruned.</summary>
public sealed record WebUnstored(long Findings, long Observations);

public sealed partial class WebEvidenceQueries
{
    /// <summary>The most columns a map has: two days of hours, or that many days.</summary>
    public const int MaxSitePeriods = 48;
    public const int MaxMapSites = 500;
    private const int MaxSiteIntervals = 50_000;
    private const int MaxSiteRuleScan = 20_000;
    private const long HourMs = 3_600_000;

    /// <summary>
    /// Which sites were attacked, and when. Counted from the hourly totals of each site, so a site's row adds up to
    /// what <see cref="Summary"/> says for that site alone, and no column is shorter than an hour: login and
    /// XML-RPC POSTs are counted per hour, never stored one by one.
    /// </summary>
    /// <remarks>
    /// A period is covered by the site's own log intervals, as <see cref="Timeline"/> decides for one site. A log
    /// the sensor caught up on later was read, even though the sensor was stopped in that hour.
    /// </remarks>
    /// <param name="now">
    /// When the counts are read, for a range that ended earlier, such as the period before another: the hourly counts are
    /// pruned counting back from now, not from the end of the range. Leave it out for a range that ends now.
    /// </param>
    public WebSiteMap SiteMap(DateTimeOffset from, DateTimeOffset to, bool daily, int limit = MaxMapSites, DateTimeOffset? now = null)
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
        var kept = (now ?? to) - TimeSpan.FromDays(new EvidenceSettings(store).Get<int>("retention.aggregate_days"));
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

    /// <summary>
    /// The stored findings of each site by rule and observation, over the same whole hours as <see cref="SiteMap"/>, the
    /// highest score first. Minimums where <see cref="Unstored"/> is not zero.
    /// </summary>
    public IReadOnlyList<WebSiteRule> SiteRules(DateTimeOffset from, DateTimeOffset to, long? siteId = null)
    {
        var (f, t) = Hours(from, to);
        using var command = store.Command($"""
            SELECT site_id, rules, COUNT(*), SUM(status BETWEEN 200 AND 299) FROM web_findings
            WHERE ts >= $f AND ts < $t{(siteId is null ? "" : " AND site_id = $site")} GROUP BY site_id, rules ORDER BY 3 DESC LIMIT $n;
            """, null, ("$f", f * HourMs), ("$t", t * HourMs), ("$site", siteId), ("$n", MaxSiteRuleScan));
        using var reader = command.ExecuteReader();
        var totals = new Dictionary<(long Site, string Id), (int Score, long Requests, long Answered)>();
        while (reader.Read())
        {
            foreach (var hit in ParseRules(reader.GetString(1)))
            {
                var key = (reader.GetInt64(0), hit.Id);
                var (score, requests, answered) = totals.GetValueOrDefault(key);
                totals[key] = (Math.Max(score, hit.Score), requests + reader.GetInt64(2), answered + reader.GetInt64(3));
            }
        }
        return totals.Select(pair => new WebSiteRule(pair.Key.Site, pair.Key.Id, pair.Value.Score, pair.Value.Requests, pair.Value.Answered))
            .OrderBy(rule => rule.SiteId).ThenByDescending(rule => rule.Score).ThenByDescending(rule => rule.Requests)
            .ThenBy(rule => rule.Id, StringComparer.Ordinal).ToArray();
    }

    /// <summary>The stray PHP files that answered, the latest first. One per site and path, however often it was asked for.</summary>
    public IReadOnlyList<WebAnsweredFile> AnsweredFiles(DateTimeOffset from, DateTimeOffset to, long? siteId = null, int limit = 100)
    {
        var (f, t) = Hours(from, to);
        using var command = store.Command($"""
            SELECT site_id, path, COUNT(*), SUM(method = 'POST'), COUNT(DISTINCT address), MIN(address), MIN(ts), MAX(ts) FROM web_findings
            WHERE ts >= $f AND ts < $t{(siteId is null ? "" : " AND site_id = $site")} AND rules LIKE $observation
            GROUP BY site_id, path ORDER BY MAX(ts) DESC, site_id, path LIMIT $n;
            """, null, ("$f", f * HourMs), ("$t", t * HourMs), ("$site", siteId),
            ("$observation", $"%{WebObservationIds.PhpOutsideEntryPoints}%"), ("$n", Math.Clamp(limit, 1, MaxFindings)));
        using var reader = command.ExecuteReader();
        var result = new List<WebAnsweredFile>();
        while (reader.Read())
            result.Add(new(reader.GetInt64(0), reader.GetString(1), reader.GetInt64(2), reader.GetInt64(3), reader.GetInt64(4),
                reader.GetInt64(4) == 1 ? reader.GetString(5) : null, EvidenceStore.FromMs(reader.GetInt64(6)), EvidenceStore.FromMs(reader.GetInt64(7))));
        return result;
    }

    /// <summary>How many findings and observations of a range are only a count, so a reader can say what its lists leave out.</summary>
    public WebUnstored Unstored(DateTimeOffset from, DateTimeOffset to, long? siteId = null)
    {
        var (f, t) = Hours(from, to);
        var site = siteId is null ? "" : " AND site_id = $site";
        using var command = store.Command($"""
            SELECT (SELECT COALESCE(SUM(findings), 0) FROM web_hourly_sites WHERE hour >= $f AND hour < $t{site})
                   - (SELECT COALESCE(SUM(score > 0), 0) FROM web_findings WHERE ts >= $fm AND ts < $tm{site}),
                   (SELECT COALESCE(SUM(observations), 0) FROM web_hourly_sites WHERE hour >= $f AND hour < $t{site})
                   - (SELECT COUNT(*) FROM web_findings WHERE ts >= $fm AND ts < $tm{site} AND rules LIKE $observation);
            """, null, ("$f", f), ("$t", t), ("$fm", f * HourMs), ("$tm", t * HourMs), ("$site", siteId),
            ("$observation", $"%{WebObservationIds.PhpOutsideEntryPoints}%"));
        using var reader = command.ExecuteReader();
        reader.Read();
        return new(Math.Max(0, reader.GetInt64(0)), Math.Max(0, reader.GetInt64(1)));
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
