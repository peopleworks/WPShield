using WPShield.Evidence;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>The attack map by site: totals that agree with each site's own view, and "no data" never shown as zero.</summary>
public sealed class WebSiteMapTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 14, 30, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Hour = new(2026, 12, 12, 14, 0, 0, TimeSpan.Zero);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-site-map-tests", Guid.NewGuid().ToString("N"));
    private readonly EvidenceStore store;

    public WebSiteMapTests()
    {
        Directory.CreateDirectory(directory);
        store = EvidenceStore.OpenForWriting(Path.Combine(directory, EvidenceStore.FileName));
    }

    public void Dispose()
    {
        store.Dispose();
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static WebSiteState Site(long id, string name, string status = "collected", string? reason = null, bool proxied = false) =>
        new(id, name, status, reason, null, proxied, Now);

    private static WebSiteCounts Counts(long site, DateTimeOffset hour, long findings = 0, long login = 0, long xmlrpc = 0,
        long observations = 0, long requests = 100) => new(site, hour, requests, 5, 0, findings, observations, login, xmlrpc, 1000);

    private static WebSourceCounts Source(long site, DateTimeOffset hour, string address, long findings, long login = 0, string? protection = null) =>
        new(site, hour, address, 50, 5, findings, 0, login, 0, hour, hour, protection);

    private void Sites(params WebSiteState[] sites) => new WebEvidenceWriter(store).RecordSites(sites, Now);

    private void Write(WebSiteCounts[] sites, params WebSourceCounts[] sources) =>
        new WebEvidenceWriter(store).Write(new WebBatch([], sites, sources, []));

    private void Read(long site, DateTimeOffset from, DateTimeOffset to, string status = "collected") =>
        new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SiteSource(site), from, to, status);

    private WebSiteMap Map(TimeSpan range, bool daily = false, int limit = WebEvidenceQueries.MaxMapSites) =>
        new WebEvidenceQueries(store).SiteMap(Now - range, Now, daily, limit);

    private static WebFinding Finding(long site, int minutesAgo, string path, int status, string address, string method, params WebHit[] hits) =>
        new(Now.AddMinutes(-minutesAgo), site, address, method, path, status, hits, "agent", true, false, null);

    /// <summary>Volume and danger are two questions: the score says how bad, and the status whether anyone answered.</summary>
    [Fact]
    public void ASitesRulesCarryTheirScoreAndHowManyRequestsWereAnswered()
    {
        var env = new WebHit("EXPOSE-PATH-001", 60);
        var shell = new WebHit("WP-PATH-001", 100);
        var answered = new WebHit(WebObservationIds.PhpOutsideEntryPoints, 0);
        new WebEvidenceWriter(store).Write(new WebBatch(
            [Finding(7, 5, "/.env", 404, "203.0.113.7", "GET", env), Finding(7, 6, "/a/.env", 200, "203.0.113.7", "GET", env),
             Finding(7, 7, "/wp-content/uploads/x.php", 200, "203.0.113.8", "POST", shell, answered),
             Finding(7, 9, "/wp-content/uploads/x.php", 200, "203.0.113.9", "GET", shell, answered),
             Finding(4, 8, "/wp-content/plugins/synthetic/a.php", 200, "203.0.113.8", "GET", answered),
             // Outside the range, and outside the whole hours it counts.
             Finding(4, 60 * 30, "/old/.env", 200, "203.0.113.8", "GET", env)],
            [Counts(7, Hour, findings: 304, observations: 26), Counts(4, Hour, observations: 1)], [], []));
        var queries = new WebEvidenceQueries(store);

        var rules = queries.SiteRules(Now.AddHours(-6), Now);
        Assert.Equal([new(4, "WEB-OBS-001", 0, 1, 1), new(7, "WP-PATH-001", 100, 2, 2), new(7, "EXPOSE-PATH-001", 60, 2, 1),
            new(7, "WEB-OBS-001", 0, 2, 2)], rules);
        Assert.Equal(rules.Where(r => r.SiteId == 7), queries.SiteRules(Now.AddHours(-6), Now, 7));

        var files = queries.AnsweredFiles(Now.AddHours(-6), Now);
        Assert.Equal([new(7, "/wp-content/uploads/x.php", 2, 1, 2, null, Now.AddMinutes(-9), Now.AddMinutes(-7)),
            new(4, "/wp-content/plugins/synthetic/a.php", 1, 0, 1, "203.0.113.8", Now.AddMinutes(-8), Now.AddMinutes(-8))], files);
        Assert.Equal(4, Assert.Single(queries.AnsweredFiles(Now.AddHours(-6), Now, 4)).SiteId);

        // Site 7 counted 304 findings and 26 observations; four and two have a row.
        Assert.Equal(new WebUnstored(300, 24), queries.Unstored(Now.AddHours(-6), Now));
        Assert.Equal(new WebUnstored(0, 0), queries.Unstored(Now.AddHours(-6), Now, 4));
    }

    [Fact]
    public void TheMostAttackedSiteComesFirstAndEachRowAddsUpToThatSitesOwnSummary()
    {
        Sites(Site(4, "blog.example"), Site(7, "shop.example"), Site(9, "static.example"));
        foreach (var id in new long[] { 4, 7, 9 }) Read(id, Now.AddDays(-2), Now);
        Write([Counts(4, Hour, findings: 2, login: 3), Counts(4, Hour.AddHours(-2), xmlrpc: 4, observations: 6),
            Counts(7, Hour.AddHours(-1), findings: 40, login: 9), Counts(9, Hour)]);

        var map = Map(TimeSpan.FromHours(6));

        Assert.Equal([7, 4, 9], map.Sites.Select(s => s.SiteId));
        Assert.Equal([49, 9, 0], map.Sites.Select(s => s.Signals));
        Assert.Equal(58, map.Signals);
        var queries = new WebEvidenceQueries(store);
        Assert.All(map.Sites, site =>
        {
            var summary = queries.Summary(Now.AddHours(-6), Now, site.SiteId);
            Assert.Equal((summary.Requests, summary.ClientErrors, summary.Findings, summary.LoginPosts, summary.XmlrpcPosts, summary.Observations),
                (site.Requests, site.ClientErrors, site.Findings, site.LoginPosts, site.XmlrpcPosts, site.Observations));
            Assert.Equal((summary.HoursFrom, summary.HoursTo), (map.HoursFrom, map.HoursTo));
        });
        // WEB-OBS-001 is an observation: it is told apart, and never added to the attack signals.
        Assert.Equal(6, map.Sites[1].Observations);
    }

    [Fact]
    public void AnHourIsACellAndThePeakIsTheBusiestOne()
    {
        Sites(Site(4, "blog.example"));
        Read(4, Now.AddDays(-2), Now);
        Write([Counts(4, Hour, findings: 2), Counts(4, Hour.AddHours(-3), findings: 30)]);

        var map = Map(TimeSpan.FromHours(6));

        // 08:30 to 14:30 touches seven whole hours.
        Assert.Equal(7, map.Periods.Count);
        Assert.Equal(new WebSitePeriod(Hour.AddHours(-6), Hour.AddHours(-5)), map.Periods[0]);
        Assert.Equal(new WebSitePeriod(Hour, Hour.AddHours(1)), map.Periods[^1]);
        var site = Assert.Single(map.Sites);
        Assert.Equal([0, 0, 0, 30, 0, 0, 2], site.Cells.Select(c => c.Signals));
        Assert.Equal(3, site.Peak);
        Assert.Equal(WebCellCoverage.Full, site.Coverage);
    }

    [Fact]
    public void ADailyMapSplitsAtUtcMidnightAndLosesNoHour()
    {
        Sites(Site(4, "blog.example"));
        Read(4, Now.AddDays(-9), Now);
        var midnight = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        Write([Counts(4, midnight, findings: 1), Counts(4, midnight.AddHours(-1), findings: 10),
            Counts(4, Hour.AddDays(-7), findings: 100), Counts(4, Hour.AddDays(-7).AddHours(-1), findings: 1000)]);

        var map = Map(TimeSpan.FromDays(7), daily: true);

        Assert.Equal(8, map.Periods.Count);
        // The first day is clipped to the hours counted, so the row still adds up to the summary of the range.
        Assert.Equal(new WebSitePeriod(Hour.AddDays(-7), midnight.AddDays(-6)), map.Periods[0]);
        Assert.Equal(new WebSitePeriod(midnight, Hour.AddHours(1)), map.Periods[^1]);
        Assert.Equal([100, 0, 0, 0, 0, 0, 10, 1], map.Sites[0].Cells.Select(c => c.Signals));
        Assert.Equal(new WebEvidenceQueries(store).Summary(Now.AddDays(-7), Now, 4).Findings, map.Sites[0].Signals);
    }

    [Fact]
    public void AnHourNobodyReadIsNoDataAndAnHourReadInPartSaysSo()
    {
        Sites(Site(4, "blog.example"), Site(7, "shop.example", "unavailable", "access-denied"));
        Read(4, Hour.AddHours(-1).AddMinutes(-20), Now);
        Read(7, Now.AddDays(-1), Now, "unavailable");
        Write([Counts(4, Hour.AddHours(-4), findings: 3)]);

        var map = Map(TimeSpan.FromHours(4));

        var blog = map.Sites.Single(s => s.SiteId == 4);
        // 10: counted with no interval to vouch for the hour. 11: nobody read. 12: the last 20 minutes. 13 and 14: read.
        Assert.Equal([WebCellCoverage.Partial, WebCellCoverage.None, WebCellCoverage.Partial, WebCellCoverage.Full, WebCellCoverage.Full],
            blog.Cells.Select(c => c.Coverage));
        Assert.Equal(WebCellCoverage.Partial, blog.Coverage);
        var shop = map.Sites.Single(s => s.SiteId == 7);
        Assert.Equal(WebCellCoverage.None, shop.Coverage);
        Assert.Equal(("unavailable", "access-denied"), (shop.Status, shop.Reason));
    }

    [Fact]
    public void ASiteAgreesWithItsOwnTimelineOnWhatWasRead()
    {
        // The sensor was stopped and caught up later: the log covers the hours, the sensor's own interval does not.
        Sites(Site(4, "blog.example"));
        Read(4, Now.AddDays(-1), Hour.AddHours(-2));
        Read(4, Hour.AddHours(-1), Now);
        new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddMinutes(-5), Now, "collected");

        var map = Map(TimeSpan.FromHours(6));

        var timeline = new WebEvidenceQueries(store).Timeline(map.HoursFrom, Now, TimeSpan.FromHours(1), 4);
        Assert.Equal(timeline.Select(b => b.Covered), map.Sites[0].Cells.Select(c => c.Coverage == WebCellCoverage.Full));
        Assert.Contains(map.Sites[0].Cells, c => c.Coverage == WebCellCoverage.None);
    }

    [Fact]
    public void ProtectedAddressesStayInTheTotalsAndAreCountedApart()
    {
        Sites(Site(4, "blog.example"));
        Read(4, Now.AddDays(-1), Now);
        Write([Counts(4, Hour, findings: 5, login: 12)],
            Source(4, Hour, "203.0.113.7", 4), Source(4, Hour.AddHours(-1), "203.0.113.7", 1), Source(4, Hour, "203.0.113.8", 0),
            Source(4, Hour, "198.51.100.9", 0, login: 12, protection: "allow-list"));

        var site = Assert.Single(Map(TimeSpan.FromHours(6)).Sites);

        Assert.Equal(17, site.Signals);
        Assert.Equal(12, site.ProtectedSignals);
        // Distinct, only those that sent a signal, and never a protected one.
        Assert.Equal(1, site.Addresses);
    }

    [Fact]
    public void AProxiedSiteKeepsItsSignalsAndNamesNoAttackerCount()
    {
        Sites(Site(4, "blog.example", proxied: true));
        Read(4, Now.AddDays(-1), Now);
        Write([Counts(4, Hour, findings: 80)], Source(4, Hour, "127.0.0.1", 80, protection: "loopback"));

        var site = Assert.Single(Map(TimeSpan.FromHours(6)).Sites);

        // Every address on a proxied site is the proxy's, and protected. Leaving those out would show it as quiet.
        Assert.Equal(80, site.Signals);
        Assert.True(site.Proxied);
        Assert.Null(site.Addresses);
        Assert.Null(site.ProtectedSignals);
    }

    [Fact]
    public void ASiteRemovedFromIisKeepsItsRowAndTheLimitIsAnnounced()
    {
        Sites(Site(4, "blog.example"));
        Read(4, Now.AddDays(-1), Now);
        Write([Counts(4, Hour, findings: 1), Counts(22, Hour, findings: 9)]);

        var map = Map(TimeSpan.FromHours(6));
        Assert.Equal((22, null), (map.Sites[0].SiteId, map.Sites[0].Name));
        Assert.False(map.Truncated);

        var first = Map(TimeSpan.FromHours(6), limit: 1);
        Assert.Equal(22, Assert.Single(first.Sites).SiteId);
        Assert.True(first.Truncated);
        Assert.Equal((2, 10), (first.SiteCount, first.Signals));
    }

    [Fact]
    public void HoursOlderThanTheCountsAreKeptAreNoDataNotZero()
    {
        new EvidenceSettings(store).Set("retention.aggregate_days", "30", "test", "shortest retention");
        Sites(Site(4, "blog.example"));
        Read(4, Now.AddDays(-60), Now);

        var map = new WebEvidenceQueries(store).SiteMap(Now.AddDays(-32), Now, daily: true);

        Assert.Equal(WebCellCoverage.None, map.Sites[0].Cells[0].Coverage);
        Assert.Equal(WebCellCoverage.None, map.Sites[0].Cells[1].Coverage);
        Assert.Equal(WebCellCoverage.Partial, map.Sites[0].Cells[2].Coverage);
        Assert.Equal(WebCellCoverage.Full, map.Sites[0].Cells[3].Coverage);
    }

    /// <summary>
    /// The period before another ends in the past, and its hours were pruned counting back from now: a read interval that
    /// reaches into them still vouches for nothing there.
    /// </summary>
    [Fact]
    public void ARangeThatEndedEarlierIsPrunedCountingBackFromNow()
    {
        new EvidenceSettings(store).Set("retention.aggregate_days", "30", "test", "shortest retention");
        Sites(Site(4, "blog.example"));
        Read(4, Now.AddDays(-60), Now);
        var queries = new WebEvidenceQueries(store);

        var earlier = queries.SiteMap(Now.AddDays(-32), Now.AddDays(-28), daily: true, now: Now);

        Assert.Equal([WebCellCoverage.None, WebCellCoverage.None, WebCellCoverage.Partial, WebCellCoverage.Full, WebCellCoverage.Full],
            earlier.Sites[0].Cells.Select(cell => cell.Coverage));
        // Counted back from its own end, the same range would claim days whose counts are gone.
        Assert.All(queries.SiteMap(Now.AddDays(-32), Now.AddDays(-28), daily: true).Sites[0].Cells,
            cell => Assert.Equal(WebCellCoverage.Full, cell.Coverage));
    }

    [Fact]
    public void MoreColumnsThanTheBoundAreRefused() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => Map(TimeSpan.FromDays(7)));
}
