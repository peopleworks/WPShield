using Microsoft.Data.Sqlite;
using WPShield.Evidence;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// Schema 2 (ADR 0011): the IIS log evidence is added to a store without touching what it already holds,
/// and read back through fixed, bounded queries.
/// </summary>
public sealed class WebEvidenceStoreTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-web-store-tests", Guid.NewGuid().ToString("N"));

    public WebEvidenceStoreTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string DbPath => Path.Combine(directory, EvidenceStore.FileName);

    /// <summary>
    /// The schema-1 tables exactly as the build before ADR 0011 created them (main at a0d026b,
    /// <c>EvidenceStore.Migrate</c>). Frozen here on purpose: a store on a real host was written by that code.
    /// </summary>
    private const string SchemaOne = """
        PRAGMA auto_vacuum = INCREMENTAL;
        PRAGMA journal_mode = WAL;
        CREATE TABLE auth_failures(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, channel TEXT NOT NULL, record_id INTEGER NOT NULL,
            address TEXT, port INTEGER, account TEXT NOT NULL, reason TEXT NOT NULL, logon_type INTEGER, UNIQUE(channel, record_id));
        CREATE INDEX ix_auth_failures_ts ON auth_failures(ts);
        CREATE INDEX ix_auth_failures_address_ts ON auth_failures(address, ts);
        CREATE TABLE hourly_sources(hour INTEGER NOT NULL, address TEXT NOT NULL, attempts INTEGER NOT NULL, unknown_account INTEGER NOT NULL,
            first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, PRIMARY KEY(hour, address)) WITHOUT ROWID;
        CREATE TABLE decisions(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, rule_id TEXT NOT NULL,
            mode TEXT NOT NULL, reason TEXT NOT NULL, requested_by TEXT, expires_ts INTEGER);
        CREATE INDEX ix_decisions_ts ON decisions(ts);
        CREATE TABLE coverage(id INTEGER PRIMARY KEY, source TEXT NOT NULL, from_ts INTEGER NOT NULL, to_ts INTEGER NOT NULL,
            status TEXT NOT NULL, reason TEXT);
        CREATE INDEX ix_coverage_source ON coverage(source, from_ts);
        CREATE TABLE collector_state(channel TEXT PRIMARY KEY, last_record_id INTEGER NOT NULL, last_ts INTEGER NOT NULL);
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE events(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL, address TEXT,
            subject TEXT NOT NULL, detail TEXT NOT NULL CHECK (json_valid(detail)), dedupe_key TEXT, UNIQUE(kind, dedupe_key));
        CREATE INDEX ix_events_kind_ts ON events(kind, ts);
        CREATE INDEX ix_events_address_ts ON events(address, ts);
        CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK (json_valid(value)), version INTEGER NOT NULL,
            updated_ts INTEGER NOT NULL, updated_by TEXT NOT NULL);
        CREATE TABLE settings_history(id INTEGER PRIMARY KEY, key TEXT NOT NULL, old_value TEXT, new_value TEXT, ts INTEGER NOT NULL,
            changed_by TEXT NOT NULL, reason TEXT NOT NULL);
        CREATE INDEX ix_settings_history_key ON settings_history(key, ts);
        PRAGMA user_version = 1;
        """;

    private void CreateSchemaOneStoreWithAWeekOfMonitoring()
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = DbPath, Pooling = false }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = SchemaOne + """
            INSERT INTO auth_failures(ts, channel, record_id, address, port, account, reason, logon_type)
                VALUES (1764000000000, 'security-4625', 41, '203.0.113.9', NULL, 'administrator', 'bad-password', 3);
            INSERT INTO hourly_sources VALUES (490000, '203.0.113.9', 1, 0, 1764000000000, 1764000000000);
            INSERT INTO decisions(ts, action, target, rule_id, mode, reason, requested_by, expires_ts)
                VALUES (1764000000000, 'would-block', '203.0.113.9', 'HOST-AUTH-001', 'monitor', 'ten failures', 'security-4625', 1764003600000);
            INSERT INTO coverage(source, from_ts, to_ts, status, reason) VALUES ('auth-failures', 1763990000000, 1764000000000, 'collected', NULL);
            INSERT INTO collector_state VALUES ('security-4625', 41, 1764000000000);
            INSERT INTO settings VALUES ('defense.allow', '["198.51.100.7"]', 1, 1764000000000, 'operator');
            INSERT INTO settings_history(key, old_value, new_value, ts, changed_by, reason)
                VALUES ('defense.allow', NULL, '["198.51.100.7"]', 1764000000000, 'operator', 'my office');
            """;
        command.ExecuteNonQuery();
    }

    [Fact]
    public void ASchemaOneStoreKeepsEveryRowAndGainsTheWebTables()
    {
        CreateSchemaOneStoreWithAWeekOfMonitoring();

        using (var store = EvidenceStore.OpenForWriting(DbPath))
        {
            Assert.Equal(EvidenceStore.SchemaVersion, store.Scalar<long>("PRAGMA user_version;"));
            Assert.Equal(1, store.Scalar<long>("SELECT COUNT(*) FROM auth_failures;"));
            Assert.Equal(1, store.Scalar<long>("SELECT COUNT(*) FROM hourly_sources;"));
            Assert.Equal(1, store.Scalar<long>("SELECT COUNT(*) FROM decisions;"));
            Assert.Equal(1, store.Scalar<long>("SELECT COUNT(*) FROM coverage;"));
            Assert.Equal(41, store.Scalar<long>("SELECT last_record_id FROM collector_state WHERE channel = 'security-4625';"));
            Assert.Equal("[\"198.51.100.7\"]", new EvidenceSettings(store).Get("defense.allow").ToJsonString());
            Assert.Single(new EvidenceSettings(store).History("defense.allow"));
            foreach (var table in new[] { "web_findings", "web_hourly_sites", "web_hourly_sources", "web_sites" })
                Assert.Equal(0, store.Scalar<long>($"SELECT COUNT(*) FROM {table};"));
        }

        // Readers open it once the writer has migrated it.
        using var reader = EvidenceStore.OpenReadOnly(DbPath);
        Assert.Equal(1, new EvidenceQueries(reader).Summary(EvidenceStore.FromMs(1763990000000), EvidenceStore.FromMs(1764000000001)).Attempts);
    }

    [Fact]
    public void AReaderOfThisBuildWaitsForTheWriterToMigrate()
    {
        CreateSchemaOneStoreWithAWeekOfMonitoring();

        var error = Assert.Throws<InvalidDataException>(() => EvidenceStore.OpenReadOnly(DbPath));
        Assert.Contains("schema 1", error.Message, StringComparison.Ordinal);
    }

    private static WebFinding Finding(double minutes, string address = "203.0.113.7", long site = 4, string? protection = null,
        bool live = true, string path = "/wp-content/uploads/x.php") =>
        new(Now.AddMinutes(minutes), site, address, "GET", path, 200, [new WebHit("WP-PATH-001", 100), new WebHit("WEB-OBS-001", 0)],
            "agent", live, Proxied: false, protection);

    private static WebSourceCounts Source(string address, long findings = 1, string? protection = null, long site = 4) =>
        new(site, new DateTimeOffset(2026, 11, 25, 11, 0, 0, TimeSpan.Zero), address, 10, 2, findings, 1, 0, 0, Now.AddMinutes(-50), Now.AddMinutes(-10), protection);

    [Fact]
    public void ABatchIsReadBackThroughTheQueries()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new WebEvidenceWriter(store);
        writer.Write(new WebBatch(
            [Finding(-30), Finding(-20, protection: "a private range", address: "10.0.0.5")],
            [new WebSiteCounts(4, new DateTimeOffset(2026, 11, 25, 11, 0, 0, TimeSpan.Zero), 100, 12, 1, 2, 2, 3, 4, 5000)],
            [Source("203.0.113.7"), Source("203.0.113.8"), Source("10.0.0.5", protection: "a private range")],
            [new WebLogPosition(4, "u_ex261125.log", 1234, Now.AddMinutes(-20))]));
        // Counts add up across batches: a second read of the same hour adds, never replaces.
        writer.Write(new WebBatch([], [new WebSiteCounts(4, new DateTimeOffset(2026, 11, 25, 11, 0, 0, TimeSpan.Zero), 10, 0, 0, 0, 0, 0, 0, 100)],
            [Source("203.0.113.7")], []));

        var queries = new WebEvidenceQueries(store);
        var summary = queries.Summary(Now.AddHours(-2), Now);
        Assert.Equal(110, summary.Requests);
        Assert.Equal(3, summary.LoginPosts);
        Assert.Equal(2, summary.Sources);
        Assert.Equal(1, summary.ProtectedSources);

        var top = queries.TopSources(Now.AddHours(-2), Now);
        Assert.Equal(["203.0.113.7", "203.0.113.8"], top.Select(s => s.Address));
        Assert.Equal(20, top[0].Requests);
        Assert.Equal(1, top[0].Neighbors);
        Assert.Equal("203.0.113.0/24", top[0].Network);

        var findings = queries.Findings(Now.AddHours(-2), Now);
        Assert.Equal(2, findings.Count);
        Assert.Equal(["WP-PATH-001", "WEB-OBS-001"], findings[0].Hits.Select(h => h.Id));
        Assert.Equal(100, findings[0].Score);

        var counts = queries.RuleCounts(Now.AddHours(-2), Now).ToDictionary(c => c.Id);
        Assert.Equal(2, counts["WP-PATH-001"].Requests);
        Assert.Equal(2, counts["WEB-OBS-001"].Requests);
        Assert.Equal(3, counts["WEB-OBS-002"].Requests);
        Assert.Equal(4, counts["WEB-OBS-003"].Requests);

        Assert.Equal(1234, writer.Position(4, "U_EX261125.LOG")!.Offset);
        Assert.Null(writer.Position(4, "u_ex261126.log"));
    }

    /// <summary>The summary and the list by ID answer the same question, so they give the same number.</summary>
    [Fact]
    public void ObservationsAddUpToTheSummaryWhenMostOfTheirRowsWereNotKept()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var hour = new DateTimeOffset(2026, 11, 25, 11, 0, 0, TimeSpan.Zero);
        new WebEvidenceWriter(store).Write(new WebBatch([Finding(-30)],
            [new WebSiteCounts(4, hour, 300, 0, 0, 260, 24, 0, 0, 5000)],
            [Source("203.0.113.7") with { Observations = 24 }], []));
        var queries = new WebEvidenceQueries(store);

        Assert.Equal(24, queries.Summary(Now.AddHours(-2), Now).Observations);
        Assert.Equal(24, queries.RuleCounts(Now.AddHours(-2), Now).Single(c => c.Id == "WEB-OBS-001").Requests);
        Assert.Equal(24, queries.RuleCounts(Now.AddHours(-2), Now, 4, "203.0.113.7").Single(c => c.Id == "WEB-OBS-001").Requests);
    }

    [Fact]
    public void NetworksRankSignalsGroupBothFamiliesAndKeepWebCoverageAndWholeHours()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var start = Now.AddMinutes(-40);
        var end = Now.AddMinutes(-4);
        var writer = new WebEvidenceWriter(store);
        writer.RecordSites([new(4, "blog.example", "collected", null, null, false, Now),
            new(7, "shop.example", "unavailable", "access-denied", null, false, Now)], Now);
        var observation = new WebFinding(Now.AddMinutes(-20), 4, "198.51.100.7", "GET", "/sample.php", 200,
            [new(WebObservationIds.PhpOutsideEntryPoints, 0)], "sample-agent", true, false, null);
        writer.Write(new WebBatch([observation], [],
        [
            Source("203.0.113.7", findings: 2) with { LoginPosts = 3, XmlrpcPosts = 1 },
            Source("203.0.113.7", findings: 0, site: 7) with { ClientErrors = 4 },
            Source("203.0.113.20", findings: 0) with { LoginPosts = 2 },
            Source("203.0.113.21", findings: 0) with { Requests = 200, ClientErrors = 180 },
            Source("2001:db8:1::1", findings: 0) with { XmlrpcPosts = 2 },
            Source("2001:db8:1::7", findings: 0) with { LoginPosts = 2 },
            Source("198.51.100.7", findings: 0) with { Observations = 9_000, Requests = 9_000, ClientErrors = 500 }
        ], []));
        var coverage = new EvidenceWriter(store);
        coverage.BeginCoverage(WebEvidenceWriter.SensorSource, start, end);
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(4), start, end);
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(7), start, end, "unavailable", "access-denied");
        var queries = new WebEvidenceQueries(store);

        var result = queries.TopNetworks(start, end);

        Assert.Equal(Now.AddHours(-1), result.HoursFrom);
        Assert.Equal(Now, result.HoursTo);
        Assert.Equal(12, result.Signals);
        Assert.Equal(12, result.RankedSignals);
        Assert.Equal(2, result.NetworksFor80Percent);
        Assert.False(result.Truncated);
        Assert.Equal(["203.0.113.0/24", "2001:db8:1::/64"], result.Rows.Select(row => row.Network));
        var ipv4 = result.Rows[0];
        Assert.Equal(230, ipv4.Requests);
        Assert.Equal(188, ipv4.ClientErrors);
        Assert.Equal(2, ipv4.Findings);
        Assert.Equal(5, ipv4.LoginPosts);
        Assert.Equal(1, ipv4.XmlrpcPosts);
        Assert.Equal(3, ipv4.Addresses);
        Assert.Equal(2, ipv4.Sites);
        Assert.Equal(Now.AddMinutes(-50), ipv4.First);
        Assert.Equal(Now.AddMinutes(-10), ipv4.Last);
        Assert.Equal(8.0 / 12, ipv4.Share);
        Assert.Equal(ipv4.Share, ipv4.CumulativeShare);
        Assert.Equal(2, result.Rows[1].Addresses);
        Assert.Equal(1, result.Rows[1].CumulativeShare);
        Assert.Equal(queries.Coverage(start, end), result.Coverage);
        Assert.Equal(queries.Sites(), result.Sites);

        var limited = queries.TopNetworks(start, end, 1);
        Assert.True(limited.Truncated);
        Assert.False(limited.ScanTruncated);
        Assert.Equal(result.Signals, limited.Signals);
        Assert.Equal(result.NetworksFor80Percent, limited.NetworksFor80Percent);
    }

    [Fact]
    public void ProtectedWebAddressesStayOutOfRankingDenominatorsAndDetail()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        new WebEvidenceWriter(store).Write(new WebBatch([], [],
        [
            Source("192.0.2.7", 40, "this host"),
            Source("198.51.100.7", 50, "allow-list", site: 7),
            Source("198.51.100.7", 30, site: 4),
            Source("203.0.113.7", 60, "a private range"),
            Source("203.0.113.20", 2)
        ], []));
        var queries = new WebEvidenceQueries(store);

        var result = queries.TopNetworks(Now.AddHours(-2), Now);

        Assert.Equal(3, result.ProtectedSources);
        Assert.Equal(180, result.ProtectedSignals);
        Assert.Equal(2, result.Signals);
        var network = Assert.Single(result.Rows);
        Assert.Equal("203.0.113.0/24", network.Network);
        Assert.Equal(1, network.Addresses);
        Assert.Equal(1, network.Share);
        var detail = queries.TopNetworkSources(Now.AddHours(-2), Now, network.Network);
        Assert.Equal(1, detail.AddressCount);
        Assert.Equal(new WebNetworkAddress("203.0.113.20", 2), Assert.Single(detail.Rows));
    }

    [Fact]
    public void WebAddressScanDisclosesItsLimitWithoutReplacingTheSignalTotal()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        const int bound = 200_000;
        var seen = EvidenceStore.ToMs(Now.AddMinutes(-10));
        store.Execute("""
            WITH RECURSIVE addresses(n) AS (VALUES(0) UNION ALL SELECT n + 1 FROM addresses WHERE n < $bound)
            INSERT INTO web_hourly_sources(hour, site_id, address, requests, client_errors, findings, observations, login_posts,
                xmlrpc_posts, first_ts, last_ts)
            SELECT $hour, 4, printf('2001:db8:%x:%x::1', n / 65536, n % 65536), 1, 0, 1, 0, 0, 0, $seen, $seen FROM addresses;
            """, null, ("$bound", bound), ("$seen", seen), ("$hour", seen / 3_600_000));

        var result = new WebEvidenceQueries(store).TopNetworks(Now.AddHours(-1), Now, 1);

        Assert.True(result.Truncated);
        Assert.True(result.ScanTruncated);
        Assert.Equal(bound + 1, result.Signals);
        Assert.Equal(bound, result.RankedSignals);
        Assert.Null(result.NetworksFor80Percent);
        Assert.Equal(1.0 / (bound + 1), Assert.Single(result.Rows).Share);
    }

    [Fact]
    public void TheCrossChannelIntersectionIncludesMatchesOutsideEitherDisplayLimit()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var shared = System.Net.IPAddress.Parse("2001:db8:1::7");
        var logonsOnly = System.Net.IPAddress.Parse("192.0.2.7");
        new EvidenceWriter(store).Append(Enumerable.Range(1, 5).Select(id => new AuthFailure(Now.AddMinutes(-10),
            AttemptPairing.SecurityChannel, id == 1 ? shared : logonsOnly, null, "sample-user", "bad-password", 10, id)));
        new WebEvidenceWriter(store).Write(new WebBatch([], [], [Source("198.51.100.7", 3), Source("2001:db8:1::7")], []));

        var result = new WebEvidenceQueries(store).CompareNetworks(Now.AddHours(-1), Now, 1);

        Assert.Equal("192.0.2.0/24", Assert.Single(result.Logons.Rows).Network);
        Assert.Equal("198.51.100.0/24", Assert.Single(result.Web.Rows).Network);
        var match = Assert.Single(result.Matches);
        Assert.Equal("2001:db8:1::/64", match.Network);
        Assert.Equal(0.2, match.LogonShare);
        Assert.Equal(0.25, match.WebShare);
        Assert.Equal(0.45, match.CombinedShare);
        Assert.Contains(match.Network, result.InBoth);
        Assert.Equal(match.CombinedShare, result.MatchedShare);
        Assert.Equal(1, result.MatchCount);
    }

    [Fact]
    public void AttackerTextIsCleanedAndBoundedBeforeItIsStored()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        new WebEvidenceWriter(store).Write(new WebBatch(
            [Finding(-5, path: "/x\u001b[31m" + new string('a', 1000))], [], [], []));

        var path = new WebEvidenceQueries(store).Findings(Now.AddHours(-1), Now).Single().Path;
        Assert.DoesNotContain('\u001b', path);
        Assert.True(path.Length <= WebEvidenceWriter.MaxPathLength);
    }

    [Fact]
    public void PruningFollowsTheStoresBoundsAndSaysWhereFindingsStart()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new WebEvidenceWriter(store);
        writer.Write(new WebBatch([Finding(-60 * 24 * 20), Finding(-30)], [], [],
            [new WebLogPosition(4, "u_ex261101.log", 10, Now.AddDays(-20)), new WebLogPosition(4, "u_ex261125.log", 10, Now)]));

        var result = new EvidenceWriter(store).Prune(Now, new EvidenceLimits());

        Assert.Equal(1, result.WebRowsDeleted);
        Assert.Null(writer.Position(4, "u_ex261101.log"));
        Assert.NotNull(writer.Position(4, "u_ex261125.log"));
        var summary = new WebEvidenceQueries(store).Summary(Now.AddDays(-30), Now);
        Assert.Equal(Now - new EvidenceLimits().RawRetention, summary.FindingsFrom);
    }

    [Fact]
    public void SitesAreRecordedAndARemovedOneIsKeptMarked()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new WebEvidenceWriter(store);
        writer.RecordSites([new WebSiteState(4, "shop.example", "collected", null, null, false, Now),
            new WebSiteState(7, "blog.example", "unavailable", "access-denied", "grant read", false, Now)], Now);
        writer.RecordSites([new WebSiteState(4, "shop.example", "collected", null, null, true, Now)], Now.AddMinutes(15));

        var sites = new WebEvidenceQueries(store).Sites().ToDictionary(s => s.SiteId);
        Assert.True(sites[4].Proxied);
        Assert.Equal(("unavailable", "not-in-configuration"), (sites[7].Status, sites[7].Reason));
    }

    [Theory]
    [InlineData("[\"shop.example\", \"blog.example\"]", true)]
    [InlineData("[]", true)]
    [InlineData("\"shop.example\"", false)]
    [InlineData("[\"\"]", false)]
    [InlineData("[42]", false)]
    public void TheProxiedSitesSettingTakesSiteNames(string json, bool accepted)
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var settings = new EvidenceSettings(store);
        if (accepted)
        {
            settings.Set(WebSettings.ProxiedSites, json, "test", "a test");
            Assert.Equal(json.Count(c => c == '"') / 2, WebSettings.Read(settings).Count);
        }
        else
        {
            Assert.Throws<ArgumentException>(() => settings.Set(WebSettings.ProxiedSites, json, "test", "a test"));
        }
    }

    [Fact]
    public void ATimelineSaysWhereTheSensorDidNotLook()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var coverage = new EvidenceWriter(store);
        coverage.BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddMinutes(-30), Now, "collected");
        new WebEvidenceWriter(store).Write(new WebBatch([Finding(-20), Finding(-10)], [], [], []));

        var buckets = new WebEvidenceQueries(store).Timeline(Now.AddHours(-1), Now, TimeSpan.FromMinutes(15));

        Assert.Equal([false, false, true, true], buckets.Select(b => b.Covered));
        Assert.Equal(2, buckets.Sum(b => b.Findings));
        Assert.All(buckets, b => Assert.Null(b.Requests));
    }

    [Fact]
    public void AnUnknownAddressIsRefusedNotQueried()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        Assert.Throws<ArgumentException>(() => new WebEvidenceQueries(store).Findings(Now.AddHours(-1), Now, address: "'; DROP TABLE x; --"));
    }
}
