using Microsoft.Data.Sqlite;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>Schema 4: the answers by status code and the failing routes (ADR 0011, amendment 3).</summary>
public sealed class WebRoutesTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 30, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Hour = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
    private readonly string directory = Directory.CreateTempSubdirectory("wpshield-routes-").FullName;

    private string DbPath => Path.Combine(directory, EvidenceStore.FileName);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(directory, recursive: true);
    }

    /// <summary>The schema a 0.3.0 build left, written out: what this build adds is not in it.</summary>
    private const string SchemaThree = HostFactsStoreTests.SchemaTwo + """
        CREATE TABLE host_snapshots(id INTEGER PRIMARY KEY, fact TEXT NOT NULL, kind TEXT NOT NULL, ts INTEGER NOT NULL, status TEXT NOT NULL,
            reason TEXT, remedy TEXT, payload TEXT CHECK (payload IS NULL OR json_valid(payload)));
        CREATE INDEX ix_host_snapshots_fact ON host_snapshots(fact, kind, ts);
        CREATE TABLE host_health_hourly(hour INTEGER PRIMARY KEY, samples INTEGER NOT NULL, cpu_sum REAL NOT NULL, cpu_samples INTEGER NOT NULL,
            cpu_peak REAL, memory_total INTEGER, memory_min_available INTEGER, volumes TEXT NOT NULL CHECK (json_valid(volumes)));
        PRAGMA user_version = 3;
        """;

    private static WebSiteCounts Site(DateTimeOffset hour, long requests, long client, long server) =>
        new(4, hour, requests, client, server, 0, 0, 0, 0, 0);

    private static WebRouteCounts Route(string path, int status, long requests) => new(path, status, 0, requests, Now);

    [Fact]
    public void ASchemaThreeStoreKeepsItsRowsAndItsHoursAreNotBrokenDownInsteadOfZero()
    {
        using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = DbPath, Pooling = false }.ToString()))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = SchemaThree + $"INSERT INTO web_hourly_sites VALUES ({Hour.AddHours(-1).ToUnixTimeSeconds() / 3600}, 4, 100, 7, 3, 0, 0, 0, 0, 0);";
            command.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();
        Assert.Contains("schema 3", Assert.Throws<InvalidDataException>(() => EvidenceStore.OpenReadOnly(DbPath)).Message, StringComparison.Ordinal);

        using var migrated = EvidenceStore.OpenForWriting(DbPath);
        new WebEvidenceWriter(migrated).Write(new WebBatch([], [Site(Hour, 10, 0, 0)], [], [])
        {
            Statuses = [new(4, Hour, 200, 0, 8), new(4, Hour, 302, 0, 2)]
        });

        var split = new WebEvidenceQueries(migrated).Statuses(Now.AddHours(-2), Now, 4);
        Assert.Equal((8, 2, 100), (split.Success, split.Redirects, split.NotBrokenDown));
        var routes = new WebEvidenceQueries(migrated).FailingRoutes(Now.AddHours(-2), Now, 4);
        Assert.Empty(routes.ServerErrors);
        Assert.Equal((3, 7), (routes.OtherServerErrors, routes.OtherClientErrors));
    }

    [Fact]
    public void ASetReplacesTheStoredOneAndTouchesNoOther()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new WebEvidenceWriter(store);
        void Write(string? address, bool server, params WebRouteCounts[] routes) =>
            writer.Write(new WebBatch([], [], [], []) { Routes = [new(4, Hour, address, server, routes)] });

        Write(null, true, Route("/a", 500, 1), Route("/b", 500, 1));
        Write(null, false, Route("/c", 404, 1));
        Write("203.0.113.7", false, Route("/d", 404, 1));
        Write(null, true, Route("/b", 500, 5));

        Assert.Equal([("/b", 5L)], writer.StoredRoutes(4, Hour, null, true).Select(r => (r.Path, r.Requests)));
        Assert.Equal("/c", Assert.Single(writer.StoredRoutes(4, Hour, null, false)).Path);
        Assert.Equal("/d", Assert.Single(writer.StoredRoutes(4, Hour, "203.0.113.7", false)).Path);
    }

    [Fact]
    public void RoutesAgeAsDetailTheirCodesOutliveThemAndTheReaderIsTold()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var old = Hour.AddDays(-20);
        new WebEvidenceWriter(store).Write(new WebBatch([], [Site(old, 5, 0, 5), Site(Hour, 1, 0, 1)], [], [])
        {
            Statuses = [new(4, old, 500, 30, 5), new(4, Hour, 500, 0, 1)],
            Routes = [new(4, old, null, true, [Route("/old", 500, 5)]), new(4, Hour, null, true, [Route("/new", 500, 1)])]
        });

        new EvidenceWriter(store).Prune(Now, new EvidenceLimits());

        var queries = new WebEvidenceQueries(store);
        var routes = queries.FailingRoutes(Now.AddDays(-30), Now);
        Assert.Equal("/new", Assert.Single(routes.ServerErrors).Path);
        Assert.Equal(5, routes.OtherServerErrors);
        Assert.Equal(Hour.AddDays(-14), routes.RoutesFrom);
        Assert.Null(queries.FailingRoutes(Now.AddDays(-7), Now).RoutesFrom);
        Assert.Equal(6, queries.Statuses(Now.AddDays(-30), Now).Errors.Sum(e => e.Requests));
    }

    [Fact]
    public void ABoundOnRowsDropsTheOldestWholeHoursAndALaterPruneDoesNotForgetIt()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var sets = Enumerable.Range(0, 6).Select(i => new WebRouteSet(4, Hour.AddHours(-i), null, true, [Route("/a", 500, 1), Route("/b", 500, 1)])).ToArray();
        new WebEvidenceWriter(store).Write(new WebBatch([], [], [], []) { Routes = sets });

        new EvidenceWriter(store).Prune(Now, new EvidenceLimits { MaxRouteRows = 5 });
        Assert.Equal(4, store.Scalar<long>("SELECT COUNT(*) FROM web_hourly_routes;"));
        Assert.Equal(Hour.AddHours(-1), new WebEvidenceQueries(store).FailingRoutes(Now.AddDays(-1), Now).RoutesFrom);

        new WebEvidenceWriter(store).Write(new WebBatch([], [], [], []) { Routes = [new(4, Hour.AddDays(-30), null, true, [Route("/c", 500, 1)])] });
        new EvidenceWriter(store).Prune(Now, new EvidenceLimits());
        Assert.Equal(Hour.AddHours(-1), new WebEvidenceQueries(store).FailingRoutes(Now.AddDays(-1), Now).RoutesFrom);
    }

    [Fact]
    public void ManyAddressesNeverCostASiteItsRoutes()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var sites = Enumerable.Range(0, 4).Select(i => new WebRouteSet(4, Hour.AddHours(-i), null, true, [Route("/a", 500, 1)]));
        var addresses = Enumerable.Range(0, 40).Select(i => new WebRouteSet(4, Hour.AddHours(-i % 4), $"203.0.113.{i}", false, [Route("/b", 404, 60)]));
        new WebEvidenceWriter(store).Write(new WebBatch([], [], [], []) { Routes = [.. sites, .. addresses] });

        new EvidenceWriter(store).Prune(Now, new EvidenceLimits { MaxRouteRows = 10 });

        Assert.InRange(store.Scalar<long>("SELECT COUNT(*) FROM web_hourly_source_routes;"), 1, 10);
        var kept = new WebEvidenceQueries(store).FailingRoutes(Now.AddDays(-1), Now);
        Assert.Equal(4, Assert.Single(kept.ServerErrors).Requests);
        Assert.Null(kept.RoutesFrom);
    }

    [Fact]
    public void ACodeWithoutADocumentedMeaningOffersNone()
    {
        Assert.Equal("500.30", IisStatus.Code(500, 30));
        Assert.Equal("500", IisStatus.Code(500, null));
        Assert.Contains("did not start", IisStatus.Meaning(500, 30), StringComparison.Ordinal);
        Assert.Contains("no arrancó", IisStatus.Meaning(500, 30, spanish: true), StringComparison.Ordinal);
        Assert.Null(IisStatus.Meaning(500, null));
        Assert.Null(IisStatus.Meaning(599, 1));
    }
}
