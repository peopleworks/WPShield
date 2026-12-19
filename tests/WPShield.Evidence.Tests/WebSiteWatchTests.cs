using WPShield.Evidence;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>Which sites are being read is one answer for every reader, and not knowing is never written as "none".</summary>
public sealed class WebSiteWatchTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-site-watch-tests", Guid.NewGuid().ToString("N"));
    private readonly EvidenceStore store;

    public WebSiteWatchTests()
    {
        Directory.CreateDirectory(directory);
        store = EvidenceStore.OpenForWriting(Path.Combine(directory, EvidenceStore.FileName));
    }

    public void Dispose()
    {
        store.Dispose();
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static WebSiteState Site(long id, string status, string? reason = null) => new(id, $"site-{id}.example", status, reason, null, false, Now);

    private void Record(params WebSiteState[] sites) => new WebEvidenceWriter(store).RecordSites(sites, Now);

    private void Sensor(string status = "collected", string? reason = null, int minutesAgo = 0) =>
        new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddHours(-2), Now.AddMinutes(-minutesAgo), status, reason);

    private void OnPurpose(string json) => new EvidenceSettings(store).Set(WebSettings.UnwatchedSites, json, "test", "a test", Now);

    [Theory]
    [InlineData("collected", null, false, WebSiteReading.Read)]
    [InlineData("unavailable", "access-denied", false, WebSiteReading.NotRead)]
    [InlineData("unavailable", "logging-disabled", false, WebSiteReading.NotRead)]
    [InlineData("unavailable", "log-format-not-w3c", false, WebSiteReading.NotRead)]
    [InlineData("unavailable", "io-error: IOException", false, WebSiteReading.NotRead)]
    [InlineData("unavailable", "a-reason-of-a-later-build", false, WebSiteReading.NotRead)]
    // A new site nobody has visited has no folder; one that was read before and lost it had its log moved.
    [InlineData("unavailable", "no-log-folder", false, WebSiteReading.NoRequestsYet)]
    [InlineData("unavailable", "no-log-folder", true, WebSiteReading.NotRead)]
    [InlineData("unavailable", "no-log-file", true, WebSiteReading.NoRequestsYet)]
    [InlineData("unavailable", "not-read-yet", true, WebSiteReading.Starting)]
    [InlineData("ignored", "no-http-binding", false, WebSiteReading.NoHttp)]
    public void EachStateMeansOneThing(string status, string? reason, bool readBefore, WebSiteReading expected)
    {
        Sensor();
        if (readBefore)
            new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SiteSource(4), Now.AddDays(-9), Now.AddDays(-8));
        Record(Site(4, status, reason));

        var watch = WebSiteWatch.From(store, Now);

        Assert.True(watch.Known);
        Assert.Equal(expected, Assert.Single(watch.Sites).Reading);
        Assert.Equal(expected == WebSiteReading.NotRead ? 1 : 0, watch.NeedYou.Count);
        Assert.Equal(expected == WebSiteReading.NoHttp ? 0 : 1, watch.Total);
        Assert.Equal(expected != WebSiteReading.Starting, watch.Settled);
    }

    /// <summary>Its row stays with its evidence. Counting it would keep the notice up for ever.</summary>
    [Fact]
    public void ASiteRemovedFromIisIsNeitherUnreadNorCounted()
    {
        Sensor();
        Record(Site(4, "collected"), Site(7, "unavailable", "access-denied"));
        Record(Site(4, "collected"));

        var watch = WebSiteWatch.From(store, Now);

        Assert.Equal((1, 1, 0), (watch.Total, watch.Read, watch.NeedYou.Count));
        Assert.Equal(1, watch.Count(WebSiteReading.Removed));
    }

    [Fact]
    public void ASiteLeftUnreadOnPurposeStopsAskingAndStaysListed()
    {
        Sensor();
        Record(Site(4, "unavailable", "access-denied"), Site(7, "unavailable", "access-denied"), Site(9, "collected"));
        OnPurpose("""["SITE-7.example","site-9.example"]""");

        var watch = WebSiteWatch.From(store, Now);

        Assert.Equal([4], watch.NeedYou.Select(site => site.Site.SiteId));
        Assert.Equal([4], watch.NeedGrant);
        Assert.Equal((3, 1, 1), (watch.Total, watch.Read, watch.OnPurpose));
        Assert.Contains(watch.Sites, site => site is { Site.SiteId: 7, Reading: WebSiteReading.NotRead, OnPurpose: true });
    }

    /// <summary>Every one of these used to look like a count. The site is marked as read in two of them.</summary>
    [Theory]
    [InlineData("unavailable", "iis-configuration-unreadable", 0, "iis-configuration-unreadable")]
    [InlineData("unavailable", "central-logging-mode", 0, "central-logging-mode")]
    [InlineData("collected", null, 10, "not-recording")]
    [InlineData(null, null, 0, "not-recording")]
    public void WithoutACurrentReadingTheCountIsUnknown(string? status, string? reason, int minutesAgo, string unknown)
    {
        if (status is not null) Sensor(status, reason, minutesAgo);
        // A mark of the same source, newer than the interval, says nothing about whether the sensor runs.
        new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SensorSource, Now, Now, "limited", "address-bound: 3 not counted");
        Record(Site(4, "collected"));

        var watch = WebSiteWatch.From(store, Now);

        Assert.False(watch.Known);
        Assert.Equal(unknown, watch.Unknown);
    }

    /// <summary>A heavy scan leaves marks by the thousand, and the coverage list is bounded from its oldest end.</summary>
    [Fact]
    public void AFloodOfMarksNeverHidesWhatTheSensorSaysNow()
    {
        using (var transaction = store.Connection.BeginTransaction())
        {
            for (var i = 0; i < 5_100; i++)
                store.Execute("INSERT INTO coverage(source, from_ts, to_ts, status, reason) VALUES ('iis', $t, $t, 'limited', 'address-bound: 1 not counted');",
                    transaction, ("$t", EvidenceStore.ToMs(Now.AddHours(-3).AddSeconds(i))));
            transaction.Commit();
        }
        new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddMinutes(-5), Now);
        Record(Site(4, "unavailable", "access-denied"));

        var watch = WebSiteWatch.From(store, Now);

        Assert.True(watch.Known);
        Assert.Single(watch.NeedYou);
    }

    [Fact]
    public void TheNewestWordOfTheSensorCounts()
    {
        var writer = new EvidenceWriter(store);
        writer.BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddHours(-2), Now.AddMinutes(-1));
        writer.BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddMinutes(-1), Now, "unavailable", "iis-configuration-unreadable");

        Assert.Equal("iis-configuration-unreadable", WebSiteWatch.From(store, Now).Unknown);
    }
}
