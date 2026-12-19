using System.Text;
using Microsoft.Data.Sqlite;
using WPShield.Evidence;
using Xunit;

namespace WPShield.WebEvidence.Tests;

/// <summary>Which routes fail, and with which status and substatus (ADR 0011, amendment 3).</summary>
public sealed class FailingRouteTests : IDisposable
{
    private static readonly DateTimeOffset Now = SensorHarness.Now;
    private static readonly DateTimeOffset At = Now.AddMinutes(-5);
    private readonly SensorHarness harness = new();

    public FailingRouteTests() => harness.Site(4);

    public void Dispose() => harness.Dispose();

    private WebFailingRoutes Routes(int limit = 50) => harness.Queries.FailingRoutes(Now.AddHours(-1), Now.AddHours(1), 4, limit);

    private WebStatusSplit Statuses() => harness.Queries.Statuses(Now.AddHours(-1), Now.AddHours(1), 4);

    private void Read(string lines)
    {
        harness.Append(4, W3c.Header(At) + lines);
        harness.Sensor.Start(harness.Store, Now);
    }

    private static string Get(string stem, int status, int substatus = 0, string ip = "203.0.113.50", int seconds = 0) =>
        W3c.Line(At.AddSeconds(seconds), "GET", stem, ip, status, substatus: substatus);

    [Fact]
    public void AFailingRouteIsKeptWithItsSubstatusAndWithoutTheIdentifiersInIt()
    {
        Read(Get("/orders/17/lines", 500, 30) + Get("/orders/18/lines", 500, 30) + Get("/report", 503) + Get("/orders/19/lines", 200) +
            Get("/old", 301) + Get("/missing", 404));

        var routes = Routes();
        Assert.Equal([("/orders/{n}/lines", "500.30", 2L), ("/report", "503.0", 1L)], routes.ServerErrors.Select(r => (r.Path, r.Code, r.Requests)));
        Assert.Equal([("/missing", "404.0", 1L)], routes.ClientErrors.Select(r => (r.Path, r.Code, r.Requests)));
        Assert.Equal((0, 0), (routes.OtherServerErrors, routes.OtherClientErrors));

        var split = Statuses();
        Assert.Equal((1, 1, 0), (split.Success, split.Redirects, split.NotBrokenDown));
        Assert.Equal(["500.30", "503.0", "404.0"], split.Errors.Select(e => e.Code));
    }

    [Fact]
    public void ALogWithoutTheSubstatusFieldSaysNothingAboutItInsteadOfZero()
    {
        var fields = W3c.Fields.Replace(" sc-substatus", "", StringComparison.Ordinal);
        harness.Append(4, W3c.Header(At, fields) + Get("/report", 500).Replace(" 500 0 0 ", " 500 0 ", StringComparison.Ordinal));
        harness.Sensor.Start(harness.Store, Now);

        Assert.Equal("500", Assert.Single(Routes().ServerErrors).Code);
        Assert.Null(Assert.Single(Statuses().Errors).SubStatus);
    }

    [Fact]
    public void AScanOfMissingPathsHidesNeitherTheServerErrorNorTheRouteThatKeepsFailing()
    {
        var lines = new StringBuilder();
        // Real words, because the pattern would fold numbers into one route.
        static string Word(int i) => string.Concat(i.ToString("D4", System.Globalization.CultureInfo.InvariantCulture).Select(d => "aeioubadoz"[d - '0']));
        for (var i = 0; i < 3_000; i++)
        {
            lines.Append(Get("/scan/" + Word(i), 404, ip: "203.0.113.7", seconds: i / 60));
            if (i % 100 == 0) lines.Append(Get("/closed-route", 404, seconds: i / 60));
        }
        lines.Append(Get("/checkout", 500));
        Read(lines.ToString());

        var routes = Routes();
        Assert.Equal("/checkout", Assert.Single(routes.ServerErrors).Path);
        Assert.Equal(WebEvidenceWriter.RoutesKept, routes.ClientErrors.Count);
        Assert.Equal(("/closed-route", 30L), (routes.ClientErrors[0].Path, routes.ClientErrors[0].Requests));
        // Nothing is lost: what no route accounts for is said to be in other routes.
        Assert.Equal(3_030, routes.ClientErrors.Sum(r => r.Requests) + routes.OtherClientErrors);
        Assert.Equal(3_030, Statuses().Errors.Where(e => e.Status == 404).Sum(e => e.Requests));
    }

    [Fact]
    public void ARestartWithinTheHourGoesOnFromWhatWasStored()
    {
        Read(Get("/report", 500) + Get("/report", 500));
        harness.Append(4, Get("/report", 500, seconds: 10) + Get("/cart", 500, seconds: 11));
        harness.Sensor.Start(harness.Store, Now.AddMinutes(1));

        Assert.Equal([("/report", 3L), ("/cart", 1L)], Routes().ServerErrors.Select(r => (r.Path, r.Requests)));
        Assert.Equal(4, Statuses().Errors.Sum(e => e.Requests));
    }

    [Fact]
    public void AKeptAddressShowsWhereItFailedFromItsFirstErrorAndAnOrdinaryVisitorDoesNot()
    {
        var lines = new StringBuilder(Get("/first-try", 401, 2, "203.0.113.9"));
        for (var i = 0; i < 60; i++) lines.Append(Get($"/api/stock/{i}", 403, 4, "203.0.113.9"));
        lines.Append(Get("/private-page", 200, ip: "203.0.113.9"));
        for (var i = 0; i < 5; i++) lines.Append(Get("/typo", 404, ip: "203.0.113.50"));
        Read(lines.ToString());

        var kept = harness.Queries.AddressRoutes(Now.AddHours(-1), Now.AddHours(1), "203.0.113.9");
        Assert.Equal([("/api/stock/{n}", "403.4", 60L), ("/first-try", "401.2", 1L)], kept.Select(r => (r.Path, r.Code, r.Requests)));
        Assert.Empty(harness.Queries.AddressRoutes(Now.AddHours(-1), Now.AddHours(1), "203.0.113.50"));
    }

    [Fact]
    public void AnIdentifierInAFailingPathIsStoredNowhere()
    {
        string[] markers = ["8123459", "6f9619ff-8b86-d011-b42d-00c04fc964ff", "maria@mail.example", "a7f3k9qz2lmx8v", "ab12-cd34-ef56"];
        var lines = string.Concat(markers.SelectMany(marker => Enumerable.Range(0, 60).Select(i =>
            Get($"/account/{marker}/edit", i % 2 == 0 ? 500 : 404, ip: "203.0.113.9"))));
        Read(lines);

        Assert.NotEmpty(Routes().ServerErrors);
        Assert.NotEmpty(harness.Queries.AddressRoutes(Now.AddHours(-1), Now.AddHours(1), "203.0.113.9"));
        harness.Store.Dispose();
        SqliteConnection.ClearAllPools();
        var stored = string.Concat(Directory.GetFiles(harness.Root, EvidenceStore.FileName + "*").Select(f => Encoding.Latin1.GetString(File.ReadAllBytes(f))));
        Assert.Contains("/account/{id}/edit", stored, StringComparison.Ordinal);
        foreach (var marker in markers)
        {
            Assert.DoesNotContain(marker, stored, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(marker, harness.Logger.Text, StringComparison.OrdinalIgnoreCase);
        }
        Assert.DoesNotContain("/account", harness.Logger.Text, StringComparison.Ordinal);
    }
}
