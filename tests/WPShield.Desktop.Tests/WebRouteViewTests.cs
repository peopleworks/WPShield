using System.Windows;
using WPShield.Evidence;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>The Web tab's "Failing routes" mode (ADR 0011, amendment 3).</summary>
public sealed class WebRouteViewTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 14, 30, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Hour = Now.AddMinutes(-30);

    [Theory]
    [InlineData(false, "did not start", "In routes not listed: 3 server errors")]
    [InlineData(true, "no arrancó", "En rutas no listadas: 3 errores del servidor")]
    public Task ServerErrorsLeadWithTheirCodeAndNothingIsLeftOutInSilence(bool spanish, string meaning, string footer) =>
        Verify(async window =>
        {
            await OpenRoutes(window);

            Assert.Equal([("/cart", "500.30", "shop.example", 12L), ("/search", "404.0", "blog.example", 90L), ("/orders/{n}", "404.0", "shop.example", 40L)],
                Rows(window).Select(row => (row.Path, row.Code, row.Site, row.Requests)));
            Assert.Contains(meaning, Rows(window)[0].Meaning, StringComparison.Ordinal);
            Assert.Contains(footer, window.WebFooter.Text, StringComparison.Ordinal);
            Assert.Contains("500.30 × 15", window.WebRoutesCodes.Text, StringComparison.Ordinal);
            Assert.Contains("2xx: 800", window.WebRoutesTitle.Text, StringComparison.Ordinal);
            // The hour an earlier version recorded is named, never added to 2xx or shown as zero.
            Assert.Contains("70", window.WebRoutesTitle.Text, StringComparison.Ordinal);
            Assert.Equal(Visibility.Visible, window.WebRoutesCard.Visibility);
            Assert.Equal(Visibility.Visible, window.WebFilters.Visibility);
            Assert.Equal(Visibility.Collapsed, window.WebRowsCard.Visibility);
            Assert.Equal(Visibility.Collapsed, window.WebPendingOnly.Visibility);
        }, spanish);

    [Fact]
    public Task TheSiteFilterAppliesAndReturningToTheAddressesShowsThemAgain() =>
        Verify(async window =>
        {
            await OpenRoutes(window);
            window.WebSite.SelectedItem = window.WebSite.Items.Cast<AttacksWindow.WebSiteChoice>().Single(choice => choice.Id == 7);
            await window.LoadWebAsync();
            Assert.Equal(["/cart", "/orders/{n}"], Rows(window).Select(row => row.Path));

            window.WebAddressesMode.IsChecked = true;
            await window.LoadWebAsync();
            Assert.Equal(Visibility.Collapsed, window.WebRoutesCard.Visibility);
            Assert.Equal(Visibility.Visible, window.WebPendingOnly.Visibility);
            Assert.Single(window.WebRows.Items);
        });

    [Fact]
    public Task AnAddressShowsWhereItGotErrors() =>
        Verify(async window =>
        {
            window.WebRows.SelectedItem = window.WebRows.Items.Cast<AttacksWindow.WebRow>().Single(row => row.Source.Address == "203.0.113.7");
            await window.LoadWebDetailAsync();

            Assert.Equal(Visibility.Visible, window.WebDetailRoutesBox.Visibility);
            var line = Assert.IsType<string>(Assert.Single(window.WebDetailRoutes.Items));
            Assert.Contains("60 × 403.4 · /api/stock/{n} · shop.example", line, StringComparison.Ordinal);
        });

    [Fact]
    public Task ErrorsWithoutARouteAreNotCalledAQuietSite() =>
        Verify(async window =>
        {
            await OpenRoutes(window);
            window.WebSite.SelectedItem = window.WebSite.Items.Cast<AttacksWindow.WebSiteChoice>().Single(choice => choice.Id == 8);
            await window.LoadWebAsync();
            Assert.Empty(Rows(window));
            Assert.StartsWith("There were errors", window.WebRoutesEmpty.Text, StringComparison.Ordinal);
        });

    private static AttacksWindow.WebRouteRow[] Rows(AttacksWindow window) => [.. window.RouteRows.Items.Cast<AttacksWindow.WebRouteRow>()];

    private static async Task OpenRoutes(AttacksWindow window)
    {
        window.WebRoutesMode.IsChecked = true;
        await window.LoadWebAsync();
    }

    private static Task Verify(Func<AttacksWindow, Task> verify, bool spanish = false) => DesktopDispatcher.RunAsync(async () =>
    {
        var directory = Directory.CreateTempSubdirectory("wpshield-web-routes-");
        try
        {
            var path = System.IO.Path.Combine(directory.FullName, EvidenceStore.FileName);
            using (var store = EvidenceStore.OpenForWriting(path)) Seed(store);
            var window = new AttacksWindow(spanish, end => new AuthFailureSnapshot(end.AddDays(-1), end, [],
                [new(AuthFailureFeed.SecurityChannel, "read", null, null, end.AddDays(-3), 0)]),
                (_, _) => new NoWatch(), null, new EvidenceSettingsStore(path, () => true, () => "test"),
                new EvidenceWebStore(path, () => true, () => Now,
                    () => throw new InvalidOperationException("The Web tab read the firewall."),
                    () => throw new InvalidOperationException("The Web tab read the host's protection.")));
            window.Live.IsChecked = false;
            window.Show();
            try
            {
                window.OpenWebView();
                await window.LoadWebAsync();
                await verify(window);
            }
            finally
            {
                window.Close();
                await window.WaitForPendingReadsAsync();
            }
        }
        finally { directory.Delete(recursive: true); }
    });

    private static void Seed(EvidenceStore store)
    {
        var coverage = new EvidenceWriter(store);
        var writer = new WebEvidenceWriter(store);
        coverage.BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddDays(-9), Now, "collected");
        foreach (var site in new long[] { 4, 7, 8 }) coverage.BeginCoverage(WebEvidenceWriter.SiteSource(site), Now.AddDays(-9), Now, "collected");
        writer.RecordSites([new(4, "blog.example", "collected", null, null, false, Now), new(7, "shop.example", "collected", null, null, false, Now),
            new(8, "old.example", "collected", null, null, false, Now)], Now);
        writer.Write(new WebBatch([],
            [new(4, Hour, 600, 90, 0, 0, 0, 0, 0, 100), new(7, Hour, 345, 100, 15, 0, 0, 0, 0, 100), new(8, Hour.AddHours(-3), 70, 5, 0, 0, 0, 0, 0, 100)],
            [new(7, Hour, "203.0.113.7", 60, 60, 0, 0, 0, 0, Hour, Hour, null)], [])
        {
            Statuses = [new(4, Hour, 200, 0, 510), new(4, Hour, 404, 0, 90), new(7, Hour, 200, 0, 230 + 60), new(7, Hour, 404, 0, 40), new(7, Hour, 500, 30, 15)],
            Routes =
            [
                new(4, Hour, null, false, [new("/search", 404, 0, 90, Hour)]),
                new(7, Hour, null, true, [new("/cart", 500, 30, 12, Hour)]),
                new(7, Hour, null, false, [new("/orders/{n}", 404, 0, 40, Hour)]),
                new(7, Hour, "203.0.113.7", false, [new("/api/stock/{n}", 403, 4, 60, Hour)])
            ]
        });
    }

    private sealed class NoWatch : IDisposable
    {
        public void Dispose() { }
    }
}
