using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>The Web tab's "Attacks by site" mode: the same numbers as each site's own view, and a gap never drawn as a zero.</summary>
public sealed class WebSiteViewTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 14, 30, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Hour = Now.AddMinutes(-30);

    [Theory]
    [InlineData(false, "access denied", "no data")]
    [InlineData(true, "acceso denegado", "sin datos")]
    public Task TheMostAttackedSiteLeadsAndAnUnreadSiteIsNeverZero(bool spanish, string denied, string noData) =>
        Verify(async window =>
        {
            await OpenSites(window);

            Assert.Equal(["shop.example", "blog.example", "static.example", "closed.example"], Rows(window).Select(row => row.Name));
            Assert.Equal([1250, 9, 0, null], Rows(window).Select(row => row.Signals));
            Assert.Equal(Visibility.Visible, window.WebSitesCard.Visibility);
            Assert.Equal(Visibility.Collapsed, window.WebRowsCard.Visibility);
            Assert.Equal(Visibility.Collapsed, window.WebChartCard.Visibility);

            var closed = Rows(window)[^1];
            Assert.Null(closed.Share);
            Assert.Contains(denied, closed.Note, StringComparison.Ordinal);
            Assert.All(closed.Cells, cell => Assert.Contains(noData, cell.Description, StringComparison.Ordinal));
            Assert.DoesNotContain('0', closed.Pattern);
            // A site that was read and not attacked says so with zeros.
            Assert.All(Rows(window)[2].Cells, cell => Assert.Equal((0, WebCellCoverage.Full), (cell.Signals, cell.Coverage)));
        }, spanish);

    [Fact]
    public Task ASiteOpensItsOwnAddressesAndItsCardsAgreeWithItsRow() =>
        Verify(async window =>
        {
            await OpenSites(window);
            var shop = Rows(window)[0];
            window.SiteRows.SelectedItem = shop;
            window.OpenSelectedSite();
            await window.LoadWebAsync();

            Assert.True(window.WebAddressesMode.IsChecked);
            Assert.Equal(Visibility.Visible, window.WebRowsCard.Visibility);
            Assert.Equal(Visibility.Collapsed, window.WebSitesCard.Visibility);
            Assert.Equal(7, Assert.IsType<AttacksWindow.WebSiteChoice>(window.WebSite.SelectedItem).Id);
            Assert.Equal(shop.Findings!.Value.ToString("N0", CultureInfo.CurrentCulture), Card(window, "Rule findings"));
            Assert.Equal((shop.LoginPosts + shop.XmlrpcPosts + shop.Observations)!.Value.ToString("N0", CultureInfo.CurrentCulture), Card(window, "Observations"));
            Assert.Equal(["203.0.113.7"], window.WebRows.Items.Cast<AttacksWindow.WebRow>().Select(row => row.Source.Address));

            // Back on the map every site is there again, and the cards are every site's.
            await OpenSites(window);
            Assert.Equal(4, Rows(window).Length);
            Assert.Equal("43", Card(window, "Rule findings"));
        });

    [Fact]
    public Task ASiteWhereOnlyAStrayPhpFileAnsweredComesBeforeTheQuietOnes() =>
        Verify(async window =>
        {
            await OpenSites(window);
            Assert.Equal(["shop.example", "blog.example", "zeta.example", "static.example", "closed.example"], Rows(window).Select(row => row.Name));
            Assert.Equal((0, 2), (Rows(window)[2].Signals, Rows(window)[2].Observations));
        }, alsoSeed: store =>
        {
            var writer = new WebEvidenceWriter(store);
            writer.RecordSites([new(4, "blog.example", "collected", null, null, false, Now), new(7, "shop.example", "collected", null, null, false, Now),
                new(8, "static.example", "collected", null, null, false, Now), new(9, "closed.example", "unavailable", "access-denied", null, false, Now),
                new(12, "zeta.example", "collected", null, null, false, Now)], Now);
            new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SiteSource(12), Now.AddDays(-9), Now, "collected");
            writer.Write(new WebBatch([], [new(12, Hour, 20, 0, 0, 0, 2, 0, 0, 100)], [], []));
        });

    [Fact]
    public Task TheTooltipNamesTheHourTheKindsAndAnHourReadInPart() =>
        Verify(async window =>
        {
            await OpenSites(window);
            window.UpdateLayout();
            var blog = Rows(window)[1];
            window.SiteRows.ScrollIntoView(blog);
            var strip = Descendants<HeatStrip>(window.SiteRows).Single(item => ReferenceEquals(item.DataContext, blog));

            strip.Hover(blog.Cells.Count - 1);
            Assert.Contains("2026-12-12 14:00–15:00 UTC", strip.TipText, StringComparison.Ordinal);
            Assert.Contains("9 signals: 2 rule findings, 3 login POSTs, 4 XML-RPC POSTs", strip.TipText, StringComparison.Ordinal);
            Assert.Contains("6 PHP answers outside WordPress entry points (WEB-OBS-001)", strip.TipText, StringComparison.Ordinal);

            var part = blog.Cells.Select((cell, i) => (cell, i)).Single(item => item.cell.Coverage == WebCellCoverage.Partial).i;
            strip.Hover(part);
            Assert.Contains("the counts are a minimum", strip.TipText, StringComparison.Ordinal);
            Assert.Equal(blog.Pattern, AutomationProperties.GetName(strip));

            // The pointer finds the cell it is over, gaps included, and nothing outside the strip.
            var width = strip.ActualWidth / blog.Cells.Count;
            Assert.Equal((0, 3, blog.Cells.Count - 1, -1),
                (strip.IndexAt(0), strip.IndexAt(width * 3.99), strip.IndexAt(strip.ActualWidth), strip.IndexAt(-1)));
            Assert.All([0.5, width - 0.5, width * 3.99], x => Assert.Same(strip, strip.InputHitTest(new Point(x, 1))));
        });

    [Fact]
    public Task DaysAreUsedForTheLongRangesAndTheRowStillAddsUp() =>
        Verify(async window =>
        {
            await OpenSites(window);
            Assert.Equal(25, Rows(window)[0].Cells.Count);

            window.RangeWeek.IsChecked = true;
            await window.LoadWebAsync();

            Assert.Contains("UTC day", window.WebSitesTitle.Text, StringComparison.Ordinal);
            Assert.All(Rows(window), row => Assert.Equal(8, row.Cells.Count));
            Assert.Equal(1250, Rows(window)[0].Cells.Sum(cell => cell.Signals));
        });

    [Fact]
    public Task TheExportCarriesTheCellsAsTextWithTheirHours() =>
        Verify(async window =>
        {
            await OpenSites(window);

            var (headers, rows) = GridExport.Table(window.SiteRows);

            var column = Assert.Single(headers.Index(), header => header.Item.StartsWith("Signals per hour (UTC), 2026-12-11 14:00 to 2026-12-12 15:00", StringComparison.Ordinal)).Index;
            Assert.EndsWith("1200 50", Assert.IsType<string>(rows[0][column]), StringComparison.Ordinal);
            Assert.Contains("–", Assert.IsType<string>(rows[^1][column]), StringComparison.Ordinal);
            Assert.Null(rows[^1][headers.Index().Single(header => header.Item.StartsWith("Attack signals", StringComparison.Ordinal)).Index]);
        });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheMapFitsAtTheDefaultWidth(bool spanish) =>
        Verify(async window =>
        {
            await OpenSites(window);
            window.UpdateLayout();
            var root = Assert.IsAssignableFrom<FrameworkElement>(window.Content);
            var design = new Size(1280 - (window.ActualWidth - root.ActualWidth), 820 - (window.ActualHeight - root.ActualHeight));
            for (var pass = 0; pass < 2; pass++)
            {
                root.Measure(design);
                root.Arrange(new Rect(design));
            }
            var scroll = Assert.IsType<ScrollViewer>(window.SiteRows.Template.FindName("DG_ScrollViewer", window.SiteRows));
            Assert.True(scroll.ViewportWidth > 0);
            Assert.Equal(Visibility.Collapsed, scroll.ComputedHorizontalScrollBarVisibility);
        }, spanish);

    [Fact]
    public Task ARefreshKeepsTheSortAndTheChosenSite() =>
        Verify(async window =>
        {
            await OpenSites(window);
            await GridRefreshTests.ClickHeader(window.SiteRows, 0);
            window.SiteRows.SelectedItem = Rows(window).Single(row => row.Name == "static.example");

            await window.LoadWebAsync();

            Assert.Equal(["blog.example", "closed.example", "shop.example", "static.example"], Rows(window).Select(row => row.Name));
            Assert.Equal(ListSortDirection.Ascending, window.SiteRows.Columns[0].SortDirection);
            Assert.Equal("static.example", Assert.IsType<AttacksWindow.WebSiteRow>(window.SiteRows.SelectedItem).Name);
        });

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(9, 1)]
    [InlineData(10, 2)]
    [InlineData(999, 3)]
    [InlineData(1_000, 4)]
    [InlineData(10_000, 5)]
    [InlineData(long.MaxValue, 5)]
    public void AColorIsAnOrderOfMagnitude(long signals, int step) => Assert.Equal(step, HeatScale.Step(signals));

    [Fact]
    public void TheLegendSaysWhatEachColorCovers()
    {
        var culture = CultureInfo.GetCultureInfo("en-US");
        Assert.Equal(["1–9", "10–99", "100–999", "1,000–9,999", "10,000+"], Enumerable.Range(1, HeatScale.Steps).Select(step => HeatScale.Label(step, culture)));
        Assert.Equal(["999", "1.2k", "9.9k", "12k", "999k", "1.5M"],
            new long[] { 999, 1_234, 9_999, 12_900, 999_999, 1_560_000 }.Select(value => HeatScale.Compact(value, culture)));
        // Five different fills, none of them the zero tile's.
        Assert.Equal(6, new long[] { 0, 1, 10, 100, 1_000, 10_000 }.Select(HeatScale.Fill).Distinct().Count());
    }

    private static AttacksWindow.WebSiteRow[] Rows(AttacksWindow window) => [.. window.SiteRows.Items.Cast<AttacksWindow.WebSiteRow>()];

    private static string Card(AttacksWindow window, string title) =>
        window.WebCards.Items.Cast<AttacksWindow.WebCard>().Single(card => card.Title == title).Value;

    private static async Task OpenSites(AttacksWindow window)
    {
        window.WebSitesMode.IsChecked = true;
        await window.LoadWebAsync();
    }

    private static IEnumerable<T> Descendants<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) yield return match;
            foreach (var below in Descendants<T>(child)) yield return below;
        }
    }

    private static Task Verify(Func<AttacksWindow, Task> verify, bool spanish = false, Action<EvidenceStore>? alsoSeed = null) => DesktopDispatcher.RunAsync(async () =>
    {
        var directory = Directory.CreateTempSubdirectory("wpshield-web-sites-");
        try
        {
            var path = System.IO.Path.Combine(directory.FullName, EvidenceStore.FileName);
            using (var store = EvidenceStore.OpenForWriting(path))
            {
                Seed(store);
                alsoSeed?.Invoke(store);
            }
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
        coverage.BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddDays(-9), Now, "collected");
        // The blog's log was read again twenty minutes into an hour.
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(4), Now.AddDays(-9), Hour.AddHours(-5), "collected");
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(4), Hour.AddHours(-5).AddMinutes(20), Now, "collected");
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(7), Now.AddDays(-9), Now, "collected");
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(8), Now.AddDays(-9), Now, "collected");
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(9), Now.AddDays(-9), Now, "unavailable", "access-denied");
        var writer = new WebEvidenceWriter(store);
        writer.RecordSites(
            [new(4, "blog.example", "collected", null, null, false, Now), new(7, "shop.example", "collected", null, null, false, Now),
             new(8, "static.example", "collected", null, null, false, Now),
             new(9, "closed.example", "unavailable", "access-denied", "Grant log read access by hand.", false, Now)], Now);
        writer.Write(new WebBatch([],
            [new(4, Hour, 60, 8, 0, 2, 6, 3, 4, 100), new(7, Hour.AddHours(-1), 1300, 40, 0, 40, 0, 10, 1150, 100),
             new(7, Hour, 90, 2, 0, 1, 0, 49, 0, 100), new(8, Hour, 30, 0, 0, 0, 0, 0, 0, 100)],
            [new(4, Hour, "203.0.113.9", 15, 8, 2, 6, 3, 4, Hour, Hour, null), new(7, Hour, "203.0.113.7", 50, 2, 1, 0, 49, 0, Hour, Hour, null)], []));
    }

    private sealed class NoWatch : IDisposable
    {
        public void Dispose() { }
    }
}
