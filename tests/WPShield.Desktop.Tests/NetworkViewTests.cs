using System.ComponentModel;
using System.IO;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Shapes;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.Desktop.Tests;

public sealed class NetworkViewTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 30, 0, TimeSpan.Zero);
    private const string Leading = "203.0.113.0/24";
    private const string Second = "198.51.100.0/24";

    [Fact]
    public Task AnEmptyStoreShowsNoDataWhileAQuietRangeShowsNoFailures() =>
        Verify(_ => { }, async (window, path) =>
        {
            Assert.Contains("No data", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Contains("No coverage recorded", window.NetworksChartCaption.Text, StringComparison.Ordinal);
            Assert.Empty(window.NetworkRows.Items);
            Assert.Empty(window.NetworkBars);

            using (var store = EvidenceStore.OpenForWriting(path))
                new EvidenceWriter(store).BeginCoverage(EvidenceWriter.RawSource, Now.AddDays(-2), Now);
            await window.LoadNetworksAsync();

            Assert.Equal("No failed logons recorded in this range", window.NetworksHeadline.Text);
            Assert.Contains("Full coverage", window.NetworksChartCaption.Text, StringComparison.Ordinal);
        });

    [Theory]
    [InlineData(false, "3 networks make 80%", "Partial coverage", "would block", "None in force")]
    [InlineData(true, "3 redes concentran el 80 %", "Cobertura parcial", "bloquearía", "Ninguna vigente")]
    public Task TheHeadlineNamesTheThresholdAndPartialCoverageAndTheGridShowsExactDecisions(
        bool spanish, string headline, string coverage, string active, string none) =>
        Verify(SeedPareto, (window, _) =>
        {
            Assert.Contains(headline, window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Contains(coverage, window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Contains($"{1.0:P1}", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Contains(coverage, window.NetworksChartCaption.Text, StringComparison.Ordinal);
            Assert.NotNull(window.NetworksChartCaption.ToolTip);
            Assert.Equal(5, window.NetworkRows.Items.Count);
            Assert.Equal(active, Row(window, Leading).Decision);
            Assert.Equal(none, Row(window, Second).Decision);
            Assert.Contains(spanish ? "Solo evidencia" : "Evidence only", window.NetworksFooter.Text, StringComparison.Ordinal);
            return Task.CompletedTask;
        }, spanish);

    [Fact]
    public Task TheChartFoldsOnlyAddressedAttemptsBeyondTheTopTwentyIntoOtherNetworks() =>
        Verify(store => SeedMany(store, 23, includeAddressless: true), (window, _) =>
        {
            window.UpdateLayout();
            Assert.Equal(21, window.NetworkBars.Count);
            Assert.Equal("2001:db8:1::/64", window.NetworkBars[0].Name);
            var other = Assert.Single(window.NetworkBars, bar => bar.Other);
            Assert.Same(window.NetworkBars[^1], other);
            Assert.Equal("Other networks", other.Name);
            Assert.Equal(3, other.Attempts);
            Assert.Equal(28.0 / 29, other.CumulativeShare);
            Assert.Equal(23, window.NetworkRows.Items.Count);
            Assert.Contains("Attempts without an address included in the range total · 1", window.NetworksNote.Text, StringComparison.Ordinal);
            Assert.Equal(21, window.NetworkPlot.Children.OfType<Rectangle>().Count());
            Assert.Single(window.NetworkPlot.Children.OfType<Polyline>());
            Assert.Contains(window.NetworkPlot.Children.OfType<TextBlock>(), label => label.Text == "80%");
            return Task.CompletedTask;
        });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task MultipleSelectionsReportTheirRecordedShare(bool spanish) =>
        Verify(SeedPareto, (window, _) =>
        {
            window.NetworkRows.SelectedItems.Add(Row(window, Leading));
            window.NetworkRows.SelectedItems.Add(Row(window, Second));

            Assert.Equal(spanish
                ? $"Las redes seleccionadas realizaron 6 intentos, el {0.6:P1} de este periodo."
                : $"The selected networks made 6 attempts, {0.6:P1} of this range.", window.NetworksSelection.Text);
            return Task.CompletedTask;
        }, spanish);

    [Fact]
    public Task TheNetworkGridKeepsNumericSortMultipleSelectionsAndScrollAfterRefresh() =>
        Verify(store => SeedMany(store, 60), async (window, _) =>
        {
            var grid = window.NetworkRows;
            await GridRefreshTests.ClickHeader(grid, 0);
            Assert.Equal(ListSortDirection.Ascending, grid.Columns[0].SortDirection);
            Assert.Equal("2001:db8:2::/64", ((AttacksWindow.NetworkRow)grid.Items[1]).Evidence.Network);
            grid.SelectedItems.Add(grid.Items[25]);
            grid.SelectedItems.Add(grid.Items[28]);
            var selected = grid.SelectedItems.OfType<AttacksWindow.NetworkRow>().Select(row => row.Evidence.Network).ToArray();
            var scroll = Assert.IsType<ScrollViewer>(grid.Template.FindName("DG_ScrollViewer", grid));
            scroll.ScrollToVerticalOffset(23);
            grid.UpdateLayout();
            Assert.True(scroll.VerticalOffset > 0);
            var offset = scroll.VerticalOffset;

            await window.LoadNetworksAsync();
            grid.UpdateLayout();

            Assert.Equal(ListSortDirection.Ascending, grid.Columns[0].SortDirection);
            Assert.Equal("2001:db8:2::/64", ((AttacksWindow.NetworkRow)grid.Items[1]).Evidence.Network);
            Assert.Equal(selected, grid.SelectedItems.OfType<AttacksWindow.NetworkRow>().Select(row => row.Evidence.Network));
            Assert.Equal(offset, scroll.VerticalOffset);
        });

    [Fact]
    public Task ExactLabelsAreCleanedAndFormulaTextIsNeutralisedInCsv() =>
        Verify(SeedPareto, (window, _) =>
        {
            var label = Row(window, Leading).Label;
            Assert.Equal("=1+1�office�", label);
            Assert.Equal(label, DisplayText.Clean(label));
            Assert.Equal("", Row(window, "2001:db8:2::/64").Label);
            var directory = Directory.CreateTempSubdirectory("wpshield-networks-csv-");
            var (choose, notify) = (GridExport.ChooseFile, GridExport.Notify);
            try
            {
                var path = System.IO.Path.Combine(directory.FullName, "networks.csv");
                GridExport.ChooseFile = (_, _, _) => path;
                GridExport.Notify = (_, _, _) => { };
                Assert.Equal(path, GridExport.Export(window.NetworkRows, "networks", spanish: false));
                var lines = File.ReadAllLines(path, Encoding.UTF8);
                Assert.StartsWith("\"Network\",\"Label\",\"Attempts\"", lines[0], StringComparison.Ordinal);
                Assert.StartsWith($"\"{Leading}\",\"'{label}\",4,0.4,", lines[1], StringComparison.Ordinal);
            }
            finally
            {
                (GridExport.ChooseFile, GridExport.Notify) = (choose, notify);
                directory.Delete(recursive: true);
            }
            return Task.CompletedTask;
        });

    [Fact]
    public Task TheSharedDetailPanelListsOnlyAddressesInTheSelectedNetworkWithoutActions() =>
        Verify(SeedPareto, async (window, _) =>
        {
            await window.OpenNetworkDetailAsync(Row(window, Leading));
            Assert.Equal(Leading, window.DetailAddress.Text);
            Assert.Equal(Visibility.Visible, window.NetworkDetailContent.Visibility);
            Assert.Equal(Visibility.Collapsed, window.SourceActions.Visibility);
            Assert.Equal("Source addresses · 2", window.NetworkDetailStatus.Text);
            Assert.Equal(["203.0.113.20", "203.0.113.7"],
                window.NetworkDetailRows.Items.OfType<AttacksWindow.NetworkAddressRow>().Select(row => row.Address));
            await GridRefreshTests.ClickHeader(window.NetworkDetailRows, 0);
            Assert.Equal(["203.0.113.7", "203.0.113.20"],
                window.NetworkDetailRows.Items.OfType<AttacksWindow.NetworkAddressRow>().Select(row => row.Address));

            window.RangeHour.IsChecked = true;
            await window.LoadNetworksAsync();
            Assert.Equal(3, Row(window, Leading).Evidence.Attempts);
            window.OpenAttacksView();
            Assert.True(window.RangeDay.IsChecked);
            window.Views.SelectedItem = window.NetworksTab;
            Assert.True(window.RangeHour.IsChecked);
            Assert.Equal("Networks", window.Heading.Text);
            await window.LoadNetworksAsync();
        });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheNetworksTabFitsWhenLaidOutAtTheDesignSize(bool spanish) =>
        Verify(SeedPareto, (window, _) =>
        {
            window.UpdateLayout();
            var root = Assert.IsAssignableFrom<FrameworkElement>(window.Content);
            var design = new Size(1280 - (window.ActualWidth - root.ActualWidth), 820 - (window.ActualHeight - root.ActualHeight));
            for (var pass = 0; pass < 2; pass++)
            {
                root.Measure(design);
                root.Arrange(new Rect(design));
            }
            var scroll = Assert.IsType<ScrollViewer>(window.NetworkRows.Template.FindName("DG_ScrollViewer", window.NetworkRows));
            Assert.True(scroll.ViewportWidth > 0);
            Assert.Equal(Visibility.Collapsed, scroll.ComputedHorizontalScrollBarVisibility);
            Assert.True(window.NetworkPlot.ActualWidth > 800);
            Assert.True(window.NetworkRows.ActualHeight > 200);
            return Task.CompletedTask;
        }, spanish);

    private static AttacksWindow.NetworkRow Row(AttacksWindow window, string network) =>
        Assert.Single(window.NetworkRows.Items.OfType<AttacksWindow.NetworkRow>(), row => row.Evidence.Network == network);

    private static Task Verify(Action<EvidenceStore> seed, Func<AttacksWindow, string, Task> verify, bool spanish = false) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = Directory.CreateTempSubdirectory("wpshield-networks-view-");
            try
            {
                var path = System.IO.Path.Combine(directory.FullName, EvidenceStore.FileName);
                using (var store = EvidenceStore.OpenForWriting(path)) seed(store);
                var window = new AttacksWindow(spanish, end => new AuthFailureSnapshot(end.AddDays(-1), end, [], []),
                    (_, _) => new NoWatch(), new EvidenceAttackStore(path, () => true), settings: null,
                    clock: new DemoClock());
                window.Live.IsChecked = false;
                window.Show();
                try
                {
                    await window.LoadAsync();
                    window.Views.SelectedItem = window.NetworksTab;
                    await window.LoadNetworksAsync();
                    await verify(window, path);
                }
                finally { window.Close(); }
            }
            finally { directory.Delete(recursive: true); }
        });

    private static void SeedPareto(EvidenceStore store)
    {
        var writer = new EvidenceWriter(store);
        writer.Append([
            Failure(1, "203.0.113.7"), Failure(2, "203.0.113.20", 80), Failure(3, "203.0.113.20"), Failure(4, "203.0.113.20"),
            Failure(5, "198.51.100.7"), Failure(6, "198.51.100.20"), Failure(7, "192.0.2.7"), Failure(8, "192.0.2.20"),
            Failure(9, "2001:db8:2::7"), Failure(10, "2001:db8:10::7")]);
        writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddHours(-3), Now);
        writer.RecordEngineStart(Now.AddHours(-2));
        writer.RecordDecision(new(Now.AddMinutes(-20), DecisionActions.WouldBlock, Leading, DecisionRules.Network,
            DecisionActions.MonitorMode, "Synthetic network threshold", AttemptPairing.SecurityChannel, Now.AddMinutes(40)));
        writer.RecordDecision(new(Now.AddMinutes(-20), DecisionActions.WouldBlock, "198.51.100.7", DecisionRules.RepeatedFailures,
            DecisionActions.MonitorMode, "Synthetic address threshold", AttemptPairing.SecurityChannel, Now.AddMinutes(40)));
        new EvidenceSettings(store).Set(AddressLabels.SettingKey,
            """{"203.0.113.0/24":"=1+1\u202eoffice\u001b","2001:db8::/32":"Containing label"}""", "fixture-user", "Synthetic labels", Now);
    }

    private static void SeedMany(EvidenceStore store, int networks, bool includeAddressless = false)
    {
        var writer = new EvidenceWriter(store);
        var attempts = Enumerable.Range(1, networks).Select(i => Failure(i, $"2001:db8:{i:x}::7"))
            .Concat(Enumerable.Range(networks + 1, 5).Select(i => Failure(i, "2001:db8:1::7")));
        if (includeAddressless) attempts = attempts.Append(Failure(networks + 6, null));
        writer.Append(attempts);
        writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddDays(-2), Now);
    }

    private static AuthFailure Failure(long id, string? address, int minutesAgo = 20) =>
        new(Now.AddMinutes(-minutesAgo), AttemptPairing.SecurityChannel, address is null ? null : IPAddress.Parse(address),
            null, "fixture-user", "unknown-account", 10, id);

    private sealed class DemoClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class NoWatch : IDisposable
    {
        public void Dispose() { }
    }
}
