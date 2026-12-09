using System.ComponentModel;
using System.IO;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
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
            Assert.True(window.NetworkLogonsMode.IsChecked);
            Assert.Contains("No data", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Contains("No coverage recorded", window.NetworksChartCaption.Text, StringComparison.Ordinal);
            Assert.Empty(window.NetworkRows.Items);
            Assert.Empty(window.NetworkBars);
            window.NetworkWebMode.IsChecked = true;
            Assert.Contains("No data", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Empty(window.NetworkRows.Items);
            Assert.Empty(window.NetworkBars);
            window.NetworkBothMode.IsChecked = true;
            Assert.Contains("No cross-channel data", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Empty(window.NetworkRows.Items);
            Assert.Empty(window.NetworkBars);
            window.NetworkLogonsMode.IsChecked = true;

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
            Assert.Equal(spanish ? "Accesos · web sin leer" : "Logons · web not read", Row(window, Leading).Channel);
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
            Assert.Equal(3, other.Value);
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
            Assert.Equal("2001:db8:2::/64", ((AttacksWindow.NetworkRow)grid.Items[1]).Network);
            grid.SelectedItems.Add(grid.Items[25]);
            grid.SelectedItems.Add(grid.Items[28]);
            var selected = grid.SelectedItems.OfType<AttacksWindow.NetworkRow>().Select(row => row.Network).ToArray();
            var scroll = Assert.IsType<ScrollViewer>(grid.Template.FindName("DG_ScrollViewer", grid));
            scroll.ScrollToVerticalOffset(23);
            grid.UpdateLayout();
            Assert.True(scroll.VerticalOffset > 0);
            var offset = scroll.VerticalOffset;

            await window.LoadNetworksAsync();
            grid.UpdateLayout();

            Assert.Equal(ListSortDirection.Ascending, grid.Columns[0].SortDirection);
            Assert.Equal("2001:db8:2::/64", ((AttacksWindow.NetworkRow)grid.Items[1]).Network);
            Assert.Equal(selected, grid.SelectedItems.OfType<AttacksWindow.NetworkRow>().Select(row => row.Network));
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
                Assert.EndsWith(",\"Channel\"", lines[0], StringComparison.Ordinal);
                Assert.StartsWith($"\"{Leading}\",\"'{label}\",4,0.4,", lines[1], StringComparison.Ordinal);
                Assert.EndsWith(",\"Logons · web not read\"", lines[1], StringComparison.Ordinal);
            }
            finally
            {
                (GridExport.ChooseFile, GridExport.Notify) = (choose, notify);
                DesktopDispatcher.DeleteFixture(directory);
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
            Assert.Equal(3, Row(window, Leading).LogonAttempts);
            window.OpenAttacksView();
            Assert.True(window.RangeDay.IsChecked);
            window.Views.SelectedItem = window.NetworksTab;
            Assert.True(window.RangeHour.IsChecked);
            Assert.Equal("Networks", window.Heading.Text);
            await window.LoadNetworksAsync();
        });

    [Theory]
    [InlineData(false, "logons")]
    [InlineData(true, "logons")]
    [InlineData(false, "web")]
    [InlineData(true, "web")]
    [InlineData(false, "both")]
    [InlineData(true, "both")]
    public Task TheNetworksTabFitsWhenLaidOutAtTheDesignSize(bool spanish, string mode) =>
        Verify(SeedBothChannels, (window, _) =>
        {
            if (mode == "web") window.NetworkWebMode.IsChecked = true;
            if (mode == "both") window.NetworkBothMode.IsChecked = true;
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

    [Fact]
    public Task BothUsesIndependentChannelTotalsAndAccentsTheChannelInEveryMode() =>
        Verify(SeedBothChannels, (window, _) =>
        {
            var leading = Row(window, Leading);
            Assert.Equal("Both", leading.Channel);
            Assert.Equal("Logons", Row(window, "192.0.2.0/24").Channel);
            var column = Assert.Single(window.NetworkRows.Columns, c => c.SortMemberPath == nameof(AttacksWindow.NetworkRow.Channel));
            window.NetworkRows.ScrollIntoView(leading, column);
            window.UpdateLayout();
            var text = Assert.IsType<TextBlock>(column.GetCellContent(leading));
            Assert.Equal(FontWeights.SemiBold, text.FontWeight);
            Assert.Equal(Color.FromRgb(20, 102, 98), Assert.IsType<SolidColorBrush>(text.Foreground).Color);

            window.NetworkWebMode.IsChecked = true;
            Assert.Equal("Both", Row(window, Leading).Channel);
            Assert.Equal("Web", Row(window, "2001:db8:5::/64").Channel);
            Assert.Contains("2 networks make 80%", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Equal(3, window.NetworkBars.Count);

            window.NetworkBothMode.IsChecked = true;
            var rows = window.NetworkRows.Items.OfType<AttacksWindow.NetworkRow>().ToArray();
            Assert.Equal([Second, Leading], rows.Select(row => row.Network));
            Assert.All(rows, row => Assert.Equal("Both", row.Channel));
            Assert.Equal(0.2, rows[0].LogonShare);
            Assert.Equal(0.6, rows[0].WebShare);
            Assert.Equal(0.8, rows[0].CombinedShare);
            Assert.Equal(0.5, rows[1].CombinedShare);
            Assert.Contains("2 networks attack through both logons and the web", window.NetworksHeadline.Text, StringComparison.Ordinal);
            window.UpdateLayout();
            Assert.Contains(window.NetworkPlot.Children.OfType<TextBlock>(), element => element.Text == "Sum of two shares");
            Assert.Contains(window.NetworkPlot.Children.OfType<TextBlock>(), element => element.Text == "200%");
            return Task.CompletedTask;
        });

    [Fact]
    public Task APartiallyReadChannelIsNotRenderedAsASingleChannelHit() =>
        Verify(store =>
        {
            SeedPareto(store);
            SeedWeb(store, partial: true);
        }, (window, _) =>
        {
            Assert.Equal("Logons · web not read", Row(window, "192.0.2.0/24").Channel);
            Assert.Equal("Both", Row(window, Leading).Channel);
            Assert.Contains("Web · Partial coverage", window.NetworksChartCaption.Text, StringComparison.Ordinal);
            Assert.Contains("shop.example", (string)window.NetworksChartCaption.ToolTip, StringComparison.Ordinal);
            window.NetworkWebMode.IsChecked = true;
            Assert.Equal("Web · logons not read", Row(window, "2001:db8:5::/64").Channel);
            return Task.CompletedTask;
        });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task SwitchingModesKeepsNumericSortAndSelectionAndReportsEachHistoricalMeasure(bool spanish) =>
        Verify(SeedBothChannels, async (window, _) =>
        {
            var grid = window.NetworkRows;
            await GridRefreshTests.ClickHeader(grid, 0);
            grid.SelectedItems.Add(Row(window, Leading));
            grid.SelectedItems.Add(Row(window, "2001:db8:10::/64"));
            Assert.Contains(spanish ? "5 intentos" : "5 attempts", window.NetworksSelection.Text, StringComparison.Ordinal);

            window.NetworkWebMode.IsChecked = true;
            Assert.Equal(ListSortDirection.Ascending, grid.Columns[0].SortDirection);
            Assert.Same(Row(window, Leading), Assert.Single(grid.SelectedItems));
            Assert.Contains(spanish ? "2 señales de ataque web" : "2 web attack signals", window.NetworksSelection.Text, StringComparison.Ordinal);

            window.NetworkBothMode.IsChecked = true;
            await window.LoadNetworksAsync();
            Assert.Equal(ListSortDirection.Ascending, grid.Columns[0].SortDirection);
            Assert.Same(Row(window, Leading), Assert.Single(grid.SelectedItems));
            Assert.Equal(spanish
                ? $"Las redes seleccionadas acumularon 4 accesos fallidos ({0.4:P1}) y 2 señales de ataque web ({0.1:P1}) en este periodo."
                : $"The selected networks made 4 failed logons ({0.4:P1}) and 2 web attack signals ({0.1:P1}) in this range.", window.NetworksSelection.Text);
            window.NetworkLogonsMode.IsChecked = true;
            Assert.Equal(2, grid.SelectedItems.Count);
            Assert.Equal(ListSortDirection.Ascending, grid.Columns[0].SortDirection);
        }, spanish);

    [Fact]
    public Task AddressDetailJoinsBothMeasuresAndDisplaysTheChannelInCsv() =>
        Verify(SeedBothChannels, async (window, _) =>
        {
            window.NetworkBothMode.IsChecked = true;
            var csv = GridExport.Table(window.NetworkRows);
            Assert.Equal("Channel", csv.Headers[^1]);
            Assert.All(csv.Rows, row => Assert.Equal("Both", row[^1]));
            await window.OpenNetworkDetailAsync(Row(window, Leading));
            var rows = window.NetworkDetailRows.Items.OfType<AttacksWindow.NetworkAddressRow>().ToDictionary(row => row.Address);
            Assert.Equal(new AttacksWindow.NetworkAddressRow("203.0.113.7", 1, 1), rows["203.0.113.7"]);
            Assert.Equal(new AttacksWindow.NetworkAddressRow("203.0.113.20", 3, 0), rows["203.0.113.20"]);
            Assert.Equal(new AttacksWindow.NetworkAddressRow("203.0.113.30", 0, 1), rows["203.0.113.30"]);
            Assert.Equal("=1+1�office�", window.DetailLabel.Text);
        });

    [Fact]
    public Task TheWebParetoFoldsNetworksPastTwentyAndUsesAnEightyPercentReference() =>
        Verify(store =>
        {
            var writer = new WebEvidenceWriter(store);
            writer.Write(new WebBatch([], [], Enumerable.Range(1, 23).Select(i => WebAddress($"2001:db8:{i:x}::7", 1)).ToArray(), []));
            RecordWebCoverage(store, partial: false);
        }, (window, _) =>
        {
            window.NetworkWebMode.IsChecked = true;
            window.UpdateLayout();
            var other = Assert.Single(window.NetworkBars, bar => bar.Other);
            Assert.Equal(21, window.NetworkBars.Count);
            Assert.Equal(3, other.Value);
            Assert.Equal(1, other.CumulativeShare);
            Assert.Contains(window.NetworkPlot.Children.OfType<TextBlock>(), element => element.Text == "80%");
            Assert.Contains(window.NetworkPlot.Children.OfType<TextBlock>(), element => element.Text == "Web attack signals");
            return Task.CompletedTask;
        });

    [Fact]
    public Task PendingReadsStillTrackAWorkerAfterWindowClose() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var window = new AttacksWindow(false, end =>
            {
                entered.SetResult();
                release.Task.GetAwaiter().GetResult();
                return new AuthFailureSnapshot(end.AddDays(-1), end, [], []);
            }, (_, _) => new NoWatch());
            window.Show();
            try
            {
                await entered.Task;
                window.Close();
                var pending = window.WaitForPendingReadsAsync();
                Assert.False(pending.IsCompleted);
                release.SetResult();
                await pending;
            }
            finally
            {
                release.TrySetResult();
                if (window.IsVisible) window.Close();
                await window.WaitForPendingReadsAsync();
            }
        });

    private static AttacksWindow.NetworkRow Row(AttacksWindow window, string network) =>
        Assert.Single(window.NetworkRows.Items.OfType<AttacksWindow.NetworkRow>(), row => row.Network == network);

    // =============================================================================================
    //  The operator's own firewall blocks (ADR 0014, amendment 4).
    // =============================================================================================

    [Fact]
    public Task ABlockedNetworkIsMarkedAndPendingOnlyRecountsTheEightyTwentyOverWhatIsLeft() =>
        Verify(store =>
        {
            SeedPareto(store);
            Blocks(store, Now.AddMinutes(-5), ("WPShield_WEB_BLOCK", Leading, null));
        }, (window, _) =>
        {
            var leading = window.NetworkRows.Items.Cast<AttacksWindow.NetworkRow>().Single(row => row.Network == Leading);
            Assert.Equal("Blocked by you · WPShield_WEB_BLOCK", leading.Firewall);
            Assert.True(leading.Blocked);
            Assert.Equal(5, window.NetworkRows.Items.Count);
            Assert.True(window.NetworkPendingOnly.IsEnabled);
            Assert.Contains("firewall: 1 rule of yours that blocks, 1 entry", window.NetworksFooter.Text, StringComparison.Ordinal);
            Assert.Equal("Share of channel total", ((TextBlock)window.NetworkRows.Columns.Single(c => c.SortMemberPath == "Share").Header).ToolTip);

            Click(window.NetworkPendingOnly, true);

            var rows = window.NetworkRows.Items.Cast<AttacksWindow.NetworkRow>().OrderBy(row => row.Rank).ToArray();
            Assert.Equal(4, rows.Length);
            Assert.DoesNotContain(rows, row => row.Network == Leading);
            // Two networks tie at 2 attempts; either may lead, and the chart follows the table.
            Assert.Contains(rows[0].Network, new[] { Second, "192.0.2.0/24" });
            Assert.Equal(1, rows[0].Rank);
            // 2 of the 6 attempts still listed, not 2 of the channel's 10.
            Assert.Equal(2.0 / 6, rows[0].Share!.Value, 6);
            Assert.Equal(1.0, rows[^1].CumulativeShare!.Value, 6);
            Assert.Equal(rows[0].Network, window.NetworkBars[0].Name);
            Assert.Contains("1 blocked row set aside", window.NetworksNote.Text, StringComparison.Ordinal);
            Assert.Contains("shares of the networks still listed", window.NetworksNote.Text, StringComparison.Ordinal);
            // The channel's 80/20 stays true of the channel; what is left gets its own.
            Assert.Contains("3 networks make 80%", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Contains("Pending: 3 listed networks make 80% of what is left", window.NetworksHeadline.Text, StringComparison.Ordinal);
            Assert.Equal("Share of the networks still listed",
                ((TextBlock)window.NetworkRows.Columns.Single(c => c.SortMemberPath == "Share").Header).ToolTip);
            // One choice for the whole window.
            Assert.True(window.PendingOnly.IsChecked);
            Assert.True(window.WebPendingOnly.IsChecked);

            Click(window.NetworkPendingOnly, false);
            Assert.Equal(5, window.NetworkRows.Items.Count);
            Assert.Equal(0.4, window.NetworkRows.Items.Cast<AttacksWindow.NetworkRow>().Single(row => row.Network == Leading).Share!.Value, 6);
            return Task.CompletedTask;
        });

    /// <summary>Half a network blocked is not done: its other addresses still reach the host.</summary>
    [Fact]
    public Task ANetworkPartlyBlockedOrBlockedOnSomePortsIsMarkedAndNeverSetAside() =>
        Verify(store =>
        {
            SeedPareto(store);
            Blocks(store, Now.AddMinutes(-5), ("WPShield_half", "203.0.113.0/25", null), ("WPShield_RDP_BLOCK", Second, "3389"));
        }, (window, _) =>
        {
            Click(window.NetworkPendingOnly, true);
            var rows = window.NetworkRows.Items.Cast<AttacksWindow.NetworkRow>().ToArray();
            Assert.Equal(5, rows.Length);
            Assert.Equal("Partly blocked · WPShield_half", rows.Single(row => row.Network == Leading).Firewall);
            Assert.Equal("Blocked on TCP 3389 · WPShield_RDP_BLOCK", rows.Single(row => row.Network == Second).Firewall);
            Assert.DoesNotContain(rows, row => row.Blocked);
            Assert.Contains("0 blocked rows set aside", window.NetworksNote.Text, StringComparison.Ordinal);
            return Task.CompletedTask;
        });

    /// <summary>An old reading still marks what it knew, but nothing is hidden on it: unknown is not "blocked".</summary>
    [Fact]
    public Task AnOldReadingMarksButTheFilterIsOffAndSaysWhy() =>
        Verify(store =>
        {
            SeedPareto(store);
            Blocks(store, Now.AddHours(-3), ("WPShield_WEB_BLOCK", Leading, null));
        }, (window, _) =>
        {
            Assert.False(window.NetworkPendingOnly.IsEnabled);
            Assert.Contains("unknown is not", (string)window.NetworkPendingOnly.ToolTip, StringComparison.Ordinal);
            Click(window.NetworkPendingOnly, true);
            var rows = window.NetworkRows.Items.Cast<AttacksWindow.NetworkRow>().ToArray();
            Assert.Equal(5, rows.Length);
            Assert.Equal("Blocked by you · WPShield_WEB_BLOCK", rows.Single(row => row.Network == Leading).Firewall);
            Assert.False(rows.Single(row => row.Network == Leading).Blocked);
            Assert.Contains("firewall: old reading", window.NetworksFooter.Text, StringComparison.Ordinal);
            Assert.Contains("Pending only hides nothing without a complete reading", window.NetworksNote.Text, StringComparison.Ordinal);
            return Task.CompletedTask;
        });

    [Fact]
    public Task WithoutAFirewallReadingTheFooterSaysTheRulesWereNotReadYet() =>
        Verify(SeedPareto, (window, _) =>
        {
            Assert.All(window.NetworkRows.Items.Cast<AttacksWindow.NetworkRow>(), row => Assert.Equal("", row.Firewall));
            Assert.False(window.NetworkPendingOnly.IsEnabled);
            Assert.Contains("firewall: the service has not read your rules yet", window.NetworksFooter.Text, StringComparison.Ordinal);
            return Task.CompletedTask;
        });

    [Fact]
    public Task TheAttacksAndWebRowsCarryTheSameMarkAndPendingOnlySetsThemAside() =>
        Verify(store =>
        {
            SeedPareto(store);
            Blocks(store, Now.AddMinutes(-5), ("WPShield_RDP_BLOCK", "203.0.113.20", null));
        }, async (window, _) =>
        {
            window.Views.SelectedItem = window.AttackTab;
            window.RangeWeek.IsChecked = true;
            await window.LoadStoredAsync();
            var rows = window.Rows.Items.Cast<AttackSource>().ToArray();
            var blocked = rows.Single(row => row.Address == "203.0.113.20");
            Assert.Equal("Blocked by you · WPShield_RDP_BLOCK", blocked.Firewall);
            Assert.True(blocked.Blocked);
            Assert.Equal("", rows.Single(row => row.Address == "203.0.113.7").Firewall);

            Click(window.PendingOnly, true);
            Assert.DoesNotContain(window.Rows.Items.Cast<AttackSource>(), row => row.Address == "203.0.113.20");
            Assert.Equal(rows.Length - 1, window.Rows.Items.Count);
            Assert.Contains("1 blocked row set aside (Pending only)", window.Footer.Text, StringComparison.Ordinal);
        });

    /// <summary>A window left open: the reading ages past 45 minutes with no new read, and stops setting rows aside.</summary>
    [Fact]
    public Task AReadingThatAgesWhileTheWindowIsOpenStopsSettingRowsAside()
    {
        var clock = new MovableClock();
        return Verify(store =>
        {
            SeedPareto(store);
            Blocks(store, Now.AddMinutes(-5), ("WPShield_WEB_BLOCK", Leading, null));
        }, (window, _) =>
        {
            Click(window.NetworkPendingOnly, true);
            Assert.Equal(4, window.NetworkRows.Items.Count);

            clock.Advance(TimeSpan.FromHours(1));
            Click(window.NetworkPendingOnly, true);

            Assert.False(window.NetworkPendingOnly.IsEnabled);
            Assert.Equal(5, window.NetworkRows.Items.Count);
            Assert.Contains("firewall: old reading", window.NetworksFooter.Text, StringComparison.Ordinal);
            return Task.CompletedTask;
        }, clock: clock);
    }

    private sealed class MovableClock : TimeProvider
    {
        private DateTimeOffset now = Now;

        public void Advance(TimeSpan by) => now += by;

        public override DateTimeOffset GetUtcNow() => now;
    }

    private static void Click(CheckBox toggle, bool on)
    {
        toggle.IsChecked = on;
        toggle.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
    }

    /// <summary>Records a <c>firewall_blocks</c> snapshot of the given operator rules, on every port unless ports are named.</summary>
    private static void Blocks(EvidenceStore store, DateTimeOffset at, params (string Name, string Remote, string? Ports)[] rules) =>
        new HostFactsWriter(store).Write(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, rules.Select(rule =>
            new FirewallRule(true, true, false, rule.Ports is null ? 256 : 6, rule.Ports, rule.Remote, 7, null, rule.Name)).ToArray()), null, at));

    private static Task Verify(Action<EvidenceStore> seed, Func<AttacksWindow, string, Task> verify, bool spanish = false,
        TimeProvider? clock = null) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = Directory.CreateTempSubdirectory("wpshield-networks-view-");
            try
            {
                var path = System.IO.Path.Combine(directory.FullName, EvidenceStore.FileName);
                using (var store = EvidenceStore.OpenForWriting(path)) seed(store);
                var window = new AttacksWindow(spanish, end => new AuthFailureSnapshot(end.AddDays(-1), end, [], []),
                    (_, _) => new NoWatch(), new EvidenceAttackStore(path, () => true), settings: null,
                    clock: clock ?? new DemoClock());
                window.Live.IsChecked = false;
                window.Show();
                try
                {
                    await window.LoadAsync();
                    window.Views.SelectedItem = window.NetworksTab;
                    await window.LoadNetworksAsync();
                    await verify(window, path);
                }
                finally
                {
                    window.Close();
                    await window.WaitForPendingReadsAsync();
                }
            }
            finally { DesktopDispatcher.DeleteFixture(directory); }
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

    private static void SeedBothChannels(EvidenceStore store)
    {
        SeedPareto(store);
        SeedWeb(store, partial: false);
        new EvidenceWriter(store).BeginCoverage(EvidenceWriter.RawSource, Now.AddDays(-2), Now);
    }

    private static void SeedWeb(EvidenceStore store, bool partial)
    {
        new WebEvidenceWriter(store).Write(new WebBatch([], [],
            [WebAddress("203.0.113.7", 1), WebAddress("203.0.113.30", 1), WebAddress("198.51.100.7", 12), WebAddress("2001:db8:5::7", 6)], []));
        RecordWebCoverage(store, partial);
    }

    private static void RecordWebCoverage(EvidenceStore store, bool partial)
    {
        var writer = new WebEvidenceWriter(store);
        writer.RecordSites([new(4, "blog.example", "collected", null, null, false, Now),
            new(7, "shop.example", partial ? "unavailable" : "collected", partial ? "access-denied" : null, null, false, Now)], Now);
        var coverage = new EvidenceWriter(store);
        var start = Now.AddDays(-2);
        coverage.BeginCoverage(WebEvidenceWriter.SensorSource, start, Now);
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(4), start, Now);
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(7), start, Now, partial ? "unavailable" : "collected", partial ? "access-denied" : null);
    }

    private static WebSourceCounts WebAddress(string address, int signals) =>
        new(4, Now.AddMinutes(-30), address, signals, 0, 0, 0, signals, 0, Now.AddMinutes(-20), Now.AddMinutes(-10), null);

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
