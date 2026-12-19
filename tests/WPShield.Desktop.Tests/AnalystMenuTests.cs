using System.Windows.Controls;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// "Analyze with AI…" on the tables' right-click menus: it opens the analyst with a guided analysis prepared, never
/// sends, and is disabled for a row the guided analysis would not accept.
/// </summary>
public sealed class AnalystMenuTests
{
    private sealed record Row(string? Target);

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData("::ffff:203.0.113.7", "203.0.113.7")]
    [InlineData("203.0.113.0/24", "203.0.113.0/24")]
    [InlineData("2001:db8:1:2::/64", "2001:db8:1:2::/64")]
    public Task ARowWithAnAddressOrANetworkOpensTheAnalystOnIt(string target, string opened) =>
        DesktopDispatcher.RunAsync(() =>
        {
            var grid = new DataGrid();
            string? chosen = null;
            var item = AnalystMenu.AttachTarget<Row>(grid, spanish: false, row => row.Target, value => chosen = value);

            AnalystMenu.Prepare<Row>(item, new Row(target), row => row.Target);
            item.RaiseEvent(new System.Windows.RoutedEventArgs(MenuItem.ClickEvent));

            Assert.True(item.IsEnabled);
            Assert.Equal(opened, chosen);
            Assert.Contains(item, grid.ContextMenu.Items.OfType<MenuItem>());
            Assert.Equal("Analyze with AI…", item.Header);
            return Task.CompletedTask;
        });

    /// <summary>Only what "Investigate a source" accepts: a wider network, a label or nothing leaves the item disabled.</summary>
    [Theory]
    [InlineData("203.0.0.0/16")]
    [InlineData("Demo edge network")]
    [InlineData("")]
    [InlineData(null)]
    public Task ARowWithoutAnAcceptedTargetDisablesTheItem(string? target) =>
        DesktopDispatcher.RunAsync(() =>
        {
            var opened = false;
            var item = AnalystMenu.AttachTarget<Row>(new DataGrid(), spanish: true, row => row.Target, _ => opened = true);

            AnalystMenu.Prepare<Row>(item, new Row(target), row => row.Target);
            item.RaiseEvent(new System.Windows.RoutedEventArgs(MenuItem.ClickEvent));

            Assert.False(item.IsEnabled);
            Assert.False(opened);
            Assert.Equal("Analizar con IA…", item.Header);
            return Task.CompletedTask;
        });

    [Fact]
    public Task NoRowOrAnotherKindOfRowDisablesTheItem() =>
        DesktopDispatcher.RunAsync(() =>
        {
            var item = AnalystMenu.AttachTarget<Row>(new DataGrid(), spanish: false, row => row.Target, _ => { });

            AnalystMenu.Prepare<Row>(item, null, row => row.Target);
            Assert.False(item.IsEnabled);
            AnalystMenu.Prepare<Row>(item, "203.0.113.7", row => row.Target);
            Assert.False(item.IsEnabled);
            return Task.CompletedTask;
        });

    [Fact]
    public Task AGuideItemOpensItsGuideWhateverTheRow() =>
        DesktopDispatcher.RunAsync(() =>
        {
            var opened = 0;
            var grid = new DataGrid();
            var item = AnalystMenu.AttachGuide(grid, "Analyze exposure with AI…", () => opened++);

            item.RaiseEvent(new System.Windows.RoutedEventArgs(MenuItem.ClickEvent));

            Assert.Equal(1, opened);
            Assert.Contains(item, grid.ContextMenu.Items.OfType<MenuItem>());
            return Task.CompletedTask;
        });

    [Fact]
    public Task TheProtectionLocalPortsAndNetworkAddressTablesOfferTheAnalyst() =>
        DesktopDispatcher.RunAsync(() =>
        {
            var protection = new ProtectionWindow(false, null, () => new ServiceReading(ServiceState.Running));
            var listeners = new ListenerWindow(true, new CommandCenterView());
            var attacks = new AttacksWindow(false, _ => throw new InvalidOperationException("The test does not read."), (_, _) => new Nothing());
            try
            {
                Assert.Contains(Headers(protection.Rows), header => header == "Analyze with AI…");
                Assert.Contains(Headers(listeners.Rows), header => header == "Analizar la exposición con IA…");
                foreach (var grid in new[] { attacks.Rows, attacks.WebRows, attacks.NetworkRows, attacks.NetworkDetailRows })
                    Assert.Single(Headers(grid), header => header == "Analyze with AI…");
            }
            finally
            {
                protection.Close();
                listeners.Close();
                attacks.Close();
            }
            return Task.CompletedTask;
        });

    private static IEnumerable<string?> Headers(DataGrid grid) => grid.ContextMenu.Items.OfType<MenuItem>().Select(item => item.Header as string);

    private sealed class Nothing : IDisposable
    {
        public void Dispose() { }
    }
}
