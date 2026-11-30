using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using Xunit;

namespace WPShield.Desktop.Tests;

public sealed class GridTableTests
{
    private sealed record Row(string Label, int Requests, string Note);

    [Fact]
    public Task HeaderClicksShowSortPriorityAndDirectionThroughRefresh() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var shift = false;
            var (window, grid, _) = Open(shiftPressed: () => shift);
            try
            {
                GridRefresh.Replace(grid, new[] { new Row("zeta", 4, ""), new Row("beta", 3, ""), new Row("alpha", 3, "") });
                await GridRefreshTests.ClickHeader(grid, 1);
                Assert.Equal(["beta", "alpha", "zeta"], Labels(grid));
                Assert.Equal("▲", Badge(grid, 1));
                shift = true;
                await GridRefreshTests.ClickHeader(grid, 0);
                Assert.Equal(["alpha", "beta", "zeta"], Labels(grid));
                Assert.Equal("1 ▲", Badge(grid, 1));
                Assert.Equal("2 ▲", Badge(grid, 0));
                GridRefresh.Replace(grid, new[] { new Row("zeta", 8, ""), new Row("beta", 7, ""), new Row("alpha", 7, "") });
                await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
                Assert.Equal(["alpha", "beta", "zeta"], Labels(grid));
                var header = Header(grid, 1);
                Assert.Equal("Sorted by Requests, ascending", header.ToolTip);
                Assert.Equal("1 ▲", Badge(grid, 1));
                Assert.Equal("2 ▲", Badge(grid, 0));
                shift = false;
                await GridRefreshTests.ClickHeader(grid, 1);
                Assert.Equal("▼", Badge(grid, 1));
                Assert.Equal("", Badge(grid, 0));
                Assert.Equal("Sorted by Requests, descending", header.ToolTip);
            }
            finally { window.Close(); }
        });

    [Fact]
    public Task DoubleClickingAHeaderDividerMakesTheColumnFitItsContents() =>
        DesktopDispatcher.RunAsync(() =>
        {
            var (window, grid, _) = Open();
            try
            {
                GridRefresh.Replace(grid, new[] { new Row("label", 1234, "") });
                grid.Columns[1].Width = 210;
                var header = Header(grid, 1);
                var divider = Assert.IsType<Thumb>(header.Template.FindName("PART_RightHeaderGripper", header));
                divider.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
                {
                    RoutedEvent = Control.MouseDoubleClickEvent
                });
                grid.UpdateLayout();
                Assert.True(grid.Columns[1].Width.IsAuto);
                Assert.InRange(grid.Columns[1].ActualWidth, 1, 209);
            }
            finally { window.Close(); }
            return Task.CompletedTask;
        });

    [Theory]
    [InlineData(false, "1,234", "1 of 2 rows", "2 of 2 rows")]
    [InlineData(true, "1.234", "1 de 2 filas", "2 de 2 filas")]
    public Task TheFilterMatchesVisibleCleanTextAndNumbersUseTheWindowLanguage(bool spanish, string formatted, string filtered, string all) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var (window, grid, panel) = Open(spanish);
            try
            {
                var rows = new[] { new Row("label \u001b[31msynthetic", 1234, "secret marker"), new Row("other", 2, "plain") };
                GridRefresh.Replace(grid, rows);
                var filter = GridRefreshTests.Descendants<TextBox>(panel).Single(box => AutomationProperties.GetAutomationId(box) == "grid-filter");
                var status = GridRefreshTests.Descendants<TextBlock>(panel).Single(block => AutomationProperties.GetAutomationId(block) == "grid-status");
                Assert.Equal(all, status.Text);
                filter.Text = "synthetic";
                Assert.Single(grid.Items);
                Assert.Equal(filtered, status.Text);
                GridRefresh.Replace(grid, rows.ToArray());
                await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
                Assert.Equal(filtered, status.Text);
                var texts = GridRefreshTests.Descendants<TextBlock>(grid).ToArray();
                Assert.DoesNotContain(texts, item => item.Text.Contains('\u001b', StringComparison.Ordinal));
                Assert.Contains(texts, item => item.Text == "label �[31msynthetic");
                Assert.Equal(TextAlignment.Right, Assert.Single(texts, item => item.Text == formatted).TextAlignment);
                filter.Text = formatted;
                Assert.Single(grid.Items);
                var clear = GridRefreshTests.Descendants<Button>(panel).Single(button => Equals(button.Content, spanish ? "Limpiar" : "Clear"));
                clear.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal(all, status.Text);

                var menu = GridTable.For(grid).ColumnChooser(Header(grid, 2));
                Toggle(menu, "Note", false);
                filter.Text = "secret marker";
                Assert.Empty(grid.Items);
            }
            finally { window.Close(); }
        });

    [Fact]
    public Task TheColumnChooserAndWidthsAreRestoredAndObsoleteColumnsAreIgnored() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = Directory.CreateTempSubdirectory("wpshield-grid-layout-");
            try
            {
                var path = Path.Combine(directory.FullName, "desktop-grids.json");
                var preferences = new GridPreferences(path);
                var (first, original, _) = Open(preferences: preferences);
                try
                {
                    GridRefresh.Replace(original, new[] { new Row("a", 3, "one"), new Row("b", 1, "two") });
                    original.Columns[0].Width = 173;
                    Toggle(GridTable.For(original).ColumnChooser(Header(original, 2)), "Note", false);
                    await GridRefreshTests.ClickHeader(original, 1);
                }
                finally { first.Close(); }

                var (second, restored, _) = Open(preferences: preferences);
                try
                {
                    GridRefresh.Replace(restored, new[] { new Row("a", 3, "one"), new Row("b", 1, "two") });
                    Assert.Equal(173, restored.Columns[0].Width.Value);
                    Assert.Equal(Visibility.Collapsed, restored.Columns[2].Visibility);
                    Assert.Equal(["b", "a"], Labels(restored));
                    var menu = GridTable.For(restored).ColumnChooser(Header(restored, 0));
                    Assert.Single(menu.Items.OfType<MenuItem>(), item => Equals(item.Header, "Reset columns"))
                        .RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
                    Assert.Equal(Visibility.Visible, restored.Columns[2].Visibility);
                    Assert.True(restored.Columns[0].Width.IsStar);
                    Assert.Equal("", Badge(restored, 1));
                }
                finally { second.Close(); }

                preferences.Save("synthetic-grid", new(
                    new() { ["Retired"] = new(450, DataGridLengthUnitType.Pixel, true) },
                    new() { [""] = [new("Retired", System.ComponentModel.ListSortDirection.Descending)] }));
                var (third, newer, _) = Open(preferences: preferences);
                try
                {
                    Assert.All(newer.Columns, column => Assert.Equal(Visibility.Visible, column.Visibility));
                    Assert.Empty(newer.Items.SortDescriptions);
                    Assert.True(newer.Columns[0].Width.IsStar);
                }
                finally { third.Close(); }

                File.WriteAllText(path, "{ malformed synthetic layout");
                var (fourth, corrupt, _) = Open(preferences: preferences);
                try
                {
                    Assert.Empty(corrupt.Items.SortDescriptions);
                    Assert.True(corrupt.Columns[0].Width.IsStar);
                }
                finally { fourth.Close(); }
            }
            finally { DesktopDispatcher.DeleteFixture(directory); }
        });

    [Fact]
    public Task TheCopyCommandWritesSelectedRowsAsTsvUsingTheCsvFormulaGuard() =>
        DesktopDispatcher.RunAsync(() =>
        {
            string? copied = null;
            var (window, grid, _) = Open(clipboard: text => copied = text);
            try
            {
                var markers = new[] { "=marker", "+marker", "-marker", "@marker", "＝marker", "＋marker", "－marker", "＠marker" };
                var rows = markers.Select((marker, index) => new Row(marker, -index, "plain")).Append(new Row("not selected", 99, "")).ToArray();
                GridRefresh.Replace(grid, rows);
                foreach (var row in rows[..^1]) grid.SelectedItems.Add(row);
                ApplicationCommands.Copy.Execute(null, grid);

                var lines = Assert.IsType<string>(copied).Split("\r\n");
                Assert.Equal("Label\tRequests\tNote", lines[0]);
                Assert.Equal(markers.Select((marker, index) => $"'{marker}\t{-index}\tplain"), lines.Skip(1));
                Assert.All(markers, marker => Assert.Equal($"\"'{marker}\"", CsvExport.Text(marker)));
            }
            finally { window.Close(); }
            return Task.CompletedTask;
        });

    private static DataGridColumnHeader Header(DataGrid grid, int index)
    {
        grid.UpdateLayout();
        return Assert.Single(GridRefreshTests.Descendants<DataGridColumnHeader>(grid), header => header.Column == grid.Columns[index]);
    }

    private static void Toggle(ContextMenu menu, string title, bool visible)
    {
        var item = Assert.Single(menu.Items.OfType<MenuItem>(), option => Equals(option.Header, title));
        item.IsChecked = visible;
        item.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
    }

    private static string[] Labels(DataGrid grid) => [.. grid.Items.OfType<Row>().Select(row => row.Label)];

    private static string Badge(DataGrid grid, int column) =>
        GridRefreshTests.Descendants<TextBlock>(Header(grid, column))
            .Select(text => text.Text).SingleOrDefault(text => text.EndsWith('▲') || text.EndsWith('▼')) ?? "";

    private static (Window Window, DataGrid Grid, DockPanel Panel) Open(bool spanish = false, GridPreferences? preferences = null,
        Action<string>? clipboard = null, Func<bool>? shiftPressed = null)
    {
        var grid = new DataGrid();
        foreach (var (path, title, kind) in new[]
        {
            (nameof(Row.Label), "Label", GridColumnKind.Text),
            (nameof(Row.Requests), "Requests", GridColumnKind.Number),
            (nameof(Row.Note), "Note", GridColumnKind.Text)
        })
        {
            var column = new DataGridTextColumn { Header = title, Binding = new Binding(path), Width = 130 };
            GridColumns.SetKind(column, kind);
            grid.Columns.Add(column);
        }
        var panel = new DockPanel();
        panel.Children.Add(grid);
        var window = new Window { Width = 620, Height = 350, Content = panel, ShowActivated = false };
        GridTable.Attach(grid, "synthetic-grid", spanish, preferences: preferences, clipboard: clipboard, shiftPressed: shiftPressed);
        window.Show();
        return (window, grid, panel);
    }
}
