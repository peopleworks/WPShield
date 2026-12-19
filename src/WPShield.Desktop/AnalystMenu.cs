using System.Windows;
using System.Windows.Controls;
using WPShield.Analyst;

namespace WPShield.Desktop;

/// <summary>
/// "Analyze with AI…" on a table's right-click menu. It only opens the analyst with a guided analysis chosen and, for an
/// address or a network, that target filled in: nothing is sent until the operator reviews it, consents and presses
/// Send, as when the analyst is opened by hand.
/// </summary>
internal static class AnalystMenu
{
    /// <summary>
    /// Adds the item for the row under the pointer, or the selected row from the keyboard. The item is disabled when the
    /// row has no address or network the guided analysis accepts: an address, a /24 or a /64.
    /// </summary>
    internal static MenuItem AttachTarget<T>(DataGrid grid, bool spanish, Func<T, string?> target, Action<string> open)
    {
        var item = new MenuItem { Header = spanish ? "Analizar con IA…" : "Analyze with AI…" };
        grid.ContextMenuOpening += (_, e) => Prepare(item, RowAt(grid, e), target);
        item.Click += (_, _) =>
        {
            if (item.Tag is string chosen) open(chosen);
        };
        (grid.ContextMenu ??= new ContextMenu()).Items.Add(item);
        return item;
    }

    /// <summary>Adds an item that opens one guided analysis, whatever the row.</summary>
    internal static MenuItem AttachGuide(DataGrid grid, string header, Action open)
    {
        var item = new MenuItem { Header = header };
        item.Click += (_, _) => open();
        (grid.ContextMenu ??= new ContextMenu()).Items.Add(item);
        return item;
    }

    /// <summary>What the item will open for <paramref name="row"/>: its target, when the guided analysis accepts it.</summary>
    internal static void Prepare<T>(MenuItem item, object? row, Func<T, string?> target)
    {
        item.Tag = row is T value && target(value) is { } text && AnalystQuestions.TryTarget(text, out var canonical, guided: true)
            ? canonical : null;
        item.IsEnabled = item.Tag is not null;
    }

    internal static object? RowAt(DataGrid grid, ContextMenuEventArgs e) =>
        e.CursorLeft < 0 && e.CursorTop < 0 ? grid.SelectedItem
            : e.OriginalSource is DependencyObject origin && ItemsControl.ContainerFromElement(grid, origin) is DataGridRow source
                ? source.Item : null;
}
