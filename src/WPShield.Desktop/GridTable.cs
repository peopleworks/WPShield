using System.Collections;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;

namespace WPShield.Desktop;

internal sealed class GridTable
{
    private static readonly ConditionalWeakTable<DataGrid, GridTable> Tables = new();
    private static readonly ConditionalWeakTable<Window, List<GridTable>> Windows = new();
    private static readonly Uri StylesUri = new("/WPShield.Desktop;component/GridStyles.xaml", UriKind.Relative);
    public static readonly DependencyProperty SortBadgeProperty = DependencyProperty.RegisterAttached("SortBadge", typeof(string),
        typeof(GridTable), new PropertyMetadata(""));
    public static readonly DependencyProperty HeaderHintProperty = DependencyProperty.RegisterAttached("HeaderHint", typeof(string),
        typeof(GridTable), new PropertyMetadata(""));

    private readonly DataGrid grid;
    private readonly string key;
    private readonly bool spanish;
    private readonly CultureInfo culture;
    private readonly GridPreferences? preferences;
    private readonly Action<string> clipboard;
    private readonly Action? refilter;
    private readonly TextBox filter;
    private readonly TextBlock status;
    private readonly DataGridColumn? frozen;
    private readonly Dictionary<DataGridColumn, DataGridLength> defaultWidths = [];
    private readonly HashSet<DataGridColumn> unavailable = [];
    private readonly HashSet<DataGridColumn> hidden = [];
    private readonly Dictionary<string, GridSortPreference[]> sorts;
    private SortDescription[] defaultSort;
    private string scope = "";
    private int total;
    private DataGridCellInfo contextCell;

    private GridTable(DataGrid grid, string key, bool spanish, TextBox? search, GridPreferences? preferences, Action<string>? clipboard,
        Func<bool>? shiftPressed, Action? refilter)
    {
        this.grid = grid;
        this.key = key;
        this.spanish = spanish;
        this.preferences = preferences;
        this.clipboard = clipboard ?? Clipboard.SetText;
        this.refilter = refilter;
        culture = CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US");
        var resources = Application.Current is App ? Application.Current.Resources : new ResourceDictionary { Source = StylesUri };
        grid.Style = (Style)resources["DesktopGrid"];
        grid.Language = XmlLanguage.GetLanguage(culture.Name);
        if (grid.ReadLocalValue(DataGrid.RowStyleProperty) is Style rowStyle) rowStyle.BasedOn = (Style)resources["GridRow"];
        var layout = preferences?.Read(key);
        sorts = layout?.Sorts ?? [];
        defaultSort = [.. grid.Items.SortDescriptions];
        frozen = grid.Columns.FirstOrDefault(column => GridColumns.GetKind(column) == GridColumnKind.Address);
        if (frozen is not null)
        {
            frozen.DisplayIndex = 0;
            grid.FrozenColumnCount = 1;
        }
        foreach (var column in grid.Columns)
        {
            GridColumns.Configure(column, resources, culture);
            defaultWidths.Add(column, column.Width);
            if (column.Visibility != Visibility.Visible) unavailable.Add(column);
            if (layout?.Columns?.GetValueOrDefault(ColumnKey(column)) is not { } preference) continue;
            if (double.IsFinite(preference.Width) && preference.Width is >= 0 and <= 4000 && Enum.IsDefined(preference.Unit))
                column.Width = new DataGridLength(preference.Width, preference.Unit);
            if (preference.Hidden && column != frozen) hidden.Add(column);
        }
        if (grid.Columns.All(column => hidden.Contains(column) || unavailable.Contains(column))) hidden.Clear();
        RenderColumns();

        var host = (DockPanel)grid.Parent;
        status = new TextBlock
        {
            FontSize = 12,
            Margin = new Thickness(6, 3, 6, 2),
            Foreground = (Brush)new BrushConverter().ConvertFromString("#476170")!,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        AutomationProperties.SetAutomationId(status, "grid-status");
        DockPanel.SetDock(status, Dock.Bottom);
        host.Children.Insert(0, status);
        filter = search ?? NewFilter(host);
        AddClearButton((DockPanel)filter.Parent, filter);
        filter.TextChanged += (_, _) => Refilter();

        GridExport.Attach(grid, key, spanish);
        AddCopyActions();
        grid.ContextMenuOpening += OnContextMenuOpening;
        grid.Sorting += (_, e) =>
        {
            e.Handled = true;
            Sort(e.Column, shiftPressed?.Invoke() ?? Keyboard.Modifiers.HasFlag(ModifierKeys.Shift));
        };
        grid.Loaded += (_, _) => RegisterWindow();
        grid.CommandBindings.Add(new CommandBinding(ApplicationCommands.Copy, (_, e) =>
        {
            CopyRows(grid.SelectedItems.Cast<object>());
            e.Handled = true;
        }, (_, e) =>
        {
            e.CanExecute = grid.SelectedItems.Count > 0;
            e.Handled = true;
        }));
    }

    internal static void Attach(DataGrid grid, string key, bool spanish, TextBox? search = null,
        GridPreferences? preferences = null, Action<string>? clipboard = null, Func<bool>? shiftPressed = null, Action? refilter = null)
    {
        var table = new GridTable(grid, key, spanish, search, preferences ?? GridPreferences.ForDesktop(), clipboard, shiftPressed, refilter);
        Tables.Add(grid, table);
        table.RestoreSort();
        table.SyncSort();
    }

    internal static GridTable For(DataGrid grid) => Tables.GetValue(grid, _ => throw new InvalidOperationException("The grid is not a desktop table."));
    internal static GridTable? TryGet(DataGrid grid) => Tables.TryGetValue(grid, out var table) ? table : null;

    private void Sort(DataGridColumn column, bool extend)
    {
        var path = SortPath(column);
        if (path.Length == 0 || !column.CanUserSort || !grid.Items.CanSort) return;
        var current = grid.Items.SortDescriptions.ToList();
        var index = current.FindIndex(sort => sort.PropertyName == path);
        var direction = index >= 0 && (extend || index == 0) && current[index].Direction == ListSortDirection.Ascending
            ? ListSortDirection.Descending : ListSortDirection.Ascending;
        var sort = new SortDescription(path, direction);
        if (!extend) current = [sort];
        else if (index >= 0) current[index] = sort;
        else current.Add(sort);
        GridRefresh.SetDefaultSort(grid, [.. current]);
        sorts[scope] = [.. current.Select(item => new GridSortPreference(item.PropertyName, item.Direction))];
    }

    internal void SyncSort()
    {
        var sorts = grid.Items.SortDescriptions;
        var columns = grid.Columns.Where(column => !unavailable.Contains(column)).ToArray();
        var active = sorts.Select(sort => (Column: columns.FirstOrDefault(column => SortPath(column) == sort.PropertyName), sort.Direction))
            .Where(item => item.Column is not null).ToArray();
        foreach (var column in grid.Columns)
        {
            var title = GridExport.HeaderText(column.Header);
            var index = Array.FindIndex(active, item => item.Column == column);
            column.SortDirection = index < 0 ? null : active[index].Direction;
            var arrow = column.SortDirection == ListSortDirection.Descending ? "▼" : "▲";
            column.SetValue(SortBadgeProperty, index < 0 ? "" : active.Length == 1 ? arrow : $"{index + 1} {arrow}");
            var descending = column.SortDirection == ListSortDirection.Descending;
            column.SetValue(HeaderHintProperty, index < 0 ? title : L(
                $"Sorted by {title}, {(descending ? "descending" : "ascending")}",
                $"Ordenado por {title}, {(descending ? "descendente" : "ascendente")}"));
        }
        var count = grid.Items.Count.ToString("N0", culture);
        var all = total.ToString("N0", culture);
        status.Text = L($"{count} of {all} rows", $"{count} de {all} filas");
        if (active.Length > 0)
        {
            var titles = active.Select(item => GridExport.HeaderText(item.Column!.Header) +
                (item.Direction == ListSortDirection.Descending ? " ↓" : " ↑"));
            status.Text += L(" · sorted by ", " · ordenado por ") + string.Join(", ", titles);
        }
    }

    internal void ViewReplaced(IEnumerable? rows, int? rowTotal)
    {
        total = rowTotal ?? (rows switch
        {
            null => 0,
            ICollection collection => collection.Count,
            _ => grid.Items.Count
        });
        RefreshFilter();
    }

    internal void SetAvailable(DataGridColumn column, bool available)
    {
        if (available) unavailable.Remove(column);
        else unavailable.Add(column);
        column.Visibility = available && !hidden.Contains(column) ? Visibility.Visible : Visibility.Collapsed;
    }

    internal void ChangeSortScope(string name, SortDescription[] defaults)
    {
        scope = name;
        defaultSort = defaults;
        RestoreSort();
        RefreshFilter();
    }

    private void RestoreSort()
    {
        if (!sorts.TryGetValue(scope, out var saved) || saved is null) return;
        var available = grid.Columns.Where(column => !unavailable.Contains(column) && column.CanUserSort).Select(SortPath).ToHashSet(StringComparer.Ordinal);
        var valid = saved.Where(sort => sort is not null && available.Contains(sort.Path) && Enum.IsDefined(sort.Direction))
            .DistinctBy(sort => sort.Path).Select(sort => new SortDescription(sort.Path, sort.Direction)).ToArray();
        if (valid.Length > 0) GridRefresh.SetDefaultSort(grid, valid);
    }

    private TextBox NewFilter(DockPanel host)
    {
        var bar = new DockPanel { Margin = new Thickness(6, 4, 6, 4) };
        DockPanel.SetDock(bar, Dock.Top);
        host.Children.Insert(0, bar);
        var box = new TextBox { MaxLength = 96, Padding = new Thickness(6, 2, 6, 2) };
        var label = new Label { Content = L("Filter rows", "Filtrar filas"), Target = box, Padding = new Thickness(0, 2, 8, 2) };
        DockPanel.SetDock(label, Dock.Left);
        bar.Children.Add(label);
        bar.Children.Add(box);
        return box;
    }

    private void AddClearButton(DockPanel bar, TextBox box)
    {
        AutomationProperties.SetAutomationId(box, "grid-filter");
        var clear = new Button
        {
            Content = L("Clear", "Limpiar"),
            Padding = new Thickness(8, 1, 8, 1),
            Margin = new Thickness(5, 0, 0, 0),
            IsEnabled = box.Text.Length > 0
        };
        DockPanel.SetDock(clear, Dock.Right);
        bar.Children.Insert(bar.Children.IndexOf(box), clear);
        clear.Click += (_, _) => { box.Clear(); box.Focus(); };
        box.TextChanged += (_, _) => clear.IsEnabled = box.Text.Length > 0;
    }

    internal Predicate<object>? Filter()
    {
        var query = DisplayText.Clean(filter.Text.Trim());
        if (query.Length == 0) return null;
        var columns = VisibleColumns();
        return item => columns.Any(column => GridColumns.VisibleText(item, column, culture).Contains(query, StringComparison.OrdinalIgnoreCase));
    }

    private void Refilter()
    {
        if (refilter is not null) refilter();
        else RefreshFilter();
    }

    private void RefreshFilter()
    {
        if (refilter is null && grid.Items.CanFilter && (filter.Text.Trim().Length > 0 || grid.Items.Filter is not null))
            grid.Items.Filter = Filter();
        SyncSort();
    }

    private void RegisterWindow()
    {
        if (Window.GetWindow(grid) is not { } window) return;
        var tables = Windows.GetValue(window, static owner =>
        {
            var attached = new List<GridTable>();
            owner.PreviewKeyDown += (_, e) =>
            {
                if (e.Key != Key.F || Keyboard.Modifiers != ModifierKeys.Control) return;
                var table = attached.FirstOrDefault(item => item.grid.IsKeyboardFocusWithin || item.filter.IsKeyboardFocusWithin)
                    ?? attached.FirstOrDefault(item => item.grid.IsVisible);
                if (table is null) return;
                e.Handled = table.filter.Focus();
                if (e.Handled) table.filter.SelectAll();
            };
            owner.Closed += (_, _) =>
            {
                foreach (var table in attached) table.Save();
            };
            return attached;
        });
        if (!tables.Contains(this)) tables.Add(this);
    }

    private void Save()
    {
        if (preferences is null) return;
        var columns = new Dictionary<string, GridColumnPreference>(StringComparer.Ordinal);
        foreach (var column in grid.Columns)
        {
            var width = column.Width;
            var baseline = defaultWidths[column];
            if (hidden.Contains(column) || width.Value != baseline.Value || width.UnitType != baseline.UnitType)
                columns[ColumnKey(column)] = new(width.Value, width.UnitType, hidden.Contains(column));
        }
        if (columns.Count > 0 || sorts.Count > 0 || preferences.Read(key) is not null)
            preferences.Save(key, new(columns, sorts));
    }

    private void RenderColumns()
    {
        foreach (var column in grid.Columns)
            column.Visibility = hidden.Contains(column) || unavailable.Contains(column) ? Visibility.Collapsed : Visibility.Visible;
    }

    internal ContextMenu ColumnChooser(DataGridColumnHeader header)
    {
        var menu = new ContextMenu { PlacementTarget = header };
        foreach (var column in grid.Columns.Where(column => !unavailable.Contains(column)).OrderBy(column => column.DisplayIndex))
        {
            var item = new MenuItem
            {
                Header = GridExport.HeaderText(column.Header),
                IsCheckable = true,
                StaysOpenOnClick = true,
                IsChecked = !hidden.Contains(column),
                IsEnabled = column != frozen
            };
            item.Click += (_, _) =>
            {
                if (item.IsChecked) hidden.Remove(column);
                else if (VisibleColumns().Length > 1) hidden.Add(column);
                else item.IsChecked = true;
                RenderColumns();
                Refilter();
            };
            menu.Items.Add(item);
        }
        menu.Items.Add(new Separator());
        var reset = new MenuItem { Header = L("Reset columns", "Restablecer columnas") };
        reset.Click += (_, _) =>
        {
            hidden.Clear();
            foreach (var (column, width) in defaultWidths) column.Width = width;
            sorts.Remove(scope);
            GridRefresh.SetDefaultSort(grid, defaultSort);
            RenderColumns();
            Refilter();
        };
        menu.Items.Add(reset);
        return menu;
    }

    private void OnContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        var keyboard = e.CursorLeft < 0 && e.CursorTop < 0;
        var source = e.OriginalSource as DependencyObject;
        if (Ancestor<DataGridColumnHeader>(source) is { Column: not null } header)
        {
            e.Handled = true;
            ColumnChooser(header).IsOpen = true;
            return;
        }
        var cell = Ancestor<DataGridCell>(source);
        contextCell = keyboard ? grid.CurrentCell : cell is null ? default : new DataGridCellInfo(cell);
    }

    private void AddCopyActions()
    {
        var menu = grid.ContextMenu!;
        var cell = new MenuItem { Header = L("Copy cell", "Copiar celda") };
        var rows = new MenuItem { Header = L("Copy rows", "Copiar filas") };
        menu.Items.Insert(0, rows);
        menu.Items.Insert(0, cell);
        menu.Opened += (_, _) =>
        {
            cell.IsEnabled = contextCell.IsValid;
            rows.IsEnabled = contextCell.IsValid || grid.SelectedItems.Count > 0;
        };
        cell.Click += (_, _) =>
        {
            if (contextCell.IsValid)
                WriteClipboard(CsvExport.ClipboardCell(GridExport.Value(contextCell.Item, GridExport.PathOf(contextCell.Column))));
        };
        rows.Click += (_, _) => CopyRows(contextCell.IsValid && !grid.SelectedItems.Contains(contextCell.Item)
            ? [contextCell.Item] : grid.SelectedItems.Cast<object>());
    }

    private void CopyRows(IEnumerable<object> selected)
    {
        var rows = selected.ToHashSet(ReferenceEqualityComparer.Instance);
        if (rows.Count == 0) return;
        var columns = VisibleColumns();
        var header = string.Join('\t', columns.Select(column => CsvExport.GuardText(GridExport.HeaderText(column.Header))));
        var paths = columns.Select(GridExport.PathOf).ToArray();
        var lines = grid.Items.Cast<object>().Where(rows.Contains).Select(row =>
            string.Join('\t', paths.Select(path => CsvExport.ClipboardCell(GridExport.Value(row, path)))));
        WriteClipboard(header + "\r\n" + string.Join("\r\n", lines));
    }

    private void WriteClipboard(string text)
    {
        try { clipboard(text); }
        catch (ExternalException) { }
    }

    private DataGridColumn[] VisibleColumns() =>
        [.. grid.Columns.Where(column => column.Visibility == Visibility.Visible).OrderBy(column => column.DisplayIndex)];

    private static T? Ancestor<T>(DependencyObject? source) where T : DependencyObject
    {
        while (source is not null)
        {
            if (source is T target) return target;
            source = source is Visual ? VisualTreeHelper.GetParent(source) : LogicalTreeHelper.GetParent(source);
        }
        return null;
    }

    private static string SortPath(DataGridColumn column) =>
        string.IsNullOrEmpty(column.SortMemberPath) ? GridExport.PathOf(column) ?? "" : column.SortMemberPath;

    private static string ColumnKey(DataGridColumn column) => GridExport.PathOf(column) ?? column.SortMemberPath;

    private string L(string english, string es) => spanish ? es : english;
}
