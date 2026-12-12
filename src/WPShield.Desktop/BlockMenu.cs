using System.Windows;
using System.Windows.Controls;

namespace WPShield.Desktop;

/// <summary>
/// "Block in the firewall…" on a table's right-click menu, its network, and the way back. Each item only opens the
/// confirmation (<see cref="BlockWindow"/>): nothing is written from the menu.
/// </summary>
internal sealed class BlockMenu
{
    private readonly DataGrid grid;
    private readonly bool spanish;
    private readonly Func<object, BlockRequest?> one;
    private readonly Func<object, BlockRequest?>? network;
    private readonly Func<bool> elevated;
    private readonly Action<IReadOnlyList<BlockRequest>, bool> open;

    internal MenuItem Block { get; } = new();
    internal MenuItem? Network { get; }
    internal MenuItem Remove { get; } = new();

    private BlockMenu(DataGrid grid, bool spanish, Func<object, BlockRequest?> one, Func<object, BlockRequest?>? network, Func<bool> elevated,
        Action<IReadOnlyList<BlockRequest>, bool> open)
    {
        this.grid = grid;
        this.spanish = spanish;
        this.one = one;
        this.network = network;
        this.elevated = elevated;
        this.open = open;
        var menu = grid.ContextMenu ??= new ContextMenu();
        menu.Items.Add(new Separator());
        Add(Block, removing: false);
        if (network is not null) Add(Network = new MenuItem(), removing: false);
        Add(Remove, removing: true);
        grid.ContextMenuOpening += (_, e) => Prepare(AnalystMenu.RowAt(grid, e));
        Prepare(null);

        void Add(MenuItem item, bool removing)
        {
            ToolTipService.SetShowOnDisabled(item, true);
            item.Click += (_, _) =>
            {
                if (item.Tag is IReadOnlyList<BlockRequest> { Count: > 0 } requests) this.open(requests, removing);
            };
            menu.Items.Add(item);
        }
    }

    /// <param name="one">What blocking a row means: its address, or its network in the Networks table.</param>
    /// <param name="network">For a table of addresses, the row's whole network; <see langword="null"/> elsewhere.</param>
    internal static BlockMenu Attach<T>(DataGrid grid, bool spanish, Func<T, BlockRequest?> one, Func<T, BlockRequest?>? network,
        Func<bool> elevated, Action<IReadOnlyList<BlockRequest>, bool> open) =>
        new(grid, spanish, row => row is T value ? one(value) : null, network is null ? null : row => row is T value ? network(value) : null,
            elevated, open);

    /// <summary>
    /// Names the targets in the items: the row under the pointer, or every selected row when it is one of them - the same
    /// rows "Copy rows" takes.
    /// </summary>
    internal void Prepare(object? row)
    {
        object[] rows = row is null ? [] : grid.SelectedItems.Contains(row) ? [.. grid.SelectedItems.Cast<object>()] : [row];
        var targets = Requests(rows, one);
        Fill(Block, targets, L("Block in the firewall…", "Bloquear en el firewall…"), count => L($"Block {count:N0} in the firewall…", $"Bloquear {count:N0} en el firewall…"),
            target => L($"Block {target} in the firewall…", $"Bloquear {target} en el firewall…"));
        Fill(Remove, targets, L("Remove my block…", "Quitar mi bloqueo…"), count => L($"Remove my block of {count:N0}…", $"Quitar mi bloqueo de {count:N0}…"),
            target => L($"Remove my block of {target}…", $"Quitar mi bloqueo de {target}…"));
        if (Network is null || network is null) return;
        Fill(Network, Requests(rows, network), L("Block its network…", "Bloquear su red…"), count => L($"Block their {count:N0} networks…", $"Bloquear sus {count:N0} redes…"),
            target => L($"Block its network {target}…", $"Bloquear su red {target}…"));
    }

    private static BlockRequest[] Requests(IEnumerable<object> rows, Func<object, BlockRequest?> request) =>
        [.. rows.Select(request).OfType<BlockRequest>().DistinctBy(wanted => wanted.Target)];

    private void Fill(MenuItem item, BlockRequest[] requests, string empty, Func<int, string> many, Func<string, string> single)
    {
        var allowed = elevated();
        item.Tag = requests;
        item.Header = requests.Length switch { 0 => empty, 1 => single(DisplayText.Clean(requests[0].Target, 64)), _ => many(requests.Length) };
        item.IsEnabled = allowed && requests.Length > 0;
        item.ToolTip = allowed ? null : NeedsElevation(spanish);
    }

    internal static string NeedsElevation(bool spanish) => spanish
        ? "Cambiar el firewall requiere permisos de administrador: abre WPShield como administrador."
        : "Changing the firewall needs administrator rights: reopen WPShield as administrator.";

    private string L(string english, string es) => spanish ? es : english;
}
