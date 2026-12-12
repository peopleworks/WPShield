using System.Windows;
using System.Windows.Controls;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>
/// "Block in the firewall…" in the tables and in a source's detail (ADR 0015). This file only says which target the
/// operator picked and opens the confirmation; <see cref="FirewallBlocker"/> checks, writes and reads back.
/// </summary>
public partial class AttacksWindow
{
    private readonly FirewallBlocker? blocker;

    /// <summary>Shows the confirmation and returns when it closes. Tests and screenshots replace it: a modal window would wait for a person.</summary>
    internal Action<BlockWindow> ShowBlockWindow { get; set; } = static window => window.ShowDialog();

    private void AttachBlockActions<T>(DataGrid grid, Func<T, BlockRequest?> one, Func<T, BlockRequest?>? network)
    {
        if (blocker is null) return;
        BlockMenu.Attach(grid, spanish, one, network, () => blocker.Elevated, OpenBlock);
    }

    private static BlockRequest Request(AttackSource row) => new(row.Address, row.Label, Logons: row.Attempts, First: row.First, Last: row.Last);

    private static BlockRequest RequestNetwork(AttackSource row) => new(row.Network, Last: row.Last, Addresses: row.Neighbors + 1L);

    private static BlockRequest Request(WebRow row) => new(row.Source.Address, row.Label, WebSignals: row.Source.Findings + row.Source.LoginPosts + row.Source.XmlrpcPosts,
        First: row.Source.First, Last: row.Source.Last);

    private static BlockRequest RequestNetwork(WebRow row) => new(row.Source.Network, Last: row.Source.Last, Addresses: row.Source.Neighbors + 1L);

    private static BlockRequest Request(WebBlockRow row) => new(row.Address, WebSignals: row.Requests, First: row.First, Last: row.Last);

    private static BlockRequest Request(NetworkRow row) => new(row.Network, row.Label, row.LogonAttempts, row.WebSignals, row.First, row.Last);

    private static BlockRequest Request(NetworkAddressRow row) => new(row.Address, Logons: row.LogonAttempts, WebSignals: row.WebSignals);

    /// <summary>Opens the confirmation, and marks the tables with what the firewall was read to hold after a change.</summary>
    internal void OpenBlock(IReadOnlyList<BlockRequest> requests, bool removing)
    {
        if (blocker is null || closed || requests.Count == 0) return;
        var window = new BlockWindow(spanish, blocker, requests, removing) { Owner = IsLoaded ? this : null };
        ShowBlockWindow(window);
        if (window.Blocks is not { } now || closed) return;
        TakeBlocks(now);
        if (showingAttacks) Render();
        else if (showingWeb && webSnapshot is { } web) RenderWeb(web);
        else if (showingNetworks && networkSnapshot is { } networks) RenderNetworks(networks);
    }

    private void OnBlock(object sender, RoutedEventArgs e)
    {
        if (BlockButton.Tag is (BlockRequest request, bool removing)) OpenBlock([request], removing);
    }

    /// <summary>The detail panel's button: block the address, or remove the block WPShield made for exactly this address.</summary>
    private void RenderBlockButton(string address)
    {
        BlockButton.Visibility = blocker is null ? Visibility.Collapsed : Visibility.Visible;
        if (blocker is null) return;
        var mine = blocks.For(address) is { } mark && mark.Rule.Equals(FirewallBlocker.RuleName(address), StringComparison.OrdinalIgnoreCase);
        var request = showingWeb
            ? WebRows.Items.OfType<WebRow>().Where(row => row.Source.Address == address).Select(Request).FirstOrDefault()
            : Rows.Items.OfType<AttackSource>().Where(row => row.Address == address).Select(Request).FirstOrDefault();
        BlockButton.Tag = (request ?? new BlockRequest(address), mine);
        BlockButton.Content = mine ? L("Remove my block…", "Quitar mi bloqueo…") : L("Block…", "Bloquear…");
        BlockButton.IsEnabled = blocker.Elevated;
        BlockButton.ToolTip = !blocker.Elevated ? BlockMenu.NeedsElevation(spanish)
            : mine ? L("Removes the firewall rule WPShield made for this address, after a confirmation.",
                "Quita la regla del firewall que WPShield creó para esta dirección, tras una confirmación.")
            : L("Creates a block rule for this address in the Windows Firewall, in the group WPShield, after a confirmation.",
                "Crea una regla de bloqueo para esta dirección en el Firewall de Windows, en el grupo WPShield, tras una confirmación.");
    }
}
