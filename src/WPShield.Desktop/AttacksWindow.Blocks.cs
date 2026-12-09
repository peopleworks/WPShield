using System.Windows;
using System.Windows.Controls;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>
/// The operator's own firewall blocks in the Attacks, Web and Networks tabs: one reading for the whole window, one
/// "Pending only" choice shared by the three tabs, and a footer that says how many rows it set aside.
/// </summary>
public partial class AttacksWindow
{
    /// <summary>Whether rows are being set aside now: asked for, and the reading is complete and current.</summary>
    private bool Hiding => pendingOnly && blocks.Complete;

    internal OperatorBlockIndex Blocks => blocks;

    private CheckBox[] PendingToggles => [PendingOnly, WebPendingOnly, NetworkPendingOnly];

    /// <summary>Keeps the newest reading any store read returned; a read that brought none leaves the last one.</summary>
    private void TakeBlocks(OperatorBlockIndex? index)
    {
        if (index is null) return;
        blocks = index;
        UpdatePendingToggles();
    }

    private void UpdatePendingToggles()
    {
        foreach (var toggle in PendingToggles)
        {
            toggle.Content = L("Pending only", "Solo lo pendiente");
            toggle.IsChecked = pendingOnly;
            // Unknown is not "blocked": without a complete reading the choice cannot be made, and says why.
            toggle.IsEnabled = blocks.Complete;
            toggle.ToolTip = FirewallMarks.FilterTip(blocks, spanish);
            ToolTipService.SetShowOnDisabled(toggle, true);
        }
    }

    private void OnPendingOnly(object sender, RoutedEventArgs e)
    {
        pendingOnly = sender is CheckBox { IsChecked: true };
        UpdatePendingToggles();
        Render();
        if (webSnapshot is { } web) RenderWeb(web);
        if (networkSnapshot is { } networks) RenderNetworks(networks);
    }

    /// <summary>The footer's firewall part: the reading, and what "Pending only" set aside.</summary>
    private string BlocksFooter(int hidden)
    {
        var text = FirewallMarks.Status(blocks, spanish);
        return pendingOnly ? text + " · " + PendingNote(hidden) : text;
    }

    /// <summary>What "Pending only" set aside, or why it set nothing aside.</summary>
    private string PendingNote(int hidden) => !pendingOnly ? "" : blocks.Complete
        ? L($"{hidden:N0} blocked rows set aside (Pending only)", $"{hidden:N0} filas bloqueadas ocultas (Solo lo pendiente)")
        : L("Pending only hides nothing without a complete reading", "«Solo lo pendiente» no oculta nada sin una lectura completa");

    private string NetworksFooterText() =>
        L("Evidence only: nothing is decided or blocked from this view.", "Solo evidencia: desde esta vista no se decide ni se bloquea nada.") +
        " · " + FirewallMarks.Status(blocks, spanish);

    /// <summary>The networks still listed with "Pending only": what is left, so its rank and its 80/20 are recounted.</summary>
    private NetworkRow[]? networkListed;

    /// <summary>
    /// The rows that are not blocked, ranked again from 1. In Logons and Web the share and the cumulative share become
    /// shares of what is still listed - the list is the ranked top of the channel, never every network in it - so the
    /// 80% line marks the networks worth blocking next. In Both the shares are two channels' and stay as they are.
    /// </summary>
    internal static NetworkRow[] Pending(IEnumerable<NetworkRow> rows, NetworkMode mode)
    {
        var left = rows.Where(row => !row.Blocked).ToArray();
        if (mode == NetworkMode.Both) return left.Select((row, index) => row with { Rank = index + 1 }).ToArray();
        var total = left.Sum(row => ListedValue(row, mode));
        var running = 0.0;
        return left.Select((row, index) =>
        {
            var share = total > 0 ? ListedValue(row, mode) / total : 0;
            running += share;
            return row with { Rank = index + 1, ListedShare = share, ListedCumulative = Math.Min(1, running) };
        }).ToArray();
    }

    private static double ListedValue(NetworkRow row, NetworkMode mode) =>
        mode == NetworkMode.Web ? row.WebSignals ?? 0 : row.LogonAttempts ?? 0;
}
