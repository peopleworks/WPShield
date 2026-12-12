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
    /// <summary>
    /// The newest reading, judged now: a window can stay open past the 45 minutes after which a reading is old, and an old
    /// reading must stop setting rows aside even if no store read has come back since.
    /// </summary>
    private OperatorBlockIndex blocks => blocksRead.At(clock.GetUtcNow());

    /// <summary>Whether rows are being set aside now: asked for, and the reading is complete and current.</summary>
    private bool Hiding => pendingOnly && blocks.Complete;

    private CheckBox[] PendingToggles => [PendingOnly, WebPendingOnly, NetworkPendingOnly];

    /// <summary>
    /// Keeps the newest reading any read returned; a read that brought none leaves the last one. The store's snapshot is up
    /// to 15 minutes old, so it must not undo the live reading taken after the operator blocked something from here.
    /// </summary>
    internal void TakeBlocks(OperatorBlockIndex? index)
    {
        if (index is null || (blocks.Complete && index.TakenAt < blocksRead.TakenAt)) return;
        blocksRead = index;
        UpdatePendingToggles();
    }

    private void UpdatePendingToggles()
    {
        var blocks = this.blocks;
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
        // Only the tab on screen: rendering a hidden tab would open or close its detail pane under the visible one.
        // A tab rendered later reads the same choice.
        if (showingAttacks) Render();
        else if (showingWeb && webSnapshot is { } web) RenderWeb(web);
        else if (showingNetworks && networkSnapshot is { } networks) RenderNetworks(networks);
    }

    /// <summary>The footer's firewall part: the reading, and what "Pending only" set aside.</summary>
    private string BlocksFooter(int hidden)
    {
        var text = FirewallMarks.Status(blocks, spanish);
        return pendingOnly ? text + " · " + PendingNote(hidden) : text;
    }

    /// <summary>What "Pending only" set aside, or why it set nothing aside.</summary>
    private string PendingNote(int hidden) => !pendingOnly ? "" : blocks.Complete
        ? hidden == 1
            ? L("1 blocked row set aside (Pending only)", "1 fila bloqueada oculta (Solo lo pendiente)")
            : L($"{hidden:N0} blocked rows set aside (Pending only)", $"{hidden:N0} filas bloqueadas ocultas (Solo lo pendiente)")
        : L("Pending only hides nothing without a complete reading", "«Solo lo pendiente» no oculta nada sin una lectura completa");

    private string NetworksFooterText() =>
        L("Evidence only: nothing here is blocked until you right-click it and confirm.", "Solo evidencia: nada se bloquea hasta que haces clic derecho y lo confirmas.") +
        " · " + FirewallMarks.Status(blocks, spanish);

    /// <summary>The networks still listed with "Pending only": what is left, so its rank and its 80/20 are recounted.</summary>
    private NetworkRow[]? networkListed;

    private DataGridTextColumn? shareColumn;
    private DataGridTextColumn? cumulativeColumn;

    /// <summary>The share columns say what their denominator is: the channel, or the networks still listed.</summary>
    private void RetitleShares(bool listed)
    {
        Retitle(shareColumn, listed ? L("Share of the networks still listed", "Proporción de las redes que siguen listadas")
            : L("Share of channel total", "Proporción del total del canal"));
        Retitle(cumulativeColumn, listed ? L("Cumulative share of the networks still listed", "Proporción acumulada de las redes que siguen listadas")
            : L("Cumulative share", "Proporción acumulada"));

        static void Retitle(DataGridTextColumn? column, string title)
        {
            if (column?.Header is not TextBlock header) return;
            header.ToolTip = title;
            System.Windows.Automation.AutomationProperties.SetName(header, title);
        }
    }

    /// <summary>The 80/20 of what is left, after the channel's own, which stays true of the channel.</summary>
    private string PendingHeadline(int count) => count <= 0 ? "" : count == 1
        ? L(" · Pending: 1 listed network makes 80% of what is left", " · Pendiente: 1 red listada concentra el 80 % de lo que queda")
        : L($" · Pending: {count:N0} listed networks make 80% of what is left", $" · Pendiente: {count:N0} redes listadas concentran el 80 % de lo que queda");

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
