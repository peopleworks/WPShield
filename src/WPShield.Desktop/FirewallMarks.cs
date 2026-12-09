using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>
/// How the desktop shows the operator's own firewall blocks (<see cref="OperatorBlockIndex"/>): a "Firewall" column,
/// a muted row for what is already blocked, the footer that says how fresh the reading is, and the "Pending only"
/// filter, which sets a row aside only on a complete, current reading of a rule that blocks it whole on every port.
/// </summary>
internal static class FirewallMarks
{
    // About 4.6:1 on white: set back from the live rows and still readable.
    private static readonly Brush Muted = Frozen("#66777F");

    /// <summary>The column text: empty when no rule of the operator covers the target.</summary>
    internal static string Text(BlockMark? mark, bool spanish)
    {
        if (mark is null) return "";
        var limits = string.Join(", ", new[] { mark.Ports, Profiles(mark.Profiles, spanish) }.Where(part => !string.IsNullOrEmpty(part)));
        var what = mark.Coverage == BlockCoverage.Partly
            ? spanish ? "Bloqueada en parte" : "Partly blocked"
            : limits.Length == 0 ? spanish ? "Bloqueada por ti" : "Blocked by you"
            : (spanish ? "Bloqueada en " : "Blocked on ") + limits;
        return what + " · " + DisplayText.Clean(mark.Rule, 64);
    }

    /// <summary>The profiles a rule is limited to, as Windows names them; empty when it applies to every profile.</summary>
    private static string? Profiles(int? mask, bool spanish)
    {
        if (mask is not { } profiles) return null;
        var names = new List<string>();
        if ((profiles & 1) != 0) names.Add(spanish ? "Dominio" : "Domain");
        if ((profiles & 2) != 0) names.Add(spanish ? "Privado" : "Private");
        if ((profiles & 4) != 0) names.Add(spanish ? "Público" : "Public");
        if (names.Count == 0) return spanish ? "ningún perfil" : "no profile";
        return (spanish ? (names.Count == 1 ? "perfil " : "perfiles ") : "") + string.Join("/", names) +
            (spanish ? "" : names.Count == 1 ? " profile" : " profiles");
    }

    /// <summary>Whether a view may set the row aside: blocked whole, on every port, by a complete reading.</summary>
    internal static bool Hides(OperatorBlockIndex index, BlockMark? mark) => index.Complete && mark is { Done: true };

    /// <summary>What the footer says about the reading, so an empty column is never read as "nothing is blocked".</summary>
    internal static string Status(OperatorBlockIndex index, bool spanish)
    {
        var at = index.TakenAt?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        var unchecked_ = index.Unparsed > 0
            ? spanish ? $", {index.Unparsed:N0} entradas sin comprobar" : $", {index.Unparsed:N0} entries not checked"
            : "";
        return index.State switch
        {
            OperatorBlockIndex.Read => spanish
                ? $"firewall: {index.Rules:N0} {(index.Rules == 1 ? "regla tuya que bloquea" : "reglas tuyas que bloquean")}, " +
                  $"{index.Entries:N0} {(index.Entries == 1 ? "entrada" : "entradas")}{unchecked_}, leídas {at} UTC"
                : $"firewall: {index.Rules:N0} {(index.Rules == 1 ? "rule of yours that blocks" : "rules of yours that block")}, " +
                  $"{index.Entries:N0} {(index.Entries == 1 ? "entry" : "entries")}{unchecked_}, read {at} UTC",
            OperatorBlockIndex.Stale => spanish
                ? $"firewall: lectura antigua ({at} UTC); se marca, no se oculta nada"
                : $"firewall: old reading ({at} UTC); rows are marked, none is hidden",
            OperatorBlockIndex.Partial => spanish
                ? $"firewall: lectura parcial ({DisplayText.Clean(index.Reason, 80)}); se marca, no se oculta nada"
                : $"firewall: partial reading ({DisplayText.Clean(index.Reason, 80)}); rows are marked, none is hidden",
            _ when index.Reason == "no-snapshot" => spanish
                ? "firewall: el servicio aún no ha leído tus reglas"
                : "firewall: the service has not read your rules yet",
            _ => spanish
                ? $"firewall: sin lectura ({DisplayText.Clean(index.Reason, 80)})"
                : $"firewall: not read ({DisplayText.Clean(index.Reason, 80)})"
        };
    }

    /// <summary>Why the "Pending only" filter is off, or its tooltip when it can be used.</summary>
    internal static string FilterTip(OperatorBlockIndex index, bool spanish) => index.Complete
        ? spanish
            ? "Oculta lo que tus reglas del firewall ya bloquean entero en todos los puertos. Lo bloqueado en parte o en algunos puertos sigue a la vista."
            : "Hides what your firewall rules already block whole, on every port. What is partly blocked or blocked on some ports stays listed."
        : spanish
            ? "Sin una lectura completa y actual de tus reglas no se oculta nada: lo desconocido no es «bloqueado»."
            : "Without a complete, current reading of your rules nothing is hidden: unknown is not \"blocked\".";

    /// <summary>The "Pending only" check box, the same in every tab.</summary>
    internal static CheckBox Toggle(bool spanish) => new()
    {
        Content = spanish ? "Solo lo pendiente" : "Pending only",
        VerticalAlignment = VerticalAlignment.Center,
        Margin = new Thickness(12, 0, 0, 0)
    };

    /// <summary>
    /// A row style, based on the grid's, that mutes a row whose <c>Blocked</c> property is true. Set before
    /// <see cref="GridTable.Attach"/>, which bases a grid's own row style on the shared one.
    /// </summary>
    internal static void MuteBlockedRows(DataGrid grid)
    {
        var style = new Style(typeof(DataGridRow));
        var trigger = new DataTrigger { Binding = new Binding("Blocked"), Value = true };
        trigger.Setters.Add(new Setter(Control.ForegroundProperty, Muted));
        style.Triggers.Add(trigger);
        grid.RowStyle = style;
    }

    private static SolidColorBrush Frozen(string color)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));
        brush.Freeze();
        return brush;
    }
}
