using System.Windows;

namespace WPShield.Desktop;

/// <summary>
/// "Apply now…" on the Web block list (ADR 0015, amendment 1). This file only opens the confirmation and reads the tab
/// again afterwards; <see cref="FirewallBlocker"/> checks, writes and reads back.
/// </summary>
public partial class AttacksWindow
{
    /// <summary>Shows the confirmation and returns when it closes. Tests and screenshots replace it: a modal window would wait for a person.</summary>
    internal Action<WebRuleWindow> ShowWebRuleWindow { get; set; } = static window => window.ShowDialog();

    private readonly WebAutomaticSwitch? automatic;

    /// <summary>Reads the program's folder and the scheduled task for the confirmation; only the running program has one.</summary>
    private readonly Func<WebRefreshTaskReading>? refreshTask;

    /// <param name="listed">How many addresses there are to apply, or <see langword="null"/> when the list could not be read.</param>
    /// <param name="refreshing">Whether the automatic refresh is on: the confirmation is then also where it is turned off.</param>
    private void RenderWebApply(int? listed, bool refreshing = false)
    {
        WebBlockApply.Content = L("Apply now…", "Aplicar ahora…");
        WebBlockApply.Visibility = blocker is null ? Visibility.Collapsed : Visibility.Visible;
        if (blocker is null) return;
        WebBlockApply.IsEnabled = blocker.Elevated && (listed > 0 || refreshing);
        WebBlockApply.ToolTip = !blocker.Elevated ? BlockMenu.NeedsElevation(spanish)
            : listed is null ? L("The list could not be read, so there is nothing to apply.", "No se pudo leer la lista, así que no hay nada que aplicar.")
            : listed == 0 && refreshing ? L("Nothing is listed now. Opens the confirmation, where the automatic refresh is turned off.",
                "Ahora no hay nada en la lista. Abre la confirmación, donde se apaga el automático.")
            : listed == 0 ? L("Nothing is listed, so there is nothing to apply: your rule, if you have one, keeps what it holds.",
                "No hay nada en la lista, así que no hay nada que aplicar: tu regla, si existe, conserva lo que tiene.")
            : L("Shows who starts being blocked and who stops, and puts the list into your rule when you confirm. The rule stays on or off as you left it.",
                "Muestra quién empieza a estar bloqueado y quién deja de estarlo, y pone la lista en tu regla cuando lo confirmas. La regla sigue encendida o apagada, como la dejaste.");
    }

    private async void OnWebBlockApply(object sender, RoutedEventArgs e) => await ApplyWebBlockAsync();

    internal async Task ApplyWebBlockAsync()
    {
        if (blocker is null || webStore is null || closed) return;
        var window = new WebRuleWindow(spanish, blocker, webStore.ReadBlockList, automatic, refreshTask) { Owner = IsLoaded ? this : null };
        ShowWebRuleWindow(window);
        if (closed || (!window.Wrote && !window.Switched)) return;
        if (window.Wrote) TakeBlocks(window.Blocks);
        await LoadWebBlockAsync();
    }
}
