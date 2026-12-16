using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// The web block list (ADR 0014, amendment 8) in the desktop: the list <c>wpshield proposals --web</c> prints, read the
/// same way - live from the Windows Firewall, the host's protection and the evidence store - when the tab opens and on
/// Refresh, never on the live tick. The buttons here save the script the CLI prints or copy the switch, and nothing in this
/// file starts a program or changes the firewall: the proposals source scan reads it. <b>Apply now…</b> lives in its own file
/// and only opens the confirmation (ADR 0015, amendment 1), which is also where the automatic refresh is turned on (ADR 0016).
/// </summary>
public partial class AttacksWindow
{
    private Task? webBlockRead;
    private bool webBlockReload;
    private bool webBlockSaving;
    private ProposalsCommand.WebBlockView? webBlockView;

    private bool showingWebBlock => activeTab == AttacksTab.WebBlock;

    /// <summary>The script's file name, as the CLI's instructions write it.</summary>
    internal const string WebBlockScriptName = "web-block.ps1";

    /// <param name="Waits">Listed, but past the rule's bound of <see cref="WebBlockRule.MaxAddresses"/>: it waits for room.</param>
    internal sealed record WebBlockRow(WebBlockEntry Entry, string StateText, int StateOrder, string InRuleText, string Reason,
        string RuleIds, bool Waits)
    {
        public string Address => Entry.Address;
        public string AddressSortKey => AddressOrder.Key(Entry.Address);
        public int Distinct => Entry.Distinct;
        public long Requests => Entry.Requests;
        public int Sites => Entry.Sites;
        public DateTimeOffset First => Entry.First;
        public DateTimeOffset Last => Entry.Last;
    }

    private void InitializeWebBlock()
    {
        WebBlockTab.Header = L("Web block list", "Bloqueo web");
        WebBlockElevate.Content = ElevateButton.Content;
        WebBlockSave.Content = L("Save script…", "Guardar script…");
        WebBlockCopyOff.Content = L("Copy: switch off", "Copiar: apagar");
        WebBlockCopyOn.Content = L("Copy: switch on", "Copiar: encender");
        WebBlockCopyOff.ToolTip = WebBlockRule.SwitchOff + Environment.NewLine +
            L("Keeps the list. Every site behind the rule is reachable again on TCP 80 and 443: this is the bypass.",
                "Conserva la lista. Todos los sitios vuelven a ser accesibles por TCP 80 y 443: este es el bypass.");
        WebBlockCopyOn.ToolTip = WebBlockRule.SwitchOn + Environment.NewLine +
            L("Blocks the addresses the rule holds again, on TCP 80 and 443 only.",
                "Vuelve a bloquear las direcciones de la regla, solo en TCP 80 y 443.");

        AddNetworkColumn(WebBlockRows, L("Address", "Dirección"), L("Address", "Dirección"), nameof(WebBlockRow.Address), 140,
            sort: nameof(WebBlockRow.AddressSortKey), address: true);
        AddNetworkColumn(WebBlockRows, L("State", "Estado"), L("State", "Estado"), nameof(WebBlockRow.StateText), 92,
            sort: nameof(WebBlockRow.StateOrder));
        AddNetworkColumn(WebBlockRows, L("Distinct requests, by site and path", "Peticiones distintas, por sitio y ruta"),
            L("Distinct", "Distintas"), nameof(WebBlockRow.Distinct), 86, "N0");
        AddNetworkColumn(WebBlockRows, L("Qualifying requests stored", "Peticiones que califican, guardadas"), L("Req.", "Pet."),
            nameof(WebBlockRow.Requests), 62, "N0");
        AddNetworkColumn(WebBlockRows, L("Sites reached", "Sitios alcanzados"), L("Sites", "Sitios"), nameof(WebBlockRow.Sites), 56, "N0");
        AddNetworkColumn(WebBlockRows, L("Already in your rule", "Ya en tu regla"), L("In rule", "En regla"), nameof(WebBlockRow.InRuleText), 78);
        AddNetworkColumn(WebBlockRows, L("Rules that scored 100", "Reglas que puntuaron 100"), L("Rules", "Reglas"), nameof(WebBlockRow.RuleIds),
            170);
        AddNetworkColumn(WebBlockRows, L("First (UTC)", "Primero (UTC)"), L("First (UTC)", "Primero (UTC)"), nameof(WebBlockRow.First), 110,
            "MM-dd HH:mm");
        AddNetworkColumn(WebBlockRows, L("Last (UTC)", "Último (UTC)"), L("Last (UTC)", "Último (UTC)"), nameof(WebBlockRow.Last), 110,
            "MM-dd HH:mm");
        AddNetworkColumn(WebBlockRows, L("Why it is never listed", "Por qué nunca se lista"), L("Refused because", "Rechazada por"),
            nameof(WebBlockRow.Reason), 240, flexible: true);
        // Listed first, then the ones being watched, then the refused; within each, the most distinct requests first.
        GridRefresh.SetDefaultSort(WebBlockRows,
            new SortDescription(nameof(WebBlockRow.StateOrder), ListSortDirection.Ascending),
            new SortDescription(nameof(WebBlockRow.Distinct), ListSortDirection.Descending),
            new SortDescription(nameof(WebBlockRow.Requests), ListSortDirection.Descending),
            new SortDescription(nameof(WebBlockRow.AddressSortKey), ListSortDirection.Ascending));
        GridTable.Attach(WebBlockRows, "web-block", spanish);
        AttachAnalystAction<WebBlockRow>(WebBlockRows, row => row.Address);
        AttachBlockActions<WebBlockRow>(WebBlockRows, Request, network: null);
        RenderWebBlockUnread(L("Reading the firewall rules and the evidence store…", "Leyendo las reglas del firewall y el almacén de evidencia…"));
    }

    internal void OpenWebBlockView() => Views.SelectedItem = WebBlockTab;

    /// <summary>Reads the list again. Only when the tab opens or the operator asks: it enumerates the firewall rules.</summary>
    internal Task LoadWebBlockAsync()
    {
        if (!showingWebBlock || closed) return Task.CompletedTask;
        // A read already under way is as fresh as a new one would be: it answers this request too.
        if (webBlockRead is { IsCompleted: false }) return webBlockRead;
        webBlockReload = true;
        return webBlockRead = ReadWebBlockAsync();
    }

    private async Task ReadWebBlockAsync()
    {
        while (webBlockReload && showingWebBlock && !closed)
        {
            webBlockReload = false;
            if (webStore is null)
            {
                RenderWebBlockUnread(StoreMessage(EvidenceProblem.Missing));
                return;
            }
            try
            {
                var view = await ReadInBackground(webStore.ReadBlockList);
                if (closed) return;
                RenderWebBlock(view);
            }
            catch (EvidenceAccessException error)
            {
                if (closed) return;
                RenderWebBlockUnread(StoreMessage(error.Problem));
                WebBlockElevate.Visibility = error.Problem == EvidenceProblem.NotElevated ? Visibility.Visible : Visibility.Collapsed;
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                if (closed) return;
                RenderWebBlockUnread(StoreMessage(EvidenceProblem.Unreadable));
            }
        }
    }

    private string WebBlockRuleCaption => L($"Your rule '{WebBlockRule.Name}' · TCP 80 and 443 only, so it can never cut Remote Desktop, SMB or SQL Server",
        $"Tu regla '{WebBlockRule.Name}' · solo TCP 80 y 443, así que nunca corta Escritorio remoto, SMB ni SQL Server");

    private string WebBlockFooterText => (webBlockView is { Automatic: true }
            ? L("Automatic is on: WPShield applies this list by itself.", "El automático está encendido: WPShield aplica esta lista solo.")
            : L("WPShield proposes; the rule changes only when you apply the list.", "WPShield propone; la regla solo cambia cuando aplicas la lista.")) + " " +
        L("Right-click an address to block it on every port.", "Haz clic derecho en una dirección para bloquearla en todos los puertos.");

    /// <summary>The operator's switch, and what it does not say: this tab cannot see whether the refresh works.</summary>
    private string AutomaticLine(bool on) => on
        ? L($"Automatic is ON: WPShield applies the list every {WebBlockRule.RefreshEvery.TotalMinutes:N0} minutes while it is open as administrator, and a scheduled task does it while it is closed, if you created one. The command center shows the open program's last check.",
            $"El automático está ENCENDIDO: WPShield aplica la lista cada {WebBlockRule.RefreshEvery.TotalMinutes:N0} minutos mientras está abierto como administrador, y una tarea programada lo hace mientras está cerrado, si la creaste. El centro de mando muestra la última comprobación del programa abierto.")
        : L("Automatic is OFF. Apply now… can turn it on.", "El automático está APAGADO. Aplicar ahora… permite encenderlo.");

    private void RenderWebBlockUnread(string message)
    {
        webBlockView = null;
        WebBlockElevate.Visibility = Visibility.Collapsed;
        WebBlockRuleTitle.Text = WebBlockRuleCaption;
        WebBlockRuleText.Text = message;
        SetWebBlockTone(WebBlockTone.Plain);
        WebBlockCards.ItemsSource = WebBlockMetrics(null).ToArray();
        WebBlockSave.IsEnabled = false;
        WebBlockSave.ToolTip = message;
        RenderWebApply(null);
        // The switch does not need the store: an operator who cannot read the list may still need to turn the rule off.
        WebBlockCopyOff.IsEnabled = WebBlockCopyOn.IsEnabled = true;
        WebBlockNote.Text = "";
        GridRefresh.Replace(WebBlockRows, null);
        WebBlockEmpty.Text = message;
        WebBlockEmpty.Visibility = Visibility.Visible;
        WebBlockFooter.Text = WebBlockFooterText;
    }

    private void RenderWebBlock(ProposalsCommand.WebBlockView view)
    {
        webBlockView = view;
        var set = view.List;
        var options = set.Options;
        var listed = set.InState(WebBlockStates.Listed).ToArray();
        var fresh = listed.Count(entry => !entry.InRule);
        var watching = set.InState(WebBlockStates.Watching).Count();
        var refused = set.InState(WebBlockStates.Refused).Count();

        WebBlockElevate.Visibility = Visibility.Collapsed;
        WebBlockRuleTitle.Text = WebBlockRuleCaption;
        var (ruleText, tone) = RuleStateText(view.Rule, view.FirewallProblem);
        WebBlockRuleText.Text = automatic is null ? ruleText : ruleText + Environment.NewLine + AutomaticLine(view.Automatic);
        SetWebBlockTone(tone);
        WebBlockCards.ItemsSource = WebBlockMetrics(view).ToArray();

        var commands = set.Commands();
        RenderWebApply(view.Unchecked ? null : commands?.Addresses ?? 0, view.Automatic);
        WebBlockSave.IsEnabled = commands is not null && !webBlockSaving;
        WebBlockSave.ToolTip = commands is null
            ? L("Nothing is listed, so there is nothing to apply: your rule, if you have one, keeps what it holds.",
                "No hay nada en la lista, así que no hay nada que aplicar: tu regla, si existe, conserva lo que tiene.")
            : L($"Saves {WebBlockScriptName} with the {commands.Addresses:N0} listed addresses, read again when you save. Run it yourself in an elevated PowerShell: the first run creates the rule, switched on; after that it refills it and keeps it on or off as you left it.",
                $"Guarda {WebBlockScriptName} con las {commands.Addresses:N0} direcciones de la lista, leídas de nuevo al guardar. Ejecútalo tú en un PowerShell elevado: la primera vez crea la regla, encendida; después la rellena y la deja encendida o apagada como estaba.");
        var exists = view.Rule is not { Exists: false };
        WebBlockCopyOff.IsEnabled = WebBlockCopyOn.IsEnabled = exists;

        var lines = new List<string>
        {
            L($"Read at {Minute(set.Now)} UTC, live from the Windows Firewall and the evidence store, when this tab opens and on Refresh. Requests of the last {options.Days} days to every site: an address is listed at {options.MinRequests} distinct requests (site and path) that a rule refuses on its own (score 100). It is refused when it is on the allow-list, private, one of this host's or holds a Remote Desktop session. A blocked address sends no more requests, so it leaves the rule {options.Days} days after it was blocked, the next time the list is applied.",
                $"Leída a las {Minute(set.Now)} UTC, en vivo desde el Firewall de Windows y el almacén de evidencia, al abrir esta pestaña y al actualizar. Peticiones de los últimos {options.Days} días a todos los sitios: una dirección entra en la lista con {options.MinRequests} peticiones distintas (sitio y ruta) que una regla rechaza por sí sola (puntuación 100). Se rechaza si está en la lista de permitidas, es privada, es de este host o tiene una sesión de Escritorio remoto. Una dirección bloqueada ya no envía peticiones, así que sale de la regla {options.Days} días después de bloquearse, la próxima vez que se aplique la lista.")
        };
        var gaps = set.Coverage.Count(interval => interval.Status != "collected");
        if (gaps > 0)
            lines.Add(L($"The web sensor did not record all of the window ({gaps:N0} {(gaps == 1 ? "gap" : "gaps")}): an address that attacked only then is missing.",
                $"El sensor web no registró toda la ventana ({gaps:N0} {(gaps == 1 ? "hueco" : "huecos")}): falta cualquier dirección que atacara solo entonces."));
        if (set.Truncated)
            lines.Add(L("A bound stopped the scan: the list may be missing addresses.", "Un límite detuvo la lectura: puede que falten direcciones."));
        if (set.ProxiedSites > 0)
            lines.Add(L($"{set.ProxiedSites:N0} {(set.ProxiedSites == 1 ? "site behind a proxy never counts" : "sites behind a proxy never count")}, earlier requests included: the log shows the proxy's address.",
                $"{set.ProxiedSites:N0} {(set.ProxiedSites == 1 ? "sitio detrás de un proxy nunca cuenta" : "sitios detrás de un proxy nunca cuentan")}, tampoco sus peticiones anteriores: el log muestra la dirección del proxy."));
        if (listed.Length > WebBlockRule.MaxAddresses)
            lines.Add(L($"The rule holds at most {WebBlockRule.MaxAddresses:N0}: the {listed.Length - WebBlockRule.MaxAddresses:N0} with the fewest requests wait.",
                $"La regla admite como máximo {WebBlockRule.MaxAddresses:N0}: esperan las {listed.Length - WebBlockRule.MaxAddresses:N0} con menos peticiones."));
        WebBlockNote.Text = string.Join(Environment.NewLine, lines);

        var inRule = set.RuleAddresses().ToHashSet(StringComparer.Ordinal);
        var rows = set.Entries.Select(entry => new WebBlockRow(entry, WebBlockStateText(entry, inRule), StateOrder(entry.State),
            entry.InRule ? L("yes", "sí") : "", entry.Reason is { } reason ? RefusalText(reason) : "",
            DisplayText.Clean(string.Join(", ", entry.Rules), 160), entry.State == WebBlockStates.Listed && !inRule.Contains(entry.Address))).ToArray();
        GridRefresh.Replace(WebBlockRows, rows, static item => (item as WebBlockRow)?.Address);
        WebBlockEmpty.Text = L($"No address sent a request that a rule refuses on its own in the last {options.Days} days.",
            $"Ninguna dirección envió en los últimos {options.Days} días una petición que una regla rechace por sí sola.");
        WebBlockEmpty.Visibility = rows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        WebBlockFooter.Text = L($"{listed.Length:N0} listed ({fresh:N0} not in your rule yet) · {watching:N0} watching · {refused:N0} refused",
            $"{listed.Length:N0} en la lista ({fresh:N0} aún fuera de tu regla) · {watching:N0} en observación · {refused:N0} rechazadas") +
            "  ·  " + WebBlockFooterText;
    }

    private static int StateOrder(string state) => state switch
    {
        WebBlockStates.Listed => 0,
        WebBlockStates.Watching => 1,
        _ => 2
    };

    private string WebBlockStateText(WebBlockEntry entry, HashSet<string> inRule) => entry.State switch
    {
        WebBlockStates.Listed when !inRule.Contains(entry.Address) => L("listed, waits", "en lista, espera"),
        WebBlockStates.Listed => L("listed", "en lista"),
        WebBlockStates.Watching => L("watching", "observando"),
        _ => L("refused", "rechazada")
    };

    private IEnumerable<WebCard> WebBlockMetrics(ProposalsCommand.WebBlockView? view)
    {
        var set = view?.List;
        var listed = set?.InState(WebBlockStates.Listed).ToArray();
        var fresh = listed?.Count(entry => !entry.InRule);
        yield return new(L("Listed", "En la lista"), Number(listed?.Length),
            L("Addresses that go into your rule when you apply the list.", "Direcciones que entran en tu regla al aplicar la lista."));
        yield return new(L("Not in your rule yet", "Aún fuera de tu regla"), Number(fresh),
            L("Listed addresses your rule does not hold yet: applying the list adds them.",
                "Direcciones de la lista que tu regla aún no tiene: aplicar la lista las añade."), fresh > 0);
        yield return new(L("Watching", "En observación"), Number(set?.InState(WebBlockStates.Watching).Count()),
            L("Fewer distinct requests so far than the list needs.", "Todavía con menos peticiones distintas de las que pide la lista."));
        yield return new(L("Addresses in your rule", "Direcciones en tu regla"),
            view?.Rule is { Exists: true } rule ? Number(rule.Addresses) : "—",
            L("What the rule holds now, enabled or not, read live from the Windows Firewall.",
                "Lo que tiene la regla ahora, encendida o no, leído en vivo del Firewall de Windows."));
    }

    private enum WebBlockTone { Plain, Warning, Alert }

    private (string Text, WebBlockTone Tone) RuleStateText(WebBlockRuleState? rule, string? problem) => rule switch
    {
        null => (L($"The firewall rules could not be read ({DisplayText.Clean(problem ?? "unknown", 80)}): whether the rule exists, and what it holds, is not known.",
            $"No se pudieron leer las reglas del firewall ({DisplayText.Clean(problem ?? "unknown", 80)}): no se sabe si la regla existe ni qué contiene."), WebBlockTone.Warning),
        { Exists: false } => (L("Not created yet. Applying the list the first time creates it, switched on.",
            "Aún no existe. Aplicar la lista la primera vez la crea, encendida."), WebBlockTone.Plain),
        { EveryAddress: true } => (L("ON and blocking EVERY address: every site on this host is unreachable on TCP 80 and 443. Switch it off now (Copy: switch off), then apply the list.",
            "ENCENDIDA y bloqueando TODAS las direcciones: ningún sitio de este host responde por TCP 80 y 443. Apágala ya (Copiar: apagar) y luego aplica la lista."), WebBlockTone.Alert),
        _ => ((rule.Enabled ? L($"ON · {rule.Addresses:N0} addresses blocked on TCP 80 and 443.", $"ENCENDIDA · {rule.Addresses:N0} direcciones bloqueadas en TCP 80 y 443.")
                : L($"OFF · it keeps {rule.Addresses:N0} addresses and blocks none of them.", $"APAGADA · conserva {rule.Addresses:N0} direcciones y no bloquea ninguna.")) +
            (rule.Rules > 1 ? " " + L($"{rule.Rules} rules carry the name: the switch and the script change them all together, and Apply now waits until only one is left.",
                $"{rule.Rules} reglas llevan el nombre: el interruptor y el script las cambian todas a la vez, y Aplicar ahora espera a que quede solo una.") : "") +
            (rule.Shaped ? "" : " " + L("It is no longer an inbound TCP 80 and 443 block: applying the list restores that.",
                "Ya no es un bloqueo de entrada TCP 80 y 443: aplicar la lista lo restaura.")),
            rule.Shaped ? WebBlockTone.Plain : WebBlockTone.Warning)
    };

    private void SetWebBlockTone(WebBlockTone tone)
    {
        var (background, border, text) = tone switch
        {
            WebBlockTone.Alert => ("#FCE5E5", "#B33A3A", "#8F2727"),
            WebBlockTone.Warning => ("#FFF4DF", "#E9C27A", "#5E3F0B"),
            _ => ("#FFFFFF", "#CFDCE2", "#152C3D")
        };
        WebBlockRuleBox.Background = Brush(background);
        WebBlockRuleBox.BorderBrush = Brush(border);
        WebBlockRuleTitle.Foreground = WebBlockRuleText.Foreground = Brush(text);
    }

    private static SolidColorBrush Brush(string color) => (SolidColorBrush)new BrushConverter().ConvertFrom(color)!;

    internal string RefusalText(string reason) => ProtectionReason.Text(reason, spanish);

    /// <summary>Copies the switch. Text only: the operator pastes and runs it.</summary>
    private void OnWebBlockCopy(object sender, RoutedEventArgs e)
    {
        var off = sender == WebBlockCopyOff;
        try
        {
            Clipboard.SetText(off ? WebBlockRule.SwitchOff : WebBlockRule.SwitchOn);
            WebBlockStatus.Text = off
                ? L("Copied. Paste it into an elevated PowerShell to switch the rule off; it keeps the list.",
                    "Copiado. Pégalo en un PowerShell elevado para apagar la regla; conserva la lista.")
                : L("Copied. Paste it into an elevated PowerShell to switch the rule on.",
                    "Copiado. Pégalo en un PowerShell elevado para encender la regla.");
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            WebBlockStatus.Text = L("Another program holds the clipboard. The command is in the button's tooltip.",
                "Otro programa tiene el portapapeles. El comando está en la descripción del botón.");
        }
    }

    /// <summary>
    /// Saves the script the CLI prints, built from a list read again now: a session that opened since the tab was read must
    /// refuse its address before anything is written.
    /// </summary>
    private async void OnWebBlockSave(object sender, RoutedEventArgs e)
    {
        if (webStore is null || webBlockSaving) return;
        if (ChooseScriptPath() is { } path) await SaveWebBlockAsync(path);
    }

    /// <summary>Reads the list again and saves its script to <paramref name="path"/>; every failure ends on the status line.</summary>
    internal async Task SaveWebBlockAsync(string path)
    {
        if (webStore is null || webBlockSaving) return;
        webBlockSaving = true;
        WebBlockSave.IsEnabled = false;
        WebBlockStatus.Text = L("Reading the list again before saving…", "Leyendo la lista de nuevo antes de guardar…");
        try
        {
            var view = await ReadInBackground(webStore.ReadBlockList);
            if (closed) return;
            webBlockSaving = false;
            RenderWebBlock(view);
            if (view.List.Commands() is not { } commands)
            {
                WebBlockStatus.Text = L("Nothing is listed now, so nothing was saved.", "Ahora no hay nada en la lista, así que no se guardó nada.");
                return;
            }
            ScriptFile.Save(path, WebBlockScript(view));
            WebBlockStatus.Text = L($"Saved {Path.GetFileName(path)} with {commands.Addresses:N0} addresses. Run it in an elevated PowerShell, from its folder: .\\{Path.GetFileName(path)}",
                $"Guardado {Path.GetFileName(path)} con {commands.Addresses:N0} direcciones. Ejecútalo en un PowerShell elevado, desde su carpeta: .\\{Path.GetFileName(path)}");
        }
        catch (EvidenceAccessException error)
        {
            if (!closed) WebBlockStatus.Text = StoreMessage(error.Problem);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            if (!closed) WebBlockStatus.Text = L("The script could not be saved there. Choose another folder.", "No se pudo guardar el script ahí. Elige otra carpeta.");
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            if (!closed) WebBlockStatus.Text = L("The list could not be read again, so nothing was saved.",
                "No se pudo volver a leer la lista, así que no se guardó nada.");
        }
        finally
        {
            webBlockSaving = false;
            if (!closed && webBlockView is { } shown) WebBlockSave.IsEnabled = shown.List.Commands() is not null;
        }
    }

    /// <summary>The script exactly as <c>wpshield proposals --web --commands powershell</c> writes it, for a file the desktop saved.</summary>
    internal static string WebBlockScript(ProposalsCommand.WebBlockView view)
    {
        using var text = new StringWriter { NewLine = "\r\n" };
        ProposalsCommand.WriteWebScript(text, view, saved: true);
        return text.ToString();
    }

    private string? ChooseScriptPath()
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = L("Save the web block script", "Guardar el script de bloqueo web"),
            FileName = WebBlockScriptName,
            DefaultExt = ".ps1",
            Filter = L("PowerShell scripts", "Scripts de PowerShell") + " (*.ps1)|*.ps1",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            OverwritePrompt = true,
            AddToRecent = false
        };
        return dialog.ShowDialog(this) == true ? dialog.FileName : null;
    }
}
