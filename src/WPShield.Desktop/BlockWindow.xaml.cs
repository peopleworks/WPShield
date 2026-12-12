using System.Globalization;
using System.Windows;
using System.Windows.Media;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// The confirmation of ADR 0015: what will be blocked, or unblocked, in the Windows Firewall, what is refused and why,
/// and how to undo it. Nothing is written until the operator presses the red button, which is never the default one;
/// afterwards the same window says what the firewall was read to hold.
/// </summary>
public partial class BlockWindow : Window
{
    private static readonly Brush Plain = Frozen("#152C3D");
    private static readonly Brush Good = Frozen("#146662");
    private static readonly Brush Bad = Frozen("#9A2F2F");

    private readonly bool spanish;
    private readonly bool removing;
    private readonly FirewallBlocker blocker;
    private readonly IReadOnlyList<BlockRequest> requests;
    private BlockPlan? plan;
    private bool closed;

    internal BlockWindow(bool spanish, FirewallBlocker blocker, IReadOnlyList<BlockRequest> requests, bool removing)
    {
        this.spanish = spanish;
        this.blocker = blocker;
        this.requests = requests;
        this.removing = removing;
        InitializeComponent();
        Title = "WPShield | " + (removing ? L("Remove a block", "Quitar un bloqueo") : L("Block in the firewall", "Bloquear en el firewall"));
        Heading.Text = Question(requests.Count, requests[0].Target);
        Intro.Text = removing
            ? L("Removes the Windows Firewall rule WPShield made for each one. Nothing else in your firewall changes. It can attack again right away.",
                "Quita la regla del Firewall de Windows que WPShield creó para cada uno. Nada más cambia en tu firewall. Podrá atacar de nuevo al instante.")
            : L("Creates one inbound block rule for each one in the Windows Firewall, in the group WPShield. It blocks everything that comes from there: Remote Desktop, SQL Server, SMB and your web sites too.",
                "Crea en el Firewall de Windows una regla de bloqueo de entrada para cada uno, en el grupo WPShield. Bloquea todo lo que llegue desde ahí: Escritorio remoto, SQL Server, SMB y también tus sitios web.");
        Confirm.Content = removing ? L("Remove the block", "Quitar el bloqueo") : L("Block in the firewall", "Bloquear en el firewall");
        CloseButton.Content = L("Cancel", "Cancelar");
        Status.Text = L("Checking the firewall and who is connected…", "Comprobando el firewall y quién está conectado…");
        Loaded += async (_, _) => await LoadAsync();
        Closed += (_, _) => closed = true;
    }

    /// <summary>The operator's rules as they are after a change, or <see langword="null"/> when nothing was written.</summary>
    internal OperatorBlockIndex? Blocks { get; private set; }

    internal sealed record TargetLine(string Target, string State, string Detail, Brush Tone);

    private string L(string english, string es) => spanish ? es : english;

    private static string Shown(string target) => DisplayText.Clean(target, 64);

    internal async Task LoadAsync()
    {
        if (plan is not null) return;
        try
        {
            plan = await Task.Run(() => removing ? blocker.PlanRemoval(requests) : blocker.Plan(requests));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!closed) Stop(L("The check failed, so nothing is changed: ", "La comprobación falló, así que no se cambia nada: ") + ex.GetType().Name);
            return;
        }
        if (closed) return;
        if (plan.Problem is { } problem)
        {
            Stop(ProblemText(problem, plan.ProblemDetail));
            return;
        }
        Targets.ItemsSource = plan.Items.Select(Line).ToArray();
        var ready = plan.Ready.Count();
        Confirm.IsEnabled = ready > 0;
        Status.Text = ready == 0 ? L("There is nothing to change.", "No hay nada que cambiar.") : "";
        if (ready == 0) CloseButton.Content = L("Close", "Cerrar");
        // The question counts what will really change, not what was selected.
        else Heading.Text = Question(ready, plan.Ready.First().Target);
        if (ready > 1)
            Confirm.Content = removing ? L($"Remove {ready:N0} blocks", $"Quitar {ready:N0} bloqueos") : L($"Block {ready:N0} in the firewall", $"Bloquear {ready:N0} en el firewall");
        ShowWarnings(plan);
        Undo.Text = removing || ready == 0 ? "" : UndoText(plan.Ready.First().Target, ready);
    }

    private string Question(int count, string target) => (count, removing) switch
    {
        (1, false) => L($"Block {Shown(target)}?", $"¿Bloquear {Shown(target)}?"),
        (1, true) => L($"Remove your block of {Shown(target)}?", $"¿Quitar tu bloqueo de {Shown(target)}?"),
        (_, false) => L($"Block {count:N0} targets?", $"¿Bloquear {count:N0} destinos?"),
        _ => L($"Remove your block of {count:N0} targets?", $"¿Quitar tu bloqueo de {count:N0} destinos?")
    };

    private async void OnConfirm(object sender, RoutedEventArgs e) => await ApplyAsync();

    /// <summary>Makes the change and shows what the firewall was read to hold afterwards.</summary>
    internal async Task ApplyAsync()
    {
        if (plan is not { Problem: null } confirmed || !Confirm.IsEnabled) return;
        Confirm.IsEnabled = CloseButton.IsEnabled = false;
        WarningBox.Visibility = Visibility.Collapsed;
        Status.Text = L("Writing to the Windows Firewall and reading it back…", "Escribiendo en el Firewall de Windows y volviendo a leerlo…");
        BlockOutcome outcome;
        try
        {
            outcome = await Task.Run(() => removing ? blocker.Remove(confirmed) : blocker.Block(confirmed));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Finish(L("The change failed and what the firewall holds now is not known. Look at the group WPShield in Windows Firewall: ",
                "El cambio falló y no se sabe qué tiene ahora el firewall. Revisa el grupo WPShield en el Firewall de Windows: ") + ex.GetType().Name, Bad);
            return;
        }
        if (outcome.Problem is { } problem)
        {
            Finish(ProblemText(problem, outcome.ProblemDetail), Bad);
            return;
        }
        Blocks = outcome.Blocks;
        Targets.ItemsSource = outcome.Results.Select(Line).ToArray();
        var done = outcome.Results.Count(result => result.Status == BlockStatus.Done);
        var unknown = outcome.Results.Where(result => result.Status == BlockStatus.Unknown).ToArray();
        if (unknown.Length > 0)
        {
            Finish(L("Look at this one by hand: WPShield could not prove what the firewall holds. ", "Revisa esto a mano: WPShield no pudo comprobar qué tiene el firewall. ") +
                FirewallBlocker.UndoCommand(unknown[0].Item.Target), Bad);
            return;
        }
        Finish(done == outcome.Results.Count
                ? removing ? L("Done. The block is gone, read back from the firewall.", "Listo. El bloqueo ya no está, comprobado en el firewall.")
                    : L("Done. The firewall holds the block, read back after writing it.", "Listo. El firewall tiene el bloqueo, comprobado después de escribirlo.")
                : L($"{done:N0} of {outcome.Results.Count:N0} done; the rest is explained above and changed nothing.",
                    $"{done:N0} de {outcome.Results.Count:N0} hechos; el resto se explica arriba y no cambió nada."),
            done > 0 ? Good : Bad);
    }

    private void Stop(string message)
    {
        Targets.ItemsSource = null;
        Confirm.IsEnabled = false;
        Status.Text = message;
        CloseButton.Content = L("Close", "Cerrar");
    }

    private void Finish(string message, Brush tone)
    {
        Confirm.Visibility = Visibility.Collapsed;
        CloseButton.IsEnabled = true;
        CloseButton.Content = L("Close", "Cerrar");
        Status.Foreground = tone;
        Status.Text = message;
    }

    private void ShowWarnings(BlockPlan shown)
    {
        var lines = new List<string>();
        if (shown.FirewallOff)
            lines.Add(L("The Windows Firewall is OFF in the profile in force now: the rule is made, and it blocks nothing until the firewall is on.",
                "El Firewall de Windows está APAGADO en el perfil activo: la regla se crea, pero no bloquea nada hasta que el firewall esté encendido."));
        if (!removing)
        {
            if (shown.Unmarked)
                lines.Add(L($"You have more than {HostFacts.MaxBlockRules:N0} rules, the most WPShield keeps to mark the tables. The block works the same, but a table may not show it. Blocking whole networks needs fewer rules.",
                    $"Tienes más de {HostFacts.MaxBlockRules:N0} reglas, las que WPShield guarda para marcar las tablas. El bloqueo funciona igual, pero una tabla puede no mostrarlo. Bloquear redes enteras necesita menos reglas."));
            var known = shown.Ready.Where(item => item.LoggedOnBefore).Select(item => item.Target).ToArray();
            if (known.Length > 0)
                lines.Add(L($"Somebody logged on by Remote Desktop from {string.Join(", ", known)} since Windows started. If that was you or someone you know, cancel and use Allow… instead. If it was not, change that account's password before anything else.",
                    $"Alguien inició sesión por Escritorio remoto desde {string.Join(", ", known)} desde que arrancó Windows. Si fuiste tú o alguien que conoces, cancela y usa Permitir…. Si no, cambia la contraseña de esa cuenta antes que nada."));
            else if (shown.LogonsUnknown is { } why && shown.Ready.Any())
                lines.Add(L($"Windows' record of earlier Remote Desktop logons could not say whether somebody you know came from there ({DisplayText.Clean(why, 40)}).",
                    $"El registro de inicios de sesión de Escritorio remoto no permite saber si alguien que conoces entró desde ahí ({DisplayText.Clean(why, 40)})."));
            if (requests.Count > FirewallBlocker.MaxTargets)
                lines.Add(L($"Only the first {FirewallBlocker.MaxTargets} are shown and blocked at a time.", $"Se muestran y bloquean de {FirewallBlocker.MaxTargets} en {FirewallBlocker.MaxTargets}."));
        }
        WarningText.Text = string.Join(Environment.NewLine + Environment.NewLine, lines);
        WarningBox.Visibility = lines.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private string UndoText(string target, int count) =>
        L("To undo it: right-click the row and choose Remove my block…, or run ", "Para deshacerlo: clic derecho en la fila y Quitar mi bloqueo…, o ejecuta ") +
        FirewallBlocker.UndoCommand(target) + (count > 1 ? L(" for each one.", " con cada uno.") : ".");

    private TargetLine Line(BlockItem item) => item.Verdict switch
    {
        BlockVerdict.Ready => new(Shown(item.Target), removing ? L("will be unblocked", "se desbloqueará") : L("will be blocked", "se bloqueará"),
            Evidence(item), Plain),
        BlockVerdict.Nothing => new(Shown(item.Target), L("nothing to do", "nada que hacer"), WhyText(item), Plain),
        _ => new(Shown(item.Target), L("not from here", "desde aquí no"), WhyText(item), Bad)
    };

    private TargetLine Line(BlockResult result) => result.Status switch
    {
        BlockStatus.Done => new(Shown(result.Item.Target), removing ? L("unblocked", "desbloqueado") : L("blocked", "bloqueado"),
            result.StillBlockedBy is { } other
                ? L($"Still blocked by your rule '{DisplayText.Clean(other, 64)}'.", $"Sigue bloqueado por tu regla '{DisplayText.Clean(other, 64)}'.")
                : L("Rule: ", "Regla: ") + FirewallBlocker.RuleName(result.Item.Target), Good),
        BlockStatus.Skipped => new(Shown(result.Item.Target), L("not changed", "sin cambios"), WhyText(result.Item), Bad),
        BlockStatus.Failed => new(Shown(result.Item.Target), L("failed", "falló"),
            removing
                ? L("The rule is still there: ", "La regla sigue ahí: ") + result.Error
                : L("Nothing was left behind: ", "No quedó nada a medias: ") + result.Error, Bad),
        _ => new(Shown(result.Item.Target), L("not proved", "sin comprobar"),
            L("The firewall could not be read afterwards, or a rule was left: ", "No se pudo leer el firewall después, o quedó una regla: ") + result.Error, Bad)
    };

    private string Evidence(BlockItem item)
    {
        var request = item.Request;
        var parts = new List<string>();
        if (request.Label.Length > 0) parts.Add(L("Label: ", "Etiqueta: ") + DisplayText.Clean(request.Label, 64));
        if (request.Logons is > 0 and var logons) parts.Add(L($"{logons:N0} failed logons", $"{logons:N0} inicios de sesión fallidos"));
        if (request.WebSignals is > 0 and var signals) parts.Add(L($"{signals:N0} web attack signals", $"{signals:N0} señales de ataque web"));
        if (request.Addresses is > 0 and var addresses)
            parts.Add(addresses == 1 ? L("1 of its addresses attacking", "1 de sus direcciones ataca") : L($"{addresses:N0} of its addresses attacking", $"{addresses:N0} de sus direcciones atacan"));
        if (request.Last is { } last) parts.Add(L("last ", "último ") + last.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC");
        return parts.Count == 0 ? FirewallBlocker.RuleName(item.Target) : string.Join(" · ", parts);
    }

    private string WhyText(BlockItem item)
    {
        var rule = DisplayText.Clean(item.Detail, 64);
        return item.Why switch
        {
            BlockReason.NotATarget => L("It is not an address or a network.", "No es una dirección ni una red."),
            BlockReason.TooWide => L("Wider than a /24 or a /64: too much to block with one click.", "Más ancha que una /24 o una /64: demasiado para bloquearla con un clic."),
            BlockReason.Protected => L("Protected: ", "Protegida: ") + ProtectionReason.Text(item.Detail, spanish) + ".",
            BlockReason.AlreadyBlocked => L($"Your rule '{rule}' already blocks it whole.", $"Tu regla '{rule}' ya la bloquea entera."),
            BlockReason.NameTaken => L($"A rule named '{rule}' already exists and does not block it whole, perhaps because it is off or limited to some ports. Remove it first.",
                $"Ya existe una regla llamada '{rule}' que no la bloquea entera, quizá porque está apagada o limitada a algunos puertos. Quítala primero."),
            BlockReason.NotBlocked => L("None of your rules blocks it.", "Ninguna regla tuya la bloquea."),
            BlockReason.HeldByAnotherRule => L($"Your rule '{rule}' blocks it together with others. Edit that rule in Windows Firewall.",
                $"Tu regla '{rule}' la bloquea junto con otras. Edita esa regla en el Firewall de Windows."),
            BlockReason.Ambiguous => L($"Several rules are named '{rule}'. Windows removes by name, so remove them by hand.",
                $"Varias reglas se llaman '{rule}'. Windows las quita por nombre, así que quítalas a mano."),
            _ => ""
        };
    }

    private string ProblemText(BlockProblem problem, string? detail)
    {
        var why = detail is null ? "" : $" ({DisplayText.Clean(detail, 60)})";
        return problem switch
        {
            BlockProblem.NotElevated => L("Changing the firewall needs administrator rights: reopen WPShield as administrator.",
                "Cambiar el firewall requiere permisos de administrador: abre WPShield como administrador."),
            BlockProblem.SettingsUnreadable => L($"Your allow-list could not be read{why}, so nobody can say who must never be blocked. Nothing is changed.",
                $"No se pudo leer tu lista de permitidas{why}, así que no se sabe a quién nunca hay que bloquear. No se cambia nada."),
            _ => L($"The firewall rules could not be read{why}. Nothing is changed.", $"No se pudieron leer las reglas del firewall{why}. No se cambia nada.")
        };
    }

    private static SolidColorBrush Frozen(string color)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));
        brush.Freeze();
        return brush;
    }
}
