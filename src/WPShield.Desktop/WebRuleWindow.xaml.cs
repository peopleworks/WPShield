using System.Windows;
using System.Windows.Media;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// The confirmation before the web block list goes into the Windows Firewall (ADR 0015, amendment 1): who starts being
/// blocked, who stops, and whether the rule is on. Nothing is written until the operator presses the red button, which is
/// never the default one; afterwards the same window says what the firewall was read to hold.
/// </summary>
public partial class WebRuleWindow : Window
{
    /// <summary>The most addresses spelled out under one heading; the count above them is always the whole of it.</summary>
    internal const int MaxSpelled = 200;

    private static readonly Brush Plain = Frozen("#152C3D");
    private static readonly Brush Good = Frozen("#146662");
    private static readonly Brush Bad = Frozen("#9A2F2F");

    private readonly bool spanish;
    private readonly FirewallBlocker blocker;
    private readonly Func<ProposalsCommand.WebBlockView> list;
    private WebRulePlan? plan;
    private bool closed;

    internal WebRuleWindow(bool spanish, FirewallBlocker blocker, Func<ProposalsCommand.WebBlockView> list)
    {
        this.spanish = spanish;
        this.blocker = blocker;
        this.list = list;
        InitializeComponent();
        Title = "WPShield | " + L("Apply the web block list", "Aplicar el bloqueo web");
        Heading.Text = L("Apply the web block list?", "¿Aplicar la lista de bloqueo web?");
        Intro.Text = L($"Puts the list into your Windows Firewall rule '{WebBlockRule.Name}'. It blocks TCP 80 and 443 only: your web sites, and never Remote Desktop, SMB or SQL Server.",
            $"Pone la lista en tu regla '{WebBlockRule.Name}' del Firewall de Windows. Bloquea solo TCP 80 y 443: tus sitios web, y nunca Escritorio remoto, SMB ni SQL Server.");
        Confirm.Content = L("Apply now", "Aplicar ahora");
        CloseButton.Content = L("Cancel", "Cancelar");
        Status.Text = L("Reading the list again, the firewall and who is connected…", "Leyendo de nuevo la lista, el firewall y quién está conectado…");
        Loaded += async (_, _) => await LoadAsync();
        Closed += (_, _) => closed = true;
    }

    /// <summary>Whether the firewall may have changed, so the tab behind must read it again.</summary>
    internal bool Wrote { get; private set; }

    /// <summary>The operator's rules as they are after a change, or <see langword="null"/> when they are not known.</summary>
    internal OperatorBlockIndex? Blocks { get; private set; }

    internal sealed record ChangeLine(string Title, string Detail, Brush Tone, string Face = "Segoe UI");

    private string L(string english, string es) => spanish ? es : english;

    internal async Task LoadAsync()
    {
        if (plan is not null) return;
        try
        {
            plan = await Task.Run(() => blocker.PlanWeb(list));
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
        Changes.ItemsSource = Lines(plan).ToArray();
        if (plan.Current)
        {
            Status.Text = L("Your rule already holds exactly this list, so there is nothing to change.", "Tu regla ya tiene exactamente esta lista, así que no hay nada que cambiar.") +
                (plan.Enabled ? "" : " " + OffText);
            CloseButton.Content = L("Close", "Cerrar");
            return;
        }
        Status.Text = "";
        Confirm.IsEnabled = true;
        ShowWarnings(plan);
        Undo.Text = (plan.Exists
                ? L("Your rule is replaced whole: anything else you changed in it by hand is lost. ", "Tu regla se reemplaza entera: cualquier otro cambio que le hayas hecho a mano se pierde. ") : "") +
            L("To open the sites to everybody again, run ", "Para volver a abrir los sitios a todos, ejecuta ") + WebBlockRule.SwitchOff;
    }

    private string OffText => L("It is OFF, so it blocks nobody: switch it on with Copy: switch on.", "Está APAGADA, así que no bloquea a nadie: enciéndela con Copiar: encender.");

    private IEnumerable<ChangeLine> Lines(WebRulePlan shown)
    {
        if (shown.Added.Count > 0)
            yield return new(L($"Added: {shown.Added.Count:N0}", $"Entran: {shown.Added.Count:N0}"), Spelled(shown.Added), Plain, "Consolas");
        if (shown.Leaving.Count > 0)
            yield return new(L($"Leaving the rule, so they can reach your sites again: {shown.Leaving.Count:N0}", $"Salen de la regla y podrán volver a llegar a tus sitios: {shown.Leaving.Count:N0}"),
                Spelled(shown.Leaving), Bad, "Consolas");
        yield return new(L($"Addresses in the rule afterwards: {shown.Addresses.Count:N0}", $"Direcciones en la regla al terminar: {shown.Addresses.Count:N0}"),
            !shown.Exists ? L("The rule is created, switched ON.", "La regla se crea, ENCENDIDA.")
                : shown.Enabled ? L("The rule stays ON.", "La regla sigue ENCENDIDA.") : L("The rule stays OFF, as you left it.", "La regla sigue APAGADA, como la dejaste."), Plain);
    }

    private string Spelled(IReadOnlyList<string> addresses) =>
        string.Join("  ", addresses.Take(MaxSpelled).Select(address => DisplayText.Clean(address, 80))) +
        (addresses.Count > MaxSpelled ? L($"  and {addresses.Count - MaxSpelled:N0} more", $"  y {addresses.Count - MaxSpelled:N0} más") : "");

    private void ShowWarnings(WebRulePlan shown)
    {
        var lines = new List<string>();
        if (shown.EveryAddress)
            lines.Add(shown.Enabled
                ? L("Your rule blocks EVERY address now, so nobody can reach your sites. Applying the list ends that.",
                    "Tu regla bloquea ahora TODAS las direcciones: nadie puede llegar a tus sitios. Aplicar la lista lo corrige.")
                : L("Your rule names no address, which would block everybody if you switched it on. Applying the list ends that.",
                    "Tu regla no nombra ninguna dirección, y si la encendieras bloquearía a todos. Aplicar la lista lo corrige."));
        if (shown.FirewallOff)
            lines.Add(L("The Windows Firewall is OFF in the profile in force now: the rule blocks nothing until the firewall is on.",
                "El Firewall de Windows está APAGADO en el perfil activo: la regla no bloquea nada hasta que el firewall esté encendido."));
        if (shown.LoggedOnBefore.Count > 0)
        {
            var known = string.Join(", ", shown.LoggedOnBefore.Take(5)) + (shown.LoggedOnBefore.Count > 5 ? "…" : "");
            lines.Add(L($"Somebody logged on by Remote Desktop from {known} since Windows started. If that was you or someone you know, cancel and use Allow… instead. If it was not, change that account's password before anything else.",
                $"Alguien inició sesión por Escritorio remoto desde {known} desde que arrancó Windows. Si fuiste tú o alguien que conoces, cancela y usa Permitir…. Si no, cambia la contraseña de esa cuenta antes que nada."));
        }
        else if (shown.LogonsUnknown is { } why)
            lines.Add(L($"Windows' record of earlier Remote Desktop logons could not say whether somebody you know came from one of the added addresses ({DisplayText.Clean(why, 40)}).",
                $"El registro de inicios de sesión de Escritorio remoto no permite saber si alguien que conoces entró desde una de las direcciones que entran ({DisplayText.Clean(why, 40)})."));
        if (shown.Incomplete && shown.Leaving.Count > 0)
            lines.Add(L($"The web sensor did not record all of the last {shown.Days} days: an address may be leaving only because nobody was looking when it attacked.",
                $"El sensor web no registró todo lo ocurrido en los últimos {shown.Days} días: una dirección puede salir solo porque nadie miraba cuando atacó."));
        WarningText.Text = string.Join(Environment.NewLine + Environment.NewLine, lines);
        WarningBox.Visibility = lines.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void OnConfirm(object sender, RoutedEventArgs e) => await ApplyAsync();

    /// <summary>Replaces the rule and shows what the firewall was read to hold afterwards.</summary>
    internal async Task ApplyAsync()
    {
        if (plan is not { Ready: true } confirmed || !Confirm.IsEnabled) return;
        Confirm.IsEnabled = CloseButton.IsEnabled = false;
        WarningBox.Visibility = Visibility.Collapsed;
        Status.Text = L("Writing to the Windows Firewall and reading it back…", "Escribiendo en el Firewall de Windows y volviendo a leerlo…");
        Wrote = true;
        WebRuleOutcome outcome;
        try
        {
            outcome = await Task.Run(() => blocker.ApplyWeb(confirmed, list));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Finish(UnknownText(ex.GetType().Name), Bad);
            return;
        }
        Blocks = outcome.Blocks;
        Finish(Outcome(outcome), outcome.Status == BlockStatus.Done ? Good : Bad);
    }

    private string Outcome(WebRuleOutcome outcome)
    {
        var why = outcome.Error ?? "";
        var count = outcome.Plan.Addresses.Count;
        return outcome switch
        {
            { Status: BlockStatus.Done } =>
                L($"Done. Addresses in your rule, read back from the firewall: {count:N0}. ", $"Listo. Direcciones en tu regla, comprobado en el firewall: {count:N0}. ") +
                (outcome.Plan.Enabled ? L("It is ON.", "Está ENCENDIDA.") : OffText) +
                (outcome.LeftOut > 0 ? " " + L($"Left out because they no longer qualified: {outcome.LeftOut:N0}.", $"Quedaron fuera porque ya no cumplían: {outcome.LeftOut:N0}.") : ""),
            { Plan.Problem: { } problem } => ProblemText(problem, outcome.Plan.ProblemDetail),
            { Status: BlockStatus.Skipped } => L("Your rule already holds exactly this list, so nothing was changed.", "Tu regla ya tiene exactamente esta lista, así que no se cambió nada."),
            { Status: BlockStatus.Failed, Kept: true } => L($"It was not applied, and nothing changed: {why}", $"No se aplicó, y no cambió nada: {why}"),
            { Status: BlockStatus.Failed, Restored: true } => L($"It was not applied, and your earlier rule is back, read back from the firewall: {why}",
                $"No se aplicó, y tu regla anterior está de vuelta, comprobado en el firewall: {why}"),
            { Status: BlockStatus.Failed } => L($"It was not applied, and there is no web rule now: your sites work, but the list blocks nobody. Try again, or use Save script…: {why}",
                $"No se aplicó, y ahora no hay regla web: tus sitios funcionan, pero la lista no bloquea a nadie. Inténtalo de nuevo o usa Guardar script…: {why}"),
            _ => UnknownText(why)
        };
    }

    private string UnknownText(string why) =>
        L($"WPShield could not prove what the firewall holds now ({why}). Check that your sites open. If they do not, run {WebBlockRule.SwitchOff}",
            $"WPShield no pudo comprobar qué tiene ahora el firewall ({why}). Comprueba que tus sitios abren. Si no abren, ejecuta {WebBlockRule.SwitchOff}");

    private void Stop(string message)
    {
        Changes.ItemsSource = null;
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

    private string ProblemText(WebRuleProblem problem, string? detail)
    {
        var why = detail is null ? "" : $" ({DisplayText.Clean(detail, 60)})";
        return problem switch
        {
            WebRuleProblem.NotElevated => L("Changing the firewall needs administrator rights: reopen WPShield as administrator.",
                "Cambiar el firewall requiere permisos de administrador: abre WPShield como administrador."),
            WebRuleProblem.SettingsUnreadable => L($"Your allow-list could not be read{why}, so nobody can say who must never be blocked. Nothing is changed.",
                $"No se pudo leer tu lista de permitidas{why}, así que no se sabe a quién nunca hay que bloquear. No se cambia nada."),
            WebRuleProblem.ListUnreadable => L($"The list could not be read again{why}. Nothing is changed.", $"No se pudo volver a leer la lista{why}. No se cambia nada."),
            WebRuleProblem.NothingListed => L("Nothing is listed now, so there is nothing to apply: your rule, if you have one, keeps what it holds.",
                "Ahora no hay nada en la lista, así que no hay nada que aplicar: tu regla, si existe, conserva lo que tiene."),
            WebRuleProblem.SeveralRules => L($"Several rules are named '{WebBlockRule.Name}', and Windows removes by name. Leave only one, or use Save script…, which changes them together.",
                $"Varias reglas se llaman '{WebBlockRule.Name}', y Windows las quita por nombre. Deja solo una, o usa Guardar script…, que las cambia juntas."),
            WebRuleProblem.NotABlock => L($"The rule named '{WebBlockRule.Name}' is not an inbound block, so WPShield leaves it alone. Rename or remove it first.",
                $"La regla llamada '{WebBlockRule.Name}' no es un bloqueo de entrada, así que WPShield no la toca. Cámbiale el nombre o quítala primero."),
            WebRuleProblem.NoRoom => L($"You already have {HostFacts.MaxBlockRules} rules, the most WPShield can read back. Remove old rules first.",
                $"Ya tienes {HostFacts.MaxBlockRules} reglas, el máximo que WPShield puede releer. Quita reglas viejas primero."),
            WebRuleProblem.Changed => L("Something else changed the rule while this was open. Nothing was changed from here: close this and open it again.",
                "Algo más cambió la regla mientras esto estaba abierto. Desde aquí no se cambió nada: cierra esto y ábrelo de nuevo."),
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
