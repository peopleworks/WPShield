using System.Globalization;
using System.Windows;
using System.Windows.Media;
using WPShield.Cli;
using WPShield.Cli.Host;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// The confirmation before the web block list goes into the Windows Firewall (ADR 0015, amendment 1): who starts being
/// blocked, who stops, and whether the rule is on. Nothing is written until the operator presses the red button, which is
/// never the default one; afterwards the same window says what the firewall was read to hold.
/// </summary>
/// <remarks>
/// The automatic refresh (ADR 0016, stage 1) is turned on here and nowhere else, with the same button that applies the list,
/// after the window listed the sites and said what to check first. Turning it off is one click, and it works even when the
/// list or the firewall cannot be read.
/// </remarks>
public partial class WebRuleWindow : Window
{
    /// <summary>The most addresses spelled out under one heading; the count above them is always the whole of it.</summary>
    internal const int MaxSpelled = 200;

    private static readonly Brush Plain = Frozen("#152C3D");
    private static readonly Brush Good = Frozen("#146662");
    private static readonly Brush Bad = Frozen("#9A2F2F");
    private static readonly Brush Quiet = Frozen("#365463");

    private readonly bool spanish;
    private readonly FirewallBlocker blocker;
    private readonly Func<ProposalsCommand.WebBlockView> list;
    private readonly WebAutomaticSwitch? automatic;
    private readonly Func<WebRefreshTaskReading>? readTask;
    private readonly WebRefreshTaskText taskText;
    private WebRefreshTaskReading? taskReading;
    private TaskAdvice? taskUnread;
    private readonly WebRuleText text;
    private WebRulePlan? plan;
    private WebAutomaticReading? switched;
    private bool finished;
    private bool closed;

    /// <param name="automatic">The switch of the automatic refresh, or <see langword="null"/> to leave it out of the window.</param>
    /// <param name="task">
    /// Reads the program's folder and the scheduled task (ADR 0016, amendment 1), or <see langword="null"/> to say nothing about
    /// them. It only reads.
    /// </param>
    internal WebRuleWindow(bool spanish, FirewallBlocker blocker, Func<ProposalsCommand.WebBlockView> list, WebAutomaticSwitch? automatic = null,
        Func<WebRefreshTaskReading>? task = null, WebRefreshTaskText? taskText = null)
    {
        this.spanish = spanish;
        this.blocker = blocker;
        this.list = list;
        this.automatic = automatic;
        readTask = task;
        this.taskText = taskText ?? new(spanish);
        text = new(spanish);
        InitializeComponent();
        TaskCopy.Content = L("Copy", "Copiar");
        System.Windows.Automation.AutomationProperties.SetName(TaskCommand, L("Command", "Comando"));
        Title = "WPShield | " + L("Apply the web block list", "Aplicar el bloqueo web");
        Heading.Text = L("Apply the web block list?", "¿Aplicar la lista de bloqueo web?");
        Intro.Text = L($"Puts the list into your Windows Firewall rule '{WebBlockRule.Name}'. It blocks TCP 80 and 443 only: your web sites, and never Remote Desktop, SMB or SQL Server.",
            $"Pone la lista en tu regla '{WebBlockRule.Name}' del Firewall de Windows. Bloquea solo TCP 80 y 443: tus sitios web, y nunca Escritorio remoto, SMB ni SQL Server.");
        Confirm.Content = L("Apply now", "Aplicar ahora");
        AutomaticChoice.Content = L($"Also keep it up to date by itself, every {Minutes} minutes", $"Además, mantenerla al día sola cada {Minutes} minutos");
        AutomaticOff.Content = L("Turn automatic off", "Apagar el automático");
        CloseButton.Content = L("Cancel", "Cancelar");
        Status.Text = L("Reading the list again, the firewall and who is connected…", "Leyendo de nuevo la lista, el firewall y quién está conectado…");
        Loaded += async (_, _) => await LoadAsync();
        Closed += (_, _) => closed = true;
    }

    /// <summary>Whether the firewall may have changed, so the tab behind must read it again.</summary>
    internal bool Wrote { get; private set; }

    /// <summary>Whether the automatic refresh was turned on or off from here, so the tab behind must say so.</summary>
    internal bool Switched { get; private set; }

    /// <summary>The operator's rules as they are after a change, or <see langword="null"/> when they are not known.</summary>
    internal OperatorBlockIndex? Blocks { get; private set; }

    internal sealed record ChangeLine(string Title, string Detail, Brush Tone, string Face = "Segoe UI");

    private string L(string english, string es) => spanish ? es : english;

    private static string Minutes => WebBlockRefresher.Every.TotalMinutes.ToString("N0", CultureInfo.CurrentCulture);

    private bool TurningOn => AutomaticChoice.Visibility == Visibility.Visible && AutomaticChoice.IsChecked == true;

    internal async Task LoadAsync()
    {
        if (plan is not null) return;
        await LoadSwitchAsync();
        if (closed) return;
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
            Stop(text.Problem(problem, plan.ProblemDetail));
            return;
        }
        AutomaticChoice.IsEnabled = switched is { Sites.Count: > 0 };
        ShowChoice(plan);
        if (plan.Current)
        {
            Status.Text = L("Your rule already holds exactly this list, so there is nothing to change.", "Tu regla ya tiene exactamente esta lista, así que no hay nada que cambiar.") +
                (plan.Enabled ? "" : " " + text.Off);
            CloseButton.Content = L("Close", "Cerrar");
            return;
        }
        Status.Text = "";
        ShowWarnings(plan);
        Undo.Text = (plan.Exists
                ? L("Your rule is replaced whole: anything else you changed in it by hand is lost. ", "Tu regla se reemplaza entera: cualquier otro cambio que le hayas hecho a mano se pierde. ") : "") +
            L("To open the sites to everybody again, run ", "Para volver a abrir los sitios a todos, ejecuta ") + WebBlockRule.SwitchOff;
    }

    /// <summary>Reads the switch on its own, so it can be turned off when nothing else can be read.</summary>
    private async Task LoadSwitchAsync()
    {
        if (automatic is null) return;
        AutomaticChoice.Visibility = Visibility.Collapsed;
        try
        {
            switched = await Task.Run(automatic.Read);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (closed) return;
            // Unknown is never shown as off.
            AutomaticBox.Visibility = Visibility.Visible;
            AutomaticText.Text = L($"Whether the automatic refresh is on could not be read ({Code(ex)}).", $"No se pudo leer si el automático está encendido ({Code(ex)}).");
            return;
        }
        if (closed) return;
        if (readTask is not null)
        {
            try
            {
                taskReading = await Task.Run(readTask);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                taskUnread = new(L($"Whether the scheduled task '{WebRefreshTask.Name}' exists could not be read ({ex.GetType().Name}).",
                    $"No se pudo leer si existe la tarea programada '{WebRefreshTask.Name}' ({ex.GetType().Name})."));
            }
            if (closed) return;
        }
        AutomaticBox.Visibility = Visibility.Visible;
        AutomaticChoice.IsEnabled = false;
        ShowSwitch();
    }

    /// <summary>What the scheduled task does, or why none is offered, with the line to copy.</summary>
    private void ShowTask(bool on)
    {
        var advice = taskReading is { } reading ? taskText.Advice(on, reading) : taskUnread;
        TaskText.Text = advice?.Text ?? "";
        TaskText.Foreground = advice is { Urgent: true } ? Bad : Quiet;
        TaskText.Visibility = advice is null ? Visibility.Collapsed : Visibility.Visible;
        TaskCommand.Text = advice?.Command ?? "";
        TaskCommandRow.Visibility = advice?.Command is null ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnTaskCopy(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(TaskCommand.Text);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // The clipboard is busy: the line can still be selected and copied by hand.
        }
    }

    private void ShowSwitch()
    {
        var on = switched is { On: true };
        AutomaticChoice.Visibility = on || finished ? Visibility.Collapsed : Visibility.Visible;
        AutomaticOff.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        AutomaticText.Text = on
            ? L($"Automatic is ON: WPShield applies the list every {Minutes} minutes while it is open as administrator.",
                $"El automático está ENCENDIDO: WPShield aplica la lista cada {Minutes} minutos mientras está abierto como administrador.")
            : finished ? L("Automatic is OFF: the rule changes only when you apply the list.", "El automático está APAGADO: la regla solo cambia cuando aplicas la lista.")
            : switched is { Sites.Count: 0 }
                ? L("WPShield does not know your sites yet, so it cannot show you what to check first.", "WPShield aún no conoce tus sitios, así que no puede mostrarte qué comprobar antes.")
                : L("It works while WPShield is open as administrator. Disconnecting Remote Desktop leaves it open; signing out or restarting Windows closes it. Once it is on, this window offers a scheduled task that does it while WPShield is closed.",
                    "Funciona mientras WPShield está abierto como administrador. Desconectar Escritorio remoto lo deja abierto; cerrar la sesión o reiniciar Windows lo cierra. Una vez encendido, esta ventana ofrece una tarea programada que lo hace mientras WPShield está cerrado.");
        ShowTask(on);
    }

    private void OnAutomaticChoice(object sender, RoutedEventArgs e)
    {
        if (plan is { Problem: null } shown && !finished) ShowChoice(shown);
    }

    /// <summary>The changes, the button and, when the automatic refresh is about to be turned on, the sites and what to check in them.</summary>
    private void ShowChoice(WebRulePlan shown)
    {
        var turningOn = TurningOn;
        Changes.ItemsSource = (turningOn ? SiteLines().Concat(Lines(shown)) : Lines(shown)).ToArray();
        Confirm.IsEnabled = !shown.Current || turningOn;
        Confirm.Content = !turningOn ? L("Apply now", "Aplicar ahora")
            : shown.Current ? L("Turn automatic on", "Encender el automático") : L("Apply and turn automatic on", "Aplicar y encender el automático");
    }

    private IEnumerable<ChangeLine> SiteLines()
    {
        var sites = switched?.Sites ?? [];
        var direct = sites.Where(site => !site.Proxied).Select(site => DisplayText.Clean(site.Name, 80)).ToArray();
        var proxied = sites.Where(site => site.Proxied).Select(site => DisplayText.Clean(site.Name, 80)).ToArray();
        yield return new(L("Check first: is any of these sites behind a CDN or a proxy, such as Cloudflare?", "Comprueba antes: ¿alguno de estos sitios está detrás de una CDN o un proxy, como Cloudflare?"),
            L("Its log shows the proxy's address instead of the visitor's. An attacker behind it would get the proxy blocked, and with it every visitor who comes that way. Add such a site to http.proxied_sites in Settings before you turn this on. The addresses Cloudflare publishes are left out in any case.",
                "Su registro muestra la dirección del proxy y no la del visitante. Un atacante detrás de él haría que se bloqueara el proxy, y con él a todos los visitantes que llegan por ahí. Añade ese sitio a http.proxied_sites en Ajustes antes de encender esto. Las direcciones que publica Cloudflare quedan fuera en cualquier caso."), Bad);
        yield return new(L($"Sites the list is built from: {direct.Length:N0}", $"Sitios de los que sale la lista: {direct.Length:N0}"), string.Join(" · ", direct), Plain);
        if (proxied.Length > 0)
            yield return new(L($"Marked as behind a proxy, so they never count: {proxied.Length:N0}", $"Marcados como detrás de un proxy, así que nunca cuentan: {proxied.Length:N0}"),
                string.Join(" · ", proxied), Plain);
        yield return new(L("What it does by itself", "Qué hace solo"),
            L($"Every {Minutes} minutes it adds the addresses that enter the list and takes out those that leave it. With a doubt it changes nothing and the command center tells you: a rule changed by hand, something it cannot read, or more than {FirewallBlocker.MaxAddedAlone} new addresses at once. If WPShield is closed, the last list keeps blocking.",
                $"Cada {Minutes} minutos añade las direcciones que entran en la lista y quita las que salen. Ante una duda no cambia nada y te avisa en el centro de mando: una regla cambiada a mano, algo que no puede leer, o más de {FirewallBlocker.MaxAddedAlone} direcciones nuevas de golpe. Si WPShield se cierra, la última lista sigue bloqueando."), Plain);
    }

    private async void OnAutomaticOff(object sender, RoutedEventArgs e) => await TurnOffAsync();

    /// <summary>Turns the refresh off. The safe direction needs no second question, and no reading but the switch's own.</summary>
    internal async Task TurnOffAsync()
    {
        if (automatic is null || switched is not { On: true }) return;
        AutomaticOff.IsEnabled = false;
        try
        {
            await Task.Run(() => automatic.Turn(false));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (closed) return;
            AutomaticOff.IsEnabled = true;
            AutomaticText.Text = L($"It is still ON: the change could not be saved ({Code(ex)}). Try again, or turn off proposals.web_auto in Settings.",
                $"Sigue ENCENDIDO: no se pudo guardar el cambio ({Code(ex)}). Inténtalo de nuevo, o apaga proposals.web_auto en Ajustes.");
            return;
        }
        Switched = true;
        switched = switched with { On = false };
        if (closed) return;
        AutomaticOff.IsEnabled = true;
        AutomaticOff.Visibility = Visibility.Collapsed;
        AutomaticText.Text = L("Automatic is OFF. Your rule keeps blocking what it holds until you apply the list again or switch the rule off.",
            "El automático está APAGADO. Tu regla sigue bloqueando lo que tiene hasta que vuelvas a aplicar la lista o la apagues.");
        ShowTask(false);
    }

    private static string Code(Exception exception) => exception is EvidenceAccessException access ? access.Problem.ToString() : exception.GetType().Name;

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

    /// <summary>Replaces the rule and shows what the firewall was read to hold afterwards; then, if it was asked for, turns the refresh on.</summary>
    internal async Task ApplyAsync()
    {
        if (plan is not { Problem: null } confirmed || !Confirm.IsEnabled) return;
        var turningOn = TurningOn;
        Confirm.IsEnabled = CloseButton.IsEnabled = AutomaticChoice.IsEnabled = AutomaticOff.IsEnabled = false;
        WarningBox.Visibility = Visibility.Collapsed;
        Status.Text = L("Writing to the Windows Firewall and reading it back…", "Escribiendo en el Firewall de Windows y volviendo a leerlo…");
        Wrote = true;
        WebRuleOutcome outcome;
        try
        {
            outcome = await Task.Run(() => blocker.ApplyWeb(confirmed, list, mark: turningOn));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Finish(text.NotProved(ex.GetType().Name), Bad);
            return;
        }
        Blocks = outcome.Blocks;
        var good = outcome.Status == BlockStatus.Done;
        var said = text.Outcome(outcome);
        if (turningOn)
        {
            var ready = good || outcome.Plan is { Problem: null, Current: true, Untouched: true };
            var (on, about) = ready ? await TurnOnAsync() : (false, L("The automatic refresh was not turned on.", "El automático no se encendió."));
            (good, said) = (on, said + Environment.NewLine + about);
        }
        Finish(said, good ? Good : Bad);
    }

    /// <summary>
    /// Turns the refresh on, and then asks what it would do right now: somebody is here to read the answer, and in fifteen
    /// minutes there may be nobody.
    /// </summary>
    private async Task<(bool Working, string Said)> TurnOnAsync()
    {
        try
        {
            await Task.Run(() => automatic!.Turn(true));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return (false, L($"The automatic refresh was not turned on: the change could not be saved ({Code(ex)}).", $"El automático no se encendió: no se pudo guardar el cambio ({Code(ex)})."));
        }
        Switched = true;
        switched = switched! with { On = true };
        var on = taskReading switch
        {
            { Folder.Safe: true, Task.Found: TaskFound.Ours } =>
                L("Automatic is ON. The scheduled task shown above also applies the list while WPShield is closed.",
                    "El automático está ENCENDIDO. La tarea programada que se muestra arriba también aplica la lista mientras WPShield está cerrado."),
            { Folder.Safe: true, Task.Found: TaskFound.Missing } =>
                L("Automatic is ON. Leave WPShield open as administrator, or create the scheduled task shown above: you can disconnect Remote Desktop, but without the task do not sign out.",
                    "El automático está ENCENDIDO. Deja WPShield abierto como administrador, o crea la tarea programada que se muestra arriba: puedes desconectar Escritorio remoto, pero sin la tarea no cierres la sesión."),
            _ => L("Automatic is ON. Leave WPShield open as administrator: you can disconnect Remote Desktop, but do not sign out.",
                "El automático está ENCENDIDO. Deja WPShield abierto como administrador: puedes desconectar Escritorio remoto, pero no cierres la sesión.")
        };
        try
        {
            var next = await Task.Run(() => blocker.PlanRefresh(list));
            return next.Problem is not { } problem || problem == WebRuleProblem.NothingListed ? (true, on)
                : (false, on + " " + L("But right now it could change nothing: ", "Pero ahora mismo no podría cambiar nada: ") + text.Problem(problem, next.ProblemDetail));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return (false, on + " " + L($"But its first check failed ({Code(ex)}).", $"Pero su primera comprobación falló ({Code(ex)})."));
        }
    }

    private void Stop(string message)
    {
        Changes.ItemsSource = null;
        Confirm.IsEnabled = false;
        Status.Text = message;
        CloseButton.Content = L("Close", "Cerrar");
    }

    private void Finish(string message, Brush tone)
    {
        finished = true;
        Confirm.Visibility = Visibility.Collapsed;
        CloseButton.IsEnabled = AutomaticOff.IsEnabled = true;
        if (switched is not null) ShowSwitch();
        CloseButton.Content = L("Close", "Cerrar");
        Status.Foreground = tone;
        Status.Text = message;
    }

    private static SolidColorBrush Frozen(string color)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));
        brush.Freeze();
        return brush;
    }
}
