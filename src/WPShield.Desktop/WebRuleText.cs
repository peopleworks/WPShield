using System.Globalization;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// How the state of the <c>WPShield web</c> rule is said, in one place: the confirmation and the command center must never
/// word the same problem two ways.
/// </summary>
internal sealed class WebRuleText(bool spanish)
{
    private string L(string english, string es) => spanish ? es : english;

    /// <summary>The rule is there and switched off.</summary>
    internal string Off => L("It is OFF, so it blocks nobody: switch it on with Copy: switch on.", "Está APAGADA, así que no bloquea a nadie: enciéndela con Copiar: encender.");

    /// <summary>What a write did, from what the firewall was read to hold afterwards.</summary>
    internal string Outcome(WebRuleOutcome outcome)
    {
        var why = outcome.Error ?? "";
        var count = outcome.Plan.Addresses.Count;
        return outcome switch
        {
            { Status: BlockStatus.Done } =>
                L($"Done. Addresses in your rule, read back from the firewall: {count:N0}. ", $"Listo. Direcciones en tu regla, comprobado en el firewall: {count:N0}. ") +
                (outcome.Plan.Enabled ? L("It is ON.", "Está ENCENDIDA.") : Off) +
                (outcome.LeftOut > 0 ? " " + L($"Left out because they no longer qualified: {outcome.LeftOut:N0}.", $"Quedaron fuera porque ya no cumplían: {outcome.LeftOut:N0}.") : ""),
            { Plan.Problem: { } problem } => Problem(problem, outcome.Plan.ProblemDetail),
            { Status: BlockStatus.Skipped } => L("Your rule already holds exactly this list, so nothing was changed.", "Tu regla ya tiene exactamente esta lista, así que no se cambió nada."),
            { Status: BlockStatus.Failed, Kept: true } => L($"It was not applied, and nothing changed: {why}", $"No se aplicó, y no cambió nada: {why}"),
            { Status: BlockStatus.Failed, Restored: true } => L($"It was not applied, and your earlier rule is back, read back from the firewall: {why}",
                $"No se aplicó, y tu regla anterior está de vuelta, comprobado en el firewall: {why}"),
            { Status: BlockStatus.Failed } => L($"It was not applied, and there is no web rule now: your sites work, but the list blocks nobody. Try again, or use Save script…: {why}",
                $"No se aplicó, y ahora no hay regla web: tus sitios funcionan, pero la lista no bloquea a nadie. Inténtalo de nuevo o usa Guardar script…: {why}"),
            _ => NotProved(why)
        };
    }

    internal string NotProved(string why) =>
        L($"WPShield could not prove what the firewall holds now ({why}). Check that your sites open. If they do not, run {WebBlockRule.SwitchOff}",
            $"WPShield no pudo comprobar qué tiene ahora el firewall ({why}). Comprueba que tus sitios abren. Si no abren, ejecuta {WebBlockRule.SwitchOff}");

    /// <summary>Why nothing was written, and what to do about it.</summary>
    internal string Problem(WebRuleProblem problem, string? detail)
    {
        var why = detail is null ? "" : $" ({DisplayText.Clean(detail, 60)})";
        return problem switch
        {
            WebRuleProblem.NotElevated => L("Changing the firewall needs administrator rights: reopen WPShield as administrator.",
                "Cambiar el firewall requiere permisos de administrador: abre WPShield como administrador."),
            WebRuleProblem.SettingsUnreadable => L($"Your allow-list could not be read{why}, so nobody can say who must never be blocked. Nothing is changed.",
                $"No se pudo leer tu lista de permitidas{why}, así que no se sabe a quién nunca hay que bloquear. No se cambia nada."),
            WebRuleProblem.ListUnreadable => L($"The list could not be read again{why}. Nothing is changed.", $"No se pudo volver a leer la lista{why}. No se cambia nada."),
            WebRuleProblem.ProtectionUnreadable => L("The open Remote Desktop sessions or this server's own addresses could not be read, so nobody can say who must never be blocked. Nothing is changed.",
                "No se pudieron leer las sesiones abiertas de Escritorio remoto o las direcciones de este servidor, así que no se sabe a quién nunca hay que bloquear. No se cambia nada."),
            WebRuleProblem.NothingListed => L("Nothing is listed now, so there is nothing to apply: your rule, if you have one, keeps what it holds.",
                "Ahora no hay nada en la lista, así que no hay nada que aplicar: tu regla, si existe, conserva lo que tiene."),
            WebRuleProblem.SeveralRules => L($"Several rules are named '{WebBlockRule.Name}', and Windows removes by name. Leave only one, or use Save script…, which changes them together.",
                $"Varias reglas se llaman '{WebBlockRule.Name}', y Windows las quita por nombre. Deja solo una, o usa Guardar script…, que las cambia juntas."),
            WebRuleProblem.NotABlock => L($"The rule named '{WebBlockRule.Name}' is not an inbound block, so WPShield leaves it alone. Rename or remove it first.",
                $"La regla llamada '{WebBlockRule.Name}' no es un bloqueo de entrada, así que WPShield no la toca. Cámbiale el nombre o quítala primero."),
            WebRuleProblem.Changed => L("Something else changed the rule while this was open. Nothing was changed from here: close this and open it again.",
                "Algo más cambió la regla mientras esto estaba abierto. Desde aquí no se cambió nada: cierra esto y ábrelo de nuevo."),
            WebRuleProblem.Busy => L($"Another WPShield window is writing the rule{why}. Nothing was changed from here: try again in a moment.",
                $"Otra ventana de WPShield está escribiendo la regla{why}. Desde aquí no se cambió nada: inténtalo de nuevo en un momento."),
            WebRuleProblem.NoRule => L($"There is no rule '{WebBlockRule.Name}' now, and the automatic refresh never creates one, because you may have removed it on purpose. Apply now… creates it.",
                $"Ahora no hay ninguna regla '{WebBlockRule.Name}', y el automático nunca la crea, porque quizá la quitaste a propósito. Aplicar ahora… la crea."),
            WebRuleProblem.EveryAddress => L($"The rule '{WebBlockRule.Name}' names no address. If it is on, it blocks EVERYBODY and nobody can reach your sites. Run {WebBlockRule.SwitchOff}, and then Apply now… puts the list back.",
                $"La regla '{WebBlockRule.Name}' no nombra ninguna dirección. Si está encendida, bloquea a TODOS y nadie puede llegar a tus sitios. Ejecuta {WebBlockRule.SwitchOff}, y después Aplicar ahora… vuelve a poner la lista."),
            WebRuleProblem.ChangedByHand => L($"The rule '{WebBlockRule.Name}' is not as WPShield left it: somebody changed it by hand, or an earlier version made it. Apply now… shows what would change and puts the list back.",
                $"La regla '{WebBlockRule.Name}' no está como WPShield la dejó: alguien la cambió a mano, o la creó una versión anterior. Aplicar ahora… muestra qué cambiaría y vuelve a poner la lista."),
            WebRuleProblem.NotRecording => L("No site's log is being read now, so nobody can say who stopped attacking. Check in Protection that the WPShield service is running.",
                "Ahora no se está leyendo el registro de ningún sitio, así que no se sabe quién dejó de atacar. Comprueba en Protección que el servicio WPShield está en marcha."),
            WebRuleProblem.TooManyNew => L($"New addresses at once: {DisplayText.Clean(detail, 12)}, more than the {FirewallBlocker.MaxAddedAlone} the automatic refresh adds without a person. It may be a large attack or a mistake of WPShield. Apply now… shows them and adds them if you agree.",
                $"Direcciones nuevas de golpe: {DisplayText.Clean(detail, 12)}, más de las {FirewallBlocker.MaxAddedAlone} que el automático añade sin una persona. Puede ser un ataque grande o un error de WPShield. Aplicar ahora… las muestra y las añade si estás de acuerdo."),
            WebRuleProblem.LogonsUnknown => L($"Windows' record of Remote Desktop logons could not say whether somebody you know came from one of the new addresses in the days the list looks back{why}. Apply now… shows them and adds them if you agree. If the log is too short, the deployment guide has the command that enlarges it.",
                $"El registro de inicios de sesión de Escritorio remoto no permite saber si alguien que conoces entró desde una de las direcciones nuevas en los días que mira la lista{why}. Aplicar ahora… las muestra y las añade si estás de acuerdo. Si el registro es demasiado corto, la guía de despliegue tiene el comando que lo amplía."),
            _ => L($"The firewall rules could not be read{why}. Nothing is changed.", $"No se pudieron leer las reglas del firewall{why}. No se cambia nada.")
        };
    }

    /// <param name="Value">A few words for the command center's Web tile.</param>
    /// <param name="Alert">What a person has to know or do, or <see langword="null"/> when the refresh is doing its work.</param>
    internal sealed record Automatic(string Value, CommandTone Tone, string Help, string? Alert = null);

    /// <summary>
    /// The automatic refresh in one line. <b>On is not the same as working:</b> the switch lives in the store and the work is
    /// done by this program, so green is said only of a refresh that proved the rule holds the list.
    /// </summary>
    /// <param name="on">The operator's switch, as the store has it now.</param>
    /// <param name="last">The last refresh of this program, or <see langword="null"/> before the first one.</param>
    internal Automatic Refresh(bool on, WebRefreshReading? last, DateTimeOffset now)
    {
        if (!on)
            return new(L("Off", "Apagado"), CommandTone.Grey, L("Apply now…, in Attacks, Web block list, can turn it on.", "Aplicar ahora…, en Ataques, Bloqueo web, permite encenderlo."));
        var every = WebBlockRefresher.Every.TotalMinutes.ToString("N0", CultureInfo.CurrentCulture);
        if (last is null || last.On == false)
            return new(L("On · not checked yet", "Encendido · sin comprobar"), CommandTone.Grey,
                L($"The next check is within {every} minutes.", $"La próxima comprobación es en menos de {every} minutos."));

        var at = Time(last.At);
        var totals = L($"Since {Time(last.Since)}: {last.Entered:N0} addresses entered the rule and {last.Left:N0} left it.",
            $"Desde {Time(last.Since)}: entraron {last.Entered:N0} direcciones en la regla y salieron {last.Left:N0}.");
        var stays = last.Proved is { } proved
            ? " " + L($"The list applied at {Time(proved)} stays.", $"Sigue la lista aplicada el {Time(proved)}.") : "";
        Automatic Stopped(string why) => new(L("Needs you", "Te necesita"), CommandTone.Red, why + " " + totals, why);

        if (now - last.At > WebBlockRefresher.Every * 2)
            return Stopped(L($"The automatic web block last ran at {at} and should run every {every} minutes. Close WPShield and open it again as administrator.",
                $"El bloqueo web automático corrió por última vez el {at} y debería correr cada {every} minutos. Cierra WPShield y ábrelo de nuevo como administrador."));
        if (last.Outcome is not { } outcome)
            return Stopped(L($"The automatic web block could not run at {at} ({DisplayText.Clean(last.Error, 60)}). It tries again every {every} minutes.",
                $"El bloqueo web automático no pudo correr el {at} ({DisplayText.Clean(last.Error, 60)}). Lo intenta de nuevo cada {every} minutos.") + stays);
        if (outcome.Plan.Problem == WebRuleProblem.NothingListed && outcome.Plan.HeldBack.Count == 0)
            return new(L("On · nothing listed", "Encendido · lista vacía"), CommandTone.Grey,
                L($"Checked at {at}. Nothing is listed now, so the rule keeps what it holds.", $"Comprobado el {at}. Ahora no hay nada en la lista, así que la regla conserva lo que tiene.") + " " + totals);
        if (outcome.Plan.Problem is { } problem && problem != WebRuleProblem.NothingListed)
            return Stopped(L($"The automatic web block changed nothing at {at}. ", $"El bloqueo web automático no cambió nada el {at}. ") +
                Problem(problem, outcome.Plan.ProblemDetail) + (problem is WebRuleProblem.NoRule or WebRuleProblem.EveryAddress ? "" : stays));
        if (outcome.Status is BlockStatus.Failed or BlockStatus.Unknown)
            return Stopped(L($"The automatic web block failed at {at}. ", $"El bloqueo web automático falló el {at}. ") + Outcome(outcome));
        if (outcome.Plan.HeldBack is { Count: > 0 } held)
        {
            var names = string.Join(", ", held.Take(5).Select(address => DisplayText.Clean(address, 64))) + (held.Count > 5 ? "…" : "");
            return Stopped(L($"The automatic web block left out {names}, because somebody logged on by Remote Desktop from there since Windows started. If that was you or someone you know, allow it. If it was not, change that account's password before anything else.",
                $"El bloqueo web automático dejó fuera {names}, porque alguien inició sesión por Escritorio remoto desde ahí desde que arrancó Windows. Si fuiste tú o alguien que conoces, permítela. Si no, cambia la contraseña de esa cuenta antes que nada."));
        }
        if (outcome.Plan.FirewallOff)
            return Stopped(L("The web list is up to date, but the Windows Firewall is OFF in the profile in force now: the rule blocks nothing until the firewall is on.",
                "La lista web está al día, pero el Firewall de Windows está APAGADO en el perfil activo: la regla no bloquea nada hasta que el firewall esté encendido."));
        var clock = last.At.UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture);
        return outcome.Plan.Enabled
            ? new(L($"On · checked {clock} UTC", $"Encendido · {clock} UTC"), CommandTone.Green,
                L($"Your rule holds the list of {at}: {outcome.Plan.Addresses.Count:N0} addresses.", $"Tu regla tiene la lista del {at}: {outcome.Plan.Addresses.Count:N0} direcciones.") + " " + totals)
            : new(L("On, but the rule is OFF", "Encendido; regla APAGADA"), CommandTone.Grey,
                L($"The list is kept up to date ({at}), and the rule blocks nobody until you switch it on.", $"La lista se mantiene al día ({at}), y la regla no bloquea a nadie hasta que la enciendas.") + " " + totals);
    }

    private static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";
}
