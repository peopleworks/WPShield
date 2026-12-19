using System.Globalization;
using System.Text;

namespace WPShield.Cli.Notify;

/// <summary>A mail as it leaves: a fixed subject and plain text.</summary>
internal sealed record MailText(string Subject, string Body);

/// <summary>
/// Writes the mail of ADR 0017. <b>A bare signal:</b> a kind, a number, a time in UTC and the operator's own label. Nothing
/// read from the evidence store reaches it as text - no address, account, site, path, user agent or reason an attacker could
/// have chosen - only counts and the codes this class spells itself. No links: a mail that looks like WPShield's must never be
/// a way to send the operator somewhere.
/// </summary>
internal static class NotifyMessage
{
    internal static MailText Build(IReadOnlyList<Notice> notices, DailyCounts counts, string label, bool spanish, DateTimeOffset now)
    {
        string L(string en, string es) => spanish ? es : en;
        var alert = notices.Any(notice => notice.Kind != "daily");
        var title = alert ? L("needs you", "necesita atención") : L("the day's counts", "los conteos del día");
        var subject = string.IsNullOrEmpty(label) ? $"WPShield: {title}" : $"WPShield ({label}): {title}";

        var body = new StringBuilder();
        body.Append("WPShield").Append(string.IsNullOrEmpty(label) ? "" : " - " + label).Append(" - ").AppendLine(Time(now));
        body.AppendLine();
        foreach (var notice in notices.Where(notice => notice.Kind != "daily"))
            body.Append("- ").AppendLine(Line(notice, spanish));
        if (notices.Any(notice => notice.Kind == "daily"))
        {
            if (alert) body.AppendLine();
            body.AppendLine(L("Last 24 hours:", "Últimas 24 horas:"));
            body.AppendLine(Count(L("Failed logons", "Inicios de sesión fallidos"), counts.FailedLogons, L("not recorded", "sin registro")));
            body.AppendLine(Count(L("Addresses they came from", "Direcciones de origen"), counts.Addresses, L("not recorded", "sin registro")));
            body.AppendLine(Count(L("Web attack requests", "Peticiones web de ataque"), counts.WebFindings, L("not recorded", "sin registro")));
            body.AppendLine(Count(L("Remote Desktop logons after 5 or more failures", "Entradas por Escritorio remoto tras 5 fallos o más"),
                counts.RdpAfterFailures, L("could not be checked", "no se pudo revisar")));
            body.Append("- ").AppendLine(counts.Recording ? L("WPShield is recording.", "WPShield está registrando.") : L("WPShield is NOT recording.", "WPShield NO está registrando."));
        }
        body.AppendLine();
        body.AppendLine(L("Open WPShield on the server to see what happened.", "Abra WPShield en el servidor para ver qué pasó."));
        body.AppendLine(L("This mail carries no addresses, account names or details on purpose (ADR 0017).",
            "Este correo no lleva direcciones, cuentas ni detalles a propósito (ADR 0017)."));
        return new(subject, body.ToString());

        // A count nobody could take is never written as zero, and one over part of the day is a lower bound.
        string Count(string what, Tally tally, string none) => $"- {what}: " + tally.Reach switch
        {
            Reach.None => none,
            Reach.Part => tally.Value.ToString("N0", spanish ? Spanish : CultureInfo.InvariantCulture) + L(" (at least)", " (como mínimo)"),
            _ => tally.Value.ToString("N0", spanish ? Spanish : CultureInfo.InvariantCulture)
        };
    }

    /// <summary>The test mail of <c>wpshield notify test</c>.</summary>
    internal static MailText Test(string label, bool spanish, DateTimeOffset now) => new(
        string.IsNullOrEmpty(label) ? "WPShield: test" : $"WPShield ({label}): test",
        (spanish
            ? "Prueba de WPShield. Si lee esto, los avisos de este servidor le llegarán aquí."
            : "WPShield test. If you can read this, this server's signals will reach you here.") + "\r\n" + Time(now) + "\r\n");

    private static readonly CultureInfo Spanish = CultureInfo.GetCultureInfo("es-ES");

    private static string Line(Notice notice, bool spanish)
    {
        string L(string en, string es) => spanish ? es : en;
        return notice.Kind switch
        {
            "rdp-after-failures" => L($"{notice.Count} Remote Desktop logon(s) after 5 or more failed attempts from the same address in the previous 24 hours. Latest: {Time(notice.At)}.",
                $"{notice.Count} entrada(s) por Escritorio remoto después de 5 intentos fallidos o más desde la misma dirección en las 24 horas anteriores. La última: {Time(notice.At)}."),
            "stopped" => notice.At is null
                ? L("WPShield is not recording logons, and has no record of when it last did.", "WPShield no está registrando inicios de sesión y no hay constancia de cuándo lo hizo por última vez.")
                : L($"WPShield stopped recording logons. Last recorded: {Time(notice.At)}.", $"WPShield dejó de registrar inicios de sesión. Último registro: {Time(notice.At)}."),
            "recording-again" => L("WPShield is recording logons again.", "WPShield vuelve a registrar inicios de sesión."),
            "store-unreadable" => L($"The evidence store could not be read ({notice.Detail}): nothing is known about this period.",
                $"No se pudo leer el almacén de evidencia ({notice.Detail}): no se sabe nada de este periodo."),
            "sites-unread" => L($"{notice.Count} IIS site(s) are not being read: attacks on them are not recorded.",
                $"{notice.Count} sitio(s) de IIS sin leer: los ataques contra ellos no quedan registrados."),
            "sites-read-again" => L("No IIS site needs your attention any more: the logs WPShield watches are being read.",
                "Ningún sitio de IIS necesita ya su atención: los logs que WPShield vigila se están leyendo."),
            "sites-unknown" => L("WPShield can no longer tell which IIS sites are being read.", "WPShield ya no puede saber qué sitios de IIS se están leyendo."),
            "web-task" => notice.Detail switch
            {
                "changed" => L("The task 'WPShield web refresh' was changed: it no longer runs only WPShield as SYSTEM. Check it in Task Scheduler.",
                    "La tarea 'WPShield web refresh' cambió: ya no ejecuta solo WPShield como SYSTEM. Revísela en el Programador de tareas."),
                "disabled" => L("The task 'WPShield web refresh' is disabled: the web block list is not being refreshed while WPShield is closed.",
                    "La tarea 'WPShield web refresh' está deshabilitada: la lista de bloqueo web no se actualiza con WPShield cerrado."),
                "idle" => L("The task 'WPShield web refresh' has not run for over an hour.", "La tarea 'WPShield web refresh' lleva más de una hora sin ejecutarse."),
                "missing" => L("The task 'WPShield web refresh' is gone: the web block list is not refreshed while WPShield is closed.",
                    "La tarea 'WPShield web refresh' ya no existe: la lista de bloqueo web no se actualiza con WPShield cerrado."),
                "unsafe" => L("Somebody but administrators can change the program the task 'WPShield web refresh' runs as SYSTEM. Check its folder.",
                    "Alguien que no es administrador puede cambiar el programa que la tarea 'WPShield web refresh' ejecuta como SYSTEM. Revise su carpeta."),
                _ => L($"The task 'WPShield web refresh' needs you: its last run ended with {notice.Detail}.",
                    $"La tarea 'WPShield web refresh' necesita atención: su última ejecución terminó con {notice.Detail?.Replace("result", "resultado", StringComparison.Ordinal)}.")
            },
            _ => notice.Kind
        };
    }

    private static string Time(DateTimeOffset? at) =>
        at is { } value ? value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC" : "-";
}
