using System.Globalization;
using WPShield.Cli.Notify;

namespace WPShield.Desktop;

/// <param name="Alert">What to say above the tiles, or <see langword="null"/> when nothing needs a person.</param>
internal sealed record MailSignalLine(string Value, CommandTone Tone, string Help, string? Alert = null);

/// <summary>What the command center says about the mail signal (ADR 0017, amendment 2).</summary>
internal sealed class MailSignalText(bool spanish)
{
    private string L(string english, string es) => spanish ? es : english;

    internal string Label => L("Mail signal", "Aviso por correo");

    internal MailSignalLine For(MailSignalReading reading)
    {
        ArgumentNullException.ThrowIfNull(reading);
        var stopped = L("Stopped", "Detenido");
        return reading.State switch
        {
            MailSignalState.NotSetUp => new(L("Not set up", "Sin configurar"), CommandTone.Grey, L(
                "Nobody is told by mail when WPShield needs somebody. To set it up, run 'wpshield notify setup' in a PowerShell opened as administrator.",
                "Nadie recibe un correo cuando WPShield necesita a alguien. Para configurarlo, ejecute 'wpshield notify setup' en un PowerShell abierto como administrador.")),
            MailSignalState.NeverRan => Needed(L("Never sent", "Nunca salió"), L(
                "The mail settings are saved, and nothing has sent a mail yet. In a PowerShell opened as administrator, 'wpshield notify task' prints the line that creates the task.",
                "Los ajustes del correo están guardados y todavía nada ha enviado un correo. En un PowerShell abierto como administrador, 'wpshield notify task' imprime la línea que crea la tarea.")),
            MailSignalState.Stopped => Needed(stopped, L(
                $"No mail leaves this server: no run of the task 'WPShield notify' has been written down since {Time(reading.LastRun)}. 'wpshield notify status', in a PowerShell opened as administrator, says why.",
                $"No sale ningún correo de este servidor: no hay ninguna ejecución de la tarea 'WPShield notify' anotada desde {Time(reading.LastRun)}. 'wpshield notify status', en un PowerShell abierto como administrador, dice por qué.")),
            MailSignalState.FolderUnsafe => Needed(stopped, L(
                "No mail leaves this server: nobody can be sure that only administrators can open the folder of the mail settings. 'wpshield notify status', in a PowerShell opened as administrator, says what is wrong.",
                "No sale ningún correo de este servidor: no hay seguridad de que solo los administradores puedan abrir la carpeta de los ajustes del correo. 'wpshield notify status', en un PowerShell abierto como administrador, dice qué pasa.")),
            MailSignalState.NotSent => Needed(L("Not sent", "No salió"), L(
                $"The last mail was not sent ({Time(reading.LastRun)}): {Why(reading.Error)}. Nothing is lost: the next mail that leaves says it.",
                $"El último correo no salió ({Time(reading.LastRun)}): {Why(reading.Error)}. No se pierde nada: lo dirá el próximo correo que salga.")),
            MailSignalState.Working => new(L("Working", "Funciona"), CommandTone.Green, L(
                $"Last check: {Time(reading.LastRun)}. ", $"Última revisión: {Time(reading.LastRun)}. ") + (reading.LastMail is { } mail
                    ? L($"Newest mail: {Time(mail)}.", $"El correo más reciente: {Time(mail)}.")
                    : L("No mail in the last 24 hours.", "Ningún correo en las últimas 24 horas."))),
            _ => new(L("Unknown", "Desconocido"), CommandTone.Grey, L("Whether the mail works could not be read.", "No se pudo leer si el correo funciona."))
        };
    }

    private static MailSignalLine Needed(string value, string text) => new(value, CommandTone.Red, text, text);

    /// <summary>
    /// The codes of <see cref="MailSender.Codes"/> in words. One it does not know is not repeated: it is read from a file.
    /// </summary>
    internal string Why(string? code) => code switch
    {
        "no-tls" => L("the mail server offers no TLS on that port", "el servidor de correo no ofrece TLS en ese puerto"),
        "certificate" => L("the mail server's certificate was refused", "el certificado del servidor de correo fue rechazado"),
        "auth" => L("the mail server refused the account or the password", "el servidor de correo rechazó la cuenta o la contraseña"),
        "refused" => L("the mail server refused the sender or a recipient", "el servidor de correo rechazó al remitente o a un destinatario"),
        "timeout" => L("the mail server did not answer in time", "el servidor de correo no respondió a tiempo"),
        "connect" => L("there was no connection to the mail server", "no hubo conexión con el servidor de correo"),
        "address" => L("an address in the settings could not be read", "no se pudo leer una dirección de los ajustes"),
        _ => L("for a reason this version does not know", "por una razón que esta versión no conoce")
    };

    private static string Time(DateTimeOffset? at) =>
        at is { } value ? value.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC" : "-";
}
