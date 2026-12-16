using System.Globalization;
using WPShield.Cli.Host;
using WPShield.Cli.Preflight;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <param name="Command">A line to copy into PowerShell opened as administrator, or <see langword="null"/>.</param>
/// <param name="Urgent">A task runs as SYSTEM a program that somebody other than an administrator can change.</param>
internal sealed record TaskAdvice(string Text, string? Command = null, bool Urgent = false);

/// <summary>What the confirmation says about the scheduled task (ADR 0016, amendment 1), in one place.</summary>
/// <param name="account">How a SID is named to the operator: this computer's name for it, or the SID.</param>
internal sealed class WebRefreshTaskText(bool spanish, Func<string, string>? account = null)
{
    /// <summary>Where the window suggests putting the program when its folder is not safe.</summary>
    internal const string SafeFolder = @"C:\Program Files\WPShield Desktop";

    private readonly Func<string, string> named = account ?? Named;

    private string L(string english, string es) => spanish ? es : english;

    private static string Every => WebBlockRule.RefreshEvery.TotalMinutes.ToString("N0", CultureInfo.CurrentCulture);

    /// <summary>What to say about the task, or <see langword="null"/> when there is nothing to say.</summary>
    /// <param name="on">Whether the automatic refresh is on.</param>
    internal TaskAdvice? Advice(bool on, WebRefreshTaskReading reading)
    {
        ArgumentNullException.ThrowIfNull(reading);
        var task = reading.Task;
        const string Name = WebRefreshTask.Name;
        if (task.Found == TaskFound.Unreadable)
            return new(L($"Whether the scheduled task '{Name}' exists could not be read ({DisplayText.Clean(task.Why, 60)}).",
                $"No se pudo leer si existe la tarea programada '{Name}' ({DisplayText.Clean(task.Why, 60)})."));

        if (!reading.Folder.Safe)
        {
            var problem = Folder(reading.Folder);
            if (task.Found != TaskFound.Missing)
                return new(L($"The scheduled task '{Name}' exists, and {problem}. A task that runs as SYSTEM must run a program only administrators can change. Remove the task now, in PowerShell opened as administrator:",
                    $"La tarea programada '{Name}' existe, y {problem}. Una tarea que corre como SYSTEM solo debe correr un programa que únicamente los administradores puedan cambiar. Quita la tarea ahora, en PowerShell abierto como administrador:"),
                    WebRefreshTask.Delete, Urgent: true);
            return on
                ? new(L($"While WPShield is closed, nothing applies the list. A scheduled task could, but it is not offered here: {problem}. Put WPShield in a folder only administrators can change, such as {SafeFolder}, and open it from there.",
                    $"Mientras WPShield está cerrado, nada aplica la lista. Una tarea programada podría hacerlo, pero aquí no se ofrece: {problem}. Pon WPShield en una carpeta que solo los administradores puedan cambiar, como {SafeFolder}, y ábrelo desde ahí."))
                : null;
        }

        switch (task.Found)
        {
            case TaskFound.Missing when !on:
                return null;
            case TaskFound.Missing:
                return WebRefreshTask.Create(reading.Program) is { } command
                    ? new(L($"While WPShield is closed, nothing applies the list. A scheduled task can, as SYSTEM, every {Every} minutes and with nobody watching: it is offered because only administrators can change this program. To create it, copy this into PowerShell opened as administrator:",
                        $"Mientras WPShield está cerrado, nada aplica la lista. Una tarea programada puede hacerlo, como SYSTEM, cada {Every} minutos y sin nadie mirando: se ofrece porque solo los administradores pueden cambiar este programa. Para crearla, copia esto en PowerShell abierto como administrador:"),
                        command)
                    : new(L($"The program's path has a character the command cannot carry. Put WPShield in {SafeFolder} to be offered the scheduled task.",
                        $"La ruta del programa tiene un carácter que el comando no puede llevar. Pon WPShield en {SafeFolder} para que se ofrezca la tarea programada."));
            case TaskFound.Other:
                return new(L($"A task named '{Name}' exists, but {Why(task.Why)}. Remove it, in PowerShell opened as administrator, and this window offers the right one:",
                    $"Existe una tarea llamada '{Name}', pero {Why(task.Why)}. Quítala, en PowerShell abierto como administrador, y esta ventana ofrecerá la correcta:"),
                    WebRefreshTask.Delete);
            default:
                var disabled = task.Enabled ? "" : " " + L("It is DISABLED in Task Scheduler.", "Está DESHABILITADA en el Programador de tareas.");
                return new((on
                        ? L($"The scheduled task '{Name}' also applies it while WPShield is closed, every {Every} minutes, as SYSTEM. ",
                            $"La tarea programada '{Name}' también la aplica mientras WPShield está cerrado, cada {Every} minutos, como SYSTEM. ")
                        : L($"The scheduled task '{Name}' still runs, and does nothing while automatic is off. ",
                            $"La tarea programada '{Name}' sigue corriendo, y no hace nada mientras el automático esté apagado. ")) +
                    Last(task) + disabled + " " + L("To remove it:", "Para quitarla:"),
                    WebRefreshTask.Delete);
        }
    }

    /// <summary>The task's last run, in the words of its exit code.</summary>
    internal string Last(SystemTaskState task) => task switch
    {
        { LastRun: null } or { LastResult: WebRefreshTask.NotRunYet } => L("It has not run yet.", "Aún no ha corrido."),
        { LastResult: WebRefreshTask.Running } => L("It is running now.", "Está corriendo ahora."),
        _ => L($"Its last run, {Time(task.LastRun!.Value)}: {Meaning(task.LastResult)}.", $"Su última corrida, {Time(task.LastRun!.Value)}: {Meaning(task.LastResult)}.")
    };

    /// <summary>What an exit code means. Task Scheduler shows the same number as the task's last result.</summary>
    internal string Meaning(int? code) => code switch
    {
        (int)RefreshExit.UpToDate => L("the rule holds the list", "la regla tiene la lista"),
        (int)RefreshExit.Off => L("automatic was off, so it did nothing", "el automático estaba apagado, así que no hizo nada"),
        (int)RefreshExit.NeedsYou => L("it changed nothing or left addresses out; open the web block list to see why", "no cambió nada o dejó direcciones fuera; abre el bloqueo web para ver por qué"),
        (int)RefreshExit.Failed => L("the write failed; open the web block list", "la escritura falló; abre el bloqueo web"),
        (int)RefreshExit.Unreadable => L("whether it is on, or the list, could not be read", "no se pudo leer si está encendido, o la lista"),
        (int)RefreshExit.FolderUnsafe => L("somebody who is not an administrator can change the program, so it did nothing", "alguien que no es administrador puede cambiar el programa, así que no hizo nada"),
        (int)RefreshExit.NotElevated => L("it did not run as SYSTEM or as an administrator", "no corrió como SYSTEM ni como administrador"),
        (int)RefreshExit.TimedOut => L("it did not end in time", "no terminó a tiempo"),
        { } other => L($"Windows' code 0x{other:X8}", $"código de Windows 0x{other:X8}"),
        null => L("no result", "sin resultado")
    };

    private string Folder(ProgramFolderVerdict verdict)
    {
        var item = DisplayText.Clean(verdict.Item ?? verdict.Folder, 160);
        var who = verdict.Account is { } sid ? DisplayText.Clean(named(sid), 80) : "";
        return verdict.Problem switch
        {
            "writable" => L($"{who} can change {item}", $"{who} puede cambiar {item}"),
            "owner" => L($"{item} belongs to {who}, who is not known to be an administrator", $"{item} pertenece a {who}, de quien no se sabe que sea administrador"),
            "link" => L($"{item} is a link to another place", $"{item} es un enlace a otro lugar"),
            "too-many" => L($"its folder holds more than {ProgramFolder.MaxItems:N0} files", $"su carpeta tiene más de {ProgramFolder.MaxItems:N0} archivos"),
            "missing" => L($"its folder {item} was not found", $"no se encontró su carpeta {item}"),
            _ => L($"the permissions of {item} could not be read", $"no se pudieron leer los permisos de {item}")
        };
    }

    private string Why(string? why) => why switch
    {
        "another-program" => L("it runs another program", "corre otro programa"),
        "another-argument" => L("it runs this program with other arguments", "corre este programa con otros argumentos"),
        "not-system" => L("it does not run as SYSTEM", "no corre como SYSTEM"),
        _ => L("it does more than one thing", "hace más de una cosa")
    };

    private static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";

    private static string Named(string sid) => WellKnownSids.Describe(sid) is var name && name != "unresolved" ? $"{name} ({sid})" : sid;
}
