using System.IO;
using WPShield.Cli.Host;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>The program a task would run, whether only administrators can change it, and the task as Windows has it.</summary>
internal sealed record WebRefreshTaskReading(string Program, ProgramFolderVerdict Folder, SystemTaskState Task);

/// <summary>
/// The task that refreshes the web list while the desktop is closed (ADR 0016, amendment 1). <b>WPShield never creates,
/// changes or removes it.</b> The confirmation shows the operator the commands that do, and reads the task back when it opens.
/// </summary>
internal static class WebRefreshTask
{
    internal const string Name = WebBlockRule.TaskName;

    /// <summary>Task Scheduler ends a run that takes longer than this: a backstop for <see cref="ScheduledRefresh.Limit"/>.</summary>
    internal static readonly TimeSpan Limit = TimeSpan.FromMinutes(10);

    /// <summary>Task Scheduler's own codes for a task that has not run yet, and for one running now.</summary>
    internal const int NotRunYet = SystemTask.NotRunYet, Running = SystemTask.Running;

    /// <summary>
    /// The PowerShell line that creates the task, for an administrator to run. <see langword="null"/> when the path has a
    /// character the line could not carry as itself.
    /// </summary>
    internal static string? Create(string program) => SystemTask.Line(Name, program, ScheduledRefresh.Argument, WebBlockRule.RefreshEvery, Limit);

    /// <summary>The PowerShell line that removes the task.</summary>
    internal static string Delete => SystemTask.Removal(Name);

    /// <summary>The folder and the task, as this computer has them now. Reads only; for the confirmation, when it opens.</summary>
    internal static WebRefreshTaskReading ReadThisHost()
    {
        var program = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "WPShield.Desktop.exe");
        return new(program, ProgramFolder.ForThisHost().Check(Path.GetDirectoryName(program)!), Read(program));
    }

    /// <summary>The task named <see cref="Name"/>, read through the Task Scheduler. Writes nothing.</summary>
    /// <param name="name">Another name only in a test, which asks for one nobody has.</param>
    internal static SystemTaskState Read(string program, string name = Name) => SystemTask.Read(name, program, ScheduledRefresh.Argument);
}
