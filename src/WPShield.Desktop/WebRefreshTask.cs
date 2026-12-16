using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using WPShield.Cli.Host;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>What Windows says about the scheduled task.</summary>
internal enum TaskFound
{
    Missing,

    /// <summary>It runs this program, with <see cref="ScheduledRefresh.Argument"/> only, as SYSTEM.</summary>
    Ours,

    /// <summary>A task has the name and does something else: see <see cref="WebRefreshTaskState.Why"/>.</summary>
    Other,
    Unreadable
}

/// <param name="LastResult">The exit code of the last run, or Task Scheduler's own code before the first one.</param>
/// <param name="Why">
/// For <see cref="TaskFound.Other"/>: <c>another-program</c>, <c>another-argument</c>, <c>not-system</c> or
/// <c>several-actions</c>. For <see cref="TaskFound.Unreadable"/>, the error.
/// </param>
internal sealed record WebRefreshTaskState(TaskFound Found, DateTimeOffset? LastRun = null, int? LastResult = null, bool Enabled = true, string? Why = null);

/// <summary>The program a task would run, whether only administrators can change it, and the task as Windows has it.</summary>
internal sealed record WebRefreshTaskReading(string Program, ProgramFolderVerdict Folder, WebRefreshTaskState Task);

/// <summary>
/// The task that refreshes the web list while the desktop is closed (ADR 0016, amendment 1). <b>WPShield never creates,
/// changes or removes it.</b> The confirmation shows the operator the commands that do, and reads the task back when it opens.
/// </summary>
internal static class WebRefreshTask
{
    internal const string Name = "WPShield web refresh";

    /// <summary>Task Scheduler ends a run that takes longer than this: a backstop for <see cref="ScheduledRefresh.Limit"/>.</summary>
    internal static readonly TimeSpan Limit = TimeSpan.FromMinutes(10);

    /// <summary>Task Scheduler's own codes for a task that has not run yet, and for one running now.</summary>
    internal const int NotRunYet = 0x41303, Running = 0x41301;

    private const string LocalSystem = "S-1-5-18";
    private const int NotFound = unchecked((int)0x80070002);

    /// <summary>
    /// The PowerShell line that creates the task, for an administrator to run. <see langword="null"/> when the path has a
    /// character the line could not carry as itself.
    /// </summary>
    internal static string? Create(string program)
    {
        if (program.Any(c => char.IsControl(c) || c is '\'' or '‘' or '’' or '‚' or '‛')) return null;
        var every = WebBlockRule.RefreshEvery.TotalMinutes.ToString("0", CultureInfo.InvariantCulture);
        var limit = Limit.TotalMinutes.ToString("0", CultureInfo.InvariantCulture);
        return $"Register-ScheduledTask -TaskName '{Name}' -User 'SYSTEM' -RunLevel Highest " +
            $"-Action (New-ScheduledTaskAction -Execute '{program}' -Argument '{ScheduledRefresh.Argument}') " +
            $"-Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes {every})) " +
            $"-Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes {limit}) -MultipleInstances IgnoreNew -StartWhenAvailable)";
    }

    /// <summary>The PowerShell line that removes the task.</summary>
    internal static string Delete => $"Unregister-ScheduledTask -TaskName '{Name}' -Confirm:$false";

    /// <summary>The folder and the task, as this computer has them now. Reads only; for the confirmation, when it opens.</summary>
    internal static WebRefreshTaskReading ReadThisHost()
    {
        var program = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "WPShield.Desktop.exe");
        return new(program, ProgramFolder.ForThisHost().Check(Path.GetDirectoryName(program)!), Read(program));
    }

    /// <summary>The task named <see cref="Name"/>, read through the Task Scheduler. Writes nothing.</summary>
    /// <param name="name">Another name only in a test, which asks for one nobody has.</param>
    internal static WebRefreshTaskState Read(string program, string name = Name)
    {
        try
        {
            var scheduler = ComLateBound.Create("Schedule.Service");
            if (scheduler is null) return new(TaskFound.Unreadable, Why: "task-scheduler-missing");
            ComLateBound.Invoke(scheduler, "Connect");
            var root = ComLateBound.Invoke(scheduler, "GetFolder", "\\") ?? throw new InvalidCastException("No root folder.");
            object task;
            try
            {
                task = ComLateBound.Invoke(root, "GetTask", name) ?? throw new InvalidCastException("No task.");
            }
            // The runtime turns that HRESULT into a FileNotFoundException, not a COMException: the code is what is compared.
            catch (Exception exception) when (exception.HResult == NotFound && exception is COMException or IOException)
            {
                return new(TaskFound.Missing);
            }
            var definition = ComLateBound.GetObject(task, "Definition");
            var actions = ComLateBound.Items(ComLateBound.Get(definition, "Actions")).ToArray();
            var lastRun = ComLateBound.GetDate(task, "LastRunTime") is { Year: > 1900 } time ? new DateTimeOffset(time.ToUniversalTime(), TimeSpan.Zero) : (DateTimeOffset?)null;
            WebRefreshTaskState Found(TaskFound found, string? why = null) =>
                new(found, lastRun, ComLateBound.GetInt(task, "LastTaskResult"), ComLateBound.GetBool(task, "Enabled"), why);

            if (actions is not [var action] || ComLateBound.GetInt(action, "Type") != 0) return Found(TaskFound.Other, "several-actions");
            if (!SameProgram(ComLateBound.GetString(action, "Path"), program)) return Found(TaskFound.Other, "another-program");
            if ((ComLateBound.GetString(action, "Arguments") ?? "").Trim() != ScheduledRefresh.Argument) return Found(TaskFound.Other, "another-argument");
            var principal = ComLateBound.GetObject(definition, "Principal");
            return IsSystem(ComLateBound.GetString(principal, "UserId")) ? Found(TaskFound.Ours) : Found(TaskFound.Other, "not-system");
        }
        catch (COMException exception)
        {
            return new(TaskFound.Unreadable, Why: "task-scheduler: 0x" + exception.HResult.ToString("X8", CultureInfo.InvariantCulture));
        }
        catch (Exception exception) when (exception is InvalidCastException or MissingMemberException or UnauthorizedAccessException or ArgumentException
            or IOException)
        {
            return new(TaskFound.Unreadable, Why: "task-scheduler: " + exception.GetType().Name);
        }
    }

    private static bool SameProgram(string? path, string program)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try
        {
            return string.Equals(Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'))), Path.GetFullPath(program),
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static bool IsSystem(string? user)
    {
        if (string.IsNullOrWhiteSpace(user)) return false;
        try
        {
            var sid = user.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
                ? new SecurityIdentifier(user)
                : (SecurityIdentifier)new NTAccount(user).Translate(typeof(SecurityIdentifier));
            return sid.Value == LocalSystem;
        }
        catch (Exception exception) when (exception is IdentityNotMappedException or ArgumentException or SystemException)
        {
            return false;
        }
    }
}
