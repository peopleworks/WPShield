using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace WPShield.Cli.Host;

/// <summary>What Windows says about a scheduled task WPShield asked about.</summary>
internal enum TaskFound
{
    Missing,

    /// <summary>It runs the program asked about, with that one argument only, as SYSTEM.</summary>
    Ours,

    /// <summary>A task has the name and does something else: see <see cref="SystemTaskState.Why"/>.</summary>
    Other,
    Unreadable
}

/// <param name="LastResult">The exit code of the last run, or Task Scheduler's own code before the first one.</param>
/// <param name="Why">
/// For <see cref="TaskFound.Other"/>: <c>another-program</c>, <c>another-argument</c>, <c>not-system</c> or
/// <c>several-actions</c>. For <see cref="TaskFound.Unreadable"/>, the error.
/// </param>
/// <param name="Program">The full path of the program its one action runs, when it has one: whose folder a reader checks.</param>
internal sealed record SystemTaskState(TaskFound Found, DateTimeOffset? LastRun = null, int? LastResult = null, bool Enabled = true, string? Why = null,
    string? Program = null);

/// <summary>
/// A scheduled task that runs one WPShield program as SYSTEM: the web list's refresh (ADR 0016, amendment 1) and the mail
/// signal (ADR 0017). <b>WPShield never creates, changes or removes a task.</b> It writes the PowerShell lines that do, for an
/// administrator to run, and reads the task back. A test fails if any other file names those commands.
/// </summary>
internal static class SystemTask
{
    /// <summary>Task Scheduler's own codes for a task that has not run yet, and for one running now.</summary>
    internal const int NotRunYet = 0x41303, Running = 0x41301;

    private const string LocalSystem = "S-1-5-18";
    private const int NotFound = unchecked((int)0x80070002);

    /// <summary>
    /// The PowerShell line that creates the task, for an administrator to run. <see langword="null"/> when the path has a
    /// character the line could not carry as itself.
    /// </summary>
    /// <param name="every">How often the task starts the program.</param>
    /// <param name="limit">Task Scheduler ends a run that takes longer: a backstop for the program's own limit.</param>
    internal static string? Line(string name, string program, string argument, TimeSpan every, TimeSpan limit)
    {
        if (program.Any(c => char.IsControl(c) || c is '\'' or '‘' or '’' or '‚' or '‛')) return null;
        var minutes = every.TotalMinutes.ToString("0", CultureInfo.InvariantCulture);
        var ends = limit.TotalMinutes.ToString("0", CultureInfo.InvariantCulture);
        return $"Register-ScheduledTask -TaskName '{name}' -User 'SYSTEM' -RunLevel Highest " +
            $"-Action (New-ScheduledTaskAction -Execute '{program}' -Argument '{argument}') " +
            $"-Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes {minutes})) " +
            $"-Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes {ends}) -MultipleInstances IgnoreNew -StartWhenAvailable)";
    }

    /// <summary>The PowerShell line that removes the task.</summary>
    internal static string Removal(string name) => $"Unregister-ScheduledTask -TaskName '{name}' -Confirm:$false";

    /// <summary>The task named <paramref name="name"/>, read through the Task Scheduler. Writes nothing.</summary>
    /// <param name="program">The program it must run, or <see langword="null"/> when any program will do.</param>
    internal static SystemTaskState Read(string name, string? program, string argument)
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
            var runs = actions is [var only] && ComLateBound.GetInt(only, "Type") == 0 ? FullPath(ComLateBound.GetString(only, "Path")) : null;
            SystemTaskState Found(TaskFound found, string? why = null) =>
                new(found, lastRun, ComLateBound.GetInt(task, "LastTaskResult"), ComLateBound.GetBool(task, "Enabled"), why, runs);

            if (actions is not [var action] || ComLateBound.GetInt(action, "Type") != 0) return Found(TaskFound.Other, "several-actions");
            if (program is not null && !SameProgram(runs, program)) return Found(TaskFound.Other, "another-program");
            if ((ComLateBound.GetString(action, "Arguments") ?? "").Trim() != argument) return Found(TaskFound.Other, "another-argument");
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
        if (path is null) return false;
        try
        {
            return string.Equals(path, Path.GetFullPath(program), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>The action's program as Task Scheduler would start it, or <see langword="null"/> when it is not a path.</summary>
    private static string? FullPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            return Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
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
