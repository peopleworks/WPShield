using WPShield.Cli;
using WPShield.Cli.Host;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// What one scheduled run tells Task Scheduler, which shows it as the task's last result. Zero and one need nobody; every
/// other code waits for a person.
/// </summary>
internal enum RefreshExit
{
    /// <summary>The rule holds the list: written now, already as it should be, or nothing is listed.</summary>
    UpToDate = 0,

    /// <summary>The automatic refresh is off, so nothing was written.</summary>
    Off = 1,

    /// <summary>It changed nothing or left addresses out, for a reason the command center would show as needing you.</summary>
    NeedsYou = 2,

    /// <summary>The write failed. The earlier rule is back, or the sites are open: never everybody blocked.</summary>
    Failed = 3,

    /// <summary>Whether it is on, or the list, could not be read.</summary>
    Unreadable = 4,

    /// <summary>Somebody who is not an administrator can change the program, or nobody could tell: nothing was read or written.</summary>
    FolderUnsafe = 5,

    /// <summary>It was not run as SYSTEM or as an administrator.</summary>
    NotElevated = 6,

    /// <summary>It did not end within <see cref="ScheduledRefresh.Limit"/>.</summary>
    TimedOut = 7
}

/// <summary>
/// The scheduled refresh of the web list (ADR 0016, amendment 1): the desktop program, started by a task the operator made,
/// with <see cref="Argument"/>. It runs the open desktop's refresh once, with no window, and ends.
/// </summary>
/// <remarks>
/// <para>
/// <b>Nothing of the window is made.</b> It runs as SYSTEM, where nobody can see or close a dialog, so the program decides
/// before WPF starts and every failure becomes a code.
/// </para>
/// <para>
/// <b>It looks at its own folder first.</b> The confirmation shows the command only when nobody but administrators can
/// change the program, and every run checks again. That cannot stop a program somebody already replaced, which would not
/// run this code: it stops this one from going on as if nothing had changed, and says so.
/// </para>
/// </remarks>
internal static class ScheduledRefresh
{
    internal const string Argument = WebBlockRule.TaskArgument;

    /// <summary>How long one run may take. Every read has its own budget; this bounds them all together.</summary>
    internal static readonly TimeSpan Limit = TimeSpan.FromMinutes(5);

    /// <summary>How long a write under way is waited for after the limit: ending between two of its steps leaves the sites open.</summary>
    private static readonly TimeSpan Finish = TimeSpan.FromSeconds(30);

    internal static int Run() => (int)Run(EvidenceAccess.IsElevated, () => ProgramFolder.ForThisHost().Check(AppContext.BaseDirectory),
        () => WebBlockRefresher.ForThisHost(), Limit, FirewallBlocker.StopWriting, () => FirewallBlocker.Writing);

    /// <param name="stop">Keeps a write that has not started from starting, once the run is out of time.</param>
    /// <param name="writing">Whether a write is under way, so that it is waited for.</param>
    internal static RefreshExit Run(Func<bool> elevated, Func<ProgramFolderVerdict> folder, Func<WebBlockRefresher> refresher, TimeSpan limit,
        Action stop, Func<bool> writing)
    {
        try
        {
            if (!elevated()) return RefreshExit.NotElevated;
            if (!folder().Safe) return RefreshExit.FolderUnsafe;
            using var once = refresher();
            var work = Task.Run(once.Run);
            if (work.Wait(limit)) return Exit(once.Last);
            stop();
            SpinWait.SpinUntil(() => !writing(), Finish);
            return RefreshExit.TimedOut;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return RefreshExit.Unreadable;
        }
    }

    /// <summary>The code for one refresh, judged as the command center judges it.</summary>
    internal static RefreshExit Exit(WebRefreshReading? last) => last switch
    {
        { On: false } => RefreshExit.Off,
        null or { On: null } or { Outcome: null } => RefreshExit.Unreadable,
        { Outcome.Status: BlockStatus.Failed or BlockStatus.Unknown } => RefreshExit.Failed,
        { Outcome.Plan.HeldBack.Count: > 0 } => RefreshExit.NeedsYou,
        { Outcome.Plan.Problem: WebRuleProblem.NothingListed } => RefreshExit.UpToDate,
        { Outcome.Plan.Problem: not null } or { Outcome.Plan.FirewallOff: true } => RefreshExit.NeedsYou,
        _ => RefreshExit.UpToDate
    };
}
