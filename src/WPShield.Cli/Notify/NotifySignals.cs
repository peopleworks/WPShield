using System.Globalization;
using WPShield.Cli.Host;

namespace WPShield.Cli.Notify;

/// <summary>What a run remembers between runs. Times, kinds and counts only: never an address, a name or a reason text.</summary>
internal sealed record NotifyState
{
    /// <summary>The newest Remote Desktop logon after failures already in a mail.</summary>
    public DateTimeOffset? RdpUntil { get; init; }

    /// <summary>A mail said WPShield stopped recording, and nothing since said it records again.</summary>
    public bool Stopped { get; init; }

    /// <summary>The problem of the web task already in a mail, such as <c>result 2</c>; empty once the task is well again.</summary>
    public string? Task { get; init; }

    /// <summary>The web task has been seen: from then on, its disappearance is a problem too.</summary>
    public bool TaskSeen { get; init; }

    /// <summary>
    /// How many sites the last run that could tell found unread; <see langword="null"/> before the first one. A count only: which
    /// sites they are stays in the store.
    /// </summary>
    public int? SitesUnread { get; init; }

    /// <summary>A mail said nobody can tell which sites are read, and nothing since could.</summary>
    public bool SitesUnknown { get; init; }

    /// <summary>The local date of the last daily mail, as <c>yyyy-MM-dd</c>.</summary>
    public string? Daily { get; init; }

    /// <summary>When each mail of the last day went out, to hold to <see cref="NotifyRules.PerHour"/> and <see cref="NotifyRules.PerDay"/>.</summary>
    public IReadOnlyList<DateTimeOffset> Sent { get; init; } = [];

    public DateTimeOffset? LastRun { get; init; }

    public int? LastCode { get; init; }

    /// <summary>A stable code for the last failure to send, such as <c>no-tls</c> or <c>auth</c>; never the server's own words.</summary>
    public string? LastError { get; init; }

    internal NotifyState Trimmed() => this with
    {
        Sent = [.. Sent.Where(at => LastRun is not { } now || at > now - NotifyRules.Day).OrderBy(at => at).TakeLast(NotifyRules.PerDay)]
    };
}

/// <summary>The bounds of ADR 0017. An attacker can cause the events, so nothing they cause may make mail without end.</summary>
internal static class NotifyRules
{
    /// <summary>At most one mail a run, and a run every 15 minutes: this binds only when somebody runs it by hand as well.</summary>
    internal const int PerHour = 4;

    /// <summary>The bound an attacker meets: a logon or a stop every quarter of an hour stops making mail after 24.</summary>
    internal const int PerDay = 24;

    /// <summary>The logon collector has written nothing for this long: WPShield has stopped recording.</summary>
    internal static readonly TimeSpan Silent = TimeSpan.FromMinutes(30);

    /// <summary>The web task last ran this long ago: it has stopped starting, for example after a restart.</summary>
    internal static readonly TimeSpan TaskIdle = TimeSpan.FromHours(1);

    internal static readonly TimeSpan Day = TimeSpan.FromHours(24);
}

/// <summary>One thing a mail says: a kind and a number, never who or where.</summary>
/// <param name="Kind">
/// <c>rdp-after-failures</c>, <c>stopped</c>, <c>recording-again</c>, <c>store-unreadable</c>, <c>sites-unread</c>,
/// <c>sites-read-again</c>, <c>sites-unknown</c>, <c>web-task</c> or <c>daily</c>.
/// </param>
/// <param name="Detail">
/// For <c>web-task</c>, its problem: <c>result 2</c>, <c>idle</c>, <c>disabled</c>, <c>missing</c>, <c>unsafe</c> or
/// <c>changed</c>. For <c>store-unreadable</c>, why.
/// </param>
internal sealed record Notice(string Kind, long Count = 0, DateTimeOffset? At = null, string? Detail = null);

/// <summary>How much of the last 24 hours a count speaks for. A count nobody could take is never written as zero.</summary>
internal enum Reach
{
    Whole,

    /// <summary>Part of the day: the count is a lower bound.</summary>
    Part,

    /// <summary>Nothing was recorded or could be checked: there is no count.</summary>
    None
}

/// <summary>One count of the day's mail, and how much of the day it speaks for.</summary>
internal readonly record struct Tally(long Value, Reach Reach)
{
    internal static readonly Tally Unknown = new(0, Reach.None);
}

/// <summary>The day's counts, over the last 24 hours.</summary>
internal sealed record DailyCounts(Tally FailedLogons, Tally Addresses, Tally WebFindings, Tally RdpAfterFailures, bool Recording)
{
    internal static readonly DailyCounts Unknown = new(Tally.Unknown, Tally.Unknown, Tally.Unknown, Tally.Unknown, false);
}

/// <summary>How many IIS sites need the operator because their log is not read, as a run sees it.</summary>
/// <param name="Unread">The count, or <see langword="null"/> when this run cannot tell.</param>
/// <param name="Lost">
/// It cannot tell for a reason that lasts: the IIS configuration is unreadable, IIS logs to one file, or the web sensor has been
/// silent for <see cref="NotifyRules.Silent"/>. Without it, the service has just started and the next run knows.
/// </param>
internal sealed record SiteFacts(int? Unread, bool Lost = false);

/// <summary>What the store says, read by the run. <see cref="Unreadable"/> is a reason code when it could not be opened.</summary>
/// <param name="RdpAfterFailures">
/// When each Remote Desktop logon after failures the snapshot holds happened, up to its 7 days: a mail that failed for a day
/// still says the logon once it goes through.
/// </param>
internal sealed record StoreFacts(DateTimeOffset? CollectedUntil, IReadOnlyList<DateTimeOffset> RdpAfterFailures, DailyCounts Counts,
    string? Unreadable = null, SiteFacts? Sites = null)
{
    internal static StoreFacts Failed(string reason) => new(null, [], DailyCounts.Unknown, reason);
}

/// <summary>The web list's task as a run sees it: what Task Scheduler says, and whether its program's folder is safe.</summary>
internal sealed record WebTaskFacts(SystemTaskState Task, bool FolderUnsafe = false);

/// <summary>What to send now, and the state to keep once it is sent or when there is nothing to send.</summary>
/// <param name="Limited">
/// The limit holds the mail back. Nothing is kept but the run's time, so every signal is raised again by the next run and sent
/// once the limit allows: a held-back signal is late, never lost.
/// </param>
internal sealed record NotifyPlan(IReadOnlyList<Notice> Notices, NotifyState Sent, bool Limited);

/// <summary>Decides what a run mails (ADR 0017). Reads nothing and sends nothing: the run hands it what it read.</summary>
internal static class NotifySignals
{
    internal static NotifyPlan Plan(NotifyState state, StoreFacts store, WebTaskFacts web, DateTimeOffset now, DateTimeOffset localNow, int dailyHour)
    {
        var notices = new List<Notice>();
        var next = state with { LastRun = now };

        if (store.Unreadable is null)
        {
            // Bound by what was already said, not by the day: a mail server that refused for longer must not make a logon vanish.
            // Only before the first mail does the day bound it, so that setting up never mails a week of old logons.
            var newer = store.RdpAfterFailures.Where(at => at > (state.RdpUntil ?? now - NotifyRules.Day)).ToArray();
            if (newer.Length > 0)
            {
                notices.Add(new("rdp-after-failures", newer.Length, newer.Max()));
                next = next with { RdpUntil = newer.Max() };
            }

            var silent = store.CollectedUntil is not { } collected || collected < now - NotifyRules.Silent;
            if (silent && !state.Stopped)
            {
                notices.Add(new("stopped", At: store.CollectedUntil));
                next = next with { Stopped = true };
            }
            else if (!silent && state.Stopped)
            {
                notices.Add(new("recording-again", At: store.CollectedUntil));
                next = next with { Stopped = false };
            }

            // A stopped collector reads no site either, and its own signal already says so.
            if (!silent && store.Sites is { } sites) next = Sites(state, sites, notices, next);
        }
        else if (!state.Stopped)
        {
            notices.Add(new("store-unreadable", Detail: store.Unreadable));
            next = next with { Stopped = true };
        }

        var seen = state.TaskSeen || web.Task.Found is TaskFound.Ours or TaskFound.Other;
        var problem = TaskProblem(web, now, seen);
        if (problem is not null && problem != state.Task) notices.Add(new("web-task", Detail: problem));
        next = next with { Task = problem, TaskSeen = seen };

        var today = localNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (localNow.Hour >= dailyHour && state.Daily != today)
        {
            notices.Add(new("daily"));
            next = next with { Daily = today };
        }

        var lastHour = state.Sent.Count(at => at > now - TimeSpan.FromHours(1));
        var lastDay = state.Sent.Count(at => at > now - NotifyRules.Day);
        var limited = notices.Count > 0 && (lastHour >= NotifyRules.PerHour || lastDay >= NotifyRules.PerDay);
        return new(notices, notices.Count == 0 ? next : next with { Sent = [.. state.Sent, now] }, limited);
    }

    /// <summary>
    /// The unread sites: said when there are more than the last run found, and once when none is left. A host whose sites could
    /// never be read is not told that they cannot be: it may have no IIS at all.
    /// </summary>
    private static NotifyState Sites(NotifyState state, SiteFacts sites, List<Notice> notices, NotifyState next)
    {
        if (sites.Unread is { } unread)
        {
            var before = state.SitesUnread ?? 0;
            if (unread > before || unread > 0 && state.SitesUnknown) notices.Add(new("sites-unread", unread));
            else if (unread == 0 && (before > 0 || state.SitesUnknown)) notices.Add(new("sites-read-again"));
            return next with { SitesUnread = unread, SitesUnknown = false };
        }
        if (!sites.Lost || state.SitesUnread is null || state.SitesUnknown) return next;
        notices.Add(new("sites-unknown"));
        return next with { SitesUnknown = true };
    }

    /// <summary>
    /// What is wrong with the web list's task, or <see langword="null"/>. A task nobody ever created is not a problem: the open
    /// desktop may be doing the work. One that was there and is gone is. Code 1 is the operator's switch turned off.
    /// </summary>
    internal static string? TaskProblem(WebTaskFacts web, DateTimeOffset now, bool seen) => web.Task switch
    {
        { Found: TaskFound.Unreadable } => null,
        { Found: TaskFound.Missing } => seen ? "missing" : null,
        { Found: TaskFound.Other } => "changed",
        _ when web.FolderUnsafe => "unsafe",
        { Enabled: false } => "disabled",
        { LastResult: not (null or 0 or 1 or SystemTask.NotRunYet or SystemTask.Running) and var code } =>
            "result " + code.Value.ToString(CultureInfo.InvariantCulture),
        { LastRun: { } at } when at < now - NotifyRules.TaskIdle => "idle",
        _ => null
    };
}
