using System.Globalization;
using System.IO;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// Why the web list is not applied. The window words each one. The second group stops the automatic refresh only (ADR 0016):
/// the confirmation repairs those or shows them to a person, and at three in the morning there is nobody to show them to.
/// </summary>
internal enum WebRuleProblem
{
    NotElevated, SettingsUnreadable, ListUnreadable, FirewallUnreadable, NothingListed, SeveralRules, NotABlock, Changed,

    /// <summary>The open Remote Desktop sessions or this host's addresses could not be read, so every address was refused.</summary>
    ProtectionUnreadable,

    /// <summary>Another WPShield window is writing the rule at this moment.</summary>
    Busy,

    /// <summary>There is no rule to refresh. The operator may have removed it, so only a confirmation creates it.</summary>
    NoRule,

    /// <summary>The rule names no address: if it is on, every site is unreachable. Somebody did that, so somebody must look.</summary>
    EveryAddress,

    /// <summary>The rule is not as WPShield made it, or it was made before WPShield could tell.</summary>
    ChangedByHand,

    /// <summary>No site's log is being read now, so an address that stopped appearing may still be attacking.</summary>
    NotRecording,

    /// <summary>The brake: more new addresses at once than <see cref="FirewallBlocker.MaxAddedAlone"/>.</summary>
    TooManyNew,

    /// <summary>Nobody could say whether somebody logged on by Remote Desktop from one of the new addresses in the list's days.</summary>
    LogonsUnknown
}

/// <summary>What applying the web list would do.</summary>
/// <param name="Addresses">Everything the rule will hold.</param>
/// <param name="Added">Those it does not hold now.</param>
/// <param name="Leaving">What it holds now and will not: they can reach the sites again. An entry that is not one address is as Windows wrote it.</param>
/// <param name="Exists">Whether there is a rule to replace.</param>
/// <param name="Enabled">Whether the rule will be on: as it is now, and on the first time.</param>
/// <param name="EveryAddress">The rule names no address now, which Windows reads as everybody; applying the list ends that.</param>
/// <param name="Current">The rule already holds exactly this list, so there is nothing to change.</param>
/// <param name="Incomplete">The sensor has gaps or the scan was cut: an address may leave the rule only because nobody looked.</param>
/// <param name="LoggedOnBefore">Added addresses from which somebody logged on by Remote Desktop since Windows started.</param>
/// <param name="LogonsUnknown">Why nobody could say that, or <see langword="null"/> when it was checked.</param>
internal sealed record WebRulePlan(IReadOnlyList<string> Addresses, IReadOnlyList<string> Added, IReadOnlyList<string> Leaving,
    bool Exists, bool Enabled, bool EveryAddress, bool Current, bool Incomplete, bool FirewallOff, IReadOnlyList<string> LoggedOnBefore,
    string? LogonsUnknown, int Days, WebRuleProblem? Problem = null, string? ProblemDetail = null)
{
    internal static WebRulePlan Stopped(WebRuleProblem problem, string? detail = null) =>
        new([], [], [], false, false, false, false, false, false, [], null, 0, problem, detail);

    internal bool Ready => Problem is null && !Current;

    /// <summary>Whether the rule is still exactly as WPShield made it, so the automatic refresh may replace it.</summary>
    internal bool Untouched { get; init; }

    /// <summary>
    /// Automatic refresh only: new addresses left out because somebody logged on by Remote Desktop from them since Windows
    /// started. It may be the operator, so only a confirmation puts them in.
    /// </summary>
    internal IReadOnlyList<string> HeldBack { get; init; } = [];
}

/// <param name="Plan">What was about to be written, judged again when it was confirmed.</param>
/// <param name="LeftOut">Confirmed addresses that no longer qualified a moment later, so they were not written.</param>
/// <param name="Restored">It failed, and the earlier rule is back, read back from the firewall.</param>
/// <param name="Kept">It failed before anything changed: the earlier rule, or its absence, is as it was.</param>
internal sealed record WebRuleOutcome(BlockStatus Status, WebRulePlan Plan, int LeftOut = 0, string? Error = null, bool Restored = false,
    bool Kept = false, OperatorBlockIndex? Blocks = null);

/// <summary>
/// Applies the web block list to the one rule it lives in, <c>WPShield web</c> (ADR 0015, amendment 1).
/// </summary>
/// <remarks>
/// <para>
/// <b>The rule is replaced, never refilled.</b> Windows takes an empty address list without an error and keeps it as
/// <c>*</c>, which blocks everybody. So the new rule is built and checked outside the policy first; only then is the old
/// one removed, and the new one added and read back. Whatever fails in between leaves the sites open, or the earlier rule
/// back, and never a block of everybody.
/// </para>
/// <para>
/// <b>Only what was shown happens.</b> The list and the rule are read again when it is confirmed. An address that stopped
/// qualifying is left out, and one listed since waits for the next time. A rule that gained addresses meanwhile is not
/// replaced: they would lose their block without anybody having seen it.
/// </para>
/// </remarks>
internal sealed partial class FirewallBlocker
{
    /// <summary>The brake of the automatic refresh: with more new addresses than this at once, a person decides.</summary>
    internal const int MaxAddedAlone = 200;

    private static int writing;

    /// <summary>
    /// Whether this program is between removing the old web rule and reading the new one back. A run that must end waits for
    /// it: stopping there leaves the sites open until a person applies the list.
    /// </summary>
    internal static bool Writing => Volatile.Read(ref writing) > 0;

    private static int ending;

    /// <summary>
    /// The program is ending: a write that has not started yet does not start. One that has is <see cref="Writing"/>, and is
    /// waited for.
    /// </summary>
    internal static void StopWriting() => Interlocked.Exchange(ref ending, 1);

    /// <summary>Undoes <see cref="StopWriting"/>. Only a test calls it: the program that stops writing ends.</summary>
    internal static void ResumeWriting() => Interlocked.Exchange(ref ending, 0);

    /// <summary>How long a write waits for another WPShield window to finish its own. A whole write takes about a second.</summary>
    internal TimeSpan TurnWait { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>What applying the list would do. Reads the firewall, the settings, the store and the connections; writes nothing.</summary>
    internal WebRulePlan PlanWeb(Func<ProposalsCommand.WebBlockView> list) => PlanWeb(list, null, automatic: false, out _);

    /// <summary>What the automatic refresh would do now, with every reason it has not to. Writes nothing.</summary>
    internal WebRulePlan PlanRefresh(Func<ProposalsCommand.WebBlockView> list) => PlanWeb(list, null, automatic: true, out _);

    /// <summary>Replaces the rule with the list the operator confirmed, after checking every address again.</summary>
    /// <param name="mark">
    /// Write the rule even when it already holds the list, if it is not known to be as WPShield made it: the automatic
    /// refresh, about to be turned on, must be able to tell from now on whether somebody changes it.
    /// </param>
    internal WebRuleOutcome ApplyWeb(WebRulePlan confirmed, Func<ProposalsCommand.WebBlockView> list, bool mark = false)
    {
        ArgumentNullException.ThrowIfNull(confirmed);
        return InTurn(() => WriteWeb(confirmed, list, automatic: false, mark));
    }

    /// <summary>
    /// The automatic refresh (ADR 0016, stage 1): the same list, rule, checks and read-back as the confirmation, and a doubt
    /// the confirmation would show to a person writes nothing. It can only ever replace the one web rule.
    /// </summary>
    internal WebRuleOutcome RefreshWeb(Func<ProposalsCommand.WebBlockView> list)
    {
        var plan = PlanRefresh(list);
        if (!plan.Ready) return new(BlockStatus.Skipped, plan, Kept: true);
        var outcome = InTurn(() => WriteWeb(plan, list, automatic: true, mark: false));
        // The second look only judges what the first one let through, so who was held back is known from the first.
        return outcome with { Plan = outcome.Plan with { HeldBack = [.. plan.HeldBack.Union(outcome.Plan.HeldBack, StringComparer.Ordinal)] } };
    }

    /// <summary>
    /// One writer of the web rule at a time, across every WPShield window on this computer: between removing the old rule and
    /// adding the new one, another writer would find no rule and create a second one. Taken and given back on this thread.
    /// </summary>
    private WebRuleOutcome InTurn(Func<WebRuleOutcome> write)
    {
        if (turn is null) return write();
        static WebRuleOutcome Busy(string why) => new(BlockStatus.Skipped, WebRulePlan.Stopped(WebRuleProblem.Busy, why), Kept: true);
        try
        {
            using var mine = new Mutex(initiallyOwned: false, turn);
            try
            {
                if (!mine.WaitOne(TurnWait)) return Busy("another-window");
            }
            catch (AbandonedMutexException)
            {
                // Whoever held it ended without giving it back. It is ours now, and everything is read again before a write.
            }
            try
            {
                return write();
            }
            finally
            {
                mine.ReleaseMutex();
            }
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
        {
            return Busy(exception.GetType().Name);
        }
    }

    private WebRuleOutcome WriteWeb(WebRulePlan confirmed, Func<ProposalsCommand.WebBlockView> list, bool automatic, bool mark)
    {
        var plan = PlanWeb(list, confirmed, automatic, out var old);
        if (!plan.Ready && !(mark && plan is { Problem: null, Untouched: false }))
            return new(BlockStatus.Skipped, plan, Kept: true, Blocks: plan.Current ? Now() : null);
        var leftOut = confirmed.Addresses.Count - plan.Addresses.Count;
        WebRuleOutcome Ended(BlockStatus status, string? error = null, bool restored = false, bool kept = false) =>
            new(status, plan, leftOut, error, restored, kept, Now());

        Action? add = null;
        var description = ProposalCommands.WebDescription(plan.Addresses, clock.GetUtcNow(), ReviewDays(), plan.Days);
        if (Try(() => add = firewall.PrepareWeb(new(plan.Addresses, plan.Enabled, description))) is { } refused)
            return Ended(BlockStatus.Failed, refused, kept: true);

        Interlocked.Increment(ref writing);
        try
        {
            // Counted first, then asked: whoever ends the program either sees this write under way or stops it here.
            return Volatile.Read(ref ending) == 1 ? Ended(BlockStatus.Skipped, "ending", kept: true) : Replace(plan, old, add!, Ended);
        }
        finally
        {
            Interlocked.Decrement(ref writing);
        }
    }

    /// <summary>The steps that change the firewall, from removing the old rule to reading the new one back.</summary>
    private WebRuleOutcome Replace(WebRulePlan plan, FirewallRule? old, Action add, Func<BlockStatus, string?, bool, bool, WebRuleOutcome> ended)
    {
        WebRuleOutcome Ended(BlockStatus status, string? error = null, bool restored = false, bool kept = false) => ended(status, error, restored, kept);
        if (old is not null)
        {
            var removal = Try(() => firewall.Remove(old.Name!));
            var (cleared, _) = ReadAll();
            if (cleared is null) return Ended(BlockStatus.Unknown, removal ?? "not-verified");
            if (WebRules(cleared).Count > 0) return Ended(BlockStatus.Failed, removal ?? "still-in-the-firewall", kept: true);
        }

        var error = Try(add);
        var (after, _) = ReadAll();
        if (after is not null && WebRules(after) is [var written] && IsWeb(written, plan.Addresses, plan.Enabled)) return Ended(BlockStatus.Done);

        // Not there, not as written, or nobody could look: nothing unproved stays in force.
        error ??= after is null ? "not-verified" : "not-as-written";
        if (after is null || WebRules(after).Count > 0) Try(() => firewall.Remove(WebBlockRule.Name));
        var (emptied, _) = ReadAll();
        if (emptied is null || WebRules(emptied).Count > 0) return Ended(BlockStatus.Unknown, error);
        if (old is null || Earlier(old) is not { } earlier) return Ended(BlockStatus.Failed, error);
        Try(() => firewall.PrepareWeb(earlier)());
        var (restored, _) = ReadAll();
        return (restored is null ? null : WebRules(restored)) switch
        {
            [] => Ended(BlockStatus.Failed, error),
            [var back] when IsWeb(back, earlier.Addresses, earlier.Enabled) => Ended(BlockStatus.Failed, error, restored: true),
            _ => Ended(BlockStatus.Unknown, error)
        };
    }

    /// <param name="confirmed">What the operator saw, when this is the second look: nothing else may be written.</param>
    /// <param name="automatic">Nobody is looking: what a confirmation would show as a warning stops it instead.</param>
    /// <param name="old">The rule to replace, or <see langword="null"/>.</param>
    private WebRulePlan PlanWeb(Func<ProposalsCommand.WebBlockView> list, WebRulePlan? confirmed, bool automatic, out FirewallRule? old)
    {
        ArgumentNullException.ThrowIfNull(list);
        old = null;
        if (Start(out var stopped) is not { } facts)
            return WebRulePlan.Stopped(stopped!.Problem switch
            {
                BlockProblem.NotElevated => WebRuleProblem.NotElevated,
                BlockProblem.SettingsUnreadable => WebRuleProblem.SettingsUnreadable,
                _ => WebRuleProblem.FirewallUnreadable
            }, stopped.ProblemDetail);
        var (policy, options) = facts;

        // Windows removes by name, whatever the direction: the name must be held by one rule, and that one must be a block.
        var named = WebRules(policy);
        if (named.Count > 1) return WebRulePlan.Stopped(WebRuleProblem.SeveralRules);
        var held = named.Count == 1 ? named[0] : null;
        if (held is not null and not { Inbound: true, Allow: false }) return WebRulePlan.Stopped(WebRuleProblem.NotABlock);
        if (confirmed is not null && confirmed.Exists != held is not null) return WebRulePlan.Stopped(WebRuleProblem.Changed);
        var untouched = held is not null && WebBlockRule.Untouched(held);
        if (automatic && !untouched)
            return WebRulePlan.Stopped(held is null ? WebRuleProblem.NoRule
                : WebBlockRule.EveryAddress(held.RemoteAddresses) ? WebRuleProblem.EveryAddress : WebRuleProblem.ChangedByHand);

        WebBlockSet set;
        try
        {
            var view = list();
            if (view.Unchecked) return WebRulePlan.Stopped(WebRuleProblem.ProtectionUnreadable);
            set = view.List;
        }
        catch (EvidenceAccessException exception)
        {
            return WebRulePlan.Stopped(WebRuleProblem.ListUnreadable, exception.Problem.ToString());
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return WebRulePlan.Stopped(WebRuleProblem.ListUnreadable, exception.GetType().Name);
        }
        if (automatic && !set.Recording) return WebRulePlan.Stopped(WebRuleProblem.NotRecording);
        var shown = confirmed?.Addresses.ToHashSet(StringComparer.Ordinal);
        var addresses = set.RuleAddresses().Where(address => shown?.Contains(address) != false).ToArray();
        if (addresses.Length == 0) return WebRulePlan.Stopped(WebRuleProblem.NothingListed);

        var every = held is not null && WebBlockRule.EveryAddress(held.RemoteAddresses);
        IReadOnlyList<string> holds = held is null || every ? [] : WebBlockRule.Named(held.RemoteAddresses);
        var added = addresses.Except(holds, StringComparer.Ordinal).ToArray();
        if (automatic && added.Length > MaxAddedAlone)
            return WebRulePlan.Stopped(WebRuleProblem.TooManyNew, added.Length.ToString(CultureInfo.InvariantCulture));
        // A person is told about any logon since Windows started. Alone, the question is the list's own: whether somebody logged on
        // from an address in the days in which it attacked. A log too short for the first usually answers the second.
        var recorded = added.Length == 0 ? null : logons();
        var arrivals = automatic ? recorded?.LoggedOnSince(set.From) : recorded?.LoggedOn;
        var known = arrivals?.Select(address => AddressRanges.Text(AddressRanges.Single(address))).ToHashSet(StringComparer.Ordinal);
        var logonsUnknown = recorded is not null && arrivals is null ? recorded.Problem ?? "unknown" : null;
        string[] loggedOn = known is null ? [] : [.. added.Where(known.Contains)];
        string[] heldBack = [];
        if (automatic)
        {
            if (logonsUnknown is not null) return WebRulePlan.Stopped(WebRuleProblem.LogonsUnknown, logonsUnknown);
            (heldBack, loggedOn) = (loggedOn, []);
            addresses = [.. addresses.Except(heldBack, StringComparer.Ordinal)];
            added = [.. added.Except(heldBack, StringComparer.Ordinal)];
            if (addresses.Length == 0) return WebRulePlan.Stopped(WebRuleProblem.NothingListed) with { HeldBack = heldBack };
        }
        // An address confirmed to stay or enter that no longer qualifies leaves too: it was shown, and the outcome counts it.
        string[] leaving = [.. holds.Except(addresses, StringComparer.Ordinal)];
        if (confirmed is not null && leaving.Except(confirmed.Leaving, StringComparer.Ordinal).Except(confirmed.Addresses, StringComparer.Ordinal).Any())
            return WebRulePlan.Stopped(WebRuleProblem.Changed);
        old = held;
        var enabled = held?.Enabled ?? true;
        return new(addresses, added, leaving, held is not null, enabled, every,
            held is not null && IsWeb(held, addresses, enabled), set.Truncated || set.Coverage.Any(interval => interval.Status != "collected"),
            (policy.ActiveProfiles & policy.Disabled) != 0, loggedOn, logonsUnknown, set.Options.Days)
        { Untouched = untouched, HeldBack = heldBack };
    }

    private static List<FirewallRule> WebRules(FirewallPolicy policy) => [.. policy.Rules.Where(WebBlockRule.Is)];

    private static bool IsWeb(FirewallRule rule, IReadOnlyList<string> addresses, bool enabled) =>
        rule.Enabled == enabled && WebBlockRule.Shaped(rule) && (rule.Profiles & EveryProfile) == EveryProfile &&
        WebBlockRule.HoldsExactly(rule.RemoteAddresses, addresses);

    /// <summary>
    /// The rule that was replaced, to put back, or <see langword="null"/> when it was not a web list: one that blocked
    /// everybody, or that held anything but single addresses, is never written again.
    /// </summary>
    private static WebRule? Earlier(FirewallRule old)
    {
        if (!WebBlockRule.Shaped(old) || WebBlockRule.EveryAddress(old.RemoteAddresses)) return null;
        try
        {
            return new(WebBlockRule.Writable(WebBlockRule.Named(old.RemoteAddresses)), old.Enabled, old.Description ?? "");
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}
