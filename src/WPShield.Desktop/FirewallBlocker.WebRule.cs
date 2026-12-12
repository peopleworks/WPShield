using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>Why the web list cannot be applied from here. The window words each one.</summary>
internal enum WebRuleProblem { NotElevated, SettingsUnreadable, ListUnreadable, FirewallUnreadable, NothingListed, SeveralRules, NotABlock, NoRoom, Changed }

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
    /// <summary>What applying the list would do. Reads the firewall, the settings, the store and the connections; writes nothing.</summary>
    internal WebRulePlan PlanWeb(Func<ProposalsCommand.WebBlockView> list) => PlanWeb(list, null, out _);

    /// <summary>Replaces the rule with the list the operator confirmed, after checking every address again.</summary>
    internal WebRuleOutcome ApplyWeb(WebRulePlan confirmed, Func<ProposalsCommand.WebBlockView> list)
    {
        ArgumentNullException.ThrowIfNull(confirmed);
        var plan = PlanWeb(list, confirmed, out var old);
        if (!plan.Ready) return new(BlockStatus.Skipped, plan, Kept: true, Blocks: plan.Current ? Now() : null);
        var leftOut = confirmed.Addresses.Count - plan.Addresses.Count;
        WebRuleOutcome Ended(BlockStatus status, string? error = null, bool restored = false, bool kept = false) =>
            new(status, plan, leftOut, error, restored, kept, Now());

        Action? add = null;
        var description = ProposalCommands.WebDescription(plan.Addresses.Count, clock.GetUtcNow(), ReviewDays(), plan.Days);
        if (Try(() => add = firewall.PrepareWeb(new(plan.Addresses, plan.Enabled, description))) is { } refused)
            return Ended(BlockStatus.Failed, refused, kept: true);

        if (old is not null)
        {
            var removal = Try(() => firewall.Remove(old.Name!));
            var (cleared, _) = ReadAll();
            if (cleared is null) return Ended(BlockStatus.Unknown, removal ?? "not-verified");
            if (WebRules(cleared).Count > 0) return Ended(BlockStatus.Failed, removal ?? "still-in-the-firewall", kept: true);
        }

        var error = Try(add!);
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
    /// <param name="old">The rule to replace, or <see langword="null"/>.</param>
    private WebRulePlan PlanWeb(Func<ProposalsCommand.WebBlockView> list, WebRulePlan? confirmed, out FirewallRule? old)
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
        if (held is null && policy.Rules.Count(rule => rule.Inbound && OperatorBlocks.IsOperators(rule, options.RuleNames)) >= HostFacts.MaxBlockRules)
            return WebRulePlan.Stopped(WebRuleProblem.NoRoom);

        WebBlockSet set;
        try
        {
            set = list().List;
        }
        catch (EvidenceAccessException exception)
        {
            return WebRulePlan.Stopped(WebRuleProblem.ListUnreadable, exception.Problem.ToString());
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return WebRulePlan.Stopped(WebRuleProblem.ListUnreadable, exception.GetType().Name);
        }
        var shown = confirmed?.Addresses.ToHashSet(StringComparer.Ordinal);
        var addresses = set.RuleAddresses().Where(address => shown?.Contains(address) != false).ToArray();
        if (addresses.Length == 0) return WebRulePlan.Stopped(WebRuleProblem.NothingListed);

        var every = held is not null && WebBlockRule.EveryAddress(held.RemoteAddresses);
        IReadOnlyList<string> holds = held is null || every ? [] : WebBlockRule.Named(held.RemoteAddresses);
        var added = addresses.Except(holds, StringComparer.Ordinal).ToArray();
        // An address confirmed to stay or enter that no longer qualifies leaves too: it was shown, and the outcome counts it.
        string[] leaving = [.. holds.Except(addresses, StringComparer.Ordinal)];
        if (confirmed is not null && leaving.Except(confirmed.Leaving, StringComparer.Ordinal).Except(confirmed.Addresses, StringComparer.Ordinal).Any())
            return WebRulePlan.Stopped(WebRuleProblem.Changed);
        old = held;
        var enabled = held?.Enabled ?? true;
        var recorded = added.Length == 0 ? null : logons();
        var known = recorded?.LoggedOn?.Select(address => AddressRanges.Text(AddressRanges.Single(address))).ToHashSet(StringComparer.Ordinal);
        return new(addresses, added, leaving, held is not null, enabled, every,
            held is not null && IsWeb(held, addresses, enabled), set.Truncated || set.Coverage.Any(interval => interval.Status != "collected"),
            (policy.ActiveProfiles & policy.Disabled) != 0, known is null ? [] : [.. added.Where(known.Contains)],
            recorded is { LoggedOn: null } ? recorded.Problem ?? "unknown" : null, set.Options.Days);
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
