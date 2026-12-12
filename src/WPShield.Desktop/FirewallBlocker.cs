using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Microsoft.Data.Sqlite;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using WPShield.SecurityMonitor;

namespace WPShield.Desktop;

/// <summary>An address or network the operator chose in a table, with what the table showed about it.</summary>
/// <param name="Label">The operator's own label for it, cleaned; empty when none. It is shown, and never decides anything.</param>
/// <param name="Addresses">For a network picked from one of its addresses: how many of them the table showed attacking.</param>
internal sealed record BlockRequest(string Target, string Label = "", long? Logons = null, long? WebSignals = null,
    DateTimeOffset? First = null, DateTimeOffset? Last = null, long? Addresses = null);

/// <summary>What the operator's settings say, read when the action is prepared and again when it is confirmed.</summary>
internal sealed record BlockSettings(DefenseOptions Defense, IReadOnlyList<string> RuleNames, int ReviewDays)
{
    /// <summary>The values in the store. Without a store there are no settings, so the defaults are the answer.</summary>
    /// <exception cref="EvidenceAccessException">The store exists, or may exist, and could not be read: the allow-list is unknown.</exception>
    internal static BlockSettings Read(string path, Func<bool> elevated)
    {
        try
        {
            using var store = EvidenceAccess.OpenReadOnly(path, elevated());
            var settings = new EvidenceSettings(store);
            return new(DefenseOptions.Read(settings), OperatorRuleSettings.Read(settings), ProposalSettings.Read(settings).ReviewDays);
        }
        catch (EvidenceAccessException ex) when (ex.Problem == EvidenceProblem.Missing)
        {
            return new(DefenseOptions.Default, [], SettingCatalog.All[ProposalSettings.ReviewDays].Default.GetValue<int>());
        }
        catch (SqliteException ex)
        {
            throw new EvidenceAccessException(EvidenceProblem.Unreadable, "The settings could not be read: SQLite error " +
                ex.SqliteErrorCode.ToString(CultureInfo.InvariantCulture));
        }
    }
}

/// <summary>Why nothing at all can be done.</summary>
internal enum BlockProblem { NotElevated, FirewallUnreadable, SettingsUnreadable }

internal enum BlockVerdict
{
    /// <summary>It will be done if the operator confirms.</summary>
    Ready,

    /// <summary>There is nothing to do: it is already blocked whole, or there is no block to remove.</summary>
    Nothing,

    /// <summary>It is never done from here, and <see cref="BlockItem.Why"/> says why.</summary>
    Refused
}

/// <summary>Why one target is not <see cref="BlockVerdict.Ready"/>. The window words each one.</summary>
internal enum BlockReason { None, NotATarget, TooWide, Protected, AlreadyBlocked, NameTaken, NotBlocked, HeldByAnotherRule, Ambiguous }

/// <param name="Target">The target in canonical form, or the text as given when it is not an address or a network.</param>
/// <param name="Detail">The protection's reason, or the name of the rule concerned. A rule's name is text the operator can edit.</param>
/// <param name="LoggedOnBefore">Windows recorded a Remote Desktop logon from it since it started: somebody really got in from there.</param>
internal sealed record BlockItem(BlockRequest Request, string Target, BlockVerdict Verdict, BlockReason Why = BlockReason.None,
    string? Detail = null, bool LoggedOnBefore = false);

/// <param name="FirewallOff">The firewall is off in a profile in force now, so a rule there blocks nothing.</param>
/// <param name="LogonsUnknown">Why nobody could say whether somebody logged on from a target, or <see langword="null"/> when it was checked.</param>
/// <param name="Unmarked">With these, the operator's rules pass <see cref="HostFacts.MaxBlockRules"/>: a table may not mark the new ones. It never refuses a block.</param>
internal sealed record BlockPlan(IReadOnlyList<BlockItem> Items, BlockProblem? Problem = null, string? ProblemDetail = null,
    bool FirewallOff = false, string? LogonsUnknown = null, bool Unmarked = false)
{
    internal IEnumerable<BlockItem> Ready => Items.Where(item => item.Verdict == BlockVerdict.Ready);
}

internal enum BlockStatus
{
    /// <summary>Done, and read back from the firewall.</summary>
    Done,

    /// <summary>Not attempted: what was ready when it was shown no longer is.</summary>
    Skipped,

    /// <summary>It failed, and the firewall was read to be as it was before.</summary>
    Failed,

    /// <summary>It failed, and a rule may be left behind or still in force: the operator must look.</summary>
    Unknown
}

/// <param name="Error">What Windows answered, as a type and a code; never a message with a path or a name in it.</param>
/// <param name="StillBlockedBy">After removing a block: another rule of the operator's that still covers it whole.</param>
internal sealed record BlockResult(BlockItem Item, BlockStatus Status, string? Error = null, string? StillBlockedBy = null);

/// <param name="Blocks">The operator's rules as they are now, to mark the tables at once; <see langword="null"/> when they could not be read.</param>
internal sealed record BlockOutcome(IReadOnlyList<BlockResult> Results, OperatorBlockIndex? Blocks, BlockProblem? Problem = null,
    string? ProblemDetail = null);

/// <summary>
/// Blocks an address or a network the operator picked, and undoes it, as one Windows Firewall rule per target
/// (ADR 0015). The rule is the one <c>wpshield proposals</c> prints: group <c>WPShield</c>, named after its target,
/// inbound, every port and profile, with a review date.
/// </summary>
/// <remarks>
/// <para>
/// <b>One rule per target, created or removed, never edited.</b> A shared rule has to be refilled, and a refill that goes
/// wrong can leave a block rule with no address, which blocks everybody. One rule per target has no such state, and its
/// undo is removing it.
/// </para>
/// <para>
/// <b>Checked when shown and again when confirmed.</b> A Remote Desktop session can open between the two. The checks are
/// the engine's (<see cref="AddressProtection"/>): the allow-list, private and special ranges, this host's own addresses
/// and any target with a Remote Desktop session. A fact nobody could read refuses the target.
/// </para>
/// <para>
/// <b>Verified and reverted.</b> After writing, the firewall is read again. A rule that is not exactly the one asked for
/// is removed, and what could not be proved is reported as unknown, never as done.
/// </para>
/// </remarks>
internal sealed partial class FirewallBlocker(IFirewallRules firewall, Func<AddressProtection> protection, Func<RemoteDesktopLogons> logons,
    Func<BlockSettings> settings, Func<bool> elevated, TimeProvider clock)
{
    /// <summary>The most targets one confirmation covers: more than that is not read before it is confirmed.</summary>
    internal const int MaxTargets = 50;

    private const int AnyProtocol = 256;
    private const int EveryProfile = 7;

    internal static FirewallBlocker ForThisHost() => new(new WindowsFirewallRules(), HostProbes.Protection, HostProbes.RemoteDesktopLogons,
        () => BlockSettings.Read(EvidenceStore.DefaultPath, EvidenceAccess.IsElevated), EvidenceAccess.IsElevated, TimeProvider.System);

    /// <summary>Whether this process may change the firewall at all.</summary>
    internal bool Elevated => elevated();

    internal static string RuleName(string target) => ProposalCommands.NamePrefix + target;

    /// <summary>The command that removes the rule by hand, for the confirmation and for an outcome nobody could verify.</summary>
    internal static string UndoCommand(string target) => $"Remove-NetFirewallRule -DisplayName '{RuleName(target)}'";

    /// <summary>What blocking these targets would do. Reads the firewall, the settings and the connections; writes nothing.</summary>
    internal BlockPlan Plan(IReadOnlyList<BlockRequest> requests)
    {
        ArgumentNullException.ThrowIfNull(requests);
        if (Start(out var stopped) is not { } facts) return stopped!;
        var (policy, options) = facts;
        var pass = protection().Begin(options.Defense);
        var index = Index(policy, options);
        var items = new List<BlockItem>();
        RemoteDesktopLogons? recorded = null;
        foreach (var request in Distinct(requests))
        {
            var item = Check(request, policy, pass, index);
            if (item.Verdict == BlockVerdict.Ready)
            {
                recorded ??= logons();
                item = item with { LoggedOnBefore = recorded.LoggedOn?.Any(Parse(item.Target)!.Value.Contains) == true };
            }
            items.Add(item);
        }
        return new(items, FirewallOff: (policy.ActiveProfiles & policy.Disabled) != 0,
            LogonsUnknown: recorded is { LoggedOn: null } ? recorded.Problem ?? "unknown" : null,
            Unmarked: policy.Rules.Count(rule => rule.Inbound && OperatorBlocks.IsOperators(rule, options.RuleNames)) +
                      items.Count(item => item.Verdict == BlockVerdict.Ready) > HostFacts.MaxBlockRules);
    }

    /// <summary>Creates the rules the operator confirmed, after checking every one of them again.</summary>
    internal BlockOutcome Block(BlockPlan confirmed)
    {
        ArgumentNullException.ThrowIfNull(confirmed);
        var plan = Plan([.. confirmed.Ready.Select(item => item.Request)]);
        if (plan.Problem is not null) return new([], null, plan.Problem, plan.ProblemDetail);
        var review = ReviewDays();
        var results = new List<BlockResult>();
        var tried = new List<(BlockItem Item, string? Error)>();
        foreach (var item in plan.Items)
        {
            if (item.Verdict != BlockVerdict.Ready)
            {
                results.Add(new(item, BlockStatus.Skipped));
                continue;
            }
            tried.Add((item, Try(() => firewall.Add(new(RuleName(item.Target), item.Target, Describe(item.Request, clock.GetUtcNow(), review))))));
        }
        var (after, _) = ReadAll();
        foreach (var (item, error) in tried)
        {
            var named = after is null ? null : Named(after, item.Target);
            results.Add(named switch
            {
                [var rule] when IsWhole(rule, item.Target) => new(item, BlockStatus.Done),
                [] => new(item, BlockStatus.Failed, error ?? "not-in-the-firewall"),
                // Nobody could read it back, or it is not the rule that was asked for: nothing unproved stays in force.
                _ => Revert(item, error ?? (named is null ? "not-verified" : "not-as-written"))
            });
        }
        return new(results, Now());
    }

    /// <summary>Which of these targets hold a rule of their own that can be removed. Writes nothing.</summary>
    internal BlockPlan PlanRemoval(IReadOnlyList<BlockRequest> requests)
    {
        ArgumentNullException.ThrowIfNull(requests);
        if (Start(out var stopped) is not { } facts) return stopped!;
        var (policy, options) = facts;
        var index = Index(policy, options);
        return new([.. Distinct(requests).Select(request =>
        {
            if (Parse(request.Target) is not { } network) return Refuse(request, request.Target, BlockReason.NotATarget);
            var target = AddressRanges.Text(network);
            var named = Named(policy, target);
            if (named.Count > 1) return Refuse(request, target, BlockReason.Ambiguous, RuleName(target));
            if (named.Count == 1 && named[0] is { Inbound: true, Allow: false } rule && OperatorBlocks.IsExactly(rule.RemoteAddresses, network))
                return new BlockItem(request, target, BlockVerdict.Ready, Detail: rule.Name);
            return index.For(target) is { } mark
                ? Refuse(request, target, BlockReason.HeldByAnotherRule, mark.Rule)
                : new BlockItem(request, target, BlockVerdict.Nothing, BlockReason.NotBlocked);
        })], FirewallOff: (policy.ActiveProfiles & policy.Disabled) != 0);
    }

    /// <summary>Removes the rules the operator confirmed, after checking every one of them again.</summary>
    internal BlockOutcome Remove(BlockPlan confirmed)
    {
        ArgumentNullException.ThrowIfNull(confirmed);
        var plan = PlanRemoval([.. confirmed.Ready.Select(item => item.Request)]);
        if (plan.Problem is not null) return new([], null, plan.Problem, plan.ProblemDetail);
        var results = new List<BlockResult>();
        var tried = new List<(BlockItem Item, string? Error)>();
        foreach (var item in plan.Items)
        {
            if (item.Verdict != BlockVerdict.Ready) results.Add(new(item, BlockStatus.Skipped));
            else tried.Add((item, Try(() => firewall.Remove(item.Detail!))));
        }
        var (after, _) = ReadAll();
        var index = Now();
        foreach (var (item, error) in tried)
            results.Add(after is null ? new(item, BlockStatus.Unknown, error ?? "not-verified")
                : Named(after, item.Target).Count > 0 ? new(item, BlockStatus.Failed, error ?? "still-in-the-firewall")
                : new(item, BlockStatus.Done, StillBlockedBy: index?.For(item.Target) is { Done: true } mark ? mark.Rule : null));
        return new(results, index);
    }

    /// <summary>The operator's blocks as the firewall holds them now, or <see langword="null"/> when they cannot be read.</summary>
    internal OperatorBlockIndex? Now()
    {
        try
        {
            var (policy, problem) = firewall.Read();
            if (policy is null) return null;
            var now = clock.GetUtcNow();
            return OperatorBlockIndex.From(FirewallBlocks.Read(policy, problem, now, settings().RuleNames), now);
        }
        catch (EvidenceAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// The rule's description: what the table showed, the day and the review date. Only numbers and dates go in - never an
    /// account name, a path or a label - because the description is read back later and shown elsewhere.
    /// </summary>
    internal static string Describe(BlockRequest request, DateTimeOffset now, int reviewDays)
    {
        var seen = new List<string>();
        if (request.Logons is > 0 and var logons) seen.Add(string.Create(CultureInfo.InvariantCulture, $"{logons} failed logons"));
        if (request.WebSignals is > 0 and var signals) seen.Add(string.Create(CultureInfo.InvariantCulture, $"{signals} web attack signals"));
        if (request.Addresses is > 0 and var addresses) seen.Add(string.Create(CultureInfo.InvariantCulture, $"{addresses} of its addresses attacking"));
        var evidence = seen.Count == 0 ? "" : string.Join(" and ", seen) +
            (request.First is { } first && request.Last is { } last
                ? string.Create(CultureInfo.InvariantCulture, $" {first.UtcDateTime:yyyy-MM-dd}..{last.UtcDateTime:yyyy-MM-dd}") : "") + "; ";
        return "WPShield desktop: " + evidence + string.Create(CultureInfo.InvariantCulture,
            $"blocked by the operator {now.UtcDateTime:yyyy-MM-dd}; review by {ProposalCommands.ReviewDate(now, reviewDays):yyyy-MM-dd}");
    }

    private (FirewallPolicy Policy, BlockSettings Options)? Start(out BlockPlan? stopped)
    {
        stopped = null;
        if (!elevated())
        {
            stopped = new([], BlockProblem.NotElevated);
            return null;
        }
        BlockSettings options;
        try
        {
            options = settings();
        }
        catch (EvidenceAccessException ex)
        {
            // The allow-list is in there. Without it nobody can say who must never be blocked.
            stopped = new([], BlockProblem.SettingsUnreadable, ex.Problem.ToString());
            return null;
        }
        var (policy, problem) = ReadAll();
        if (policy is null)
        {
            stopped = new([], BlockProblem.FirewallUnreadable, problem);
            return null;
        }
        return (policy, options);
    }

    /// <summary>Every rule, or nothing: a reading that stopped halfway cannot say a name is free.</summary>
    private (FirewallPolicy? Policy, string? Problem) ReadAll()
    {
        var (policy, problem) = firewall.Read();
        return problem is null && policy is not null ? (policy, null) : (null, problem ?? "firewall-unreadable");
    }

    private static BlockItem Check(BlockRequest request, FirewallPolicy policy, AddressProtection.Pass pass, OperatorBlockIndex index)
    {
        if (Parse(request.Target) is not { } network) return Refuse(request, request.Target, BlockReason.NotATarget);
        var target = AddressRanges.Text(network);
        if (network.PrefixLength < (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? 24 : 64))
            return Refuse(request, target, BlockReason.TooWide);
        if (pass.Check(network) is { Verdict: not ProtectionVerdict.Decide } refused)
            return Refuse(request, target, BlockReason.Protected, refused.Reason);
        if (index.For(target) is { Done: true } mark)
            return new(request, target, BlockVerdict.Nothing, BlockReason.AlreadyBlocked, mark.Rule);
        var named = Named(policy, target);
        // Its own rule, past what the index keeps (BlockPlan.Unmarked).
        if (named is [var own] && IsWhole(own, target))
            return new(request, target, BlockVerdict.Nothing, BlockReason.AlreadyBlocked, own.Name);
        return named.Count > 0
            ? Refuse(request, target, BlockReason.NameTaken, RuleName(target))
            : new(request, target, BlockVerdict.Ready);
    }

    private static BlockItem Refuse(BlockRequest request, string target, BlockReason why, string? detail = null) =>
        new(request, target, BlockVerdict.Refused, why, detail);

    /// <summary>The rule just added is not there as written, or nobody could look: it is removed, and that is checked too.</summary>
    private BlockResult Revert(BlockItem item, string error)
    {
        var removal = Try(() => firewall.Remove(RuleName(item.Target)));
        var (after, _) = ReadAll();
        return after is not null && Named(after, item.Target).Count == 0
            ? new(item, BlockStatus.Failed, error)
            : new(item, BlockStatus.Unknown, removal is null ? error : error + ", " + removal);
    }

    private int ReviewDays()
    {
        try
        {
            return settings().ReviewDays;
        }
        catch (EvidenceAccessException)
        {
            return SettingCatalog.All[ProposalSettings.ReviewDays].Default.GetValue<int>();
        }
    }

    private OperatorBlockIndex Index(FirewallPolicy policy, BlockSettings options)
    {
        var now = clock.GetUtcNow();
        return OperatorBlockIndex.From(FirewallBlocks.Read(policy, null, now, options.RuleNames), now);
    }

    private static List<BlockRequest> Distinct(IReadOnlyList<BlockRequest> requests) =>
        [.. requests.DistinctBy(request => Parse(request.Target) is { } network ? AddressRanges.Text(network) : request.Target).Take(MaxTargets)];

    /// <summary>Every rule with the target's name, whatever its direction, in any case: Windows removes by name.</summary>
    private static List<FirewallRule> Named(FirewallPolicy policy, string target) =>
        [.. policy.Rules.Where(rule => string.Equals(rule.Name, RuleName(target), StringComparison.OrdinalIgnoreCase))];

    private static bool IsWhole(FirewallRule rule, string target) =>
        rule is { Enabled: true, Inbound: true, Allow: false, Protocol: AnyProtocol } && (rule.Profiles & EveryProfile) == EveryProfile &&
        rule.LocalPorts is null or "" or "*" && string.Equals(rule.Group, ProposalCommands.Group, StringComparison.Ordinal) &&
        OperatorBlocks.IsExactly(rule.RemoteAddresses, Parse(target)!.Value);

    private static IPNetwork? Parse(string? target)
    {
        if (string.IsNullOrWhiteSpace(target)) return null;
        if (AddressRanges.TryParseCanonical(target.Trim(), out var network)) return network;
        return !target.Contains('/', StringComparison.Ordinal) && IPAddress.TryParse(target.Trim(), out var address) ? AddressRanges.Single(address) : null;
    }

    /// <summary>Runs one change and returns what Windows answered, as a type and a code, or <see langword="null"/>.</summary>
    private static string? Try(Action change)
    {
        try
        {
            change();
            return null;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{exception.GetType().Name} 0x{exception.HResult:X8}");
        }
    }
}
