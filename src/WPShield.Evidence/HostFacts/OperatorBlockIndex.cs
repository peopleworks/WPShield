using System.Globalization;
using System.Net;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;

namespace WPShield.Evidence;

/// <summary>How much of a target the operator's rules block.</summary>
public enum BlockCoverage
{
    /// <summary>Some of its addresses, not all: a network partly covered is not done.</summary>
    Partly,

    /// <summary>Every one of its addresses.</summary>
    Whole
}

/// <summary>The operator's rule that blocks a target, and how.</summary>
/// <param name="Rule">The rule's name, as the snapshot keeps it: text the operator can edit, never trusted.</param>
/// <param name="Ports">
/// The protocol and ports it is limited to, such as <c>TCP 3389</c>, or <c>TCP</c> for a TCP rule on every port, which
/// leaves UDP open; <see langword="null"/> when it blocks every protocol and port.
/// </param>
/// <param name="Profiles">
/// The firewall profiles it applies to (1 domain, 2 private, 4 public) when not all of them; <see langword="null"/> when
/// it applies to every profile. Which profile is active is not in the snapshot, so a rule on some profiles is never done.
/// </param>
public sealed record BlockMark(BlockCoverage Coverage, string Rule, string? Ports, int? Profiles = null)
{
    /// <summary>Blocked whole, on every protocol, port and profile: nothing from it reaches this host, so a view may set it aside.</summary>
    public bool Done => Coverage == BlockCoverage.Whole && Ports is null && Profiles is null;
}

/// <summary>
/// Which addresses and networks the operator's own Windows Firewall rules block, from the newest
/// <c>firewall_blocks</c> snapshot (ADR 0014, amendment 4). Every surface asks here, so the desktop, the CLI and the
/// analyst cannot disagree.
/// </summary>
/// <remarks>
/// <para>
/// <b>Evidence only.</b> It describes what the operator did. Nothing here reaches the decision engine or its
/// protected list, and nothing here changes the firewall.
/// </para>
/// <para>
/// <b>Unknown is never "not blocked".</b> A reading that is missing, unreadable, stale or partial is said to be so:
/// <see cref="Complete"/> is false, and a view must not set a row aside on it, though the marks it can still give are
/// shown.
/// </para>
/// </remarks>
public sealed class OperatorBlockIndex
{
    public const string Read = "read";
    public const string Stale = "stale";
    public const string Partial = "partial";
    public const string Unread = "unread";

    private readonly Rule[] rules;

    /// <summary>The rules that name a single address, by that address, and the rules with anything wider: an address is
    /// looked up among thousands of rules without walking them. Both keep the order of the rules.</summary>
    private readonly Dictionary<BlockRange, List<int>> singles = [];
    private readonly List<int> wide = [];

    /// <summary>A complete reading that has aged past three collector cycles since it was built.</summary>
    /// <remarks>Views keep an index while they stay open, so they ask again at every render: a reading is current or not now.</remarks>
    public OperatorBlockIndex At(DateTimeOffset now) =>
        State == Read && TakenAt is { } taken && HostFacts.IsStale(HostFacts.Blocks, taken, now)
            ? new(Stale, "stale", TakenAt, rules, Entries, Unparsed)
            : this;

    private OperatorBlockIndex(string state, string? reason, DateTimeOffset? takenAt, Rule[] rules, int entries, int unparsed)
    {
        State = state;
        Reason = reason;
        TakenAt = takenAt;
        this.rules = rules;
        for (var i = 0; i < rules.Length; i++)
        {
            var wider = false;
            foreach (var range in rules[i].Ranges)
            {
                if (!range.Single) wider = true;
                else if (!singles.TryGetValue(range, out var named)) singles[range] = [i];
                else if (named[^1] != i) named.Add(i);
            }
            if (wider) wide.Add(i);
        }
        Entries = entries;
        Unparsed = unparsed;
    }

    public static OperatorBlockIndex None { get; } = new(Unread, "no-snapshot", null, [], 0, 0);

    /// <summary><see cref="Read"/>, <see cref="Stale"/>, <see cref="Partial"/> or <see cref="Unread"/>.</summary>
    public string State { get; }

    /// <summary>Why the reading is not <see cref="Read"/>: the snapshot's reason, <c>no-snapshot</c> or <c>stale</c>.</summary>
    public string? Reason { get; }

    /// <summary>When the rules were read.</summary>
    public DateTimeOffset? TakenAt { get; }

    /// <summary>The operator's rules that block: enabled, inbound, with the block action.</summary>
    public int Rules => rules.Length;

    /// <summary>The remote-address entries of those rules.</summary>
    public int Entries { get; }

    /// <summary>Entries WPShield cannot check, such as <c>LocalSubnet</c>. What they cover is unknown.</summary>
    public int Unparsed { get; }

    /// <summary>A complete, current reading: the only one a view may set rows aside on.</summary>
    public bool Complete => State == Read;

    /// <summary>The index of the newest snapshot in <paramref name="store"/>.</summary>
    /// <remarks>A store that cannot answer gives an unread index, never an empty one: unknown is not "nothing blocked".</remarks>
    public static OperatorBlockIndex ReadFrom(EvidenceStore store, DateTimeOffset now)
    {
        try
        {
            return From(new HostFactsQueries(store).Latest(HostFacts.Blocks), now);
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex)
        {
            return new(Unread, "store-unreadable: " + ex.SqliteErrorCode.ToString(CultureInfo.InvariantCulture), null, [], 0, 0);
        }
    }

    public static OperatorBlockIndex From(HostFactReading? reading, DateTimeOffset now)
    {
        if (reading is null) return None;
        if (reading.Status is not (HostFactStatus.Ok or HostFactStatus.Partial) || reading.Value<HostFirewallBlocks>() is not { } blocks)
            return new(Unread, reading.Reason ?? reading.Status, reading.TakenAt, [], 0, 0);
        var blocking = blocks.Blocking.ToArray();
        var built = blocking.Select(rule => new Rule(rule.Name, Ports(rule), (rule.Profiles & AllProfiles) == AllProfiles ? null : rule.Profiles & AllProfiles,
            BlockRange.Of(rule.RemoteAddresses))).ToArray();
        var state = HostFacts.IsStale(HostFacts.Blocks, reading.TakenAt, now) ? Stale
            : reading.Status == HostFactStatus.Partial || blocks.Rules.Any(rule => rule.Truncated) ? Partial : Read;
        var reason = state switch { Stale => "stale", Partial => reading.Reason ?? "partial", _ => null };
        return new(state, reason, reading.TakenAt, built, blocking.Sum(rule => rule.RemoteAddresses.Count), blocking.Sum(rule => rule.Unparsed));
    }

    /// <summary>
    /// The operator's rule that blocks <paramref name="target"/> - an address or a network, written as WPShield writes
    /// them - or <see langword="null"/> when none of the entries WPShield can check does. A rule on every port wins over
    /// one limited to ports, and a whole cover over a partial one.
    /// </summary>
    public BlockMark? For(string? target)
    {
        if (rules.Length == 0 || Target(target) is not { } network) return null;
        var asked = BlockRange.Of(network);
        var candidates = !asked.Single ? Enumerable.Range(0, rules.Length)
            : singles.TryGetValue(asked, out var named) ? named.Union(wide).Order() : wide;
        BlockMark? best = null;
        foreach (var rule in candidates.Select(i => rules[i]))
        {
            BlockCoverage? coverage = null;
            foreach (var range in rule.Ranges)
            {
                if (range.Contains(asked))
                {
                    coverage = BlockCoverage.Whole;
                    break;
                }
                if (range.Overlaps(asked)) coverage = BlockCoverage.Partly;
            }
            if (coverage is null) continue;
            var mark = new BlockMark(coverage.Value, rule.Name, rule.Ports, rule.Profiles);
            if (best is null || Rank(mark) > Rank(best)) best = mark;
            if (mark.Done) break;
        }
        return best;
    }

    private static int Rank(BlockMark mark) =>
        (mark.Coverage == BlockCoverage.Whole ? 4 : 0) + (mark.Ports is null ? 2 : 0) + (mark.Profiles is null ? 1 : 0);

    /// <summary>Domain, private and public: a rule whose mask holds all three applies whichever profile is active.</summary>
    private const int AllProfiles = 7;

    private static IPNetwork? Target(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        if (AddressRanges.TryParseCanonical(text.Trim(), out var network)) return network;
        return IPAddress.TryParse(text.Trim(), out var address) ? AddressRanges.Single(address) : null;
    }

    /// <summary>What a rule is limited to, or <see langword="null"/> on every protocol and port.</summary>
    private static string? Ports(HostBlockRule rule)
    {
        if (rule.Protocol == 256 && !rule.PortLimited) return null;
        var protocol = rule.Protocol switch
        {
            6 => "TCP",
            17 => "UDP",
            256 => "",
            _ => "protocol " + rule.Protocol.ToString(CultureInfo.InvariantCulture)
        };
        return (protocol + (rule.PortLimited ? " " + rule.LocalPorts!.Trim() : "")).Trim();
    }

    private sealed record Rule(string Name, string? Ports, int? Profiles, BlockRange[] Ranges);
}
