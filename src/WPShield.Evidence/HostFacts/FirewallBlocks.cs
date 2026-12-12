using System.Net;
using System.Text.Json.Serialization;
using WPShield.Evidence.Proposals;

namespace WPShield.Evidence;

/// <summary>
/// <c>firewall_blocks</c> (ADR 0014, section 5): the operator's own Windows Firewall rules, read back. A rule is the
/// operator's by group <c>WPShield</c>, a name that starts with <c>WPShield</c>, or a name the operator chose
/// (<see cref="OperatorBlocks.IsOperators"/>, <see cref="OperatorRuleSettings"/>).
/// </summary>
/// <param name="Rules">The operator's inbound rules, blocks or not, in the firewall's order.</param>
/// <param name="Entries">Every remote-address entry kept, across the rules.</param>
public sealed record HostFirewallBlocks(IReadOnlyList<HostBlockRule> Rules, int Entries)
{
    /// <summary>The rules that block: enabled, inbound, with the block action. Computed, never stored.</summary>
    [JsonIgnore]
    public IEnumerable<HostBlockRule> Blocking => Rules.Where(rule => rule.Blocks);
}

/// <summary>One of the operator's rules, as the firewall holds it.</summary>
/// <param name="Name">The rule's name, cleaned and bounded: text the operator can edit, never trusted.</param>
/// <param name="Block">Whether its action is block. A rule that allows is listed as what it is, never counted as a block.</param>
/// <param name="Protocol">The firewall's protocol number: 6 TCP, 17 UDP, 256 any.</param>
/// <param name="LocalPorts">The local ports it is limited to, as written; <see langword="null"/> or <c>*</c> for every port.</param>
/// <param name="Profiles">The profiles it applies to, as the firewall's mask.</param>
/// <param name="RemoteAddresses">
/// Its remote addresses as written, one entry each, bounded: an address, a network (<c>/24</c> or a dotted mask), a range
/// (<c>a-b</c>), <c>*</c> for every address, or a keyword such as <c>LocalSubnet</c>.
/// </param>
/// <param name="Unparsed">Entries WPShield cannot check, such as a keyword. What they cover is unknown, never nothing.</param>
/// <param name="Truncated">Whether entries were left out to keep the snapshot bounded. What they cover is unknown.</param>
/// <param name="ReviewBy">The review date in the description, when it carries one in the generated form.</param>
public sealed record HostBlockRule(string Name, string? Group, bool Enabled, bool Block, int Protocol, string? LocalPorts, int Profiles,
    IReadOnlyList<string> RemoteAddresses, int Unparsed, bool Truncated, DateOnly? ReviewBy)
{
    /// <summary>Whether it blocks: enabled, with the block action. Only inbound rules are read.</summary>
    [JsonIgnore]
    public bool Blocks => Enabled && Block;

    /// <summary>Whether it is limited to some ports, so an address it covers can still reach the others.</summary>
    [JsonIgnore]
    public bool PortLimited => !string.IsNullOrWhiteSpace(LocalPorts) && LocalPorts.Trim() != "*";

    /// <summary>Whether its kept entries cover every address of <paramref name="target"/>.</summary>
    public bool Covers(IPNetwork target) => OperatorBlocks.Covers(string.Join(",", RemoteAddresses), target);
}

/// <summary>Builds <c>firewall_blocks</c> from the firewall policy, read-only. Nothing here changes the firewall.</summary>
public static class FirewallBlocks
{
    /// <summary>The snapshot of the operator's rules, or why the firewall could not be read.</summary>
    /// <param name="policy">The inbound rules, from the same read-only read as <c>listening_ports</c>.</param>
    /// <param name="problem">Why the policy is missing or incomplete; <see langword="null"/> when it was read whole.</param>
    /// <param name="names">The operator's own rule names (<see cref="OperatorRuleSettings"/>), besides the group and the prefix.</param>
    /// <param name="stored">
    /// Whether the reading is for the store, whose bounds it then keeps. The desktop's block checks are not: what can be
    /// stored never decides whether an address is blocked (ADR 0015, amendment 2).
    /// </param>
    public static HostFactReading Read(FirewallPolicy? policy, string? problem, DateTimeOffset takenAt, IReadOnlyList<string>? names = null,
        bool stored = true)
    {
        if (policy is null)
            return HostFactReading.Failed(HostFacts.Blocks, null, takenAt,
                problem?.Contains("UnauthorizedAccess", StringComparison.Ordinal) == true ? HostFactStatus.NeedsElevation : HostFactStatus.Unreadable,
                problem ?? "firewall-unreadable",
                "The Windows Firewall rules could not be read, so which addresses you block is unknown. Run the collector elevated.");

        var problems = new List<string>();
        if (problem is not null) problems.Add(problem);
        var rules = new List<HostBlockRule>();
        var budget = stored ? HostFacts.MaxBlockEntries : int.MaxValue;
        var characters = stored ? HostFacts.MaxBlockEntryChars : int.MaxValue;
        foreach (var rule in policy.Rules.Where(rule => rule.Inbound && OperatorBlocks.IsOperators(rule, names)))
        {
            if (stored && rules.Count == HostFacts.MaxBlockRules)
            {
                problems.Add("block-rule-bound");
                break;
            }
            var written = string.IsNullOrWhiteSpace(rule.RemoteAddresses) ? ["*"]
                : rule.RemoteAddresses.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            var kept = new List<string>();
            foreach (var entry in written)
            {
                var text = EvidenceText.Clean(entry, HostFacts.MaxBlockEntryLength);
                if (budget == 0 || characters < text.Length) break;
                kept.Add(text);
                budget--;
                characters -= text.Length;
            }
            var truncated = kept.Count < written.Length;
            if (truncated) problems.Add("block-entry-bound");
            rules.Add(new HostBlockRule(HostFacts.Clean(rule.Name ?? "(unnamed rule)"), rule.Group is null ? null : HostFacts.Clean(rule.Group),
                rule.Enabled, !rule.Allow, rule.Protocol, rule.LocalPorts is null ? null : HostFacts.Clean(rule.LocalPorts), rule.Profiles, kept,
                kept.Count(entry => !OperatorBlocks.Parses(entry)), truncated, ProposalCommands.ReviewDateIn(rule.Description)));
        }
        var value = new HostFirewallBlocks(rules, rules.Sum(rule => rule.RemoteAddresses.Count));
        return problems.Count == 0
            ? HostFactReading.Of(HostFacts.Blocks, null, takenAt, value)
            : HostFactReading.Of(HostFacts.Blocks, null, takenAt, value, HostFactStatus.Partial, string.Join(", ", problems.Distinct()),
                "Some rules or entries were not read or kept: whether they block an address is unknown, never no.");
    }
}
