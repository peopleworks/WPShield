using System.Text.Json.Nodes;
using WPShield.Evidence;

namespace WPShield.Cli.Mcp;

/// <summary>
/// What the operator's own firewall rules already block, beside each address and network that <c>top_sources</c>,
/// <c>web_top_sources</c>, <c>source_history</c> and <c>address_report</c> return (ADR 0014, amendment 6;
/// ADR 0010). It answers from the newest <c>firewall_blocks</c> snapshot through <see cref="OperatorBlockIndex"/>, the
/// same index the desktop reads, so the analyst and the desktop cannot disagree.
/// </summary>
/// <remarks>
/// <b>Unknown is never "not blocked".</b> <c>not_blocked</c> is said only on a complete, current reading; anything else is
/// <c>unknown</c>. A rule's name is the operator's text about this host, so it is returned only when
/// <c>mcp.host_details</c> is true, as untrusted text, and <c>withheld</c> otherwise. The rules' address lists never
/// leave: only the state of the target asked about.
/// </remarks>
internal sealed partial class EvidenceTools
{
    private const string FirewallNote =
        "firewall says what the operator's own Windows Firewall rules (group WPShield, names starting with WPShield, or names " +
        "the operator listed in firewall.rule_names) do about each target, from the reading described under firewall_reading: " +
        "blocked (every address, protocol, port and profile), limited (every address, but only on some ports, protocols or " +
        "profiles, so it may still reach the others), partly (only some of its addresses), not_blocked (no rule of the " +
        "operator's covers it, said only on a complete, current reading) or unknown. network_firewall is the same for the " +
        "source's /24 or /64. When firewall_reading.current_and_complete is false, every mark is what an older or incomplete " +
        "reading knew: say so, and do not treat blocked as proof the rule is still there. It describes what the operator did, " +
        "with a command or with the desktop's right-click Block in the firewall (ADR 0015), which asks for a confirmation; " +
        "nothing in WPShield blocks by itself, and you cannot. A rule made since the reading, up to 15 minutes ago, is not in " +
        "it yet, and evidence from before a rule was made still shows the target.";

    /// <summary>The reading every mark in an answer comes from.</summary>
    private OperatorBlockIndex Blocks(EvidenceStore store) => OperatorBlockIndex.ReadFrom(store, Now);

    /// <summary>
    /// Whether "not blocked" may be said: a complete, current reading in which every entry was understood. An entry that
    /// could not be parsed may cover the target, so its presence turns "not blocked" into "unknown".
    /// </summary>
    private static bool Conclusive(OperatorBlockIndex index) => index.Complete && index.Unparsed == 0;

    private static JsonObject FirewallReading(OperatorBlockIndex index) => new()
    {
        ["state"] = index.State,
        ["current_and_complete"] = Conclusive(index),
        ["read_at"] = index.TakenAt is { } taken ? Iso(taken) : null,
        ["rules_that_block"] = index.Rules,
        ["entries"] = index.Entries,
        ["entries_not_checked"] = index.Unparsed,
        ["reason"] = index.Reason is null ? null : Untrusted(index.Reason, 120)
    };

    /// <summary>What the operator's rules do about one address or network.</summary>
    private JsonObject FirewallMark(OperatorBlockIndex index, string target)
    {
        var mark = index.For(target);
        if (mark is null) return new() { ["state"] = Conclusive(index) ? "not_blocked" : "unknown" };
        var node = new JsonObject
        {
            ["state"] = mark.Coverage == BlockCoverage.Partly ? "partly" : mark.Done ? "blocked" : "limited",
            ["rule"] = access.HostDetails ? Untrusted(mark.Rule, 64) : JsonValue.Create(Withheld)
        };
        if (mark.Ports is { } ports) node["limited_to"] = Untrusted(ports, 64);
        if (mark.Profiles is { } profiles)
            node["limited_to_profiles"] = new JsonArray(new[] { (1, "domain"), (2, "private"), (4, "public") }
                .Where(p => (profiles & p.Item1) != 0).Select(p => (JsonNode)JsonValue.Create(p.Item2)!).ToArray());
        return node;
    }

    /// <summary>Adds the reading and its note to an answer that marks targets.</summary>
    private static void AddFirewallReading(JsonObject body, List<string> notes, OperatorBlockIndex index)
    {
        body["firewall_reading"] = FirewallReading(index);
        notes.Add(FirewallNote);
    }
}
