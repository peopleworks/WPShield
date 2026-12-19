using System.Net;
using System.Text.Json.Nodes;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;

namespace WPShield.Cli.Mcp;

/// <summary>
/// The web block list of ADR 0014, amendment 8, as the analyst sees it beside <c>web_summary</c>,
/// <c>web_top_sources</c> and <c>address_report</c>: no tool of its own, because the strict-schema budget is full.
/// </summary>
/// <remarks>
/// <para>
/// <b>From the store only.</b> The list is built by <see cref="WebBlockQueries"/>, the query <c>wpshield proposals --web</c>
/// and the desktop run. Refusals use what the store knows (the allow-list, special addresses, private ranges), and the
/// rule comes from the newest <c>firewall_blocks</c> snapshot. The CLI and the desktop read the firewall and the Remote
/// Desktop sessions live, and may refuse more. This answer says so instead of standing in for a reading it did not take.
/// </para>
/// <para>
/// <b>Never the rule's address list, never a command.</b> An answer carries counts, the state of each address asked about,
/// and refusal codes. The analyst names the desktop's button and <c>wpshield proposals --web</c>. It never applies the
/// list, and it never turns the automatic refresh on or off (ADR 0016).
/// </para>
/// </remarks>
internal sealed partial class EvidenceTools
{
    private const string WebBlockNote =
        "web_block_list is the web block list of ADR 0014, amendment 8, over its own window (from and to: the last " +
        "proposals.web_days days, on every site), whatever range or site was asked. listed: an address that sent at least " +
        "min_distinct_requests distinct requests (site and path) that a rule refuses on its own (score 100); it goes into the " +
        "operator's own Windows Firewall rule 'WPShield web', which blocks TCP 80 and 443 only and so never cuts Remote " +
        "Desktop, SMB or SQL Server. Sites behind a proxy now (http.proxied_sites) never count toward web_block_list, their " +
        "earlier requests included, because their log shows the proxy's address: sites_behind_a_proxy_left_out says how many. " +
        "Those earlier findings may still say proxied false, so never propose blocking an address seen only on such a site. " +
        "watching: fewer so far. refused: never listed, with the reason as a code (allow_list, " +
        "special_address, private_range, cloudflare_address: every visitor of a site behind Cloudflare shares it). " +
        "These are the candidates the store supports: 'wpshield proposals --web' and the " +
        "desktop's Web block list also refuse this host's own addresses and any address holding a Remote Desktop session, " +
        "read live, and may list fewer. in_rule says whether the rule named the address at the last firewall reading: yes, " +
        "no, or unknown when that reading is not current and complete. Named is not blocked: blocked_by_web_rule is yes " +
        "only on a current reading where that one rule was on and still a TCP 80 and 443 block, or where an enabled rule " +
        "blocks every address; no when the rule was off or did not name it; unknown otherwise, an old reading included. " +
        "listed_blocked_by_web_rule counts the listed addresses it blocked. automatic_refresh is the operator's " +
        "own switch: on means the desktop applies the list by itself every 15 minutes, but only while it is open as " +
        "administrator, or from a scheduled task the operator created, and this answer can see neither, so never say that " +
        "it is working: judge it by the rule's state and listed_not_in_rule, and send the operator to the command center, " +
        "which shows the open desktop's last check, and to the task's last result in Task Scheduler. off means the list " +
        "changes only when the operator applies it: with Apply now in the desktop's Web block list, which asks for a " +
        "confirmation and can turn the automatic refresh on, or with the script " +
        "'wpshield proposals --web --commands powershell' prints; never write that command yourself. An address with blocked_by_web_rule yes is already blocked on TCP 80 and 443: never " +
        "recommend blocking it there again. Its other ports stay open, as firewall says. An address with in_rule yes and the rule " +
        "off is blocked by nothing here: say that the rule is off, which only the operator turns on.";

    private const string WebRuleNotCreated = "not_created";

    /// <summary>The list, the rule as the snapshot keeps it, and whether "not in the rule" may be said.</summary>
    private sealed record WebBlockReading(WebBlockSet Set, WebBlockRuleState? Rule, bool Conclusive, OperatorBlockIndex Index, bool Automatic)
    {
        public WebBlockEntry? For(string address) =>
            Set.Entries.FirstOrDefault(entry => string.Equals(entry.Address, address, StringComparison.Ordinal));

        public string InRule(WebBlockEntry entry) => entry.InRule ? "yes" : Conclusive ? "no" : "unknown";

        /// <summary>
        /// Whether the rule blocked the address on TCP 80 and 443 at that reading. Named is not blocked: a rule that is off,
        /// or one that is no longer a TCP 80 and 443 block, names addresses it does not block there. Several rules with the
        /// name are unknown, because which of them names the address is not kept. A rule on every address blocks everyone,
        /// named or not.
        /// </summary>
        public string BlockedByRule(WebBlockEntry entry) =>
            Rule is not { EveryAddress: true } && !entry.InRule ? InRule(entry) : Blocking switch
            {
                true => "yes",
                false => "no",
                null => "unknown"
            };

        /// <summary>
        /// Whether the rule blocks what it names, on a reading that is current: on, one rule, still a TCP 80 and 443 block.
        /// An old reading says nothing about now, so it is null, as is anything unsure.
        /// </summary>
        public bool? Blocking => !Index.Complete ? null : Rule switch
        {
            { Exists: true, Enabled: false } => false,
            { Exists: true, Enabled: true, Shaped: true, Rules: 1 } => true,
            _ => null
        };
    }

    private WebBlockReading ReadWebBlock(EvidenceStore store, OperatorBlockIndex index)
    {
        var settings = new EvidenceSettings(store);
        var defense = DefenseOptions.Read(settings);
        HostFirewallBlocks? snapshot = null;
        if (new HostFactsQueries(store).Latest(HostFacts.Blocks) is { Status: HostFactStatus.Ok or HostFactStatus.Partial } reading)
            snapshot = reading.Value<HostFirewallBlocks>();
        var rules = snapshot is null ? null : WebBlockRule.FromSnapshot(snapshot);
        // An entry cut off by the snapshot's bound, or one it could not parse, may be the address: "no" becomes "unknown".
        var cut = snapshot?.Rules.Any(rule => string.Equals(rule.Name.Trim(), WebBlockRule.Name, StringComparison.OrdinalIgnoreCase) &&
                                              (rule.Truncated || rule.Unparsed > 0)) == true;
        var set = new WebBlockQueries(store).Build(Now, ProposalSettings.ReadWeb(settings), StoredRefusal(defense),
            address => WebBlockRule.Holds(rules, address));
        return new(set, WebBlockRule.Read(rules), rules is not null && Conclusive(index) && !cut, index,
            ProposalSettings.ReadWebAuto(settings));
    }

    /// <summary>The refusals the store can decide, as codes, in the order the engine checks them.</summary>
    private static Func<IPNetwork, string?> StoredRefusal(DefenseOptions defense) => network =>
        defense.Allow.Any(allowed => AddressRanges.Overlaps(allowed, network)) ? "allow_list"
        : AddressRanges.SpecialKind(network) is not null ? "special_address"
        : !defense.IncludePrivate && AddressRanges.PrivateRangeOf(network) is not null ? "private_range"
        : CloudflareRanges.Contains(network) ? "cloudflare_address"
        : null;

    /// <summary>The whole list in counts, with the rule: for <c>web_summary</c>.</summary>
    private static JsonObject WebBlockSummary(WebBlockReading reading)
    {
        var set = reading.Set;
        var listed = set.InState(WebBlockStates.Listed).ToArray();
        var refused = set.InState(WebBlockStates.Refused).ToArray();
        var node = WebBlockWindow(reading);
        node["listed"] = listed.Length;
        node["listed_in_rule"] = listed.Count(entry => entry.InRule);
        node["listed_blocked_by_web_rule"] = reading.Blocking switch
        {
            true => reading.Rule is { EveryAddress: true } ? listed.Length : listed.Count(entry => entry.InRule),
            false => 0,
            null => reading.Rule is { Exists: false } && reading.Conclusive ? 0 : null
        };
        node["listed_not_in_rule"] = reading.Conclusive ? listed.Count(entry => !entry.InRule) : null;
        node["listed_waiting_for_room"] = Math.Max(0, listed.Length - WebBlockRule.MaxAddresses);
        node["watching"] = set.InState(WebBlockStates.Watching).Count();
        node["refused"] = refused.Length;
        node["refused_by"] = new JsonObject(refused.GroupBy(entry => entry.Reason ?? "protected").OrderBy(group => group.Key, StringComparer.Ordinal)
            .Select(group => KeyValuePair.Create(group.Key, (JsonNode?)group.Count())));
        return node;
    }

    /// <summary>The window, the bounds and the rule: what every answer that carries the list says first.</summary>
    private static JsonObject WebBlockWindow(WebBlockReading reading)
    {
        var set = reading.Set;
        return new JsonObject
        {
            ["from"] = Iso(set.From),
            ["to"] = Iso(set.Now),
            ["days"] = set.Options.Days,
            ["min_distinct_requests"] = Math.Max(2, set.Options.MinRequests),
            ["web_coverage_gaps"] = set.Coverage.Count(interval => interval.Status != "collected"),
            ["truncated"] = set.Truncated,
            ["sites_behind_a_proxy_left_out"] = set.ProxiedSites,
            ["automatic_refresh"] = reading.Automatic ? "on" : "off",
            ["rule"] = WebRuleNode(reading)
        };
    }

    /// <summary>
    /// The rule as the last reading saw it. "not_created" is said only on a current, complete reading; anything else
    /// that did not find it is unknown.
    /// </summary>
    private static JsonObject WebRuleNode(WebBlockReading reading)
    {
        var rule = reading.Rule;
        var complete = Conclusive(reading.Index);
        var state = rule switch
        {
            null => "unknown",
            { Exists: false } => complete ? WebRuleNotCreated : "unknown",
            { Enabled: true } => "on",
            _ => "off"
        };
        return new JsonObject
        {
            ["name"] = WebBlockRule.Name,
            ["ports"] = "TCP " + string.Join(",", WebBlockRule.Ports),
            ["state"] = state,
            ["blocks_every_address"] = rule?.EveryAddress ?? false,
            ["addresses"] = rule is { Exists: true } ? rule.Addresses : null,
            ["still_a_tcp_80_443_block"] = rule is { Exists: true } ? rule.Shaped : null,
            ["rules_with_the_name"] = rule?.Rules,
            ["read_at"] = reading.Index.TakenAt is { } taken ? Iso(taken) : null,
            ["current_and_complete"] = complete
        };
    }

    /// <summary>Where one address stands: for <c>web_top_sources</c> (compact) and <c>address_report</c> (whole).</summary>
    private static JsonObject WebBlockMark(WebBlockReading reading, string address, bool whole)
    {
        if (reading.For(address) is not { } entry)
            return new JsonObject { ["state"] = "not_listed" };
        var node = new JsonObject
        {
            ["state"] = entry.State,
            ["in_rule"] = reading.InRule(entry),
            ["blocked_by_web_rule"] = reading.BlockedByRule(entry)
        };
        if (entry.Reason is { } reason) node["refused_because"] = reason;
        if (!whole) return node;
        node["distinct_requests"] = entry.Distinct;
        node["requests"] = entry.Requests;
        node["sites"] = entry.Sites;
        node["first"] = Iso(entry.First);
        node["last"] = Iso(entry.Last);
        node["rules"] = new JsonArray(entry.Rules.Select(rule => (JsonNode)JsonValue.Create(rule)!).ToArray());
        node["waits_for_room_in_the_rule"] = entry.State == WebBlockStates.Listed &&
                                             !reading.Set.RuleAddresses().Contains(entry.Address, StringComparer.Ordinal);
        return node;
    }
}
