using System.Globalization;
using System.Net;
using System.Net.Sockets;
using WPShield.Evidence.Decisions;

namespace WPShield.Evidence.Proposals;

/// <summary>
/// Where an address stands on the web block list (ADR 0014, amendment 8). Stable and untranslated: the JSON output and
/// every reader match on them.
/// </summary>
public static class WebBlockStates
{
    /// <summary>Enough requests no visitor makes: it goes into the operator's web rule when he next applies the list.</summary>
    public const string Listed = "listed";

    /// <summary>Such requests, but fewer than <see cref="WebBlockOptions.MinRequests"/> distinct ones: watched, not listed.</summary>
    public const string Watching = "watching";

    /// <summary>Never listed: the allow-list, this host, a private range, or a fact needed to check could not be read.</summary>
    public const string Refused = "refused";

    /// <summary>The order every surface lists them in.</summary>
    public static readonly IReadOnlyList<string> Order = [Listed, Watching, Refused];
}

/// <summary>The settings of amendment 8, as one read.</summary>
/// <param name="Days">How far back a request counts; an address with none in this window leaves the list.</param>
/// <param name="MinRequests">Distinct requests, by site and path, an address needs to be listed. Never fewer than 2.</param>
/// <param name="ReviewDays">Days from today to the review date written into the rule (<c>proposals.review_days</c>).</param>
public sealed record WebBlockOptions(int Days, int MinRequests, int ReviewDays)
{
    public static WebBlockOptions Default { get; } = new(7, 2, 90);
}

/// <summary>One address and where it stands.</summary>
/// <param name="Address">Canonical text of one address. The list never holds a network: on web ports a /24 blocks visitors.</param>
/// <param name="Reason">Why it is refused. Never attacker text.</param>
/// <param name="Requests">Its qualifying requests in the window, as stored (at most 200 per site and hour are stored one by one).</param>
/// <param name="Distinct">Its distinct qualifying requests, counted by site and normalized path.</param>
/// <param name="Sites">The sites it sent them to.</param>
/// <param name="Rules">The rules that scored 100 on its requests, from the rule vocabulary only.</param>
/// <param name="InRule">Whether the operator's web rule already holds it, enabled or not.</param>
public sealed record WebBlockEntry(string Address, string State, string? Reason, long Requests, int Distinct, int Sites,
    DateTimeOffset First, DateTimeOffset Last, IReadOnlyList<string> Rules, bool InRule);

/// <summary>Everything one evaluation found, with the web coverage the list depends on.</summary>
/// <param name="Truncated">A bound stopped the scan: the list may miss addresses, and says so.</param>
public sealed record WebBlockSet(DateTimeOffset Now, DateTimeOffset From, WebBlockOptions Options, IReadOnlyList<WebBlockEntry> Entries,
    IReadOnlyList<EvidenceCoverage> Coverage, bool Truncated)
{
    public IEnumerable<WebBlockEntry> InState(string state) => Entries.Where(entry => entry.State == state);

    /// <summary>What goes into the rule: the listed addresses, most requests first, at most <see cref="WebBlockRule.MaxAddresses"/>.</summary>
    public IReadOnlyList<string> RuleAddresses() =>
        [.. InState(WebBlockStates.Listed).Take(WebBlockRule.MaxAddresses).Select(entry => entry.Address)];

    /// <summary>
    /// The commands for the listed addresses, or <see langword="null"/> when nothing is listed. Every surface asks here, so
    /// the CLI and the desktop cannot disagree about when there is a list to apply: an empty one is never written, because
    /// a block rule with no remote address blocks every address.
    /// </summary>
    public WebRuleCommands? Commands()
    {
        var addresses = RuleAddresses();
        return addresses.Count == 0 ? null : ProposalCommands.ForWebRule(addresses, Now, Options.ReviewDays, Options.Days);
    }
}

/// <summary>
/// The one firewall rule the web block list lives in (ADR 0014, amendment 8): inbound, block, TCP 80 and 443 only, so it
/// can never cut Remote Desktop, SMB or SQL Server. The operator makes it, fills it, and switches it on and off; WPShield
/// prints the commands and reads the rule back.
/// </summary>
public static class WebBlockRule
{
    /// <summary>Its name. It starts with <c>WPShield</c> and joins the group, so section 5 reads it as the operator's.</summary>
    public const string Name = "WPShield web";

    /// <summary>The only ports it covers.</summary>
    public static readonly IReadOnlyList<int> Ports = [80, 443];

    /// <summary>
    /// The most addresses the rule holds. The firewall documents no limit; tools that keep block lists in rules split them at
    /// a thousand, and the host-fact read-back keeps up to 8,000 entries across every rule.
    /// </summary>
    public const int MaxAddresses = 1_000;

    /// <summary>Switches the rule on, keeping its list. Text for the operator: WPShield never runs it.</summary>
    public const string SwitchOn = "Enable-NetFirewallRule -DisplayName '" + Name + "'";

    /// <summary>Switches the rule off, keeping its list: the bypass, which every site behind the rule is back to.</summary>
    public const string SwitchOff = "Disable-NetFirewallRule -DisplayName '" + Name + "'";

    /// <summary>Removes the rule and its list.</summary>
    public const string RemoveCommand = "Remove-NetFirewallRule -DisplayName '" + Name + "'";

    /// <summary>
    /// Whether a rule is the web rule, by name and without regard to case. It is limited to web ports, so it is never
    /// read as the block of an address for a logon proposal.
    /// </summary>
    public static bool Is(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return string.Equals(rule.Name?.Trim(), Name, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>What the firewall holds under that name, or <see langword="null"/> when the rules could not be read.</summary>
    public static WebBlockRuleState? Read(IReadOnlyList<FirewallRule>? rules)
    {
        if (rules is null) return null;
        var found = rules.Where(rule => rule.Inbound && Is(rule)).ToArray();
        if (found.Length == 0) return new(false, false, 0, true, 0, false);
        var addresses = found.SelectMany(rule => Entries(rule.RemoteAddresses)).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var shaped = found.All(Shaped);
        var everyAddress = found.Any(rule => rule.Enabled && !rule.Allow && EveryAddress(rule.RemoteAddresses));
        return new(true, found.Any(rule => rule.Enabled), addresses, shaped, found.Length, everyAddress);
    }

    /// <summary>
    /// Whether a rule's remote addresses mean every address: none written, <c>*</c> or <c>Any</c>. On the web rule that is
    /// the state in which every site on the host is unreachable.
    /// </summary>
    public static bool EveryAddress(string? remote) =>
        string.IsNullOrWhiteSpace(remote) ||
        Entries(remote).Any(entry => entry == "*" || entry.Equals("Any", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The operator's rules as the newest <c>firewall_blocks</c> snapshot keeps them, for a reader that never reads the
    /// firewall itself (the analyst). The snapshot writes a rule with no remote address as <c>*</c>, so a rule that blocks
    /// every address still reads as one; a rule whose entries were cut off is <see cref="HostBlockRule.Truncated"/>, and
    /// an address missing from it is unknown, never "not in the rule".
    /// </summary>
    public static IReadOnlyList<FirewallRule> FromSnapshot(HostFirewallBlocks blocks)
    {
        ArgumentNullException.ThrowIfNull(blocks);
        return [.. blocks.Rules.Select(rule => new FirewallRule(rule.Enabled, Inbound: true, Allow: !rule.Block, rule.Protocol, rule.LocalPorts,
            string.Join(",", rule.RemoteAddresses), rule.Profiles, Application: null, Name: rule.Name, Group: rule.Group))];
    }

    /// <summary>
    /// Whether the web rule names <paramref name="address"/>, enabled or not. A rule that means every address - none written,
    /// <c>*</c> or <c>Any</c> - names none: that state is reported on its own, never as holding the list.
    /// </summary>
    public static bool Holds(IReadOnlyList<FirewallRule>? rules, IPNetwork address) =>
        rules is not null && rules.Any(rule => rule.Inbound && Is(rule) && !EveryAddress(rule.RemoteAddresses) &&
                                               OperatorBlocks.Covers(rule.RemoteAddresses, address));

    /// <summary>
    /// The addresses a web rule may be written with, canonical and without repeats, or an exception. <b>Never none:</b>
    /// Windows takes an empty list, or a lone comma, without an error and keeps it as <c>*</c>, which blocks everybody.
    /// </summary>
    /// <exception cref="ArgumentException">There is none, there are too many, or one is not a single canonical address.</exception>
    public static IReadOnlyList<string> Writable(IReadOnlyList<string> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        if (addresses.Count == 0)
            throw new ArgumentException("An empty web list is never written: a block rule with no remote address blocks every address.",
                nameof(addresses));
        if (addresses.Count > MaxAddresses)
            throw new ArgumentException($"The web rule holds at most {MaxAddresses} addresses.", nameof(addresses));
        var canonical = new List<string>(addresses.Count);
        foreach (var address in addresses)
        {
            if (!AddressRanges.TryParseCanonical(address, out var network) ||
                network.PrefixLength != (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
                throw new ArgumentException("The web rule only ever holds single canonical addresses.", nameof(addresses));
            canonical.Add(AddressRanges.Text(network));
        }
        return [.. canonical.Distinct(StringComparer.Ordinal)];
    }

    /// <summary>
    /// What a rule's remote addresses name, without repeats: one address in canonical form, however Windows wrote it (an IPv4
    /// address comes back with its mask, an IPv6 one as a range of itself), and anything else as Windows wrote it.
    /// </summary>
    public static IReadOnlyList<string> Named(string? remote) =>
        [.. (remote ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(entry => OperatorBlocks.Ranges([entry]) is [var only] && only.First.Equals(only.Last)
                ? AddressRanges.Text(AddressRanges.Single(only.First)) : entry)
            .Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>Whether a rule's remote addresses are exactly <paramref name="addresses"/>: none missing, and nothing else.</summary>
    public static bool HoldsExactly(string? remote, IReadOnlyList<string> addresses) =>
        !EveryAddress(remote) && Named(remote).ToHashSet(StringComparer.Ordinal).SetEquals(Writable(addresses));

    /// <summary>Whether a rule is an inbound block of TCP 80 and 443 and nothing else.</summary>
    public static bool Shaped(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return rule is { Inbound: true, Allow: false, Protocol: 6 } && PortsOf(rule.LocalPorts).SetEquals(Ports);
    }

    private static IEnumerable<string> Entries(string? remote) =>
        string.IsNullOrWhiteSpace(remote) ? [] : remote.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(10_000);

    private static HashSet<int> PortsOf(string? text)
    {
        var ports = new HashSet<int>();
        foreach (var part in (text ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(64))
        {
            if (!int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var port)) return [];
            ports.Add(port);
        }
        return ports;
    }
}

/// <summary>The web rule as the firewall holds it.</summary>
/// <param name="Exists">Whether an inbound rule of that name exists.</param>
/// <param name="Enabled">Whether one is enabled: the switch.</param>
/// <param name="Addresses">The entries it holds.</param>
/// <param name="Shaped">Whether every rule of that name is still a TCP 80 and 443 block; applying the list restores the shape.</param>
/// <param name="Rules">How many rules carry the name. More than one is reported: every one is changed together.</param>
/// <param name="EveryAddress">
/// Whether an enabled one blocks every address - no remote address, <c>*</c> or <c>Any</c>: every site on the host is
/// unreachable on TCP 80 and 443 until the list is applied or the rule is switched off.
/// </param>
public sealed record WebBlockRuleState(bool Exists, bool Enabled, int Addresses, bool Shaped, int Rules, bool EveryAddress);

/// <summary>
/// Builds the web block list (ADR 0014, amendment 8) from the stored web findings: the addresses that sent requests no
/// visitor sends - a rule scoring 100 on its own, the same rules that refuse a request in the gateway's Block mode.
/// Fixed, parameterised SQL with bounded results, like every reader of the store.
/// </summary>
/// <remarks>
/// <para>
/// <b>Not a decision, and never the engine's.</b> Nothing here writes to the store or reaches the decision engine. What
/// comes out is a list a person reads and a command a person runs (ADR 0014, section 1).
/// </para>
/// <para>
/// <b>Observations never count.</b> <c>WEB-OBS-*</c> have no score and are never enough to decide anything (ADR 0011,
/// amendment 1); neither do the rules that observe at 30. Findings from a site behind a proxy, or from a protected address,
/// never count either (ADR 0011, section 5).
/// </para>
/// </remarks>
public sealed class WebBlockQueries(EvidenceStore store)
{
    /// <summary>The most addresses one evaluation reads.</summary>
    public const int MaxEntries = 5_000;

    /// <summary>A rule's own score that makes a request qualify: it would refuse the request alone.</summary>
    public const int QualifyingScore = 100;

    private readonly EvidenceStore store = store ?? throw new ArgumentNullException(nameof(store));

    /// <param name="refuse">
    /// Why an address must never be listed (ADR 0014, section 3), or <see langword="null"/> when it may be. A fact that cannot
    /// be read must return a reason, never <see langword="null"/>.
    /// </param>
    /// <param name="inRule">Whether the operator's web rule already holds an address.</param>
    public WebBlockSet Build(DateTimeOffset now, WebBlockOptions options, Func<IPNetwork, string?> refuse, Func<IPNetwork, bool> inRule)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(refuse);
        ArgumentNullException.ThrowIfNull(inRule);
        var minimum = Math.Max(2, options.MinRequests);
        var from = now - TimeSpan.FromDays(options.Days);

        // The rules column holds "ID:score" entries; LIKE narrows the rows, and each one is parsed again below.
        using var command = store.Command("""
            SELECT address, COUNT(*), COUNT(DISTINCT CAST(site_id AS TEXT) || '|' || path), COUNT(DISTINCT site_id), MIN(ts), MAX(ts),
                   GROUP_CONCAT(DISTINCT rules)
            FROM web_findings
            WHERE ts >= $from AND ts < $now AND proxied = 0 AND protection IS NULL
              AND (rules LIKE $last OR rules LIKE $inner)
            GROUP BY address
            ORDER BY COUNT(DISTINCT CAST(site_id AS TEXT) || '|' || path) DESC, MAX(ts) DESC, address
            LIMIT $n;
            """, null, ("$from", EvidenceStore.ToMs(from)), ("$now", EvidenceStore.ToMs(now)),
            ("$last", "%:" + QualifyingScore.ToString(CultureInfo.InvariantCulture)),
            ("$inner", "%:" + QualifyingScore.ToString(CultureInfo.InvariantCulture) + ",%"), ("$n", MaxEntries + 1));
        using var reader = command.ExecuteReader();
        var entries = new List<WebBlockEntry>();
        var truncated = false;
        while (reader.Read())
        {
            if (entries.Count == MaxEntries)
            {
                truncated = true;
                break;
            }
            // A single canonical address only: anything else is skipped rather than guessed at.
            if (!AddressRanges.TryParseCanonical(reader.GetString(0), out var address) || !Single(address)) continue;
            var rules = Qualifying(reader.IsDBNull(6) ? "" : reader.GetString(6));
            if (rules.Count == 0) continue;
            var distinct = (int)Math.Min(int.MaxValue, reader.GetInt64(2));
            string state;
            string? reason = null;
            if (refuse(address) is { } refused)
            {
                state = WebBlockStates.Refused;
                reason = EvidenceText.Clean(refused, 200);
            }
            else
                state = distinct >= minimum ? WebBlockStates.Listed : WebBlockStates.Watching;
            entries.Add(new(AddressRanges.Text(address), state, reason, reader.GetInt64(1), distinct,
                (int)Math.Min(int.MaxValue, reader.GetInt64(3)), EvidenceStore.FromMs(reader.GetInt64(4)), EvidenceStore.FromMs(reader.GetInt64(5)),
                rules, inRule(address)));
        }

        var ordered = entries
            .OrderBy(entry => IndexOf(entry.State))
            .ThenByDescending(entry => entry.Distinct)
            .ThenByDescending(entry => entry.Last)
            .ThenBy(entry => entry.Address, StringComparer.Ordinal)
            .ToArray();
        return new(now, from, options with { MinRequests = minimum }, ordered, new WebEvidenceQueries(store).Coverage(from, now), truncated);
    }

    /// <summary>The rule IDs that scored <see cref="QualifyingScore"/> alone, parsed again from the stored text.</summary>
    private static IReadOnlyList<string> Qualifying(string concatenated) =>
        [.. concatenated.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(entry => entry.Split(':'))
            .Where(parts => parts.Length == 2 && parts[0].Length is > 0 and <= 32 && !parts[0].StartsWith("WEB-OBS-", StringComparison.Ordinal) &&
                            parts[0].All(c => char.IsAsciiLetterUpper(c) || char.IsAsciiDigit(c) || c == '-') &&
                            int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var score) && score >= QualifyingScore)
            .Select(parts => parts[0])
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)];

    private static bool Single(IPNetwork network) =>
        network.PrefixLength == (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);

    private static int IndexOf(string state)
    {
        for (var i = 0; i < WebBlockStates.Order.Count; i++)
            if (WebBlockStates.Order[i] == state) return i;
        return WebBlockStates.Order.Count;
    }
}
