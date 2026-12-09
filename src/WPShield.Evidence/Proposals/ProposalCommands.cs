using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using WPShield.Evidence.Decisions;

namespace WPShield.Evidence.Proposals;

/// <summary>The shell a command is written for.</summary>
public enum CommandShell
{
    PowerShell,
    Netsh
}

/// <summary>One block the operator may make, written out, with the command that undoes it.</summary>
public sealed record ProposalCommand(string Target, string RuleName, string Command, string Undo);

/// <summary>
/// The commands of ADR 0014, section 4: one inbound block rule per target, with its undo and a review date.
/// WPShield prints them; it never runs them, and nothing in this namespace can.
/// </summary>
/// <remarks>
/// <b>Only generated values reach a command.</b> The target is parsed and printed again in canonical form; numbers and
/// dates are written invariant; rule IDs come from the engine's fixed vocabulary. No account name, path, user agent or
/// other stored text is ever placed in a command: attacker-chosen text in a command is an injection into an elevated
/// shell.
/// </remarks>
public static partial class ProposalCommands
{
    /// <summary>The group every generated rule joins; <c>netsh</c> cannot set one, so the name prefix also marks them.</summary>
    public const string Group = "WPShield";

    /// <summary>The prefix of every generated rule's name.</summary>
    public const string NamePrefix = "WPShield block ";

    public const int MaxPorts = 32;

    private static readonly string[] KnownRules =
        [DecisionRules.RepeatedFailures, DecisionRules.NonexistentAccounts, DecisionRules.Network];

    /// <summary>The command for one target, or an exception when the target is not a canonical address or network.</summary>
    /// <param name="ports">Local TCP ports to limit the rule to; empty blocks all inbound traffic from the target.</param>
    public static ProposalCommand For(ProposalTarget target, DateTimeOffset now, int reviewDays, CommandShell shell,
        IReadOnlyList<int> ports)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(ports);
        if (!AddressRanges.TryParseCanonical(target.Target, out var network))
            throw new ArgumentException("A command is only ever written for a canonical address or network.", nameof(target));
        var remote = AddressRanges.Text(network);
        var portList = Ports(ports);
        var name = NamePrefix + remote;
        var rules = string.Join(",", target.Rules.Where(id => KnownRules.Contains(id, StringComparer.Ordinal)));
        var description = string.Create(CultureInfo.InvariantCulture,
            $"WPShield proposal: {target.Attempts} attempts {target.FirstDecision.UtcDateTime:yyyy-MM-dd}..{target.LastDecision.UtcDateTime:yyyy-MM-dd}" +
            $"{(rules.Length == 0 ? "" : $" ({rules})")}; review by {ReviewDate(now, reviewDays):yyyy-MM-dd}");

        return shell switch
        {
            CommandShell.PowerShell => new(remote, name,
                $"New-NetFirewallRule -DisplayName '{name}' -Group '{Group}' -Direction Inbound -Action Block -RemoteAddress '{remote}' " +
                $"-Profile Any{(portList.Length == 0 ? "" : $" -Protocol TCP -LocalPort {portList}")} -Description '{description}'",
                $"Remove-NetFirewallRule -DisplayName '{name}'"),
            CommandShell.Netsh => new(remote, name,
                $"netsh advfirewall firewall add rule name=\"{name}\" dir=in action=block remoteip={remote} profile=any" +
                $"{(portList.Length == 0 ? "" : $" protocol=TCP localport={portList}")} description=\"{description}\"",
                $"netsh advfirewall firewall delete rule name=\"{name}\""),
            _ => throw new ArgumentOutOfRangeException(nameof(shell))
        };
    }

    /// <summary>The review date written into a rule made today.</summary>
    public static DateOnly ReviewDate(DateTimeOffset now, int reviewDays) => DateOnly.FromDateTime(now.UtcDateTime.AddDays(reviewDays));

    /// <summary>
    /// The review date in a rule's description, when it carries one in the generated form. The description is text the
    /// operator can edit: anything else - a missing, malformed or impossible date - is no review date.
    /// </summary>
    public static DateOnly? ReviewDateIn(string? description)
    {
        if (string.IsNullOrEmpty(description) || description.Length > 1024) return null;
        var match = ReviewPattern().Match(description);
        return match.Success && DateOnly.TryParseExact(match.Groups[1].Value, "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out var date) ? date : null;
    }

    /// <summary>A target as a CIDR for a provider's network firewall: a single address keeps its /32 or /128.</summary>
    public static string Cidr(ProposalTarget target)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (!AddressRanges.TryParseCanonical(target.Target, out var network))
            throw new ArgumentException("Only a canonical address or network is exported.", nameof(target));
        return network.ToString();
    }

    /// <summary>Distinct TCP ports, 1 to 65535, at most <see cref="MaxPorts"/>, ascending; anything else is refused.</summary>
    public static string Ports(IReadOnlyList<int> ports)
    {
        ArgumentNullException.ThrowIfNull(ports);
        if (ports.Count > MaxPorts) throw new ArgumentException($"At most {MaxPorts} ports.", nameof(ports));
        if (ports.Any(port => port is < 1 or > 65535)) throw new ArgumentException("Ports run from 1 to 65535.", nameof(ports));
        return string.Join(",", ports.Distinct().Order().Select(port => port.ToString(CultureInfo.InvariantCulture)));
    }

    [GeneratedRegex(@"review by (\d{4}-\d{2}-\d{2})", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex ReviewPattern();
}

/// <summary>
/// The operator's own block rules (ADR 0014, section 5): group <c>WPShield</c>, or a name that starts with
/// <c>WPShield</c> - which also catches rules written with <c>netsh</c>, which cannot set a group, and rules written by
/// hand before WPShield generated any. Names and addresses are read as untrusted text.
/// </summary>
public static class OperatorBlocks
{
    /// <summary>
    /// Whether a rule is the operator's: group <c>WPShield</c>, a name that starts with <c>WPShield</c>, or a name that is
    /// or starts with one of <paramref name="names"/> (<see cref="OperatorRuleSettings"/>), all without regard to case.
    /// </summary>
    public static bool IsOperators(FirewallRule rule, IReadOnlyList<string>? names = null)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var name = rule.Name?.TrimStart();
        return string.Equals(rule.Group?.Trim(), ProposalCommands.Group, StringComparison.OrdinalIgnoreCase) ||
               (name?.StartsWith("WPShield", StringComparison.OrdinalIgnoreCase) ?? false) ||
               (name is not null && names is not null &&
                names.Any(chosen => chosen.Trim().Length > 0 && name.StartsWith(chosen.Trim(), StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>
    /// The name of an enabled inbound block rule of the operator's that covers all of <paramref name="target"/>, or
    /// <see langword="null"/>. A rule limited to ports still counts: it is the operator's block of that target.
    /// </summary>
    public static string? Covering(IEnumerable<FirewallRule> rules, IPNetwork target, IReadOnlyList<string>? names = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        foreach (var rule in rules)
        {
            if (!rule.Enabled || !rule.Inbound || rule.Allow || !IsOperators(rule, names)) continue;
            if (Covers(rule.RemoteAddresses, target)) return rule.Name ?? "(unnamed rule)";
        }
        return null;
    }

    /// <summary>
    /// Whether a rule's <c>RemoteAddresses</c> text covers every address of <paramref name="target"/>. The firewall writes
    /// entries as <c>a.b.c.d/255.255.255.0</c>, <c>a.b.c.d/24</c>, single addresses or ranges <c>a-b</c>; a keyword
    /// such as <c>LocalSubnet</c> covers nothing WPShield can check, and <c>*</c> covers everything.
    /// </summary>
    public static bool Covers(string? remoteAddresses, IPNetwork target)
    {
        if (string.IsNullOrWhiteSpace(remoteAddresses)) return true;
        foreach (var entry in remoteAddresses.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(10_000))
        {
            if (entry is "*" || entry.Equals("Any", StringComparison.OrdinalIgnoreCase)) return true;
            if (Range(entry) is { } range && Within(target, range.First, range.Last)) return true;
        }
        return false;
    }

    /// <summary>
    /// The address ranges of a rule's entries that WPShield can check. <c>*</c> and <c>Any</c> cover every IPv4 and IPv6
    /// address; an entry it cannot check gives no range, so it never counts as covering anything.
    /// </summary>
    internal static IReadOnlyList<(IPAddress First, IPAddress Last)> Ranges(IEnumerable<string> entries)
    {
        var ranges = new List<(IPAddress First, IPAddress Last)>();
        foreach (var entry in entries)
        {
            if (entry is "*" || entry.Equals("Any", StringComparison.OrdinalIgnoreCase))
            {
                ranges.Add((IPAddress.Any, IPAddress.Broadcast));
                ranges.Add((IPAddress.IPv6Any, IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
            }
            else if (Range(entry) is { } range) ranges.Add(range);
        }
        return ranges;
    }

    /// <summary>Whether a range covers every address of <paramref name="target"/>.</summary>
    internal static bool Contains((IPAddress First, IPAddress Last) range, IPNetwork target) => Within(target, range.First, range.Last);

    /// <summary>Whether a range covers some address of <paramref name="target"/>.</summary>
    internal static bool Overlaps((IPAddress First, IPAddress Last) range, IPNetwork target) =>
        target.BaseAddress.AddressFamily == range.First.AddressFamily &&
        Compare(range.First, Last(target)) <= 0 && Compare(target.BaseAddress, range.Last) <= 0;

    /// <summary>Whether WPShield can check what an entry covers: <c>*</c>, an address, a network or a range.</summary>
    internal static bool Parses(string entry) =>
        entry is "*" || entry.Equals("Any", StringComparison.OrdinalIgnoreCase) || Range(entry) is not null;

    private static (IPAddress First, IPAddress Last)? Range(string entry)
    {
        var dash = entry.IndexOf('-', StringComparison.Ordinal);
        if (dash > 0)
            return IPAddress.TryParse(entry[..dash], out var first) && IPAddress.TryParse(entry[(dash + 1)..], out var last) &&
                   first.AddressFamily == last.AddressFamily ? (first, last) : null;
        var slash = entry.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0) return IPAddress.TryParse(entry, out var single) ? (single, single) : null;
        if (!IPAddress.TryParse(entry[..slash], out var baseAddress)) return null;
        var suffix = entry[(slash + 1)..];
        int prefix;
        // A dotted mask (255.255.255.0) only: IPAddress also reads "24" as the legacy address 0.0.0.24.
        if (suffix.Contains('.', StringComparison.Ordinal) && IPAddress.TryParse(suffix, out var mask) && mask.AddressFamily == AddressFamily.InterNetwork &&
            baseAddress.AddressFamily == AddressFamily.InterNetwork)
            prefix = PrefixOf(mask);
        else if (!int.TryParse(suffix, NumberStyles.None, CultureInfo.InvariantCulture, out prefix))
            return null;
        var max = baseAddress.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > max) return null;
        var network = new IPNetwork(Masked(baseAddress, prefix), prefix);
        return (network.BaseAddress, Last(network));
    }

    private static bool Within(IPNetwork target, IPAddress first, IPAddress last)
    {
        if (target.BaseAddress.AddressFamily != first.AddressFamily) return false;
        return Compare(first, target.BaseAddress) <= 0 && Compare(Last(target), last) <= 0;
    }

    private static int PrefixOf(IPAddress mask)
    {
        var bits = 0;
        foreach (var b in mask.GetAddressBytes())
        {
            var value = b;
            while ((value & 0x80) != 0)
            {
                bits++;
                value = (byte)(value << 1);
            }
            if (value != 0) return -1;
        }
        return bits;
    }

    private static IPAddress Masked(IPAddress address, int prefix)
    {
        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }
        return new IPAddress(bytes);
    }

    private static IPAddress Last(IPNetwork network)
    {
        var bytes = network.BaseAddress.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(network.PrefixLength - i * 8, 0, 8);
            bytes[i] |= (byte)(0xFF >> keep);
        }
        return new IPAddress(bytes);
    }

    private static int Compare(IPAddress a, IPAddress b)
    {
        var x = a.GetAddressBytes();
        var y = b.GetAddressBytes();
        for (var i = 0; i < x.Length; i++)
            if (x[i] != y[i]) return x[i].CompareTo(y[i]);
        return 0;
    }
}
