using WPShield.Evidence.Decisions;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// <c>firewall_blocks</c>: the operator's own Windows Firewall rules, read back. Only the operator's rules, every one as
/// what it is, and nothing unknown ever shown as "not blocked".
/// </summary>
public sealed class FirewallBlocksTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

    private static FirewallRule Rule(string name, string? remote, bool enabled = true, bool allow = false, string? ports = null,
        string? group = null, string? description = null, int protocol = 256) =>
        new(enabled, true, allow, protocol, ports, remote, 7, null, name, Group: group, Description: description);

    private static HostFirewallBlocks Blocks(params FirewallRule[] rules) =>
        FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, rules), null, Now).Value<HostFirewallBlocks>()!;

    [Fact]
    public void OnlyTheOperatorsRulesAreKeptByNameOrGroup()
    {
        var blocks = Blocks(
            Rule("WPShield_WEB_BLOCK", "203.0.113.0/24"),
            Rule("wpshield_rdp_block", "198.51.100.0/24", ports: "3389", protocol: 6),
            Rule("Blocked by hand", "192.0.2.0/24", group: "WPShield"),
            Rule("Another program's block", "192.0.2.99"));

        Assert.Equal(["WPShield_WEB_BLOCK", "wpshield_rdp_block", "Blocked by hand"], blocks.Rules.Select(rule => rule.Name));
        Assert.Equal(3, blocks.Entries);
    }

    /// <summary>An allow rule or a disabled one is listed as what it is, and never counted as a block.</summary>
    [Fact]
    public void AnAllowOrDisabledRuleIsListedButDoesNotBlock()
    {
        var blocks = Blocks(Rule("WPShield allow office", "203.0.113.7", allow: true), Rule("WPShield old", "198.51.100.7", enabled: false),
            Rule("WPShield_WEB_BLOCK", "192.0.2.0/24"));

        Assert.Equal(3, blocks.Rules.Count);
        Assert.Equal(["WPShield_WEB_BLOCK"], blocks.Blocking.Select(rule => rule.Name));
    }

    [Theory]
    [InlineData("203.0.113.0/24", "203.0.113.7", true)]
    [InlineData("203.0.113.0/24", "203.0.113.0/24", true)]
    [InlineData("203.0.113.0/255.255.255.0", "203.0.113.0/24", true)]
    [InlineData("203.0.113.0/25", "203.0.113.0/24", false)]
    [InlineData("203.0.113.0/25", "203.0.113.200", false)]
    [InlineData("203.0.113.1-203.0.113.254", "203.0.113.200", true)]
    [InlineData("198.51.100.0/24", "203.0.113.7", false)]
    [InlineData(null, "203.0.113.7", true)]
    [InlineData("*", "2001:db8::7", true)]
    public void ARuleCoversAnAddressOrANetworkOnlyWhenItCoversAllOfIt(string? remote, string target, bool covered)
    {
        var rule = Assert.Single(Blocks(Rule("WPShield_WEB_BLOCK", remote)).Rules);
        AddressRanges.TryParseCanonical(target, out var network);

        Assert.Equal(covered, rule.Covers(network));
    }

    [Fact]
    public void AnEntryWPShieldCannotCheckIsCountedNeverDropped()
    {
        var rule = Assert.Single(Blocks(Rule("WPShield_RDP_BLOCK", "LocalSubnet, 203.0.113.0/24, not-an-address")).Rules);

        Assert.Equal(["LocalSubnet", "203.0.113.0/24", "not-an-address"], rule.RemoteAddresses);
        Assert.Equal(2, rule.Unparsed);
    }

    [Fact]
    public void PortsProtocolReviewDateAndNamesAreKeptAsTheOperatorWroteThem()
    {
        var rule = Assert.Single(Blocks(Rule("WPShield_RDP\u001b[31m_BLOCK", "203.0.113.0/24", ports: "3389", protocol: 6,
            description: "WPShield proposal: 12 attempts; review by 2027-03-01")).Rules);

        Assert.True(rule.PortLimited);
        Assert.Equal(6, rule.Protocol);
        Assert.Equal(new DateOnly(2027, 3, 1), rule.ReviewBy);
        Assert.DoesNotContain('\u001b', rule.Name);
        Assert.False(Assert.Single(Blocks(Rule("WPShield_WEB_BLOCK", "203.0.113.0/24", ports: "*")).Rules).PortLimited);
    }

    /// <summary>"Nobody could look" is not "nothing is blocked": an unreadable firewall has no payload, only a reason.</summary>
    [Theory]
    [InlineData("firewall-unreadable: COMException", HostFactStatus.Unreadable)]
    [InlineData("firewall-unreadable: UnauthorizedAccessException", HostFactStatus.NeedsElevation)]
    public void AnUnreadableFirewallSaysSoAndKeepsNothing(string problem, string status)
    {
        var reading = FirewallBlocks.Read(null, problem, Now);

        Assert.Equal(HostFacts.Blocks, reading.Fact);
        Assert.Equal(status, reading.Status);
        Assert.Equal(problem, reading.Reason);
        Assert.Null(reading.Payload);
        Assert.Contains("unknown", reading.Remedy, StringComparison.Ordinal);
    }

    [Fact]
    public void AnIncompleteFirewallReadIsPartial()
    {
        var reading = FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, [Rule("WPShield_WEB_BLOCK", "203.0.113.0/24")]), "firewall-rule-bound", Now);

        Assert.Equal(HostFactStatus.Partial, reading.Status);
        Assert.Contains("firewall-rule-bound", reading.Reason, StringComparison.Ordinal);
    }

    /// <summary>The snapshot stays bounded, and what it leaves out is marked unknown, never treated as not blocked.</summary>
    [Fact]
    public void TooManyEntriesAreTruncatedAndThePayloadStaysInsideItsBound()
    {
        var entries = string.Join(",", Enumerable.Range(0, HostFacts.MaxBlockEntries + 500)
            .Select(i => $"2001:db8:{i / 65536:x}:{i % 65536:x}::/64"));
        var reading = FirewallBlocks.Read(new FirewallPolicy(1, 0, 0,
            [Rule("WPShield_WEB_BLOCK", entries), Rule("WPShield_RDP_BLOCK", "203.0.113.0/24")]), null, Now);
        var blocks = reading.Value<HostFirewallBlocks>()!;

        Assert.Equal(HostFactStatus.Partial, reading.Status);
        Assert.Contains("block-entry-bound", reading.Reason, StringComparison.Ordinal);
        Assert.All(blocks.Rules, rule => Assert.True(rule.Truncated));
        Assert.True(blocks.Entries <= HostFacts.MaxBlockEntries);
        var bytes = System.Text.Encoding.UTF8.GetByteCount(reading.Payload!.ToJsonString());
        Assert.True(bytes < HostFacts.MaxBlocksPayloadBytes, $"{bytes} bytes");
    }

    [Fact]
    public void TooManyRulesKeepTheFirstAndSayTheRestWereNotRead()
    {
        var rules = Enumerable.Range(0, HostFacts.MaxBlockRules + 5).Select(i => Rule($"WPShield_{i}", "203.0.113.7")).ToArray();

        var reading = FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, rules), null, Now);

        Assert.Equal(HostFactStatus.Partial, reading.Status);
        Assert.Contains("block-rule-bound", reading.Reason, StringComparison.Ordinal);
        Assert.Equal(HostFacts.MaxBlockRules, reading.Value<HostFirewallBlocks>()!.Rules.Count);
    }

    [Fact]
    public void TheFactHasTheSameCadenceAsThePortsWhoseReadItRepeats()
    {
        Assert.Contains(HostFacts.Blocks, HostFacts.All);
        Assert.True(HostFacts.IsFact(HostFacts.Blocks));
        Assert.Equal(HostFacts.Cadence(HostFacts.Ports), HostFacts.Cadence(HostFacts.Blocks));
        Assert.True(HostFacts.IsStale(HostFacts.Blocks, Now.AddHours(-1), Now));
        Assert.False(HostFacts.IsStale(HostFacts.Blocks, Now.AddMinutes(-20), Now));
    }
}
