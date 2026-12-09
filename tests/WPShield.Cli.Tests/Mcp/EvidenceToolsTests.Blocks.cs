using System.Text.Json.Nodes;
using WPShield.Cli.Mcp;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Mcp;

/// <summary>
/// The analyst knows what the operator already blocked (ADR 0014, amendment 6): every address the tools return carries
/// the state of the operator's own rules, from the same index the desktop reads. Unknown is never "not blocked", and a
/// rule's name leaves only with <c>mcp.host_details</c>.
/// </summary>
public sealed partial class EvidenceToolsTests
{
    private const string BlockRule = "WPShield_RDP_BLOCK";

    private static void SeedBlocks(EvidenceStore store, DateTimeOffset at, params FirewallRule[] rules) =>
        new HostFactsWriter(store).Write(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, rules), null, at));

    private static FirewallRule BlockOf(string remote, string name = BlockRule, string? ports = null, int profiles = 7) =>
        new(true, true, false, ports is null ? 256 : 6, ports, remote, profiles, null, name);

    private static JsonNode Source(JsonNode answer, string key, string address) =>
        answer["result"]![key]!.AsArray().Single(s => (string)s!["address"]! == address)!;

    [Fact]
    public void TopSourcesSayWhatTheOperatorsRulesAlreadyBlock()
    {
        Seed(extra: store => SeedBlocks(store, Now.AddMinutes(-5), BlockOf("203.0.113.0/24,192.0.2.200"),
            BlockOf("198.51.100.20", "WPShield_WEB_BLOCK", "3389")));

        var answer = Ok(Tools().TopSources("24h"));

        var reading = answer["firewall_reading"]!;
        Assert.Equal("read", (string)reading["state"]!);
        Assert.True((bool)reading["current_and_complete"]!);
        Assert.Equal(2, (int)reading["rules_that_block"]!);
        Assert.Equal("blocked", (string)Source(answer, "sources", "203.0.113.7")["firewall"]!["state"]!);
        Assert.Equal("withheld", (string)Source(answer, "sources", "203.0.113.7")["firewall"]!["rule"]!);
        var limited = Source(answer, "sources", "198.51.100.20")["firewall"]!;
        Assert.Equal("limited", (string)limited["state"]!);
        Assert.Equal("TCP 3389", (string)limited["limited_to"]!["untrusted"]!);
        Assert.Equal("not_blocked", (string)Source(answer, "sources", "192.0.2.44")["firewall"]!["state"]!);
        // The network is what the analyst recommends: 203.0.113.0/24 is closed, 198.51.100.0/24 only for one address.
        Assert.Equal("blocked", (string)Source(answer, "sources", "203.0.113.7")["network_firewall"]!["state"]!);
        Assert.Equal("partly", (string)Source(answer, "sources", "198.51.100.20")["network_firewall"]!["state"]!);
        Assert.Contains(answer["notes"]!.AsArray(), note => ((string)note!).StartsWith("firewall says what", StringComparison.Ordinal));
        // The rules' address lists never leave: only the state of each target.
        Assert.DoesNotContain("192.0.2.200", answer.ToJsonString(), StringComparison.Ordinal);
    }

    /// <summary>No reading, or an old one, is never "not blocked".</summary>
    [Fact]
    public void WithoutACurrentReadingNothingIsSaidToBeNotBlocked()
    {
        Seed();
        var none = Ok(Tools().TopSources("24h"));
        Assert.Equal("unread", (string)none["firewall_reading"]!["state"]!);
        Assert.All(none["result"]!["sources"]!.AsArray(), s => Assert.Equal("unknown", (string)s!["firewall"]!["state"]!));

        Seed(extra: store => SeedBlocks(store, Now.AddHours(-3), BlockOf("203.0.113.0/24")));
        var old = Ok(Tools().TopSources("24h"));
        Assert.Equal("stale", (string)old["firewall_reading"]!["state"]!);
        Assert.False((bool)old["firewall_reading"]!["current_and_complete"]!);
        Assert.Equal("unknown", (string)Source(old, "sources", "192.0.2.44")["firewall"]!["state"]!);
        // An old reading still says what it knew.
        Assert.Equal("blocked", (string)Source(old, "sources", "203.0.113.7")["firewall"]!["state"]!);
    }

    /// <summary>An entry WPShield cannot check, such as a keyword, may cover the target: "not blocked" becomes "unknown".</summary>
    [Fact]
    public void AnEntryNobodyCouldCheckMakesNotBlockedUnknown()
    {
        Seed(extra: store => SeedBlocks(store, Now.AddMinutes(-5), BlockOf("LocalSubnet,203.0.113.0/24")));

        var answer = Ok(Tools().TopSources("24h"));

        Assert.False((bool)answer["firewall_reading"]!["current_and_complete"]!);
        Assert.Equal(1, (int)answer["firewall_reading"]!["entries_not_checked"]!);
        Assert.Equal("unknown", (string)Source(answer, "sources", "192.0.2.44")["firewall"]!["state"]!);
        Assert.Equal("blocked", (string)Source(answer, "sources", "203.0.113.7")["firewall"]!["state"]!);
    }

    [Fact]
    public void TheRuleNameLeavesOnlyWithHostDetailsAndAsUntrustedText()
    {
        Seed(extra: store =>
        {
            SeedBlocks(store, Now.AddMinutes(-5), BlockOf("203.0.113.0/24"), BlockOf("192.0.2.44", "WPShield_office", profiles: 4));
            new EvidenceSettings(store).Set("mcp.host_details", "true", "admin-synthetic", "allow host details", Now);
        });

        var answer = Ok(Tools().AddressReport("203.0.113.7"));

        var firewall = answer["result"]!["firewall"]!;
        Assert.Equal("blocked", (string)firewall["state"]!);
        Assert.Equal(BlockRule, (string)firewall["rule"]!["untrusted"]!);
        Assert.Equal("blocked", (string)answer["result"]!["network_firewall"]!["state"]!);
        var office = Ok(Tools().SourceHistory("192.0.2.44"))["result"]!["firewall"]!;
        Assert.Equal("limited", (string)office["state"]!);
        Assert.Equal(["public"], office["limited_to_profiles"]!.AsArray().Select(p => (string)p!));
    }

    [Fact]
    public void WebTopSourcesAndTheAddressReportMarkTheSameWay()
    {
        Seed(extra: store =>
        {
            SeedWeb(store);
            SeedBlocks(store, Now.AddMinutes(-5), BlockOf("203.0.113.0/25"));
        });
        var tools = Tools();

        var web = Ok(tools.WebTopSources("24h"));
        Assert.Equal("read", (string)web["firewall_reading"]!["state"]!);
        Assert.All(web["result"]!["sources"]!.AsArray(), s => Assert.NotNull(s!["firewall"]!["state"]));
        var report = Ok(tools.AddressReport("203.0.113.7"));
        Assert.Equal("blocked", (string)report["result"]!["firewall"]!["state"]!);
        // Half the /24 is not the /24.
        Assert.Equal("partly", (string)report["result"]!["network_firewall"]!["state"]!);
    }
}
