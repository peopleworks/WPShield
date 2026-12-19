using System.Text.Json.Nodes;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Cli.Tests.Mcp;

/// <summary>
/// The analyst knows the web block list (ADR 0014, amendment 8) from the answers it already has: the list in counts with
/// <c>web_summary</c>, each address's place in it with <c>web_top_sources</c> and <c>address_report</c>. From the store
/// only, never the rule's address list, and unknown is never "no".
/// </summary>
public sealed partial class EvidenceToolsTests
{
    private static FirewallRule WebRuleOf(string remote, bool enabled = true) =>
        new(enabled, true, false, 6, "80,443", remote, 7, null, WebBlockRule.Name, Group: "WPShield");

    [Fact]
    public void TheWebAnswersSayWhereEachAddressStandsOnTheWebBlockList()
    {
        Seed(extra: store =>
        {
            SeedWeb(store);
            SeedBlocks(store, Now.AddMinutes(-5), WebRuleOf("198.51.100.99"));
        });
        var tools = Tools();

        var summary = Ok(tools.WebSummary("24h"));
        var list = summary["result"]!["web_block_list"]!;
        Assert.Equal(Now.AddDays(-7).ToString("yyyy-MM-ddTHH:mm:ssZ"), (string)list["from"]!);
        Assert.Equal(7, (int)list["days"]!);
        Assert.Equal(2, (int)list["min_distinct_requests"]!);
        Assert.Equal(1, (int)list["listed"]!);
        Assert.Equal(1, (int)list["listed_not_in_rule"]!);
        Assert.Equal(0, (int)list["watching"]!);
        var rule = list["rule"]!;
        Assert.Equal(WebBlockRule.Name, (string)rule["name"]!);
        Assert.Equal("TCP 80,443", (string)rule["ports"]!);
        Assert.Equal("on", (string)rule["state"]!);
        Assert.Equal(1, (int)rule["addresses"]!);
        Assert.True((bool)rule["current_and_complete"]!);
        Assert.Contains(Notes(summary), note => note.StartsWith("web_block_list is the web block list", StringComparison.Ordinal));

        var top = Ok(tools.WebTopSources("24h"));
        Assert.Equal("listed", (string)Source(top, "sources", "203.0.113.7")["web_block_list"]!["state"]!);
        Assert.Equal("no", (string)Source(top, "sources", "203.0.113.7")["web_block_list"]!["in_rule"]!);
        // An observation scores nothing, so the webshell caller qualifies for no web block list.
        Assert.Equal("not_listed", (string)Source(top, "sources", "198.51.100.20")["web_block_list"]!["state"]!);
        Assert.Equal(7, (int)top["result"]!["web_block_list"]!["days"]!);

        var report = Ok(tools.AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!;
        var mark = report["this_address"]!;
        Assert.Equal("listed", (string)mark["state"]!);
        Assert.Equal(2, (int)mark["distinct_requests"]!);
        Assert.Equal(1, (int)mark["sites"]!);
        Assert.Equal(["WP-PATH-001"], mark["rules"]!.AsArray().Select(id => (string)id!));
        Assert.False((bool)mark["waits_for_room_in_the_rule"]!);
        Assert.Equal("on", (string)report["rule"]!["state"]!);

        // The rule's address list never leaves: only the state of the addresses asked about.
        foreach (var answer in new[] { summary, top, Ok(tools.AddressReport("203.0.113.7", "24h")) })
            Assert.DoesNotContain("198.51.100.99", answer.ToJsonString(), StringComparison.Ordinal);
    }

    /// <summary>The analyst knows the operator's switch, and that the switch is not the same as the refresh working.</summary>
    [Theory]
    [InlineData(false, "off")]
    [InlineData(true, "on")]
    public void TheWebAnswersSayWhetherTheListAppliesItself(bool turnedOn, string expected)
    {
        Seed(extra: store =>
        {
            SeedWeb(store);
            if (turnedOn) new EvidenceSettings(store).Set(ProposalSettings.WebAuto, "true", "test", "synthetic", confirmed: true);
        });
        var tools = Tools();

        foreach (var answer in new[] { Ok(tools.WebSummary("24h")), Ok(tools.WebTopSources("24h")), Ok(tools.AddressReport("203.0.113.7", "24h")) })
        {
            Assert.Equal(expected, (string)answer["result"]!["web_block_list"]!["automatic_refresh"]!);
            var note = Assert.Single(Notes(answer), text => text.StartsWith("web_block_list is the web block list", StringComparison.Ordinal));
            Assert.Contains("never say that it is working", note, StringComparison.Ordinal);
            Assert.Contains(FormattableString.Invariant($"every {WebBlockRule.RefreshEvery.TotalMinutes} minutes"), note, StringComparison.Ordinal);
            Assert.Contains("command center", note, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void WithoutACurrentReadingTheRuleAndNoAreUnknown()
    {
        // No reading: the rule is unknown, never "not created", and no address is said to be outside it.
        Seed(extra: SeedWeb);
        var unread = Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!;
        Assert.Equal("unknown", (string)unread["rule"]!["state"]!);
        Assert.Null(unread["listed_not_in_rule"]);
        Assert.Equal("unknown", (string)Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!["this_address"]!["in_rule"]!);

        // An old reading without the rule does not prove it was never made.
        AddBlocks(Now.AddHours(-3), BlockOf("198.51.100.0/24"));
        Assert.Equal("unknown", (string)Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!["rule"]!["state"]!);

        // A current, complete reading without it does.
        AddBlocks(Now.AddMinutes(-5), BlockOf("198.51.100.0/24"));
        var none = Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!;
        Assert.Equal("not_created", (string)none["rule"]!["state"]!);
        Assert.Equal(1, (int)none["listed_not_in_rule"]!);

        // The rule holds the address, switched off: in the rule, and the rule is off. Named is not blocked.
        AddBlocks(Now.AddMinutes(-4), WebRuleOf("203.0.113.7", enabled: false));
        var held = Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!;
        Assert.Equal("yes", (string)held["this_address"]!["in_rule"]!);
        Assert.Equal("no", (string)held["this_address"]!["blocked_by_web_rule"]!);
        Assert.Equal("off", (string)held["rule"]!["state"]!);
        Assert.Equal(0, (int)Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!["listed_blocked_by_web_rule"]!);

        // Switched on, the same rule blocks it.
        AddBlocks(Now.AddMinutes(-3), WebRuleOf("203.0.113.7", enabled: true));
        var on = Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!;
        Assert.Equal("yes", (string)on["this_address"]!["blocked_by_web_rule"]!);
        Assert.Equal(1, (int)Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!["listed_blocked_by_web_rule"]!);
    }

    /// <summary>An old reading never says blocked; a rule on every address blocks everyone, named or not.</summary>
    [Fact]
    public void AnOldReadingNeverSaysBlockedAndARuleOnEveryAddressBlocksEveryone()
    {
        Seed(extra: SeedWeb);
        AddBlocks(Now.AddHours(-3), WebRuleOf("203.0.113.7", enabled: true));
        var old = Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!;
        Assert.Equal("yes", (string)old["this_address"]!["in_rule"]!);
        Assert.Equal("unknown", (string)old["this_address"]!["blocked_by_web_rule"]!);
        Assert.Null(Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!["listed_blocked_by_web_rule"]);

        AddBlocks(Now.AddMinutes(-5), WebRuleOf("*"));
        Assert.Equal("yes", (string)Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!["this_address"]!["blocked_by_web_rule"]!);
        var list = Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!;
        Assert.Equal((int)list["listed"]!, (int)list["listed_blocked_by_web_rule"]!);

        // Off, a rule on every address blocks nobody.
        AddBlocks(Now.AddMinutes(-4), WebRuleOf("*", enabled: false));
        Assert.Equal("no", (string)Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!["this_address"]!["blocked_by_web_rule"]!);
        Assert.Equal(0, (int)Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!["listed_blocked_by_web_rule"]!);
    }

    /// <summary>A rule that is on but no longer a TCP 80 and 443 block, or two rules with the name, is never said to block.</summary>
    [Fact]
    public void ARuleThatChangedShapeIsNeverSaidToBlock()
    {
        Seed(extra: SeedWeb);
        AddBlocks(Now.AddMinutes(-5), WebRuleOf("203.0.113.7", enabled: true) with { LocalPorts = "8080" });
        var changed = Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!;
        Assert.Equal("yes", (string)changed["this_address"]!["in_rule"]!);
        Assert.Equal("unknown", (string)changed["this_address"]!["blocked_by_web_rule"]!);
        Assert.Null(Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!["listed_blocked_by_web_rule"]);

        AddBlocks(Now.AddMinutes(-4), WebRuleOf("203.0.113.7", enabled: true), WebRuleOf("198.51.100.4", enabled: false));
        Assert.Equal("unknown", (string)Ok(Tools().AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!["this_address"]!["blocked_by_web_rule"]!);
    }

    private void AddBlocks(DateTimeOffset at, params FirewallRule[] rules)
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        SeedBlocks(store, at, rules);
    }

    [Fact]
    public void TheStoreRefusesWithACodeAndARuleOnEveryAddressIsSaid()
    {
        Seed(extra: store =>
        {
            SeedWeb(store);
            new WebEvidenceWriter(store).Write(new WebBatch(
            [
                new WebFinding(Now.AddMinutes(-30), 1, "203.0.113.9", "GET", "/.env", 404, [new("EXPOSE-PATH-001", 100)], "x", true, false, null),
                new WebFinding(Now.AddMinutes(-29), 1, "203.0.113.9", "GET", "/.git/config", 404, [new("EXPOSE-PATH-002", 100)], "x", true, false, null)
            ], [], [], []));
            new EvidenceSettings(store).Set("defense.allow", """["203.0.113.9"]""", "operator", "a partner", Now);
            SeedBlocks(store, Now.AddMinutes(-5), WebRuleOf("*"));
        });
        var tools = Tools();

        var list = Ok(tools.WebSummary("24h"))["result"]!["web_block_list"]!;
        Assert.Equal(1, (int)list["refused"]!);
        Assert.Equal(1, (int)list["refused_by"]!["allow_list"]!);
        Assert.True((bool)list["rule"]!["blocks_every_address"]!);

        var mark = Ok(tools.AddressReport("203.0.113.9", "24h"))["result"]!["web_block_list"]!["this_address"]!;
        Assert.Equal("refused", (string)mark["state"]!);
        Assert.Equal("allow_list", (string)mark["refused_because"]!);
    }

    /// <summary>An address of Cloudflare's network is refused with its own code, so nobody proposes blocking it.</summary>
    [Fact]
    public void ACloudflareAddressIsRefusedWithItsOwnCode()
    {
        Seed(extra: store =>
        {
            SeedWeb(store);
            new WebEvidenceWriter(store).Write(new WebBatch(
            [
                new WebFinding(Now.AddMinutes(-30), 1, "104.16.0.9", "GET", "/.env", 404, [new("EXPOSE-PATH-001", 100)], "x", true, false, null),
                new WebFinding(Now.AddMinutes(-29), 1, "104.16.0.9", "GET", "/.git/config", 404, [new("EXPOSE-PATH-002", 100)], "x", true, false, null)
            ], [], [], []));
        });
        var tools = Tools();

        var list = Ok(tools.WebSummary("24h"))["result"]!["web_block_list"]!;
        Assert.Equal(1, (int)list["refused_by"]!["cloudflare_address"]!);
        var mark = Ok(tools.AddressReport("104.16.0.9", "24h"))["result"]!["web_block_list"]!["this_address"]!;
        Assert.Equal("refused", (string)mark["state"]!);
        Assert.Equal("cloudflare_address", (string)mark["refused_because"]!);
    }

    /// <summary>A site put behind a proxy after its requests were read never counts, and the answer says how many were left out.</summary>
    [Fact]
    public void ASiteBehindAProxyNowIsLeftOutAndTheAnswerSaysSo()
    {
        Seed(extra: SeedWeb);
        var before = Ok(Tools().WebSummary("24h"))["result"]!["web_block_list"]!;
        Assert.Equal(1, (int)before["listed"]!);
        Assert.Equal(0, (int)before["sites_behind_a_proxy_left_out"]!);

        using (var store = EvidenceStore.OpenForWriting(DbPath))
            new EvidenceSettings(store).Set(WebSettings.ProxiedSites, """["wordpress-one.example"]""", "operator", "behind a CDN", Now);

        var tools = Tools();
        var after = Ok(tools.WebSummary("24h"))["result"]!["web_block_list"]!;
        Assert.Equal(0, (int)after["listed"]!);
        Assert.Equal(1, (int)after["sites_behind_a_proxy_left_out"]!);
        Assert.Contains("never count toward web_block_list", Ok(tools.WebSummary("24h")).ToJsonString(), StringComparison.Ordinal);
        Assert.Equal("not_listed", (string)Ok(tools.AddressReport("203.0.113.7", "24h"))["result"]!["web_block_list"]!["this_address"]!["state"]!);
    }
}
