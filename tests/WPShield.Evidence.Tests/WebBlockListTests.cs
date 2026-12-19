using System.Net;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// ADR 0014, amendment 8: the web block list - who goes into the one rule limited to TCP 80 and 443, the line that
/// fills it, and how that rule is read back. Synthetic RFC 5737 addresses only.
/// </summary>
public sealed class WebBlockListTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-webblock-tests", Guid.NewGuid().ToString("N"));

    public WebBlockListTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string DbPath => Path.Combine(directory, EvidenceStore.FileName);

    private static WebFinding Finding(string address, string path = "/.env", long site = 4, double hoursAgo = 1,
        WebHit[]? hits = null, bool proxied = false, string? protection = null) =>
        new(Now.AddHours(-hoursAgo), site, address, "GET", path, 404, hits ?? [new WebHit("EXPOSE-PATH-001", 100)], "agent", true,
            proxied, protection);

    private WebBlockSet Build(IEnumerable<WebFinding> findings, WebBlockOptions? options = null, Func<IPNetwork, string?>? refuse = null,
        Func<IPNetwork, bool>? inRule = null, WebSiteState[]? sites = null, string? proxiedSetting = null)
    {
        using (var writable = EvidenceStore.OpenForWriting(DbPath))
        {
            new WebEvidenceWriter(writable).Write(new WebBatch([.. findings], [], [], []));
            if (sites is not null) new WebEvidenceWriter(writable).RecordSites(sites, Now);
            if (proxiedSetting is not null)
                new EvidenceSettings(writable).Set(WebSettings.ProxiedSites, proxiedSetting, "test", "a site moved behind a proxy", Now);
        }
        using var store = EvidenceStore.OpenReadOnly(DbPath);
        return new WebBlockQueries(store).Build(Now, options ?? WebBlockOptions.Default, refuse ?? (_ => null), inRule ?? (_ => false));
    }

    private static WebBlockEntry Only(WebBlockSet set, string address) => Assert.Single(set.Entries, e => e.Address == address);

    /// <summary>How Windows writes a list back (measured on a rule object): an IPv4 address with its mask, an IPv6 one as a range of itself.</summary>
    [Theory]
    [InlineData("203.0.113.7/255.255.255.255,2001:db8::7-2001:db8::7", true)]
    [InlineData("2001:db8::7,203.0.113.7/32,203.0.113.7", true)]
    [InlineData("203.0.113.7", false)]
    [InlineData("203.0.113.7,2001:db8::7,203.0.113.8", false)]
    [InlineData("203.0.113.7,2001:db8::7,203.0.113.0/255.255.255.0", false)]
    [InlineData("203.0.113.6-203.0.113.7,2001:db8::7", false)]
    [InlineData("203.0.113.7,2001:db8::7,*", false)]
    [InlineData("203.0.113.7,2001:db8::7,LocalSubnet", false)]
    [InlineData("*", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void ARuleHoldsAListExactlyOrItDoesNot(string? remote, bool exactly) =>
        Assert.Equal(exactly, WebBlockRule.HoldsExactly(remote, ["203.0.113.7", "2001:db8::7"]));

    [Fact]
    public void AnAddressIsListedAfterTwoDistinctRequestsBySiteOrPath()
    {
        var set = Build([
            // Two paths on one site: listed.
            Finding("203.0.113.7", "/.env"), Finding("203.0.113.7", "/.git/config", hits: [new WebHit("EXPOSE-PATH-002", 100)]),
            // One path on two sites - a scanner walking the host: listed.
            Finding("203.0.113.8", site: 4), Finding("203.0.113.8", site: 5),
            // The same request twice - a crawler following one stale link again: watched, never listed.
            Finding("198.51.100.4"), Finding("198.51.100.4", hoursAgo: 2),
        ]);

        Assert.Equal(WebBlockStates.Listed, Only(set, "203.0.113.7").State);
        Assert.Equal(["EXPOSE-PATH-001", "EXPOSE-PATH-002"], Only(set, "203.0.113.7").Rules);
        Assert.Equal(WebBlockStates.Listed, Only(set, "203.0.113.8").State);
        Assert.Equal(2, Only(set, "203.0.113.8").Sites);
        Assert.Equal(WebBlockStates.Watching, Only(set, "198.51.100.4").State);
        Assert.Equal(1, Only(set, "198.51.100.4").Distinct);
        Assert.Equal(2, Only(set, "198.51.100.4").Requests);
        Assert.Equal(["203.0.113.7", "203.0.113.8"], set.RuleAddresses().Order(StringComparer.Ordinal));
    }

    [Fact]
    public void OnlyARuleThatRefusesARequestOnItsOwnCounts()
    {
        var set = Build([
            // Score 30 observes and never blocks; WEB-OBS-* has no score; 60 + 40 is not one rule scoring 100.
            Finding("203.0.113.20", "/phpinfo.php", hits: [new WebHit("PHP-PATH-002", 30)]),
            Finding("203.0.113.20", "/info.php", hits: [new WebHit("PHP-PATH-002", 30)]),
            Finding("203.0.113.21", "/a.php", hits: [new WebHit("WEB-OBS-001", 0)]),
            Finding("203.0.113.21", "/b.php", hits: [new WebHit("WEB-OBS-001", 0)]),
            Finding("203.0.113.22", "/x", hits: [new WebHit("IIS-PATH-001", 60), new WebHit("FILE-NAME-001", 40)]),
            Finding("203.0.113.22", "/y", hits: [new WebHit("IIS-PATH-001", 60), new WebHit("FILE-NAME-001", 40)]),
        ]);

        Assert.Empty(set.Entries);
    }

    /// <summary>
    /// An address of Cloudflare's network stands for every visitor of the sites behind it. It is refused whatever the caller's
    /// own check says, even when the rule already holds it, so the next refresh takes it out.
    /// </summary>
    [Theory]
    [InlineData("104.15.255.255", false)]
    [InlineData("104.16.0.0", true)]
    [InlineData("104.27.255.255", true)]
    [InlineData("104.28.0.0", false)]
    [InlineData("172.63.255.255", false)]
    [InlineData("172.64.0.0", true)]
    [InlineData("172.71.255.255", true)]
    [InlineData("172.72.0.0", false)]
    [InlineData("2606:4700::1", true)]
    [InlineData("2606:4701::1", false)]
    [InlineData("2a06:98c7::1", true)]
    [InlineData("2a06:98c8::1", false)]
    public void ACloudflareAddressIsNeverListed(string address, bool cloudflare)
    {
        var set = Build([Finding(address, "/.env"), Finding(address, "/.git/config"), Finding("203.0.113.7", "/.env"),
            Finding("203.0.113.7", "/.git/config")], inRule: _ => true);

        var entry = Only(set, address);
        Assert.Equal(cloudflare ? WebBlockStates.Refused : WebBlockStates.Listed, entry.State);
        Assert.Equal(cloudflare ? CloudflareRanges.Reason : null, entry.Reason);
        Assert.Equal(!cloudflare, set.RuleAddresses().Contains(address));
        Assert.Contains("203.0.113.7", set.RuleAddresses());
    }

    /// <summary>A more precise reason, such as the operator's allow-list, is the one shown.</summary>
    [Fact]
    public void TheCallersReasonComesBeforeCloudflares()
    {
        var set = Build([Finding("104.16.0.9"), Finding("104.16.0.9", "/.git/config")], refuse: _ => "on the allow-list (104.16.0.9)");
        Assert.Equal("on the allow-list (104.16.0.9)", Only(set, "104.16.0.9").Reason);
    }

    [Fact]
    public void AProxiedSiteAProtectedAddressAndAnOldRequestNeverCount()
    {
        var set = Build([
            Finding("203.0.113.30", "/.env", proxied: true), Finding("203.0.113.30", "/.git/config", proxied: true),
            Finding("10.0.0.5", "/.env", protection: "a private range"), Finding("10.0.0.5", "/.git/config", protection: "a private range"),
            Finding("203.0.113.31", "/.env", hoursAgo: 24 * 8), Finding("203.0.113.31", "/.git/config", hoursAgo: 24 * 9),
        ]);

        Assert.Empty(set.Entries);
    }

    /// <summary>
    /// A finding keeps the mark it was written with. A site put behind a proxy later would still count its earlier requests
    /// for the whole window, and its proxy's address could be listed: so a site behind a proxy now never counts.
    /// </summary>
    [Theory]
    [InlineData(true, null)]
    [InlineData(false, "[\"SHOP-FOUR.example\"]")]
    public void ASiteBehindAProxyNowNeverCountsItsEarlierRequestsEither(bool markedBySensor, string? setting)
    {
        WebFinding[] findings = [
            Finding("198.51.100.20", "/.env", site: 4), Finding("198.51.100.20", "/.git/config", site: 4),
            Finding("203.0.113.40", "/.env", site: 5), Finding("203.0.113.40", "/.git/config", site: 5),
        ];
        WebSiteState[] sites = [
            new(4, "shop-four.example", "collected", null, null, markedBySensor, Now),
            new(5, "blog-five.example", "collected", null, null, false, Now),
        ];

        var set = Build(findings, sites: sites, proxiedSetting: setting);

        Assert.DoesNotContain(set.Entries, entry => entry.Address == "198.51.100.20");
        Assert.Equal(WebBlockStates.Listed, Only(set, "203.0.113.40").State);
        Assert.Equal(1, set.ProxiedSites);
    }

    [Fact]
    public void WithoutAProxiedSiteEveryEarlierRequestStillCounts()
    {
        var set = Build([Finding("198.51.100.20", "/.env", site: 4), Finding("198.51.100.20", "/.git/config", site: 4)],
            sites: [new(4, "shop-four.example", "collected", null, null, false, Now)], proxiedSetting: "[\"other.example\"]");

        Assert.Equal(WebBlockStates.Listed, Only(set, "198.51.100.20").State);
        Assert.Equal(0, set.ProxiedSites);
    }

    [Fact]
    public void ARefusedAddressIsShownWithItsReasonAndNeverReachesTheRule()
    {
        var set = Build([Finding("203.0.113.7", "/.env"), Finding("203.0.113.7", "/.git/config")],
            refuse: network => network.BaseAddress.Equals(IPAddress.Parse("203.0.113.7")) ? "in your allow-list" : null,
            inRule: _ => true);

        var entry = Only(set, "203.0.113.7");
        Assert.Equal(WebBlockStates.Refused, entry.State);
        Assert.Equal("in your allow-list", entry.Reason);
        Assert.True(entry.InRule);
        Assert.Empty(set.RuleAddresses());
    }

    [Fact]
    public void TheMinimumIsNeverBelowTwoWhateverTheOptionsSay()
    {
        var set = Build([Finding("203.0.113.7")], WebBlockOptions.Default with { MinRequests = 1 });

        Assert.Equal(WebBlockStates.Watching, Only(set, "203.0.113.7").State);
        Assert.Equal(2, set.Options.MinRequests);
    }

    // ---------------------------------------------------------------------------------------------
    //  The line that fills the rule
    // ---------------------------------------------------------------------------------------------

    [Fact]
    public void TheApplyLineCreatesOrRefillsOneRuleLimitedToTheWebPorts()
    {
        var commands = ProposalCommands.ForWebRule(["203.0.113.7", "2001:db8::7", "203.0.113.7"], Now, 90, 7);

        Assert.Equal(2, commands.Addresses);
        Assert.StartsWith("$wpshieldWeb = @('203.0.113.7','2001:db8::7'); ", commands.Apply, StringComparison.Ordinal);
        Assert.Contains("if (Get-NetFirewallRule -DisplayName 'WPShield web' -ErrorAction SilentlyContinue)", commands.Apply, StringComparison.Ordinal);
        Assert.Contains("{ Set-NetFirewallRule -DisplayName 'WPShield web' -Direction Inbound -Action Block -Protocol TCP -LocalPort 80,443 -Profile Any -RemoteAddress $wpshieldWeb",
            commands.Apply, StringComparison.Ordinal);
        Assert.Contains("else { New-NetFirewallRule -DisplayName 'WPShield web' -Group 'WPShield' -Direction Inbound -Action Block -Protocol TCP -LocalPort 80,443",
            commands.Apply, StringComparison.Ordinal);
        // Refilling never touches the switch: the operator's on or off survives every apply.
        Assert.DoesNotContain("-Enabled", commands.Apply, StringComparison.Ordinal);
        Assert.Equal(new DateOnly(2027, 3, 10), ProposalCommands.ReviewDateIn(commands.Apply));
        Assert.Equal("Enable-NetFirewallRule -DisplayName 'WPShield web'", commands.On);
        Assert.Equal("Disable-NetFirewallRule -DisplayName 'WPShield web'", commands.Off);
        Assert.Equal("Remove-NetFirewallRule -DisplayName 'WPShield web'", commands.Remove);
    }

    [Fact]
    public void AnEmptyListIsNeverWrittenBecauseItWouldBlockEveryAddress()
    {
        var error = Assert.Throws<ArgumentException>(() => ProposalCommands.ForWebRule([], Now, 90, 7));
        Assert.Contains("blocks every address", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("203.0.113.0/24")]
    [InlineData("*")]
    [InlineData("Any")]
    [InlineData("203.0.113.7'); Remove-NetFirewallRule -All; ('")]
    [InlineData("::ffff:203.0.113.7")]
    [InlineData("")]
    public void OnlySingleCanonicalAddressesReachTheLine(string address)
    {
        Assert.Throws<ArgumentException>(() => ProposalCommands.ForWebRule(["198.51.100.4", address], Now, 90, 7));
    }

    [Fact]
    public void TheRuleHoldsAtMostAThousandAddresses()
    {
        var addresses = Enumerable.Range(0, WebBlockRule.MaxAddresses + 1).Select(i => $"203.0.{i / 256}.{i % 256}").ToArray();

        Assert.Throws<ArgumentException>(() => ProposalCommands.ForWebRule(addresses, Now, 90, 7));
        Assert.Equal(WebBlockRule.MaxAddresses, ProposalCommands.ForWebRule(addresses[..^1], Now, 90, 7).Addresses);
    }

    // ---------------------------------------------------------------------------------------------
    //  The rule, read back
    // ---------------------------------------------------------------------------------------------

    private static FirewallRule Rule(string name, bool enabled = true, string? ports = "80,443", int protocol = 6, string? remote = "203.0.113.7,203.0.113.8",
        bool allow = false) =>
        new(enabled, true, allow, protocol, ports, remote, 7, null, name, Group: "WPShield");

    [Fact]
    public void TheRuleIsReadBackWithItsSwitchAndItsShape()
    {
        Assert.Null(WebBlockRule.Read(null));
        Assert.False(WebBlockRule.Read([Rule("WPShield block 203.0.113.7")])!.Exists);

        var on = WebBlockRule.Read([Rule("wpshield WEB")])!;
        Assert.True(on.Exists);
        Assert.True(on.Enabled);
        Assert.Equal(2, on.Addresses);
        Assert.True(on.Shaped);

        Assert.False(WebBlockRule.Read([Rule("WPShield web", enabled: false)])!.Enabled);
        Assert.False(WebBlockRule.Read([Rule("WPShield web", ports: "80,443,3389")])!.Shaped);
        Assert.False(WebBlockRule.Read([Rule("WPShield web", protocol: ExposureVerdicts.ProtocolAny, ports: null)])!.Shaped);

        Assert.True(WebBlockRule.Holds([Rule("WPShield web", enabled: false)], IPNetwork.Parse("203.0.113.8/32")));
        Assert.False(WebBlockRule.Holds([Rule("WPShield web")], IPNetwork.Parse("198.51.100.4/32")));
        // A rule with no remote address is "every address" to the firewall; it is never read as holding one on the list.
        Assert.False(WebBlockRule.Holds([Rule("WPShield web", remote: null)], IPNetwork.Parse("198.51.100.4/32")));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("203.0.113.7,Any")]
    public void ARuleThatBlocksEveryAddressIsReportedAsSuchAndNeverAsHoldingTheList(string? remote)
    {
        var state = WebBlockRule.Read([Rule("WPShield web", remote: remote)])!;

        Assert.True(state.EveryAddress);
        Assert.False(WebBlockRule.Holds([Rule("WPShield web", remote: remote)], IPNetwork.Parse("203.0.113.7/32")));
        // Switched off, it blocks nothing, and is not reported as blocking everything.
        Assert.False(WebBlockRule.Read([Rule("WPShield web", enabled: false, remote: remote)])!.EveryAddress);
        Assert.False(WebBlockRule.Read([Rule("WPShield web")])!.EveryAddress);
    }

    [Fact]
    public void TheWebSettingsComeFromTheCatalogWithTheirDefaults()
    {
        Assert.True(SettingCatalog.All.ContainsKey(ProposalSettings.WebDays));
        Assert.True(SettingCatalog.All.ContainsKey(ProposalSettings.WebMinRequests));
        Assert.NotNull(SettingCatalog.All[ProposalSettings.WebMinRequests].Validate(System.Text.Json.Nodes.JsonValue.Create(1)));

        using (EvidenceStore.OpenForWriting(DbPath)) { }
        using var store = EvidenceStore.OpenReadOnly(DbPath);
        Assert.Equal(WebBlockOptions.Default, ProposalSettings.ReadWeb(new EvidenceSettings(store)));
    }
}
