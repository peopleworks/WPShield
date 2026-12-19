using System.Net;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>The block action of ADR 0015 against a firewall in memory. Synthetic RFC 5737 and RFC 3849 addresses only.</summary>
public sealed class FirewallBlockerTests
{
    private const string Attacker = "203.0.113.7";

    private static BlockRequest[] Asked(params string[] targets) => [.. targets.Select(target => new BlockRequest(target))];

    [Theory]
    [InlineData("203.0.113.7")]
    [InlineData("203.0.113.0/24")]
    public void ABlockIsOneWholeInboundRuleOfItsOwnInTheGroup(string target)
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();

        var outcome = blocker.Block(blocker.Plan([new BlockRequest(target, Logons: 1284, First: FakeFirewall.Now.AddDays(-3), Last: FakeFirewall.Now)]));

        Assert.Equal(BlockStatus.Done, Assert.Single(outcome.Results).Status);
        var rule = Assert.Single(firewall.Rules);
        Assert.Equal("WPShield block " + target, rule.Name);
        Assert.Equal(ProposalCommands.Group, rule.Group);
        Assert.Equal("WPShield desktop: 1284 failed logons 2026-12-09..2026-12-12; blocked by the operator 2026-12-12; review by 2027-03-12", rule.Description);
        Assert.Equal(new DateOnly(2027, 3, 12), ProposalCommands.ReviewDateIn(rule.Description));
        Assert.True(outcome.Blocks!.For(target)!.Done);
    }

    /// <summary>The marks come from the same index every view uses, read live: a row is muted the moment its block is proved.</summary>
    [Fact]
    public void ABlockedNetworkMarksItsAddresses()
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();

        var outcome = blocker.Block(blocker.Plan(Asked("203.0.113.0/24")));

        Assert.True(outcome.Blocks!.For(Attacker)!.Done);
        Assert.Null(outcome.Blocks.For("198.51.100.7"));
        Assert.Equal(BlockReason.AlreadyBlocked, Assert.Single(blocker.Plan(Asked(Attacker)).Items).Why);
    }

    [Theory]
    [InlineData("not an address", BlockReason.NotATarget)]
    [InlineData("", BlockReason.NotATarget)]
    [InlineData("*", BlockReason.NotATarget)]
    [InlineData("203.0.113.9/24", BlockReason.NotATarget)]
    [InlineData("203.0.0.0/16", BlockReason.TooWide)]
    [InlineData("0.0.0.0/0", BlockReason.TooWide)]
    [InlineData("2001:db8::/48", BlockReason.TooWide)]
    [InlineData("127.0.0.1", BlockReason.Protected)]
    [InlineData("10.1.2.3", BlockReason.Protected)]
    [InlineData("192.0.2.10", BlockReason.Protected)]
    [InlineData("192.0.2.0/24", BlockReason.Protected)]
    public void WhatMustNeverBeBlockedIsRefusedAndNothingIsWritten(string target, object why)
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();

        var plan = blocker.Plan(Asked(target));

        var item = Assert.Single(plan.Items);
        Assert.Equal(BlockVerdict.Refused, item.Verdict);
        Assert.Equal((BlockReason)why, item.Why);
        Assert.Empty(blocker.Block(plan).Results);
        Assert.Empty(firewall.Writes);
    }

    [Fact]
    public void TheAllowListRefusesAnAddressAndItsNetwork()
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker(settings: () => new(new DefenseOptions { Allow = [AddressRanges.Single(IPAddress.Parse(Attacker))] }, [], 90));

        Assert.All(blocker.Plan(Asked(Attacker, "203.0.113.0/24")).Items, item => Assert.Equal(BlockReason.Protected, item.Why));
    }

    /// <summary>A block rule wins over an allow rule, so a /24 holding the operator's own session would cut it.</summary>
    [Fact]
    public void ATargetWithARemoteDesktopSessionIsRefusedAndSoIsEverythingWhenNobodyCouldLook()
    {
        var me = IPAddress.Parse("203.0.113.200");
        var connected = new FakeFirewall().Blocker(() => RemoteDesktopSnapshot.Of([me]), RemoteDesktopLogons.Of([me], [me]));
        Assert.Equal(BlockReason.Protected, Assert.Single(connected.Plan(Asked("203.0.113.0/24")).Items).Why);
        Assert.Equal(BlockVerdict.Ready, Assert.Single(connected.Plan(Asked(Attacker)).Items).Verdict);

        var blind = new FakeFirewall().Blocker(() => RemoteDesktopSnapshot.Unreadable("access-denied"));
        Assert.Equal(BlockReason.Protected, Assert.Single(blind.Plan(Asked(Attacker)).Items).Why);
    }

    /// <summary>The confirmation can stay open while the operator's colleague connects: what was ready is checked again.</summary>
    [Fact]
    public void ASessionThatOpensWhileTheConfirmationIsOpenStopsTheBlock()
    {
        var firewall = new FakeFirewall();
        var attacker = IPAddress.Parse(Attacker);
        var open = false;
        var blocker = firewall.Blocker(() => RemoteDesktopSnapshot.Of(open ? [attacker] : []), RemoteDesktopLogons.Of([attacker], [attacker]));
        var plan = blocker.Plan(Asked(Attacker));
        Assert.Single(plan.Ready);

        open = true;
        var outcome = blocker.Block(plan);

        Assert.Equal(BlockStatus.Skipped, Assert.Single(outcome.Results).Status);
        Assert.Empty(firewall.Writes);
    }

    /// <summary>Somebody got in from there: it may be the operator at home, or it may be the attacker. Either way it must be said.</summary>
    [Fact]
    public void AnEarlierRemoteDesktopLogonIsSaidAndAnUnreadableRecordIsNeverNone()
    {
        var before = new FakeFirewall().Blocker(logons: RemoteDesktopLogons.Of([IPAddress.Parse(Attacker)], []));
        Assert.True(Assert.Single(before.Plan(Asked("203.0.113.0/24")).Items).LoggedOnBefore);

        var unknown = new FakeFirewall().Blocker(logons: RemoteDesktopLogons.Unusable("log-too-short")).Plan(Asked(Attacker));
        Assert.Equal("log-too-short", unknown.LogonsUnknown);
        Assert.False(Assert.Single(unknown.Items).LoggedOnBefore);
    }

    [Fact]
    public void WithoutElevationTheRulesOrTheAllowListNothingIsReady()
    {
        var firewall = new FakeFirewall();
        Assert.Equal(BlockProblem.NotElevated, firewall.Blocker(elevated: false).Plan(Asked(Attacker)).Problem);
        Assert.Equal(BlockProblem.SettingsUnreadable, firewall.Blocker(settings: () =>
            throw new EvidenceAccessException(EvidenceProblem.AccessDenied, "denied")).Plan(Asked(Attacker)).Problem);

        firewall.Problem = "firewall-unreadable: COMException";
        Assert.Equal(BlockProblem.FirewallUnreadable, firewall.Blocker().Plan(Asked(Attacker)).Problem);
        Assert.Equal(BlockProblem.FirewallUnreadable, firewall.Blocker().PlanRemoval(Asked(Attacker)).Problem);
        Assert.Empty(firewall.Writes);
    }

    /// <summary>
    /// The worst outcome there is: a block rule that kept no address blocks everybody. Whatever Windows kept, a rule that is
    /// not exactly the one asked for is removed at once and reported as failed.
    /// </summary>
    [Theory]
    [InlineData("*")]
    [InlineData("")]
    [InlineData("203.0.113.0/24")]
    [InlineData("203.0.113.7,198.51.100.1")]
    public void ARuleThatIsNotExactlyWhatWasAskedIsRemoved(string kept)
    {
        var firewall = new FakeFirewall { Keep = rule => rule with { RemoteAddresses = kept } };
        var blocker = firewall.Blocker();

        var result = Assert.Single(blocker.Block(blocker.Plan(Asked(Attacker))).Results);

        Assert.Equal((BlockStatus.Failed, "not-as-written"), (result.Status, result.Error));
        Assert.Empty(firewall.Rules);
        Assert.Equal(["add WPShield block " + Attacker, "remove WPShield block " + Attacker], firewall.Writes);
    }

    [Fact]
    public void ARuleOutsideTheGroupOrLimitedIsNotDone()
    {
        Func<FirewallRule, FirewallRule>[] changes = [rule => rule with { Group = null }, rule => rule with { Enabled = false },
            rule => rule with { Allow = true }, rule => rule with { Inbound = false }, rule => rule with { Protocol = 6 },
            rule => rule with { Profiles = 1 }, rule => rule with { LocalPorts = "3389" }];
        foreach (var change in changes)
        {
            var firewall = new FakeFirewall { Keep = change };
            var blocker = firewall.Blocker();
            Assert.Equal(BlockStatus.Failed, Assert.Single(blocker.Block(blocker.Plan(Asked(Attacker))).Results).Status);
            Assert.Empty(firewall.Rules);
        }
    }

    [Fact]
    public void ARefusalByWindowsIsAFailureThatLeftNothing()
    {
        var firewall = new FakeFirewall { AddDenied = true };
        var blocker = firewall.Blocker();

        var result = Assert.Single(blocker.Block(blocker.Plan(Asked(Attacker))).Results);

        Assert.Equal(BlockStatus.Failed, result.Status);
        Assert.Equal("UnauthorizedAccessException 0x80070005", result.Error);
    }

    /// <summary>What could not be read back is never called done, and the operator is told to look.</summary>
    [Fact]
    public void ABlockNobodyCouldReadBackIsUnknownNeverDone()
    {
        var firewall = new FakeFirewall();
        // Two reads before the write: the plan shown and the plan checked again. After it, the firewall stops answering.
        firewall.OnRead = reads => firewall.Problem = reads > 2 ? "firewall-unreadable: COMException" : null;
        var blocker = firewall.Blocker();

        var outcome = blocker.Block(blocker.Plan(Asked(Attacker)));

        Assert.Equal(BlockStatus.Unknown, Assert.Single(outcome.Results).Status);
        Assert.Contains("remove WPShield block " + Attacker, firewall.Writes);
        Assert.Null(outcome.Blocks);
    }

    [Fact]
    public void ANameAlreadyTakenIsNeverOverwritten()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.Add(FakeFirewall.Blocking("wpshield BLOCK " + Attacker, Attacker) with { Enabled = false });
        var blocker = firewall.Blocker();

        Assert.Equal(BlockReason.NameTaken, Assert.Single(blocker.Plan(Asked(Attacker)).Items).Why);
    }

    /// <summary>
    /// How many rules WPShield keeps to mark the tables is its own bound. An attacker past it is still blocked, checked and
    /// undone against the firewall itself, and the confirmation says a table may not show it.
    /// </summary>
    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, true)]
    [InlineData(25, true)]
    public void HowManyRulesThereAreNeverRefusesABlock(int past, bool unmarked)
    {
        var firewall = new FakeFirewall();
        for (var i = 0; i < HostFacts.MaxBlockRules + past; i++)
        {
            var address = $"198.18.{i / 250}.{i % 250}";
            firewall.Rules.Add(FakeFirewall.Blocking("WPShield block " + address, address));
        }
        var blocker = firewall.Blocker();

        var plan = blocker.Plan(Asked(Attacker));
        Assert.Equal((BlockVerdict.Ready, unmarked), (Assert.Single(plan.Items).Verdict, plan.Unmarked));
        var blocked = blocker.Block(plan);
        Assert.Equal(BlockStatus.Done, Assert.Single(blocked.Results).Status);
        Assert.True(blocked.Blocks!.Complete && blocked.Blocks.For(Attacker)!.Done);
        Assert.Equal(BlockReason.AlreadyBlocked, Assert.Single(blocker.Plan(Asked(Attacker)).Items).Why);

        // A wider rule among the last ones is found too: nothing is called free because of how many there are.
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield office list", "198.51.100.0/255.255.255.0"));
        Assert.Equal(BlockReason.AlreadyBlocked, Assert.Single(blocker.Plan(Asked("198.51.100.9")).Items).Why);
        Assert.Equal(BlockReason.HeldByAnotherRule, Assert.Single(blocker.PlanRemoval(Asked("198.51.100.9")).Items).Why);

        Assert.Equal(BlockStatus.Done, Assert.Single(blocker.Remove(blocker.PlanRemoval(Asked(Attacker))).Results).Status);
        Assert.DoesNotContain(firewall.Rules, rule => rule.Name == "WPShield block " + Attacker);
    }

    [Fact]
    public void OneConfirmationCoversABoundedNumberOfDistinctTargets()
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();
        Assert.Single(blocker.Plan(Asked(Attacker, Attacker, "::ffff:" + Attacker)).Items);
        Assert.Equal(FirewallBlocker.MaxTargets, blocker.Plan(Asked([.. Enumerable.Range(1, 80).Select(i => "203.0.113." + i)])).Items.Count);
    }

    /// <summary>The web rule holds an address on TCP 80 and 443 only: Remote Desktop and SQL Server are still open to it.</summary>
    [Fact]
    public void AnAddressInTheWebRuleCanStillBeBlockedWhole()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.Add(FakeFirewall.Blocking(WebBlockRule.Name, Attacker) with { Protocol = 6, LocalPorts = "80,443" });

        Assert.Equal(BlockVerdict.Ready, Assert.Single(firewall.Blocker().Plan(Asked(Attacker)).Items).Verdict);
    }

    [Fact]
    public void AFirewallThatIsOffInTheActiveProfileIsSaid()
    {
        Assert.True(new FakeFirewall { Disabled = FakeFirewall.Public }.Blocker().Plan(Asked(Attacker)).FirewallOff);
        Assert.False(new FakeFirewall { Disabled = 1 }.Blocker().Plan(Asked(Attacker)).FirewallOff);
    }

    [Fact]
    public void RemovingTakesAwayOnlyTheRuleMadeForTheTarget()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield block " + Attacker, Attacker + "/255.255.255.255"));
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield block 203.0.113.0/24", "203.0.113.0/255.255.255.0"));
        firewall.Rules.Add(FakeFirewall.Blocking("Someone else", "198.51.100.1") with { Group = null });
        var blocker = firewall.Blocker();

        var result = Assert.Single(blocker.Remove(blocker.PlanRemoval(Asked(Attacker))).Results);

        Assert.Equal(BlockStatus.Done, result.Status);
        Assert.Equal("WPShield block 203.0.113.0/24", result.StillBlockedBy);
        Assert.Equal(["WPShield block 203.0.113.0/24", "Someone else"], firewall.Rules.Select(rule => rule.Name));
    }

    /// <summary>A rule of the operator's that holds many addresses is theirs to edit: removing it would unblock all of them.</summary>
    [Fact]
    public void ARuleThatHoldsOthersTooIsNeverRemoved()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield list", Attacker + ",198.51.100.1"));
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield block 198.51.100.2", "198.51.100.2,198.51.100.3"));
        var blocker = firewall.Blocker();

        Assert.All(blocker.PlanRemoval(Asked(Attacker, "198.51.100.2")).Items, item => Assert.Equal(BlockReason.HeldByAnotherRule, item.Why));
        Assert.Equal(BlockReason.NotBlocked, Assert.Single(blocker.PlanRemoval(Asked("203.0.113.99")).Items).Why);
        Assert.Empty(firewall.Writes);
    }

    /// <summary>
    /// The action reads outbound rules too, to find every rule with a name. One that blocks traffic <i>to</i> the attacker stops
    /// nothing that comes from it, so it must never pass for a block.
    /// </summary>
    [Fact]
    public void AnOutboundRuleIsNeverABlock()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield outbound", "203.0.113.0/24") with { Inbound = false });
        var blocker = firewall.Blocker();

        Assert.Equal(BlockVerdict.Ready, Assert.Single(blocker.Plan(Asked(Attacker)).Items).Verdict);
        Assert.Null(blocker.Now()!.For(Attacker));
        Assert.Equal(BlockReason.NotBlocked, Assert.Single(blocker.PlanRemoval(Asked(Attacker)).Items).Why);
    }

    /// <summary>Windows removes by name whatever the direction, so an outbound namesake makes the name ambiguous.</summary>
    [Fact]
    public void TwoRulesWithTheNameAreLeftForTheOperator()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield block " + Attacker, Attacker));
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield block " + Attacker, Attacker) with { Inbound = false });

        Assert.Equal(BlockReason.Ambiguous, Assert.Single(firewall.Blocker().PlanRemoval(Asked(Attacker)).Items).Why);
    }

    [Fact]
    public void ARemovalWindowsRefusesSaysTheRuleIsStillThere()
    {
        var firewall = new FakeFirewall { RemoveDenied = true };
        firewall.Rules.Add(FakeFirewall.Blocking("WPShield block " + Attacker, Attacker));
        var blocker = firewall.Blocker();

        var result = Assert.Single(blocker.Remove(blocker.PlanRemoval(Asked(Attacker))).Results);

        Assert.Equal((BlockStatus.Failed, "COMException 0x80070005"), (result.Status, result.Error));
        Assert.Single(firewall.Rules);
    }

    /// <summary>A label and everything else an attacker or an operator typed stays out of the rule.</summary>
    [Fact]
    public void TheDescriptionCarriesNumbersAndDatesOnly()
    {
        var text = FirewallBlocker.Describe(new("203.0.113.0/24", "office\"; evil", 12, 5, FakeFirewall.Now, FakeFirewall.Now, 3), FakeFirewall.Now, 30);

        Assert.Equal("WPShield desktop: 12 failed logons and 5 web attack signals and 3 of its addresses attacking 2026-12-12..2026-12-12; " +
            "blocked by the operator 2026-12-12; review by 2027-01-11", text);
        Assert.Equal("WPShield desktop: blocked by the operator 2026-12-12; review by 2027-01-11",
            FirewallBlocker.Describe(new(Attacker, "label"), FakeFirewall.Now, 30));
    }
}
