using System.Net;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// Applying the web block list to <c>WPShield web</c> (ADR 0015, amendment 1), over a firewall in memory: what is written,
/// what is refused, and what is left in force when something fails half way. Documentation addresses only.
/// </summary>
public sealed class FirewallWebRuleTests
{
    internal const string Old = "203.0.113.7";
    internal const string Both = "203.0.113.8";
    internal const string New = "198.51.100.20";
    internal const string NewV6 = "2001:db8::7";

    internal static FirewallRule Held(string remote = Old + "/255.255.255.255," + Both + "/255.255.255.255", bool enabled = true) =>
        new(enabled, true, false, 6, "80,443", remote, int.MaxValue, null, WebBlockRule.Name, Group: ProposalCommands.Group, Description: "earlier");

    internal static Func<ProposalsCommand.WebBlockView> Listed(params string[] addresses) => () => View(addresses, []);

    private static ProposalsCommand.WebBlockView View(string[] listed, string[] refused, bool gap = false)
    {
        var now = FakeFirewall.Now;
        WebBlockEntry Entry(string address, string state) => new(address, state, state == WebBlockStates.Refused ? "on the allow-list" : null, 4, 3, 2,
            now.AddDays(-1), now.AddHours(-1), ["EXPOSE-PATH-001"], false);
        return new(new(now, now.AddDays(-7), WebBlockOptions.Default,
            [.. listed.Select(address => Entry(address, WebBlockStates.Listed)), .. refused.Select(address => Entry(address, WebBlockStates.Refused))],
            gap ? [new EvidenceCoverage("web", now.AddDays(-7), now.AddDays(-6), "gap", null)] : [], false), null, null);
    }

    private static FirewallRule Web(FakeFirewall firewall) => Assert.Single(firewall.Rules, WebBlockRule.Is);

    [Fact]
    public void TheFirstTimeTheRuleIsCreatedSwitchedOnWithExactlyTheList()
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();

        var plan = blocker.PlanWeb(Listed(New, NewV6));
        Assert.True(plan.Ready);
        Assert.Equal((false, true), (plan.Exists, plan.Enabled));
        Assert.Equal([New, NewV6], plan.Added);
        Assert.Empty(plan.Leaving);
        Assert.Empty(firewall.Writes);

        var outcome = blocker.ApplyWeb(plan, Listed(New, NewV6));

        Assert.Equal((BlockStatus.Done, 0, null), (outcome.Status, outcome.LeftOut, outcome.Error));
        Assert.Equal([$"prepare web on {New},{NewV6}", "add web"], firewall.Writes);
        Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [New, NewV6]));
        Assert.Contains("2 addresses", Web(firewall).Description, StringComparison.Ordinal);
        Assert.NotNull(ProposalCommands.ReviewDateIn(Web(firewall).Description));
        // Limited to the web ports, so the tables show it as such and never as a whole block.
        Assert.False(outcome.Blocks!.For(New)!.Done);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AnExistingRuleIsReplacedAndKeepsItsSwitch(bool enabled)
    {
        var firewall = new FakeFirewall { Rules = { Held(enabled: enabled) } };
        var blocker = firewall.Blocker();

        var plan = blocker.PlanWeb(Listed(Both, New));
        Assert.Equal([New], plan.Added);
        Assert.Equal([Old], plan.Leaving);
        Assert.Equal(enabled, plan.Enabled);

        var outcome = blocker.ApplyWeb(plan, Listed(Both, New));

        Assert.Equal(BlockStatus.Done, outcome.Status);
        // Built and checked before the old one goes, so a list Windows refuses costs nothing.
        Assert.Equal([$"prepare web {(enabled ? "on" : "off")} {Both},{New}", "remove " + WebBlockRule.Name, "add web"], firewall.Writes);
        Assert.Equal(enabled, Web(firewall).Enabled);
        Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [New, Both]));
    }

    [Fact]
    public void ARuleThatAlreadyHoldsTheListIsLeftAlone()
    {
        var firewall = new FakeFirewall { Rules = { Held() } };
        var plan = firewall.Blocker().PlanWeb(Listed(Both, Old));

        Assert.True(plan.Current);
        Assert.Equal(BlockStatus.Skipped, firewall.Blocker().ApplyWeb(plan, Listed(Both, Old)).Status);
        Assert.Empty(firewall.Writes);
    }

    [Fact]
    public void OnlyWhatWasShownAndStillQualifiesIsWritten()
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();
        var plan = blocker.PlanWeb(Listed(Old, New));

        // A moment later one opened a Remote Desktop session and another address appeared.
        var outcome = blocker.ApplyWeb(plan, () => View([New, Both], [Old]));

        Assert.Equal((BlockStatus.Done, 1), (outcome.Status, outcome.LeftOut));
        Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [New]));
    }

    [Fact]
    public void AnEmptyListNeverReachesTheFirewall()
    {
        var firewall = new FakeFirewall { Rules = { Held() } };
        var blocker = firewall.Blocker();

        Assert.Equal(WebRuleProblem.NothingListed, blocker.PlanWeb(Listed()).Problem);

        var outcome = blocker.ApplyWeb(blocker.PlanWeb(Listed(New)), Listed(Both));
        Assert.Equal((BlockStatus.Skipped, WebRuleProblem.NothingListed), (outcome.Status, outcome.Plan.Problem));
        Assert.Empty(firewall.Writes);
        Assert.Equal(Held(), Web(firewall));
    }

    public static TheoryData<string> Refusals => ["not-elevated", "settings", "firewall", "list", "several", "outbound", "allow"];

    [Theory]
    [MemberData(nameof(Refusals))]
    public void WhatCannotBeCheckedOrIsNotOursIsRefusedAndNothingIsWritten(string world)
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();
        var list = Listed(New);
        WebRuleProblem expected;
        switch (world)
        {
            case "not-elevated":
                blocker = firewall.Blocker(elevated: false);
                expected = WebRuleProblem.NotElevated;
                break;
            case "settings":
                blocker = firewall.Blocker(settings: () => throw new EvidenceAccessException(EvidenceProblem.Unreadable, "synthetic"));
                expected = WebRuleProblem.SettingsUnreadable;
                break;
            case "firewall":
                firewall.Problem = "firewall-rule-bound";
                expected = WebRuleProblem.FirewallUnreadable;
                break;
            case "list":
                list = () => throw new InvalidOperationException("synthetic");
                expected = WebRuleProblem.ListUnreadable;
                break;
            case "several":
                firewall.Rules.AddRange([Held(), Held(New) with { Name = "wpshield WEB", Inbound = false }]);
                expected = WebRuleProblem.SeveralRules;
                break;
            case "outbound":
                firewall.Rules.Add(Held() with { Inbound = false });
                expected = WebRuleProblem.NotABlock;
                break;
            default:
                firewall.Rules.Add(Held() with { Allow = true });
                expected = WebRuleProblem.NotABlock;
                break;
        }

        Assert.Equal(expected, blocker.PlanWeb(list).Problem);
        Assert.Empty(firewall.Writes);
    }

    /// <summary>How many rules WPShield keeps to mark the tables never stops the web list from being applied.</summary>
    [Fact]
    public void HowManyRulesThereAreNeverRefusesTheWebList()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.AddRange(Enumerable.Range(0, HostFacts.MaxBlockRules).Select(i => FakeFirewall.Blocking($"WPShield block {i}", "203.0.113.1")));
        var blocker = firewall.Blocker();

        Assert.Equal(BlockStatus.Done, blocker.ApplyWeb(blocker.PlanWeb(Listed(New)), Listed(New)).Status);
        Assert.Equal([New], WebBlockRule.Named(Web(firewall).RemoteAddresses));
    }

    [Fact]
    public void ARuleThatAppearedOrWentAwayMeanwhileIsNotTouched()
    {
        var firewall = new FakeFirewall();
        var blocker = firewall.Blocker();
        var plan = blocker.PlanWeb(Listed(New));
        firewall.Rules.Add(Held(enabled: false));

        var outcome = blocker.ApplyWeb(plan, Listed(New));

        Assert.Equal((BlockStatus.Skipped, WebRuleProblem.Changed), (outcome.Status, outcome.Plan.Problem));
        Assert.Empty(firewall.Writes);
    }

    /// <summary>Somebody added an address by hand while the confirmation was open: it would leave without having been shown.</summary>
    [Fact]
    public void AnAddressTheRuleGainedMeanwhileIsNeverUnblockedUnseen()
    {
        var firewall = new FakeFirewall { Rules = { Held() } };
        var blocker = firewall.Blocker();
        var plan = blocker.PlanWeb(Listed(Both, New));
        var changed = Held(Old + "," + Both + ",203.0.113.99");
        firewall.Rules[0] = changed;

        var outcome = blocker.ApplyWeb(plan, Listed(Both, New));

        Assert.Equal((BlockStatus.Skipped, WebRuleProblem.Changed), (outcome.Status, outcome.Plan.Problem));
        Assert.Empty(firewall.Writes);
        Assert.Equal(changed, Web(firewall));
    }

    /// <summary>An address the rule holds that stopped qualifying was shown, so it leaves and is counted.</summary>
    [Fact]
    public void AHeldAddressThatStopsQualifyingLeavesAndIsCounted()
    {
        var firewall = new FakeFirewall { Rules = { Held() } };
        var blocker = firewall.Blocker();

        var outcome = blocker.ApplyWeb(blocker.PlanWeb(Listed(Old, Both, New)), () => View([Both, New], [Old]));

        Assert.Equal((BlockStatus.Done, 1), (outcome.Status, outcome.LeftOut));
        Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [Both, New]));
    }

    [Theory]
    [InlineData("*")]
    [InlineData("")]
    [InlineData("Any")]
    public void ARuleThatBlocksEverybodyIsReplacedByTheListAndNeverPutBack(string remote)
    {
        var firewall = new FakeFirewall { Rules = { Held(remote) } };
        var blocker = firewall.Blocker();
        var plan = blocker.PlanWeb(Listed(New));
        Assert.True(plan.EveryAddress);
        Assert.Empty(plan.Leaving);

        firewall.AddDenied = true;
        var failed = blocker.ApplyWeb(plan, Listed(New));
        Assert.Equal((BlockStatus.Failed, false), (failed.Status, failed.Restored));
        Assert.Empty(firewall.Rules);

        firewall.AddDenied = false;
        Assert.Equal(BlockStatus.Done, blocker.ApplyWeb(blocker.PlanWeb(Listed(New)), Listed(New)).Status);
        Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [New]));
    }

    [Fact]
    public void AListWindowsRefusesLeavesTheEarlierRuleInPlace()
    {
        var firewall = new FakeFirewall { Rules = { Held() }, WebRefused = true };
        var blocker = firewall.Blocker();

        var outcome = blocker.ApplyWeb(blocker.PlanWeb(Listed(New)), Listed(New));

        Assert.Equal((BlockStatus.Failed, true), (outcome.Status, outcome.Kept));
        Assert.DoesNotContain("remove " + WebBlockRule.Name, firewall.Writes);
        Assert.Equal(Held(), Web(firewall));
    }

    [Fact]
    public void ARuleThatCannotBeRemovedIsNotJoinedByASecondOne()
    {
        var firewall = new FakeFirewall { Rules = { Held() }, RemoveDenied = true };
        var blocker = firewall.Blocker();

        var outcome = blocker.ApplyWeb(blocker.PlanWeb(Listed(New)), Listed(New));

        Assert.Equal((BlockStatus.Failed, true), (outcome.Status, outcome.Kept));
        Assert.Contains("0x80070005", outcome.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("add web", firewall.Writes);
        Assert.Equal(Held(), Web(firewall));
    }

    /// <summary>Whatever Windows does with the new rule, nobody is left outside: the earlier rule is back, or there is none.</summary>
    [Theory]
    [InlineData("lost")]
    [InlineData("everybody")]
    [InlineData("fewer")]
    [InlineData("all-ports")]
    [InlineData("switched-off")]
    public void ARuleThatIsNotAsWrittenIsTakenOutAndTheEarlierOneComesBack(string kept)
    {
        var firewall = new FakeFirewall { Rules = { Held() } };
        firewall.KeepWeb.Add(rule => kept switch
        {
            "lost" => null,
            "everybody" => rule with { RemoteAddresses = "*" },
            "fewer" => rule with { RemoteAddresses = New },
            "all-ports" => rule with { Protocol = 256, LocalPorts = "*" },
            _ => rule with { Enabled = false }
        });
        firewall.KeepWeb.Add(rule => rule);
        var blocker = firewall.Blocker();

        var outcome = blocker.ApplyWeb(blocker.PlanWeb(Listed(New, Both)), Listed(New, Both));

        Assert.Equal((BlockStatus.Failed, true), (outcome.Status, outcome.Restored));
        var back = Web(firewall);
        Assert.True(back.Enabled && WebBlockRule.HoldsExactly(back.RemoteAddresses, [Old, Both]));
        Assert.Equal("earlier", back.Description);
    }

    /// <summary>An earlier rule that held a network by hand is not a web list, so it is not written again.</summary>
    [Fact]
    public void AnEarlierRuleWithAnythingButAddressesIsShownAsLeavingAndNotRewritten()
    {
        var firewall = new FakeFirewall { Rules = { Held("198.51.100.0/255.255.255.0," + Old) } };
        var blocker = firewall.Blocker();
        var plan = blocker.PlanWeb(Listed(Old, New));
        Assert.Equal(["198.51.100.0/255.255.255.0"], plan.Leaving);

        firewall.AddDenied = true;
        var outcome = blocker.ApplyWeb(plan, Listed(Old, New));

        Assert.Equal((BlockStatus.Failed, false, false), (outcome.Status, outcome.Restored, outcome.Kept));
        Assert.Empty(firewall.Rules);
    }

    /// <summary>The firewall stops answering at each read in turn: what cannot be proved is said to be unknown, never done.</summary>
    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void AFirewallThatStopsAnsweringIsNeverCalledDone(int failingFrom)
    {
        var firewall = new FakeFirewall { Rules = { Held() } };
        var blocker = firewall.Blocker();
        var plan = blocker.PlanWeb(Listed(New));
        var start = 0;
        firewall.OnRead = read =>
        {
            if (start == 0) start = read;
            firewall.Problem = read - start + 1 >= failingFrom ? "firewall-unreadable" : null;
        };
        firewall.KeepWeb.Add(_ => null);

        var outcome = blocker.ApplyWeb(plan, Listed(New));

        Assert.Equal(BlockStatus.Unknown, outcome.Status);
        Assert.Null(outcome.Blocks);
        Assert.DoesNotContain(firewall.Rules, rule => rule.Enabled && WebBlockRule.EveryAddress(rule.RemoteAddresses));
    }

    [Fact]
    public void ThePlanSaysWhatTheOperatorShouldKnowFirst()
    {
        var firewall = new FakeFirewall { Rules = { Held() }, Disabled = FakeFirewall.Public };
        var blocker = firewall.Blocker(logons: RemoteDesktopLogons.Of([IPAddress.Parse(New), IPAddress.Parse(Both)], []));

        var plan = blocker.PlanWeb(() => View([New, Both], [], gap: true));

        Assert.True(plan.FirewallOff);
        Assert.True(plan.Incomplete);
        // Only who starts being blocked now: the other one is in the rule already.
        Assert.Equal([New], plan.LoggedOnBefore);
        Assert.Equal("synthetic", firewall.Blocker(logons: RemoteDesktopLogons.Unusable("synthetic")).PlanWeb(Listed(New)).LogonsUnknown);
    }
}
