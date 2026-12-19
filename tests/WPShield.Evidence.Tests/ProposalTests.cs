using System.Net;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// ADR 0014: proposals over the engine's own decisions, the commands WPShield prints and never runs, and the operator's
/// rules read back. Synthetic RFC 5737 addresses only.
/// </summary>
public sealed class ProposalTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-proposal-tests", Guid.NewGuid().ToString("N"));
    private long record;

    public ProposalTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string DbPath => Path.Combine(directory, EvidenceStore.FileName);

    private static DecisionRecord Decision(double daysAgo, string target, string rule = DecisionRules.NonexistentAccounts,
        string action = DecisionActions.WouldBlock) =>
        new(Now.AddDays(-daysAgo), action, target, rule, DecisionActions.MonitorMode, "synthetic", "security-4625", Now.AddDays(-daysAgo).AddHours(6));

    private AuthFailure Failure(double hoursAgo, string ip) =>
        new(Now.AddHours(-hoursAgo), AttemptPairing.SecurityChannel, IPAddress.Parse(ip), null, "nobody", "unknown-account", 3, ++record);

    private ProposalSet Build(Action<EvidenceWriter> fill, ProposalOptions? options = null, Func<IPNetwork, string?>? refuse = null,
        Func<IPNetwork, string?>? blockedBy = null)
    {
        using (var writable = EvidenceStore.OpenForWriting(DbPath)) fill(new EvidenceWriter(writable));
        using var store = EvidenceStore.OpenReadOnly(DbPath);
        return new ProposalQueries(store).Build(Now, options ?? ProposalOptions.Default, refuse ?? (_ => null), blockedBy ?? (_ => null));
    }

    private static ProposalTarget Only(ProposalSet set, string target) => Assert.Single(set.Targets, t => t.Target == target);

    [Fact]
    public void ATargetIsProposedOnlyWhenItPersistedAndIsStillActive()
    {
        var set = Build(writer =>
        {
            // Persisted 9 days, decided again an hour ago: proposed.
            writer.RecordDecision(Decision(9, "203.0.113.7"));
            writer.RecordDecision(Decision(1.0 / 24, "203.0.113.7"));
            // First seen 3 days ago and still active: still observed.
            writer.RecordDecision(Decision(3, "198.51.100.4"));
            writer.RecordDecision(Decision(0.5, "198.51.100.4"));
            // Persisted, but nothing for 4 days: quiet.
            writer.RecordDecision(Decision(10, "192.0.2.9"));
            writer.RecordDecision(Decision(4, "192.0.2.9"));
            // Decided against 20 days ago only: outside the lookback, not listed.
            writer.RecordDecision(Decision(20, "192.0.2.77"));
        });

        Assert.Equal(ProposalStates.Proposed, Only(set, "203.0.113.7").State);
        Assert.Equal(ProposalStates.Candidate, Only(set, "198.51.100.4").State);
        Assert.Equal(ProposalStates.Quiet, Only(set, "192.0.2.9").State);
        Assert.DoesNotContain(set.Targets, t => t.Target == "192.0.2.77");
        Assert.Equal(Now.AddDays(-9), Only(set, "203.0.113.7").FirstDecision);
        Assert.Equal(2, Only(set, "203.0.113.7").DecisionDays);
    }

    // ---------------------------------------------------------------------------------------------
    //  Amendment 1: returners, measured over the attempts
    // ---------------------------------------------------------------------------------------------

    [Fact]
    public void ADecidedTargetThatAttackedOnSeveralDaysIsProposedEvenWhenQuiet()
    {
        // On the real host the engine is younger than the evidence, and attackers come in one-day bursts: what came
        // back shows in the stored attempts, not in the decisions.
        var set = Build(writer =>
        {
            writer.RecordDecision(Decision(4, "203.0.113.7"));
            writer.Append([Failure(24.0 * 4 + 1, "203.0.113.7"), Failure(24.0 * 6 + 1, "203.0.113.7"), Failure(24.0 * 6 + 2, "203.0.113.7")]);
            writer.RecordDecision(Decision(4, "198.51.100.4"));
            writer.Append([Failure(24.0 * 4 + 1, "198.51.100.4"), Failure(24.0 * 4 + 2, "198.51.100.4")]);
        });

        var returner = Only(set, "203.0.113.7");
        Assert.Equal(ProposalStates.Proposed, returner.State);
        Assert.Equal(2, returner.AttackDays);
        Assert.Equal("came back: attempts on 2 days", returner.Reason);
        // One burst on one day, and nothing since: quiet.
        Assert.Equal(ProposalStates.Quiet, Only(set, "198.51.100.4").State);
        Assert.Equal(1, Only(set, "198.51.100.4").AttackDays);
    }

    [Fact]
    public void AReturningNetworkIsProposedAsOneRuleWithTheDaysOfAllItsAddresses()
    {
        var set = Build(writer =>
        {
            foreach (var (address, days) in new[] { ("203.0.113.74", new[] { 1, 3 }), ("203.0.113.75", new[] { 3, 5 }) })
            {
                writer.RecordDecision(Decision(3, address));
                writer.Append([.. days.Select(d => Failure(24.0 * d + 1, address))]);
            }
        });

        var network = Only(set, "203.0.113.0/24");
        Assert.Equal(ProposalStates.Proposed, network.State);
        Assert.Equal(["203.0.113.74", "203.0.113.75"], network.Members);
        Assert.Equal(3, network.AttackDays);
    }

    [Fact]
    public void TheReturnThresholdIsASetting()
    {
        var set = Build(writer =>
        {
            writer.RecordDecision(Decision(4, "203.0.113.7"));
            writer.Append([Failure(24.0 * 4 + 1, "203.0.113.7"), Failure(24.0 * 6 + 1, "203.0.113.7")]);
        }, ProposalOptions.Default with { ReturnDays = 3 });

        Assert.Equal(ProposalStates.Quiet, Only(set, "203.0.113.7").State);
    }

    [Fact]
    public void OnlyWouldBlockDecisionsOfTheBlockingRulesCount()
    {
        var set = Build(writer =>
        {
            writer.RecordDecision(Decision(9, "203.0.113.7", action: DecisionActions.Protected));
            writer.RecordDecision(Decision(1, "203.0.113.7", action: DecisionActions.Expire));
            writer.RecordDecision(Decision(1, "198.51.100.4", DecisionRules.SharedAccount, DecisionActions.Report));
            writer.RecordDecision(Decision(1, "192.0.2.9", action: DecisionActions.Refused));
        });

        Assert.Empty(set.Targets);
    }

    [Fact]
    public void ObservingZeroDaysProposesAtTheFirstDecision()
    {
        var set = Build(writer => writer.RecordDecision(Decision(0.1, "203.0.113.7")), ProposalOptions.Default with { ObserveDays = 0 });

        Assert.Equal(ProposalStates.Proposed, Only(set, "203.0.113.7").State);
    }

    [Fact]
    public void ProposedAddressesOfOneNetworkBecomeOneProposalForTheNetwork()
    {
        var set = Build(writer =>
        {
            foreach (var address in new[] { "203.0.113.7", "203.0.113.9" })
            {
                writer.RecordDecision(Decision(8, address));
                writer.RecordDecision(Decision(0.2, address, DecisionRules.RepeatedFailures));
            }
            writer.RecordDecision(Decision(8, "198.51.100.4"));
            writer.RecordDecision(Decision(0.2, "198.51.100.4"));
            writer.Append([Failure(2, "203.0.113.7"), Failure(2, "203.0.113.9"), Failure(3, "203.0.113.9"), Failure(2, "198.51.100.4")]);
        });

        var network = Only(set, "203.0.113.0/24");
        Assert.True(network.Network);
        Assert.Equal(ProposalStates.Proposed, network.State);
        Assert.Equal(["203.0.113.7", "203.0.113.9"], network.Members);
        Assert.Equal([DecisionRules.RepeatedFailures, DecisionRules.NonexistentAccounts], network.Rules);
        Assert.Equal(3, network.Attempts);
        Assert.Equal(0.75, network.Share, 3);
        Assert.DoesNotContain(set.Targets, t => t.Target is "203.0.113.7" or "203.0.113.9");
        // One proposed address alone stays an address.
        Assert.Equal(ProposalStates.Proposed, Only(set, "198.51.100.4").State);
    }

    [Fact]
    public void ANetworkTheEngineDecidedAgainstTakesItsProposedAddressesIn()
    {
        var set = Build(writer =>
        {
            writer.RecordDecision(Decision(8, "203.0.113.0/24", DecisionRules.Network));
            writer.RecordDecision(Decision(0.2, "203.0.113.0/24", DecisionRules.Network));
            writer.RecordDecision(Decision(8, "203.0.113.7"));
            writer.RecordDecision(Decision(0.2, "203.0.113.7"));
        });

        Assert.Equal(["203.0.113.7"], Only(set, "203.0.113.0/24").Members);
        Assert.DoesNotContain(set.Targets, t => t.Target == "203.0.113.7");
    }

    [Fact]
    public void ARefusedTargetIsNeverProposedAndSaysWhy()
    {
        var set = Build(writer =>
        {
            writer.RecordDecision(Decision(9, "203.0.113.7"));
            writer.RecordDecision(Decision(0.1, "203.0.113.7"));
        }, refuse: network => network.Contains(IPAddress.Parse("203.0.113.7")) ? "on the allow-list (203.0.113.0/24)" : null);

        var target = Only(set, "203.0.113.7");
        Assert.Equal(ProposalStates.Refused, target.State);
        Assert.Equal("on the allow-list (203.0.113.0/24)", target.Reason);
        Assert.Empty(set.InState(ProposalStates.Proposed));
    }

    [Fact]
    public void ATargetAnOperatorRuleCoversIsBlockedWhateverItsState()
    {
        var set = Build(writer =>
        {
            writer.RecordDecision(Decision(9, "203.0.113.7"));
            writer.RecordDecision(Decision(4, "203.0.113.7"));
        }, blockedBy: _ => "WPShield_RDP_Block");

        var target = Only(set, "203.0.113.7");
        Assert.Equal(ProposalStates.Blocked, target.State);
        Assert.Equal("covered by your rule WPShield_RDP_Block", target.Reason);
    }

    [Fact]
    public void ProposedComeFirstThenByAttempts()
    {
        var set = Build(writer =>
        {
            foreach (var (address, failures) in new[] { ("198.51.100.4", 1), ("203.0.113.7", 3) })
            {
                writer.RecordDecision(Decision(9, address));
                writer.RecordDecision(Decision(0.1, address));
                writer.Append([.. Enumerable.Range(0, failures).Select(i => Failure(1 + i, address))]);
            }
            writer.RecordDecision(Decision(1, "192.0.2.9"));
            writer.Append([.. Enumerable.Range(0, 9).Select(i => Failure(1 + i, "192.0.2.9"))]);
        });

        Assert.Equal(["203.0.113.7", "198.51.100.4", "192.0.2.9"], set.Targets.Select(t => t.Target));
        Assert.Equal(13, set.Attempts);
    }

    // ---------------------------------------------------------------------------------------------
    //  Commands: printed, never run
    // ---------------------------------------------------------------------------------------------

    private static ProposalTarget Proposed(string target, long attempts = 1284) =>
        new(target, target.Contains('/', StringComparison.Ordinal), ProposalStates.Proposed, null, Now.AddDays(-9), Now.AddHours(-1), 9, 30,
            [DecisionRules.NonexistentAccounts, DecisionRules.Network], attempts, 0.297, []);

    [Fact]
    public void ThePowerShellCommandIsOneInboundBlockInTheGroupWithItsUndoAndReviewDate()
    {
        var command = ProposalCommands.For(Proposed("203.0.113.0/24"), Now, 90, CommandShell.PowerShell, []);

        Assert.Equal("New-NetFirewallRule -DisplayName 'WPShield block 203.0.113.0/24' -Group 'WPShield' -Direction Inbound -Action Block " +
            "-RemoteAddress '203.0.113.0/24' -Profile Any -Description 'WPShield proposal: 1284 attempts 2026-11-20..2026-11-29 " +
            "(HOST-AUTH-002,HOST-AUTH-003); review by 2027-02-27'", command.Command);
        Assert.Equal("Remove-NetFirewallRule -DisplayName 'WPShield block 203.0.113.0/24'", command.Undo);
        Assert.Equal(new DateOnly(2027, 2, 27), ProposalCommands.ReviewDateIn(command.Command));
    }

    [Fact]
    public void TheNetshCommandCarriesTheSameRuleAndCanBeLimitedToPorts()
    {
        var command = ProposalCommands.For(Proposed("198.51.100.4"), Now, 90, CommandShell.Netsh, [445, 3389, 3389]);

        Assert.Equal("netsh advfirewall firewall add rule name=\"WPShield block 198.51.100.4\" dir=in action=block remoteip=198.51.100.4 " +
            "profile=any protocol=TCP localport=445,3389 description=\"WPShield proposal: 1284 attempts 2026-11-20..2026-11-29 " +
            "(HOST-AUTH-002,HOST-AUTH-003); review by 2027-02-27\"", command.Command);
        Assert.Equal("netsh advfirewall firewall delete rule name=\"WPShield block 198.51.100.4\"", command.Undo);
    }

    [Theory]
    [InlineData("203.0.113.7'; Remove-NetFirewallRule -All; '")]
    [InlineData("203.0.113.7/24")]
    [InlineData("::ffff:203.0.113.7")]
    [InlineData("")]
    public void NoCommandIsWrittenForATargetThatIsNotCanonical(string target)
    {
        Assert.Throws<ArgumentException>(() => ProposalCommands.For(Proposed(target), Now, 90, CommandShell.PowerShell, []));
        Assert.Throws<ArgumentException>(() => ProposalCommands.Cidr(Proposed(target)));
    }

    [Fact]
    public void OnlyTheEnginesRuleIdsAndGeneratedValuesReachACommand()
    {
        var target = Proposed("203.0.113.7") with { Rules = ["HOST-AUTH-002", "'; Stop-Computer; '"] };

        var command = ProposalCommands.For(target, Now, 90, CommandShell.PowerShell, []).Command;

        Assert.DoesNotContain("Stop-Computer", command, StringComparison.Ordinal);
        Assert.Contains("(HOST-AUTH-002)", command, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => ProposalCommands.For(target, Now, 90, CommandShell.PowerShell, [0]));
        Assert.Throws<ArgumentException>(() => ProposalCommands.For(target, Now, 90, CommandShell.PowerShell, [65536]));
    }

    [Fact]
    public void TheProviderListKeepsTheMaskOfASingleAddress()
    {
        Assert.Equal("203.0.113.0/24", ProposalCommands.Cidr(Proposed("203.0.113.0/24")));
        Assert.Equal("198.51.100.4/32", ProposalCommands.Cidr(Proposed("198.51.100.4")));
        Assert.Equal("2001:db8:1:2::/64", ProposalCommands.Cidr(Proposed("2001:db8:1:2::/64")));
    }

    [Theory]
    [InlineData("WPShield proposal: 3 attempts; review by 2027-02-27", 2027, 2, 27)]
    [InlineData("edited by hand; review by 2027-13-40", 0, 0, 0)]
    [InlineData("no date at all", 0, 0, 0)]
    [InlineData(null, 0, 0, 0)]
    public void AReviewDateIsReadOnlyInTheGeneratedForm(string? description, int year, int month, int day)
    {
        var expected = year == 0 ? (DateOnly?)null : new DateOnly(year, month, day);
        Assert.Equal(expected, ProposalCommands.ReviewDateIn(description));
    }

    // ---------------------------------------------------------------------------------------------
    //  The operator's rules, read back
    // ---------------------------------------------------------------------------------------------

    private static FirewallRule Rule(string? name, string? remote, string? group = null, bool allow = false, bool enabled = true) =>
        new(enabled, true, allow, ExposureVerdicts.ProtocolAny, null, remote, 7, null, name, Group: group);

    [Theory]
    [InlineData("WPShield_RDP_Block", null, true)]
    [InlineData("wpshield block 203.0.113.0/24", null, true)]
    [InlineData("Synthetic block", "WPShield", true)]
    [InlineData("Synthetic block", "wpshield", true)]
    [InlineData("Synthetic block", "Other", false)]
    [InlineData("Block WPShield", null, false)]
    public void ARuleIsTheOperatorsByGroupOrByNamePrefix(string name, string? group, bool operators)
    {
        Assert.Equal(operators, OperatorBlocks.IsOperators(Rule(name, "*", group)));
    }

    /// <summary>Names the operator chose count too, as the rule's name or its start, without regard to case.</summary>
    [Theory]
    [InlineData("Block RDP attackers", true)]
    [InlineData("block rdp attackers 2026", true)]
    [InlineData("  Block RDP attackers", true)]
    [InlineData("Old Block RDP attackers", false)]
    [InlineData("Another program's rule", false)]
    public void ARuleIsTheOperatorsByANameTheOperatorChose(string name, bool operators)
    {
        IReadOnlyList<string> names = ["Block RDP attackers", " "];
        Assert.Equal(operators, OperatorBlocks.IsOperators(Rule(name, "*", null), names));
        Assert.False(OperatorBlocks.IsOperators(Rule(name, "*", null)));
        var target = new IPNetwork(IPAddress.Parse("203.0.113.0"), 24);
        Assert.Equal(operators, OperatorBlocks.Covering([Rule(name, "203.0.113.0/24")], target, names) is not null);
        Assert.Null(OperatorBlocks.Covering([Rule(name, "203.0.113.0/24")], target));
    }

    [Theory]
    [InlineData("""["Block RDP attackers","Web abusers"]""", null)]
    [InlineData("""[]""", null)]
    [InlineData("""["  "]""", SettingProblemCode.RuleName)]
    [InlineData("""["bad\u0007name"]""", SettingProblemCode.RuleName)]
    [InlineData("""[7]""", SettingProblemCode.RuleName)]
    [InlineData("""{"a":"b"}""", SettingProblemCode.RuleNameList)]
    public void TheRuleNameSettingTakesAShortListOfPrintableNames(string json, SettingProblemCode? problem)
    {
        var definition = SettingCatalog.All[OperatorRuleSettings.Names];
        Assert.Equal(problem, definition.ValidateDetailed(System.Text.Json.Nodes.JsonNode.Parse(json)!)?.Code);
        var tooMany = new System.Text.Json.Nodes.JsonArray(Enumerable.Range(0, OperatorRuleSettings.MaxNames + 1)
            .Select(i => (System.Text.Json.Nodes.JsonNode?)("Rule " + i)).ToArray());
        Assert.Equal(SettingProblemCode.TooMany, definition.ValidateDetailed(tooMany)?.Code);
        Assert.Equal(SettingEffect.NextUse, definition.Effect);
    }

    /// <summary>
    /// What proves a rule the desktop wrote (ADR 0015): the target and nothing else, however Windows writes it. A rule with no
    /// address, or with <c>*</c>, blocks everybody, so it can never pass for one that blocks a single target.
    /// </summary>
    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7/32", true)]
    [InlineData("203.0.113.7/255.255.255.255", "203.0.113.7/32", true)]
    [InlineData("203.0.113.7-203.0.113.7", "203.0.113.7/32", true)]
    [InlineData("203.0.113.0/255.255.255.0", "203.0.113.0/24", true)]
    [InlineData("203.0.113.0/24", "203.0.113.0/24", true)]
    [InlineData("2001:db8::7/128", "2001:db8::7/128", true)]
    [InlineData("2001:db8:1:2::/64", "2001:db8:1:2::/64", true)]
    [InlineData(null, "203.0.113.7/32", false)]
    [InlineData("", "203.0.113.7/32", false)]
    [InlineData("*", "203.0.113.7/32", false)]
    [InlineData("Any", "203.0.113.7/32", false)]
    [InlineData("LocalSubnet", "203.0.113.7/32", false)]
    [InlineData("203.0.113.0/24", "203.0.113.7/32", false)]
    [InlineData("203.0.113.7", "203.0.113.0/24", false)]
    [InlineData("203.0.113.8", "203.0.113.7/32", false)]
    [InlineData("203.0.113.7,198.51.100.1", "203.0.113.7/32", false)]
    public void OnlyTheTargetAloneIsExactlyTheTarget(string? written, string target, bool exactly) =>
        Assert.Equal(exactly, OperatorBlocks.IsExactly(written, IPNetwork.Parse(target)));

    [Fact]
    public void ARuleCoversATargetOnlyWhenItBlocksAllOfIt()
    {
        var network = new IPNetwork(IPAddress.Parse("203.0.113.0"), 24);
        var address = new IPNetwork(IPAddress.Parse("203.0.113.7"), 32);

        // The firewall writes a /24 as address/mask.
        Assert.Equal("WPShield_RDP_Block", OperatorBlocks.Covering([Rule("WPShield_RDP_Block", "203.0.113.0/255.255.255.0")], network));
        Assert.NotNull(OperatorBlocks.Covering([Rule("WPShield block", "203.0.113.0/24")], address));
        Assert.NotNull(OperatorBlocks.Covering([Rule("WPShield block", "192.0.2.1,203.0.113.7")], address));
        Assert.NotNull(OperatorBlocks.Covering([Rule("WPShield block", "203.0.113.1-203.0.113.200")], address));
        // Part of the network is not all of it.
        Assert.Null(OperatorBlocks.Covering([Rule("WPShield block", "203.0.113.1-203.0.113.200")], network));
        Assert.Null(OperatorBlocks.Covering([Rule("WPShield block", "203.0.113.7")], network));
        // Not the operator's, an allow rule, a disabled rule, or a keyword WPShield cannot check: not a block.
        Assert.Null(OperatorBlocks.Covering([Rule("Synthetic block", "203.0.113.0/24")], address));
        Assert.Null(OperatorBlocks.Covering([Rule("WPShield allow", "203.0.113.0/24", allow: true)], address));
        Assert.Null(OperatorBlocks.Covering([Rule("WPShield block", "203.0.113.0/24", enabled: false)], address));
        Assert.Null(OperatorBlocks.Covering([Rule("WPShield block", "LocalSubnet")], address));
    }
}
