using System.Net;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// An operator under attack makes thousands of block rules (ADR 0015, amendment 2). The reading keeps them whole, stays
/// cheap to store, and never loses an address without saying so.
/// </summary>
public sealed class ManyBlockRulesTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Step = HostFacts.BlocksCadence;
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-evidence-tests", Guid.NewGuid().ToString("N"));

    public ManyBlockRulesTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private EvidenceStore Open() => EvidenceStore.OpenForWriting(Path.Combine(directory, EvidenceStore.FileName));

    private static string Address(int i) => new IPAddress([198, (byte)(18 + i / 65536), (byte)(i / 256), (byte)i]).ToString();

    /// <summary>A rule as the desktop makes it and Windows writes it back.</summary>
    private static FirewallRule Made(int i) => new(true, true, false, 256, "*", Address(i) + "/255.255.255.255", 7, null,
        "WPShield block " + Address(i), Group: "WPShield",
        Description: "WPShield desktop: 1234 failed logons 2026-12-01..2026-12-12; blocked by the operator 2026-12-12; review by 2027-03-12");

    private static FirewallRule List(int count, string name = "WPShield_WEB_BLOCK") => new(true, true, false, 256, "*",
        string.Join(",", Enumerable.Range(0, count).Select(i => Address(i) + "/255.255.255.255")), 7, null, name);

    private static HostFactReading Reading(DateTimeOffset at, params FirewallRule[] rules) =>
        FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, rules), null, at);

    [Fact]
    public void ThousandsOfRulesAreStoredWholeAndEachAddressIsMarked()
    {
        using var store = Open();
        new HostFactsWriter(store).Write(Reading(Now, [.. Enumerable.Range(0, HostFacts.MaxBlockRules).Select(Made)]));

        var latest = new HostFactsQueries(store).Latest(HostFacts.Blocks)!;
        Assert.Equal((HostFactStatus.Ok, null), (latest.Status, latest.Reason));
        Assert.Equal(5_000, latest.Value<HostFirewallBlocks>()!.Rules.Count);
        var index = OperatorBlockIndex.ReadFrom(store, Now);
        Assert.True(index.Complete);
        Assert.Equal("WPShield block " + Address(4_999), index.For(Address(4_999))!.Rule);
        Assert.Null(index.For(Address(5_000)));
    }

    /// <summary>A list of the operator's own loses no address in the store: "not blocked" would be a lie about the rest.</summary>
    [Theory]
    [InlineData(3_000)]
    [InlineData(6_000)]
    public void AListOfThousandsOfAddressesInOneRuleLosesNoneOfThem(int count)
    {
        using var store = Open();
        new HostFactsWriter(store).Write(Reading(Now, List(count)));

        var index = OperatorBlockIndex.ReadFrom(store, Now);
        Assert.Equal((OperatorBlockIndex.Read, count), (index.State, index.Entries));
        Assert.True(index.For(Address(count - 1))!.Done);
    }

    /// <summary>Past the bounds it says so, and what it left out is unknown, never "not blocked".</summary>
    [Fact]
    public void TheLargestReadingThatCanBeMadeFitsInTheStoreOrSaysItDoesNot()
    {
        using var store = Open();
        var stored = new HostFactsWriter(store).Write(Reading(Now,
            [.. Enumerable.Range(0, HostFacts.MaxBlockRules - 1).Select(Made), List(HostFacts.MaxBlockEntries)]));

        Assert.Equal((HostFactStatus.Partial, "block-entry-bound"), (stored.Status, stored.Reason));
        Assert.Equal(HostFacts.MaxBlockRules, stored.Value<HostFirewallBlocks>()!.Rules.Count);
        Assert.False(OperatorBlockIndex.ReadFrom(store, Now).Complete);
    }

    /// <summary>The same rules read every 15 minutes for a week are kept once, and the history still says since when.</summary>
    [Fact]
    public void AReadingThatChangesNothingCostsAlmostNothingAndTheHistoryStaysWhole()
    {
        using var store = Open();
        var writer = new HostFactsWriter(store);
        FirewallRule[] before = [.. Enumerable.Range(1, 1_000).Select(Made)], after = [.. before, Made(0)];
        for (var at = Now.AddHours(-6); at < Now.AddHours(-3); at += Step) writer.Write(Reading(at, before));
        for (var at = Now.AddHours(-3); at <= Now; at += Step) writer.Write(Reading(at, after));
        new EvidenceWriter(store).Append([new(Now.AddMinutes(-20), "Security", IPAddress.Parse(Address(0)), 50000, "administrator", "bad-password", 10, 1)]);

        Assert.Equal(25, store.Scalar<long>("SELECT COUNT(*) FROM host_snapshots;"));
        var one = store.Scalar<long>("SELECT MAX(LENGTH(payload)) FROM host_snapshots;");
        Assert.InRange(store.Scalar<long>("SELECT SUM(LENGTH(payload)) FROM host_snapshots;"), one, 2 * one + 5_000);

        var follow = BlockFollowUp.Read(store, Now);
        var seen = Assert.Single(follow.Addresses);
        Assert.Equal((Address(0), Now.AddHours(-3), false), (seen.Address, seen.Since, seen.SinceAtLeast));
        Assert.Equal(1_001, follow.Judged.Count);
    }

    /// <summary>An older build that opens the store meets the mark as a reading with no rules: it never fails on it.</summary>
    [Fact]
    public void TheMarkOfAnUnchangedReadingReadsAsOneWithoutRules()
    {
        var old = new HostFactReading(HostFacts.Blocks, null, Now, HostFactStatus.Ok, null, null,
            System.Text.Json.Nodes.JsonNode.Parse(HostFactsWriter.SameAsNext)!.AsObject());

        Assert.Empty(old.Value<HostFirewallBlocks>()!.Rules);
        Assert.Null(OperatorBlockIndex.From(old, Now).For(Address(0)));
    }

    /// <summary>Readings that do change are bounded together, so they never push the attack evidence out of the store.</summary>
    [Fact]
    public void TheHistoryOfTheRulesIsBoundedAndTheNewestReadingIsAlwaysKept()
    {
        using var store = Open();
        var writer = new HostFactsWriter(store);
        for (var i = 0; i < 12; i++) writer.Write(Reading(Now.AddMinutes(15 * i), [.. Enumerable.Range(i, 500).Select(Made)]));
        var one = store.Scalar<long>("SELECT MAX(LENGTH(payload)) FROM host_snapshots;");

        HostFactsWriter.Prune(store, Now.AddHours(3), 4 * one);
        Assert.InRange(store.Scalar<long>("SELECT COUNT(*) FROM host_snapshots;"), 3, 4);
        HostFactsWriter.Prune(store, Now.AddHours(3), 1);
        Assert.Equal(Now.AddMinutes(15 * 11), new HostFactsQueries(store).Latest(HostFacts.Blocks)!.TakenAt);
    }

    /// <summary>The index answers as a plain walk over the rules does, for every kind of entry and target.</summary>
    [Fact]
    public void TheIndexAnswersTheSameWhateverTheOrderAndTheKindOfEntry()
    {
        FirewallRule[] rules =
        [
            new(true, true, false, 6, "3389", "203.0.113.7/255.255.255.255", 7, null, "WPShield ports"),
            new(true, true, false, 256, "*", "203.0.113.7/255.255.255.255,2001:db8::7-2001:db8::7", 1, null, "WPShield profile"),
            new(true, true, false, 256, "*", "203.0.113.0/255.255.255.128", 7, null, "WPShield half"),
            new(true, true, false, 256, "*", "203.0.113.7", 7, null, "WPShield later"),
            new(true, true, false, 256, "*", "198.51.100.10-198.51.100.20", 7, null, "WPShield range")
        ];
        var index = OperatorBlockIndex.From(Reading(Now, rules), Now);

        Assert.Equal(("WPShield half", true), (index.For("203.0.113.7")!.Rule, index.For("203.0.113.7")!.Done));
        Assert.Equal(("WPShield profile", false), (index.For("2001:db8::7")!.Rule, index.For("2001:db8::7")!.Done));
        Assert.Equal(("WPShield half", BlockCoverage.Partly), (index.For("203.0.113.0/24")!.Rule, index.For("203.0.113.0/24")!.Coverage));
        Assert.Equal("WPShield range", index.For("198.51.100.20")!.Rule);
        Assert.Null(index.For("198.51.100.21"));
        Assert.Null(index.For("2001:db8::8"));
        Assert.Equal("WPShield half", OperatorBlocks.Covering(rules, IPNetwork.Parse("203.0.113.9/32")));
        Assert.Equal("WPShield ports", OperatorBlocks.Covering(rules, IPNetwork.Parse("203.0.113.7/32")));
    }
}
