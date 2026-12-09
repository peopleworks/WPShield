using System.Net;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// "Do your blocks hold?" (ADR 0014, amendment 7): addresses a whole rule covers that the evidence saw again after the
/// rule covered them. The hard part is never accusing a rule that works, so every way a run of readings can break -
/// a gap, a partial reading, a rule removed and added back - ends the run instead of extending it.
/// </summary>
public sealed class BlockFollowUpTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Step = TimeSpan.FromMinutes(15);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-evidence-tests", Guid.NewGuid().ToString("N"));

    public BlockFollowUpTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private EvidenceStore Open() => EvidenceStore.OpenForWriting(Path.Combine(directory, EvidenceStore.FileName));

    private static FirewallRule Block(string remote, string name = "WPShield_RDP_BLOCK", string? ports = null, int profiles = 7) =>
        new(true, true, false, ports is null ? 256 : 6, ports, remote, profiles, null, name);

    /// <summary>One reading every 15 minutes from <paramref name="from"/> to <paramref name="to"/>, both included.</summary>
    private static void Readings(EvidenceStore store, DateTimeOffset from, DateTimeOffset to, params FirewallRule[] rules)
    {
        var writer = new HostFactsWriter(store);
        for (var at = from; at <= to; at += Step)
            writer.Write(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, rules), null, at));
    }

    private static void Logons(EvidenceStore store, string address, params DateTimeOffset[] times)
    {
        var id = Random.Shared.NextInt64(1, long.MaxValue / 2);
        new EvidenceWriter(store).Append([.. times.Select((t, i) => new AuthFailure(t, AttemptPairing.SecurityChannel,
            IPAddress.Parse(address), 50000, "administrator", "bad-password", 10, id + i))]);
    }

    private static void Recorded(EvidenceStore store, DateTimeOffset from)
    {
        new EvidenceWriter(store).BeginCoverage(EvidenceWriter.RawSource, from, Now);
        new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SensorSource, from, Now);
    }

    private static void Web(EvidenceStore store, string address, DateTimeOffset at, string? protection = null) =>
        new WebEvidenceWriter(store).Write(new WebBatch([], [],
            [new WebSourceCounts(1, new DateTimeOffset(at.Year, at.Month, at.Day, at.Hour, 0, 0, TimeSpan.Zero), address, 7, 7, 1, 0, 0, 0, at, at, protection)],
            []));

    [Fact]
    public void AnAddressSeenAfterAWholeRuleCoveredItIsListedWithTheRuleAndTheCoverTime()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now, Block("203.0.113.0/24"));
        Logons(store, "203.0.113.7", Now.AddHours(-2), Now.AddHours(-2).AddMinutes(1));
        Logons(store, "192.0.2.44", Now.AddHours(-2));

        var follow = BlockFollowUp.Read(store, Now);

        Assert.Equal(OperatorBlockIndex.Read, follow.State);
        Assert.Equal(["WPShield_RDP_BLOCK"], follow.Judged);
        var seen = Assert.Single(follow.Addresses);
        Assert.Equal("203.0.113.7", seen.Address);
        Assert.Equal("WPShield_RDP_BLOCK", seen.Rule);
        Assert.Equal(Now.AddHours(-6), seen.Since);
        // Every reading kept covers it, so the rule may be older than the oldest one.
        Assert.True(seen.SinceAtLeast);
        Assert.Equal(2, seen.Logons);
        Assert.False(follow.LogonGaps);
    }

    [Fact]
    public void AttemptsFromBeforeTheRuleAreNeverCountedAgainstIt()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now.AddHours(-3).Add(-Step));
        Readings(store, Now.AddHours(-3), Now, Block("203.0.113.0/24"));
        Logons(store, "203.0.113.7", Now.AddHours(-5));
        Logons(store, "203.0.113.8", Now.AddHours(-5), Now.AddHours(-1));

        var follow = BlockFollowUp.Read(store, Now);

        var seen = Assert.Single(follow.Addresses);
        Assert.Equal("203.0.113.8", seen.Address);
        Assert.Equal(Now.AddHours(-3), seen.Since);
        Assert.False(seen.SinceAtLeast);
        Assert.Equal(1, seen.Logons);
    }

    [Fact]
    public void AGapBetweenReadingsEndsTheRun()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now.AddHours(-4), Block("203.0.113.0/24"));
        // Nothing read for two hours: the rule may have been gone in between.
        Readings(store, Now.AddHours(-2), Now, Block("203.0.113.0/24"));
        Logons(store, "203.0.113.7", Now.AddHours(-3));

        var follow = BlockFollowUp.Read(store, Now);

        Assert.Empty(follow.Addresses);
    }

    [Fact]
    public void APartialReadingEndsTheRunRatherThanExtendingIt()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now.AddHours(-3).Add(-Step), Block("203.0.113.0/24"));
        new HostFactsWriter(store).Write(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, [Block("203.0.113.0/24")]), "access-denied", Now.AddHours(-3)));
        Readings(store, Now.AddHours(-3).Add(Step), Now, Block("203.0.113.0/24"));
        Logons(store, "203.0.113.7", Now.AddHours(-4), Now.AddHours(-1));

        var seen = Assert.Single(BlockFollowUp.Read(store, Now).Addresses);

        Assert.Equal(Now.AddHours(-3).Add(Step), seen.Since);
        Assert.False(seen.SinceAtLeast);
        Assert.Equal(1, seen.Logons);
    }

    [Fact]
    public void ARuleRemovedAndAddedBackCountsOnlyFromItsReturn()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now.AddHours(-4), Block("203.0.113.0/24"));
        Readings(store, Now.AddHours(-4).Add(Step), Now.AddHours(-2).Add(-Step));
        Readings(store, Now.AddHours(-2), Now, Block("203.0.113.0/24"));
        Logons(store, "203.0.113.7", Now.AddHours(-3), Now.AddMinutes(-30));

        var seen = Assert.Single(BlockFollowUp.Read(store, Now).Addresses);

        Assert.Equal(Now.AddHours(-2), seen.Since);
        Assert.Equal(1, seen.Logons);
    }

    /// <summary>An hour that holds attempts from both sides of the cover time counts once, never in full.</summary>
    [Fact]
    public void AnHourThatStraddlesTheCoverTimeCountsOnce()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now.AddHours(-2).AddMinutes(-45));
        Readings(store, Now.AddHours(-2).AddMinutes(-30), Now, Block("203.0.113.0/24"));
        // 09:20, 09:25, 09:40 and 09:50 fall in one hour; the rule covered it from 09:30.
        Logons(store, "203.0.113.7", Now.AddHours(-3).AddMinutes(20), Now.AddHours(-3).AddMinutes(25),
            Now.AddHours(-3).AddMinutes(40), Now.AddHours(-3).AddMinutes(50));

        var seen = Assert.Single(BlockFollowUp.Read(store, Now).Addresses);

        Assert.Equal(1, seen.Logons);
        Assert.Equal(Now.AddHours(-3).AddMinutes(50), seen.LastLogon);
    }

    /// <summary>For a proxied site the firewall saw the proxy, not the logged address: such rows never accuse a rule.</summary>
    [Fact]
    public void WebRowsTheSensorNeverCountsAgainstAreLeftOut()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now, Block("203.0.113.0/24"));
        Web(store, "203.0.113.7", Now.AddHours(-2), protection: "behind a proxy (http.proxied_sites)");
        Web(store, "203.0.113.9", Now.AddHours(-2));

        var seen = Assert.Single(BlockFollowUp.Read(store, Now).Addresses);

        Assert.Equal("203.0.113.9", seen.Address);
        Assert.Equal(7, seen.WebRequests);
        Assert.Equal(0, seen.Logons);
    }

    /// <summary>The store does not record which local port an attempt reached, so a port-limited rule is never judged.</summary>
    [Fact]
    public void ALimitedRuleIsListedAndNeverJudged()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now, Block("203.0.113.0/24", "WPShield_WEB_BLOCK", ports: "443"), Block("198.51.100.0/24", profiles: 4));
        Logons(store, "203.0.113.7", Now.AddHours(-1));
        Logons(store, "198.51.100.7", Now.AddHours(-1));

        var follow = BlockFollowUp.Read(store, Now);

        Assert.Empty(follow.Addresses);
        Assert.Empty(follow.Judged);
        Assert.Equal(["WPShield_WEB_BLOCK", "WPShield_RDP_BLOCK"], follow.NotJudged);
    }

    [Fact]
    public void AnOldReadingIsNotJudged()
    {
        using var store = Open();
        Readings(store, Now.AddHours(-6), Now.AddHours(-3), Block("203.0.113.0/24"));
        Logons(store, "203.0.113.7", Now.AddHours(-4));

        var follow = BlockFollowUp.Read(store, Now);

        Assert.Equal(OperatorBlockIndex.Stale, follow.State);
        Assert.Empty(follow.Addresses);
    }

    [Fact]
    public void AnIPv6AddressIsJudgedLikeAnyOther()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now, Block("2001:db8:1::/48"));
        Logons(store, "2001:db8:1::7", Now.AddHours(-1));
        Logons(store, "2001:db8:2::7", Now.AddHours(-1));

        var seen = Assert.Single(BlockFollowUp.Read(store, Now).Addresses);

        Assert.Equal("2001:db8:1::7", seen.Address);
    }

    /// <summary>A bounded read takes the newest hours first, so what it drops is older than what it keeps.</summary>
    [Fact]
    public void ABoundedReadKeepsTheNewestHoursAndSaysItWasCut()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now.AddHours(-6), Now, Block("203.0.113.0/24"));
        for (var i = 0; i < 5; i++) Logons(store, "192.0.2." + (10 + i), Now.AddHours(-5 + i));
        Logons(store, "203.0.113.7", Now.AddMinutes(-20));

        var follow = BlockFollowUp.Read(store, Now, maxEvidenceRows: 2);

        Assert.True(follow.Truncated);
        Assert.Equal("203.0.113.7", Assert.Single(follow.Addresses).Address);
    }

    /// <summary>
    /// The first reading after the collector starts spans no time. It used to throw, because the evidence was read over an
    /// empty range; it must answer "not followed yet" instead, and never "nothing came back".
    /// </summary>
    [Fact]
    public void OneReadingIsNotFollowedYetAndNeverThrows()
    {
        using var store = Open();
        Recorded(store, Now.AddHours(-8));
        Readings(store, Now, Now, Block("203.0.113.0/24"));
        Logons(store, "203.0.113.7", Now.AddMinutes(-5));

        var follow = BlockFollowUp.Read(store, Now);

        Assert.Equal(OperatorBlockIndex.Read, follow.State);
        Assert.False(follow.Followed);
        Assert.Equal(["WPShield_RDP_BLOCK"], follow.Judged);
        Assert.Equal(Now, follow.ReadAt);
        Assert.Equal(Now, follow.OldestReading);
        Assert.Empty(follow.Addresses);

        Readings(store, Now.AddMinutes(15), Now.AddMinutes(15), Block("203.0.113.0/24"));
        Assert.True(BlockFollowUp.Read(store, Now.AddMinutes(15)).Followed);
    }

    [Fact]
    public void NoReadingIsUnreadAndNothingIsJudged()
    {
        using var store = Open();
        Logons(store, "203.0.113.7", Now.AddHours(-1));

        var follow = BlockFollowUp.Read(store, Now);

        Assert.Equal(OperatorBlockIndex.Unread, follow.State);
        Assert.Empty(follow.Addresses);
    }

    [Fact]
    public void AGapInTheEvidenceIsSaidSoQuietIsNeverProof()
    {
        using var store = Open();
        new EvidenceWriter(store).BeginCoverage(EvidenceWriter.RawSource, Now.AddHours(-2), Now);
        Readings(store, Now.AddHours(-6), Now, Block("203.0.113.0/24"));

        var follow = BlockFollowUp.Read(store, Now);

        Assert.Empty(follow.Addresses);
        Assert.True(follow.LogonGaps);
        Assert.True(follow.WebGaps);
    }
}
