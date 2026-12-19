using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// Which targets the operator's own rules block, as every surface asks. A view may set a row aside only on a complete,
/// current reading of a rule that blocks the whole target on every port.
/// </summary>
public sealed class OperatorBlockIndexTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

    private static FirewallRule Rule(string name, string remote, string? ports = null, bool enabled = true, bool allow = false,
        int? protocol = null, int profiles = 7) =>
        new(enabled, true, allow, protocol ?? (ports is null ? 256 : 6), ports, remote, profiles, null, name);

    private static OperatorBlockIndex Index(params FirewallRule[] rules) =>
        OperatorBlockIndex.From(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, rules), null, Now.AddMinutes(-5)), Now);

    [Theory]
    [InlineData("203.0.113.7")]
    [InlineData("203.0.113.0/24")]
    public void ATargetInsideAnAllPortsRuleIsBlockedWholeAndDone(string target)
    {
        var mark = Index(Rule("WPShield_WEB_BLOCK", "203.0.113.0/24,198.51.100.0/24")).For(target);

        Assert.NotNull(mark);
        Assert.Equal(BlockCoverage.Whole, mark.Coverage);
        Assert.Equal("WPShield_WEB_BLOCK", mark.Rule);
        Assert.Null(mark.Ports);
        Assert.True(mark.Done);
    }

    /// <summary>A network only partly covered is not done: its other addresses still reach the host.</summary>
    [Fact]
    public void ANetworkPartlyCoveredIsMarkedPartlyAndNeverDone()
    {
        var mark = Index(Rule("WPShield_WEB_BLOCK", "203.0.113.0/25")).For("203.0.113.0/24");

        Assert.NotNull(mark);
        Assert.Equal(BlockCoverage.Partly, mark.Coverage);
        Assert.False(mark.Done);
    }

    /// <summary>A rule limited to ports leaves the other ports open, so the target is marked but not done.</summary>
    [Fact]
    public void APortLimitedRuleMarksTheTargetWithItsPortsAndIsNotDone()
    {
        var mark = Index(Rule("WPShield_RDP_BLOCK", "203.0.113.0/24", ports: "3389")).For("203.0.113.7");

        Assert.NotNull(mark);
        Assert.Equal("TCP 3389", mark.Ports);
        Assert.False(mark.Done);
    }

    /// <summary>A TCP rule on every port leaves UDP open: marked as TCP, never done.</summary>
    [Fact]
    public void ATcpRuleOnEveryPortIsMarkedTcpAndIsNotDone()
    {
        var mark = Index(Rule("WPShield_tcp", "203.0.113.0/24", protocol: 6)).For("203.0.113.7");

        Assert.Equal("TCP", mark!.Ports);
        Assert.False(mark.Done);
    }

    /// <summary>Which profile is active is not in the snapshot, so a rule on some profiles is never done.</summary>
    [Theory]
    [InlineData(4, 4)]
    [InlineData(3, 3)]
    [InlineData(7, null)]
    [InlineData(0x7FFFFFFF, null)]
    public void ARuleOnSomeProfilesIsMarkedWithThemAndIsNotDone(int profiles, int? expected)
    {
        var mark = Index(Rule("WPShield_public", "203.0.113.0/24", profiles: profiles)).For("203.0.113.7");

        Assert.Equal(expected, mark!.Profiles);
        Assert.Equal(expected is null, mark.Done);
    }

    /// <summary>An index kept open is judged again: a reading that ages past three cycles stops being complete.</summary>
    [Fact]
    public void AReadingIsJudgedAgainAtTheTimeItIsAsked()
    {
        var index = Index(Rule("WPShield_WEB_BLOCK", "203.0.113.0/24"));

        Assert.Same(index, index.At(Now));
        var later = index.At(Now.AddHours(1));
        Assert.Equal(OperatorBlockIndex.Stale, later.State);
        Assert.False(later.Complete);
        Assert.True(later.For("203.0.113.7")!.Done);
    }

    [Fact]
    public void AnAllPortsRuleWinsOverAPortLimitedOneAndAWholeCoverOverAPartialOne()
    {
        var index = Index(Rule("WPShield_RDP_BLOCK", "203.0.113.0/24", ports: "3389"), Rule("WPShield_part", "198.51.100.0/25"),
            Rule("WPShield_WEB_BLOCK", "203.0.113.0/24,198.51.100.0/24"));

        Assert.Equal("WPShield_WEB_BLOCK", index.For("203.0.113.7")!.Rule);
        Assert.Equal("WPShield_WEB_BLOCK", index.For("198.51.100.0/24")!.Rule);
        Assert.True(index.For("198.51.100.0/24")!.Done);
    }

    [Theory]
    [InlineData("192.0.2.7")]
    [InlineData("2001:db8::7")]
    [InlineData("not an address")]
    [InlineData("")]
    [InlineData(null)]
    public void AnythingNoRuleCoversHasNoMark(string? target) =>
        Assert.Null(Index(Rule("WPShield_WEB_BLOCK", "203.0.113.0/24")).For(target));

    /// <summary>A disabled rule, an allow rule or an entry WPShield cannot check never counts as blocking.</summary>
    [Fact]
    public void OnlyEnabledBlockRulesCountAndAKeywordCoversNothingButIsCounted()
    {
        var index = Index(Rule("WPShield_old", "203.0.113.0/24", enabled: false), Rule("WPShield_office", "198.51.100.7", allow: true),
            Rule("WPShield_local", "LocalSubnet"));

        Assert.Null(index.For("203.0.113.7"));
        Assert.Null(index.For("198.51.100.7"));
        Assert.Equal(1, index.Rules);
        Assert.Equal(1, index.Unparsed);
        Assert.True(index.Complete);
    }

    [Fact]
    public void AStarCoversEveryAddressOfBothFamilies()
    {
        var index = Index(Rule("WPShield_everything", "*"));

        Assert.True(index.For("203.0.113.7")!.Done);
        Assert.True(index.For("2001:db8:1:2::/64")!.Done);
    }

    // =============================================================================================
    //  Unknown is never "not blocked".
    // =============================================================================================

    [Fact]
    public void NoSnapshotIsUnreadAndNeverComplete()
    {
        Assert.Equal(OperatorBlockIndex.Unread, OperatorBlockIndex.None.State);
        Assert.Equal("no-snapshot", OperatorBlockIndex.None.Reason);
        Assert.False(OperatorBlockIndex.None.Complete);
        Assert.Same(OperatorBlockIndex.None, OperatorBlockIndex.From(null, Now));
    }

    [Fact]
    public void AnUnreadableFirewallIsUnreadWithItsReason()
    {
        var index = OperatorBlockIndex.From(FirewallBlocks.Read(null, "firewall-unreadable: COMException", Now), Now);

        Assert.Equal(OperatorBlockIndex.Unread, index.State);
        Assert.Equal("firewall-unreadable: COMException", index.Reason);
        Assert.False(index.Complete);
        Assert.Null(index.For("203.0.113.7"));
    }

    /// <summary>An old reading still marks what it knew, but no view may set a row aside on it.</summary>
    [Fact]
    public void AStaleReadingStillMarksButIsNotComplete()
    {
        var reading = FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, [Rule("WPShield_WEB_BLOCK", "203.0.113.0/24")]), null, Now.AddHours(-2));

        var index = OperatorBlockIndex.From(reading, Now);

        Assert.Equal(OperatorBlockIndex.Stale, index.State);
        Assert.False(index.Complete);
        Assert.True(index.For("203.0.113.7")!.Done);
        Assert.Equal(Now.AddHours(-2), index.TakenAt);
    }

    [Fact]
    public void ATruncatedReadingIsPartialAndNotComplete()
    {
        var entries = string.Join(",", Enumerable.Range(0, HostFacts.MaxBlockEntries + 10).Select(i => $"2001:db8:{i / 65536:x}:{i % 65536:x}::/64"));

        var index = Index(Rule("WPShield_WEB_BLOCK", entries));

        Assert.Equal(OperatorBlockIndex.Partial, index.State);
        Assert.Contains("block-entry-bound", index.Reason, StringComparison.Ordinal);
        Assert.False(index.Complete);
    }

    [Fact]
    public void TheIndexReadsTheNewestSnapshotFromTheStore()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wpshield-blocks-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var path = Path.Combine(directory, EvidenceStore.FileName);
            using (var store = EvidenceStore.OpenForWriting(path))
            {
                Assert.Equal(OperatorBlockIndex.Unread, OperatorBlockIndex.ReadFrom(store, Now).State);
                new HostFactsWriter(store).Write(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, [Rule("WPShield_WEB_BLOCK", "203.0.113.0/24")]),
                    null, Now.AddMinutes(-1)));
            }
            using var reader = EvidenceStore.OpenReadOnly(path);
            var index = OperatorBlockIndex.ReadFrom(reader, Now);
            Assert.True(index.Complete);
            Assert.Equal(1, index.Rules);
            Assert.Equal(1, index.Entries);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
