using System.Globalization;
using System.Net;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// "Did a guessed password get in?" (ADR 0013, amendment 3): a Remote Desktop logon from an address that failed many times
/// in the day before. The hard part is never calling a logon clean when the day before it was not recorded.
/// </summary>
public sealed class LogonsAfterFailuresTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);
    private const string Attacker = "203.0.113.7";
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-evidence-tests", Guid.NewGuid().ToString("N"));

    public LogonsAfterFailuresTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private EvidenceStore Open() => EvidenceStore.OpenForWriting(Path.Combine(directory, EvidenceStore.FileName));

    private static void Failures(EvidenceStore store, string address, string channel, params DateTimeOffset[] times)
    {
        var id = Random.Shared.NextInt64(1, long.MaxValue / 2);
        new EvidenceWriter(store).Append([.. times.Select((t, i) => new AuthFailure(t, channel,
            IPAddress.Parse(address), 50000, channel == AttemptPairing.RdpChannel ? "" : "administrator", "bad-password", 10, id + i))]);
    }

    private static DateTimeOffset[] Before(DateTimeOffset logon, int count, TimeSpan spacing) =>
        [.. Enumerable.Range(1, count).Select(i => logon - spacing * i)];

    private static void Recorded(EvidenceStore store, DateTimeOffset from) =>
        new EvidenceWriter(store).BeginCoverage(EvidenceWriter.RawSource, from, Now);

    private static void Sessions(EvidenceStore store, DateTimeOffset takenAt, params HostRdpLogon[] logons) =>
        new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Sessions, null, takenAt, new HostSessions([], logons)));

    private static HostRdpLogon Logon(DateTimeOffset at, string? address, string kind = "logon") => new(at, @"HOST\operator", address, kind);

    [Fact]
    public void ALogonFromAnAddressThatFailedFiveTimesTheDayBeforeIsFlagged()
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-3));
        var logon = Now.AddHours(-1);
        // Paced an hour apart: a 15-minute window would never see more than one of them.
        Failures(store, Attacker, AttemptPairing.SecurityChannel, Before(logon, 3, TimeSpan.FromHours(1)));
        Failures(store, Attacker, AttemptPairing.RdpChannel, Before(logon.AddHours(-4), 2, TimeSpan.FromHours(1)));
        Sessions(store, Now.AddMinutes(-5), Logon(logon, Attacker, "reconnect"));

        var result = LogonsAfterFailures.Read(store, Now);

        Assert.Equal(LogonsAfterFailures.Current, result.State);
        var check = Assert.Single(result.After);
        Assert.Equal(5, check.Failures);
        Assert.Equal(logon.AddHours(-6), check.FirstFailure);
        Assert.True(check.Recorded);
        Assert.Equal("reconnect", check.Logon.Kind);
        Assert.True(result.Complete);
    }

    [Theory]
    [InlineData(4, 1, false)]
    [InlineData(5, 4.7, true)]
    [InlineData(5, 5, false)]
    public void OnlyFiveFailuresWithinTheDayBeforeCount(int failures, double hoursApart, bool after)
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-3));
        var logon = Now.AddHours(-1);
        // Spaced so that the oldest lands at failures * hoursApart before the logon: 25 hours falls outside the day.
        Failures(store, Attacker, AttemptPairing.SecurityChannel, Before(logon, failures, TimeSpan.FromHours(hoursApart)));
        Sessions(store, Now.AddMinutes(-5), Logon(logon, Attacker));

        var result = LogonsAfterFailures.Read(store, Now);

        Assert.Equal(after, Assert.Single(result.Logons).AfterFailures);
        Assert.True(result.Complete);
    }

    [Fact]
    public void SqlServerLoginsFailuresFromAnotherAddressAndFailuresAfterTheLogonNeverCount()
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-3));
        var logon = Now.AddHours(-2);
        Failures(store, Attacker, AttemptPairing.SqlServerChannel, Before(logon, 6, TimeSpan.FromMinutes(10)));
        Failures(store, "198.51.100.9", AttemptPairing.SecurityChannel, Before(logon, 6, TimeSpan.FromMinutes(10)));
        Failures(store, Attacker, AttemptPairing.SecurityChannel, [.. Enumerable.Range(1, 6).Select(i => logon.AddMinutes(i))]);
        Sessions(store, Now.AddMinutes(-5), Logon(logon, Attacker));

        var check = Assert.Single(LogonsAfterFailures.Read(store, Now).Logons);

        Assert.Equal(0, check.Failures);
        Assert.False(check.AfterFailures);
        Assert.False(check.Unknown);
    }

    [Fact]
    public void ADayThatWasNotRecordedWholeIsUnknownNeverClean()
    {
        using var store = Open();
        // Recording began six hours before the logon: the 18 hours before that are not known.
        Recorded(store, Now.AddHours(-7));
        var quiet = Now.AddHours(-1);
        var busy = Now.AddHours(-1.5);
        Failures(store, "198.51.100.9", AttemptPairing.SecurityChannel, Before(busy, 5, TimeSpan.FromMinutes(5)));
        Sessions(store, Now.AddMinutes(-5), Logon(quiet, Attacker), Logon(busy, "198.51.100.9"));

        var result = LogonsAfterFailures.Read(store, Now);

        var unknown = Assert.Single(result.Logons, l => l.Address == Attacker);
        Assert.True(unknown.Unknown);
        Assert.False(unknown.Recorded);
        // What was recorded is enough to flag the other one: a lower bound still counts.
        Assert.True(Assert.Single(result.After).Address == "198.51.100.9");
        Assert.False(result.Complete);
    }

    [Fact]
    public void FailuresPrunedFromTheDayBeforeAreUnknownToo()
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-3));
        var logon = Now.AddHours(-1);
        store.Execute($"INSERT OR REPLACE INTO meta(key, value) VALUES('raw_pruned_before', '{EvidenceStore.ToMs(logon.AddHours(-2)).ToString(CultureInfo.InvariantCulture)}');");
        Sessions(store, Now.AddMinutes(-5), Logon(logon, Attacker));

        var check = Assert.Single(LogonsAfterFailures.Read(store, Now).Logons);

        Assert.True(check.Unknown);
    }

    /// <summary>Without NLA one attempt is a 4625 and a 140 from the same address: it counts once.</summary>
    [Fact]
    public void OneAttemptWrittenByBothChannelsCountsOnce()
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-3));
        var logon = Now.AddHours(-1);
        var times = Before(logon, 3, TimeSpan.FromMinutes(10));
        new EvidenceWriter(store).Append([.. times.SelectMany((t, i) => new[]
        {
            new AuthFailure(t, AttemptPairing.SecurityChannel, IPAddress.Parse(Attacker), 50000, "administrator", "bad-password", 10, 100 + i),
            new AuthFailure(t.AddMilliseconds(300), AttemptPairing.RdpChannel, IPAddress.Parse(Attacker), 50000, "", "bad-password", null, 200 + i)
        })]);
        Sessions(store, Now.AddMinutes(-5), Logon(logon, Attacker));

        Assert.Equal(3, Assert.Single(LogonsAfterFailures.Read(store, Now).Logons).Failures);
    }

    /// <summary>
    /// A channel the collector could not read leaves its run "collected" beside a limited mark. Under NLA the 140 is what
    /// carries the address, so without it nothing can be counted by address: unknown.
    /// </summary>
    [Fact]
    public void AChannelThatCouldNotBeReadMakesTheDayUnknown()
    {
        using var store = Open();
        var writer = new EvidenceWriter(store);
        var run = Now.AddDays(-3);
        writer.BeginCoverage(EvidenceWriter.RawSource, run, Now);
        writer.BeginCoverage(EvidenceWriter.RawSource, run, run, "limited", AttemptPairing.RdpChannel + ": access-denied");
        Sessions(store, Now.AddMinutes(-5), Logon(Now.AddHours(-1), Attacker));

        var result = LogonsAfterFailures.Read(store, Now);

        Assert.True(Assert.Single(result.Logons).Unknown);
        Assert.False(result.Complete);
    }

    [Fact]
    public void LocalLogonsAreLeftOutAndAMappedAddressStillMatches()
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-3));
        var logon = Now.AddHours(-1);
        Failures(store, Attacker, AttemptPairing.SecurityChannel, Before(logon, 5, TimeSpan.FromMinutes(30)));
        Sessions(store, Now.AddMinutes(-5), Logon(logon, "::ffff:" + Attacker), Logon(logon.AddMinutes(-1), null));

        var result = LogonsAfterFailures.Read(store, Now);

        var check = Assert.Single(result.Logons);
        Assert.Equal(Attacker, check.Address);
        Assert.True(check.AfterFailures);
    }

    [Fact]
    public void AMissingStaleOrPartialSnapshotNeverSaysNone()
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-3));
        var missing = LogonsAfterFailures.Read(store, Now);
        Assert.Equal("missing", missing.State);
        Assert.False(missing.Complete);

        var logon = Now.AddHours(-4);
        Failures(store, Attacker, AttemptPairing.SecurityChannel, Before(logon, 5, TimeSpan.FromMinutes(30)));
        Sessions(store, Now.AddHours(-3), Logon(logon, Attacker));
        var stale = LogonsAfterFailures.Read(store, Now);
        Assert.Equal("stale", stale.State);
        Assert.False(stale.Complete);
        // An old reading still holds a real logon after failures.
        Assert.Single(stale.After);

        new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Sessions, null, Now.AddMinutes(-5), new HostSessions([], []),
            HostFactStatus.Partial, "time-budget", "Run the collector elevated."));
        var partial = LogonsAfterFailures.Read(store, Now);
        Assert.Equal(HostFactStatus.Partial, partial.State);
        Assert.Empty(partial.Logons);
        Assert.False(partial.Complete);
    }

    [Fact]
    public void ASnapshotAtItsLimitCannotSayNone()
    {
        using var store = Open();
        Recorded(store, Now.AddDays(-9));
        var logons = Enumerable.Range(0, HostFacts.MaxRecentLogons).Select(i => Logon(Now.AddMinutes(-10 - i), "198.51.100.20")).ToArray();
        Sessions(store, Now.AddMinutes(-5), logons);

        var result = LogonsAfterFailures.Read(store, Now);

        Assert.True(result.Truncated);
        Assert.Empty(result.After);
        Assert.False(result.Complete);
    }

    /// <summary>
    /// Evidence only (ADR 0013, amendment 3): the decision engine, the proposals and the web block list never read it, so a
    /// logon after failures can never block, unblock or protect an address by itself. The mail signal (ADR 0017) reads it to
    /// count, never to decide.
    /// </summary>
    [Fact]
    public void OnlyTheReadersNameIt()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src"));
        var sources = Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Where(file => !file.Split(Path.DirectorySeparatorChar).Any(part => part is "obj" or "bin")).ToArray();
        Assert.True(sources.Length > 100, "The sources were not found from " + root);
        // AfterFailures, not the type's name: HostFactsQueries.AfterFailures lets a caller use the answer without naming it.
        var naming = sources.Where(file => File.ReadAllText(file).Contains("AfterFailures", StringComparison.Ordinal))
            .Select(file => Path.GetRelativePath(root, file).Replace('\\', '/')).Order(StringComparer.Ordinal).ToArray();

        Assert.Equal([
            "WPShield.Cli/HostCommand.cs",
            "WPShield.Cli/Mcp/EvidenceTools.Host.cs",
            "WPShield.Cli/Notify/NotifyCommand.cs",
            "WPShield.Cli/Notify/NotifyMessage.cs",
            "WPShield.Cli/Notify/NotifySignals.cs",
            "WPShield.Desktop/CommandCenterStore.cs",
            "WPShield.Desktop/CommandCenterTiles.cs",
            "WPShield.Evidence/HostFacts/BlockFollowUp.cs",
            "WPShield.Evidence/HostFacts/HostFactsQueries.cs",
            "WPShield.Evidence/HostFacts/LogonsAfterFailures.cs"
        ], naming);
    }
}
