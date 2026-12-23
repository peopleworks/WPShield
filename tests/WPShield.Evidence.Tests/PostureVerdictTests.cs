using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>The verdict every surface shows for <c>iis_posture</c> (ADR 0013, amendment 4). Synthetic readings only.</summary>
public sealed class PostureVerdictTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);

    private static HostPosture Posture(params HostPostureFinding[] found) => new("collector", true,
        [.. PostureVerdict.RequiredChecks.Select(id => found.FirstOrDefault(f => f.Id == id) ?? new(id, "pass", 0))], 12, 0, false, 0, 0);

    private static PostureVerdict Verdict(HostPosture posture, int hoursOld = 1, string status = HostFactStatus.Ok) => PostureVerdict.Of(
        HostFactReading.Of(HostFacts.Posture, null, Now.AddHours(-hoursOld), posture, status, status == HostFactStatus.Ok ? null : "x", "y"), Now);

    [Theory]
    [InlineData("critical", PostureStates.Critical)]
    [InlineData("warn", PostureStates.Warning)]
    [InlineData("something-new", PostureStates.Warning)]
    [InlineData("info", PostureStates.Clear)]
    [InlineData("pass", PostureStates.Clear)]
    public void ACurrentCompleteReadingIsAsBadAsItsWorstFinding(string severity, string state)
    {
        var verdict = Verdict(Posture(new HostPostureFinding("AUDIT-004", severity, 1)));
        Assert.Equal((state, null), (verdict.State, verdict.Reason));
        Assert.Equal(severity is "info" or "pass" ? 0 : 1, verdict.Actionable.Count());
    }

    [Fact]
    public void AReadingThatDoesNotCountTodayIsUnknownWithItsReasonAndKeepsWhatItSaw()
    {
        var bad = Posture(new HostPostureFinding("AUDIT-005", "critical", 2));
        Assert.Equal(PostureVerdict.NoSnapshot, PostureVerdict.Of(null, Now).Reason);
        foreach (var (verdict, reason) in new[]
                 {
                     (Verdict(bad, hoursOld: 19), PostureVerdict.StaleReading),
                     (Verdict(bad, status: HostFactStatus.Partial), HostFactStatus.Partial),
                     (Verdict(bad with { Complete = false }), PostureVerdict.Incomplete)
                 })
        {
            Assert.Equal((PostureStates.Unknown, reason), (verdict.State, verdict.Reason));
            Assert.Equal("AUDIT-005", verdict.Findings[0].Id);
        }
        // Three cadences of six hours: a reading a little late is still today's.
        Assert.Equal(PostureStates.Critical, Verdict(bad, hoursOld: 17).State);
    }

    [Fact]
    public void NothingFoundIsClearOnlyWhenEveryCheckAndCountIsThere()
    {
        var clear = Posture();
        Assert.Equal(PostureStates.Clear, Verdict(clear).State);
        Assert.Equal(PostureVerdict.ChecksMissing, Verdict(clear with { Findings = [] }).Reason);
        Assert.Equal(PostureVerdict.ChecksMissing, Verdict(clear with { Findings = [.. clear.Findings.Skip(1)] }).Reason);
        Assert.Equal(PostureVerdict.CountsNotClear, Verdict(clear with { WritableSiteFolders = null }).Reason);
        Assert.Equal(PostureVerdict.CountsNotClear, Verdict(clear with { PoolsAdministrator = 1 }).Reason);
        Assert.Equal(PostureVerdict.CountsNotClear, Verdict(clear with { PoolsTotal = 0 }).Reason);
        Assert.Equal(PostureVerdict.CountsNotClear, Verdict(clear with { PhpServerLevel = null }).Reason);
    }

    [Fact]
    public void ACheckThatReportsEachSiteBecomesACountAndCleaningTwiceChangesNothing()
    {
        HostPostureFinding[] stored =
        [
            new("AUDIT-006.one.example", "critical", 4), new("AUDIT-006.two.example", "critical", 1), new("AUDIT-006.three.example", "warn", 9),
            new("AUDIT-002", "critical", 6), new("name.example", "critical", 1), new("AUDIT-0x6", "critical", 1)
        ];

        var clean = PostureFindings.Nameless(stored);

        Assert.Equal([new("AUDIT-002", "critical", 6), new("AUDIT-006", "critical", 2)], clean);
        Assert.Equal(clean, PostureFindings.Nameless(clean));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EveryCheckHasAnExplanationForEverySeverity(bool spanish)
    {
        var unknown = PostureFindings.Text(new("AUDIT-999", "warn", 1), null, spanish);
        Assert.Equal(11, PostureVerdict.RequiredChecks.Count);
        foreach (var check in PostureVerdict.RequiredChecks)
            foreach (var severity in new[] { "critical", "warn", "info", "pass" })
                Assert.NotEqual(unknown, PostureFindings.Text(new(check, severity, 1), null, spanish));
    }

    /// <summary>
    /// A reading an earlier build recorded has no result for the Windows checks (ADR 0013, amendment 5). It is not a server
    /// that passed them: the verdict stays unknown until an administrator's 'wpshield audit' records one.
    /// </summary>
    [Fact]
    public void AReadingFromBeforeTheWindowsChecksIsNotClear()
    {
        var clear = Posture();
        var older = clear with { Findings = [.. clear.Findings.Where(f => string.CompareOrdinal(f.Id, "AUDIT-008") < 0)] };

        Assert.Equal(7, older.Findings.Count);
        Assert.Equal((PostureStates.Unknown, PostureVerdict.ChecksMissing), (Verdict(older).State, Verdict(older).Reason));
        Assert.Equal(PostureStates.Warning, Verdict(Posture(new HostPostureFinding("AUDIT-009", "warn", 2))).State);
        Assert.Equal(PostureStates.Clear, Verdict(Posture(new HostPostureFinding("AUDIT-010", "info", 1))).State);
    }

    /// <summary>
    /// The same holds for the check of pools shared by several sites (ADR 0013, amendment 6): a reading recorded before it
    /// existed has no result for it, which is not a server where every site has a pool of its own.
    /// </summary>
    [Fact]
    public void AReadingFromBeforeTheSharedPoolCheckIsNotClear()
    {
        var clear = Posture();
        var older = clear with { Findings = [.. clear.Findings.Where(f => f.Id != "AUDIT-011")] };

        Assert.Equal(10, older.Findings.Count);
        Assert.Equal((PostureStates.Unknown, PostureVerdict.ChecksMissing), (Verdict(older).State, Verdict(older).Reason));
        Assert.Equal(PostureStates.Warning, Verdict(Posture(new HostPostureFinding("AUDIT-011", "warn", 2))).State);
    }
}
