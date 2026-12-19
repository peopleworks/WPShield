using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Security;
using WPShield.Evidence.Decisions;

namespace WPShield.SecurityMonitor.Tests;

/// <summary>
/// Which addresses have a recorded Remote Desktop logon. An answer that could be missing the operator's
/// own logon must come back unusable, never as "nobody logged on": the engine would decide against them.
/// </summary>
public sealed class RemoteDesktopLogonLogTests
{
    private static readonly DateTimeOffset Started = new(2026, 11, 20, 6, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress Operator = IPAddress.Parse("203.0.113.7");

    private static SessionLogRecord Record(int eventId, uint session, double minutesAfterStart, string? address = null) =>
        new(eventId, session, address, Started.AddMinutes(minutesAfterStart));

    private static SessionLogSource Source(params SessionLogRecord?[] newestFirst) =>
        new(() => true, _ => newestFirst, () => Started.AddDays(-30));

    private static RemoteDesktopLogons Read(SessionLogSource source, TimeProvider? time = null) =>
        RemoteDesktopLogonLog.Read(source, Started, time ?? TimeProvider.System);

    // =============================================================================================
    //  What the records say.
    // =============================================================================================

    [Fact]
    public void ALogonOrAReconnectionNamesAnAddressThatLoggedOn()
    {
        var logons = Read(Source(Record(25, 3, 20, "198.51.100.8"), Record(21, 2, 10, "203.0.113.7")));

        Assert.Null(logons.Problem);
        Assert.Equal(new[] { IPAddress.Parse("198.51.100.8"), Operator }, logons.LoggedOn);
        Assert.Equal(logons.LoggedOn, logons.Open);
    }

    /// <summary>A closed session is no longer open, but its address did log on.</summary>
    [Theory]
    [InlineData(23)]
    [InlineData(24)]
    public void ALogoffOrADisconnectionClosesItsSessionOnly(int closes)
    {
        var logons = Read(Source(Record(closes, 2, 30), Record(21, 3, 20, "198.51.100.8"), Record(21, 2, 10, "203.0.113.7")));

        Assert.Contains(Operator, logons.LoggedOn!);
        Assert.Equal(new[] { IPAddress.Parse("198.51.100.8") }, logons.Open);
    }

    [Fact]
    public void AnOpenSessionIsWhereItLastReconnectedFrom()
    {
        var logons = Read(Source(Record(25, 2, 30, "198.51.100.8"), Record(24, 2, 20), Record(21, 2, 10, "203.0.113.7")));

        Assert.Equal(new[] { IPAddress.Parse("198.51.100.8") }, logons.Open);
        Assert.Contains(Operator, logons.LoggedOn!);
    }

    /// <summary>
    /// A restart ends every session without recording it, so an earlier record never opens one. Within
    /// the margin it still counts as a logon, because a corrected clock can place a later logon there.
    /// </summary>
    [Fact]
    public void ARecordFromBeforeTheStartNeverOpensASession()
    {
        var logons = Read(Source(Record(21, 2, -10, "203.0.113.7")));

        Assert.Equal(new[] { Operator }, logons.LoggedOn);
        Assert.Empty(logons.Open);
    }

    [Theory]
    [InlineData("LOCAL")]
    [InlineData(" local ")]
    public void AConsoleSessionHasNoAddressToMatch(string address)
    {
        var logons = Read(Source(Record(21, 1, 10, address)));

        Assert.Null(logons.Problem);
        Assert.Empty(logons.LoggedOn!);
        Assert.Empty(logons.Open);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-address")]
    public void AnOpenSessionNobodyCanPlaceMakesTheAnswerUnusable(string address)
    {
        Assert.Equal("session-no-address", Read(Source(Record(21, 2, 10, address))).Problem);
        // Closed, it no longer matters where it came from.
        Assert.Null(Read(Source(Record(23, 2, 20), Record(21, 2, 10, address))).Problem);
    }

    [Fact]
    public void NoLogonsIsAnAnswerWhenTheLogIsComplete()
    {
        var logons = Read(Source());

        Assert.Null(logons.Problem);
        Assert.Empty(logons.LoggedOn!);
    }

    // =============================================================================================
    //  An answer that may be incomplete is unusable.
    // =============================================================================================

    [Fact]
    public void ALogThatIsSwitchedOffIsUnusableAndNotRead()
    {
        var logons = Read(new(() => false, _ => throw new InvalidOperationException("read"), () => Started.AddDays(-30)));

        Assert.Null(logons.LoggedOn);
        Assert.Equal("log-disabled", logons.Problem);
    }

    [Fact]
    public void ARecordThatDoesNotFitItsTemplateIsUnusable() =>
        Assert.Equal("log-format", Read(Source(Record(21, 3, 20, "198.51.100.8"), null)).Problem);

    [Fact]
    public void ALogThatMayStartAfterWindowsDidIsUnusable()
    {
        SessionLogSource Oldest(DateTimeOffset? oldest) => Source(Record(21, 2, 10, "203.0.113.7")) with { Oldest = () => oldest };

        Assert.Equal("log-too-short", Read(Oldest(Started.AddSeconds(1))).Problem);
        Assert.Equal("log-too-short", Read(Oldest(null)).Problem);
        Assert.Null(Read(Oldest(Started)).Problem);
    }

    /// <summary>
    /// Too short for "since Windows started" can still answer "since last week" (ADR 0016): from where it begins, it is whole.
    /// </summary>
    [Fact]
    public void ALogThatIsTooShortStillAnswersForTheTimeItHolds()
    {
        var begins = Started.AddDays(30);
        var later = TimeSpan.FromDays(31).TotalMinutes;
        var logons = Read(Source(Record(21, 3, later, "198.51.100.8"), Record(21, 1, later, "LOCAL"), Record(24, 2, later)) with { Oldest = () => begins });

        Assert.Null(logons.LoggedOn);
        Assert.Equal("log-too-short", logons.Problem);
        Assert.Equal([IPAddress.Parse("198.51.100.8")], logons.LoggedOnSince(begins));
        Assert.Equal([IPAddress.Parse("198.51.100.8")], logons.LoggedOnSince(begins.AddDays(1)));
        Assert.Null(logons.LoggedOnSince(begins.AddSeconds(-1)));

        // Somebody arrived and Windows did not say from where: it could be any address, so there is no answer.
        var unplaced = Read(Source(Record(25, 3, later, "not-an-address")) with { Oldest = () => begins });
        Assert.Null(unplaced.LoggedOnSince(begins));
        Assert.Null(Read(Source(Record(21, 2, 10, "203.0.113.7")) with { Oldest = () => null }).LoggedOnSince(begins));

        // A whole log answers for any time.
        Assert.Equal([Operator], Read(Source(Record(21, 2, 10, "203.0.113.7"))).LoggedOnSince(Started.AddYears(-1)));
        Assert.Null(RemoteDesktopLogons.Unusable("log-disabled").LoggedOnSince(begins));
    }

    /// <summary>A record can roll off while the log is read, so where it starts is asked afterwards.</summary>
    [Fact]
    public void WhereTheLogStartsIsAskedAfterItsRecordsAreRead()
    {
        var order = new List<string>();
        DateTimeOffset? since = null;
        IEnumerable<SessionLogRecord?> Records(DateTimeOffset from)
        {
            since = from;
            yield return Record(21, 2, 10, "203.0.113.7");
            order.Add("records");
        }

        Read(new(() => true, Records, () =>
        {
            order.Add("oldest");
            return Started.AddDays(-30);
        }));

        Assert.Equal(new[] { "records", "oldest" }, order);
        Assert.Equal(Started - RemoteDesktopLogonLog.ClockMargin, since);
    }

    [Fact]
    public void MoreRecordsThanTheBoundIsUnusableAndTheBoundItselfIsNot()
    {
        SessionLogSource Many(int count) =>
            new(() => true, _ => Enumerable.Range(0, count).Select(i => Record(23, 2, 1000 - i * 0.1)), () => Started.AddDays(-30));

        Assert.Null(Read(Many(RemoteDesktopLogonLog.MaxRecords)).Problem);
        Assert.Equal("log-limit", Read(Many(RemoteDesktopLogonLog.MaxRecords + 1)).Problem);
    }

    [Fact]
    public void AReadThatOutlastsItsBudgetIsUnusable()
    {
        var time = new ManualTimestamps();
        IEnumerable<SessionLogRecord?> Slow(DateTimeOffset from)
        {
            yield return Record(21, 2, 10, "203.0.113.7");
            time.Advance(RemoteDesktopLogonLog.Budget + TimeSpan.FromMilliseconds(1));
            yield return Record(21, 3, 5, "198.51.100.8");
        }

        Assert.Equal("log-limit", Read(new(() => true, Slow, () => Started.AddDays(-30)), time).Problem);
    }

    [Fact]
    public void ALogThatCannotBeReadIsUnusable()
    {
        static string? Problem(Exception failure) =>
            Read(new(() => true, _ => throw failure, () => Started.AddDays(-30))).Problem;

        Assert.Equal("access-denied", Problem(new UnauthorizedAccessException("synthetic")));
        Assert.Equal("access-denied", Problem(new SecurityException("synthetic")));
        Assert.Equal("log-missing", Problem(new EventLogNotFoundException("synthetic")));
        Assert.Equal("query-failed", Problem(new EventLogException("synthetic")));
        Assert.Equal("access-denied", Read(new(() => throw new UnauthorizedAccessException("synthetic"), _ => [], () => null)).Problem);
        Assert.Equal("query-failed", Read(Source() with { Oldest = () => throw new EventLogException("synthetic") }).Problem);
    }

    // =============================================================================================
    //  The templates, and this machine's own log.
    // =============================================================================================

    [Fact]
    public void RecordsAreReadByTheirTemplate()
    {
        var at = new DateTime(2026, 11, 20, 7, 0, 0, DateTimeKind.Utc);

        Assert.Equal(new SessionLogRecord(21, 2, "203.0.113.7", at), RemoteDesktopLogonLog.Parse(21, ["EXAMPLE\\operator", 2u, "203.0.113.7"], at));
        Assert.Equal(new SessionLogRecord(25, 2, "LOCAL", at), RemoteDesktopLogonLog.Parse(25, ["EXAMPLE\\operator", 2u, "LOCAL"], at));
        Assert.Equal(new SessionLogRecord(23, 2, null, at), RemoteDesktopLogonLog.Parse(23, ["EXAMPLE\\operator", 2u], at));
        Assert.Equal(new SessionLogRecord(24, 2, null, at), RemoteDesktopLogonLog.Parse(24, ["EXAMPLE\\operator", 2u, "203.0.113.7"], at));
    }

    [Fact]
    public void ARecordThatDoesNotFitIsNotGuessed()
    {
        var at = new DateTime(2026, 11, 20, 7, 0, 0, DateTimeKind.Utc);

        Assert.Null(RemoteDesktopLogonLog.Parse(21, ["EXAMPLE\\operator", 2u], at));
        Assert.Null(RemoteDesktopLogonLog.Parse(21, ["EXAMPLE\\operator", "2", "203.0.113.7"], at));
        Assert.Null(RemoteDesktopLogonLog.Parse(25, ["EXAMPLE\\operator", 2u, null], at));
        Assert.Null(RemoteDesktopLogonLog.Parse(23, ["EXAMPLE\\operator"], at));
        Assert.Null(RemoteDesktopLogonLog.Parse(22, ["EXAMPLE\\operator", 2u, "203.0.113.7"], at));
        Assert.Null(RemoteDesktopLogonLog.Parse(21, ["EXAMPLE\\operator", 2u, "203.0.113.7"], null));
    }

    /// <summary>The query and the templates are checked against Windows itself, where its log can be read.</summary>
    [Fact]
    public void ThisMachinesOwnRecordsFitTheirTemplatesOrTheAnswerSaysWhyNot()
    {
        string[] problems = ["access-denied", "log-disabled", "log-format", "log-limit", "log-missing", "log-too-short", "query-failed", "session-no-address"];
        var logons = RemoteDesktopLogonLog.Read();
        Assert.True(logons.LoggedOn is null ? problems.Contains(logons.Problem) : logons.Problem is null, logons.Problem);

        SessionLogRecord?[] records;
        try
        {
            records = RemoteDesktopLogonLog.Windows.NewestFirst(DateTimeOffset.UtcNow.AddYears(-1)).Take(200).ToArray();
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or EventLogException)
        {
            return;
        }
        Assert.All(records, r => Assert.NotNull(r));
    }

    /// <summary>Elapsed time that moves only when the test says so.</summary>
    private sealed class ManualTimestamps : TimeProvider
    {
        private long ticks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => ticks;

        internal void Advance(TimeSpan by) => ticks += by.Ticks;
    }
}
