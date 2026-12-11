using WPShield.Evidence;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>What the live 24 hours say about SQL Server's failed logins (ADR 0009, amendment 3), decided without a window.</summary>
public sealed class SqlServerLiveTextTests
{
    private static readonly DateTimeOffset End = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

    private static AuthFailureSnapshot Snapshot(params ChannelCoverage[] coverage) => new(End.AddHours(-24), End, [], coverage);

    private static ChannelCoverage Sql(string status, string? reason = null, DateTimeOffset? oldestRead = null, DateTimeOffset? logStarts = null, int count = 0) =>
        new(SqlLogonFeed.Channel, status, reason, oldestRead, logStarts, count);

    [Fact]
    public void TheLiveViewSaysWhatItCouldNotSeeOfSqlServer()
    {
        // Nothing to say: no SQL Server feed in the snapshot, or one that read the whole window - a host without SQL Server included.
        Assert.Null(AttacksWindow.SqlServerCoverage(Snapshot(), spanish: false));
        Assert.Null(AttacksWindow.SqlServerCoverage(Snapshot(Sql("read")), spanish: false));

        Assert.Equal("SQL Server's failed logins could not be read from the Application log (access denied). The table counts Windows logons only.",
            AttacksWindow.SqlServerCoverage(Snapshot(Sql("unavailable", "access-denied")), spanish: false));
        Assert.Equal("Los inicios de sesión fallidos de SQL Server empiezan el 2026-11-24 02:00 UTC: el registro de aplicación no llega más atrás.",
            AttacksWindow.SqlServerCoverage(Snapshot(Sql("read", logStarts: End.AddHours(-10), count: 3)), spanish: true));
        Assert.StartsWith("SQL Server's failed logins start at 2026-11-24 10:00 UTC: the ",
            AttacksWindow.SqlServerCoverage(Snapshot(Sql("limited", "read-bound", oldestRead: End.AddHours(-2), count: 20_000)), spanish: false),
            StringComparison.Ordinal);
    }

    [Fact]
    public void AnAuthenticationModeRefusalHasWordsOfItsOwn()
    {
        Assert.Equal("SQL Server accepts Windows logins only", AttacksWindow.AuthReason("sql-auth-off", spanish: false));
        Assert.Equal("SQL Server solo admite inicios de Windows", AttacksWindow.AuthReason("sql-auth-off", spanish: true));
        Assert.Equal("account disabled", AttacksWindow.AuthReason("disabled", spanish: false));
    }
}
