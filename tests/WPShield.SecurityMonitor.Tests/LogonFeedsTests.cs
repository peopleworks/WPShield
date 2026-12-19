using System.Net;
using WPShield.Evidence;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.SecurityMonitor.Tests;

/// <summary>The desktop's live 24 hours read Windows logons and SQL Server logins as one snapshot. Synthetic RFC 5737 addresses only.</summary>
public sealed class LogonFeedsTests
{
    private static readonly DateTimeOffset End = new(2026, 12, 9, 6, 0, 0, TimeSpan.Zero);

    private static AuthFailure Failure(int minutesAgo, string channel) =>
        new(End.AddMinutes(-minutesAgo), channel, IPAddress.Parse("203.0.113.7"), null, "sa", "bad-password", null, minutesAgo);

    [Fact]
    public void BothFeedsAreOneSnapshotInTimeOrderEachKeepingItsCoverage()
    {
        var windows = new AuthFailureSnapshot(End.AddHours(-24), End,
            [Failure(30, AttemptPairing.SecurityChannel), Failure(10, AttemptPairing.SecurityChannel)],
            [new ChannelCoverage(AuthFailureFeed.SecurityChannel, "read", null, null, null, 2),
                new ChannelCoverage(AuthFailureFeed.RdpCoreChannel, "read", null, null, null, 0)]);
        var sql = new AuthFailureSnapshot(End.AddHours(-24), End, [Failure(20, AttemptPairing.SqlServerChannel)],
            [new ChannelCoverage(SqlLogonFeed.Channel, "unavailable", "access-denied", null, null, 0)]);

        var merged = LogonFeeds.Merge(windows, sql);

        Assert.Equal([30L, 20L, 10L], merged.Failures.Select(f => f.RecordId));
        Assert.Equal([AuthFailureFeed.SecurityChannel, AuthFailureFeed.RdpCoreChannel, SqlLogonFeed.Channel], merged.Coverage.Select(c => c.Channel));
        Assert.Equal((windows.WindowStart, windows.WindowEnd), (merged.WindowStart, merged.WindowEnd));
    }
}
