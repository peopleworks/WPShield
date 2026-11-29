using System.Net;
using WPShield.Evidence;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.SecurityMonitor.Tests;

public sealed class AuthFailureFeedTests
{
    private static readonly DateTime When = new(2026, 11, 24, 6, 0, 0, DateTimeKind.Utc);

    // Order: TargetUserName, Status, SubStatus, LogonType, IpAddress, IpPort.
    private static object?[] Values(string user, uint status, uint subStatus, uint logonType, string ip, string port) =>
        [user, status, subStatus, logonType, ip, port];

    // ---------------------------------------------------------------------------------------------
    //  A read that fails part-way (the Security log wrapping under brute force)
    // ---------------------------------------------------------------------------------------------

    private static readonly DateTimeOffset LogStart = new(2026, 11, 23, 0, 0, 0, TimeSpan.Zero);

    private sealed class FakeReader(int records, Exception? failure) : AuthFailureFeed.IChannelReader
    {
        private int read;

        public DateTimeOffset? OldestInLog() => LogStart;

        public (bool End, AuthFailure? Failure) Next(TimeSpan timeout)
        {
            if (read == records)
            {
                if (failure is not null) throw failure;
                return (true, null);
            }
            read++;
            return (false, new AuthFailure(new DateTimeOffset(When).AddMinutes(-read), "security-4625", IPAddress.Parse("203.0.113.7"),
                null, "admin", "unknown-account", 3, 5000 - read));
        }

        public void Dispose()
        {
        }
    }

    /// <summary>How Windows raises a failed read: an error code, whose message is the system's own text.</summary>
    private sealed class WindowsEventLogError(int code) : System.Diagnostics.Eventing.Reader.EventLogException(code);

    /// <summary>ERROR_EVT_QUERY_RESULT_STALE: the log changed between read operations.</summary>
    private const int QueryResultStale = 15011;

    private static ChannelCoverage Drain(Func<AuthFailureFeed.IChannelReader> open, List<AuthFailure> into) =>
        AuthFailureFeed.Drain(AuthFailureFeed.SecurityChannel, open, 20_000, TimeSpan.FromMinutes(1),
            System.Diagnostics.Stopwatch.StartNew(), into);

    [Fact]
    public void AQueryThatFailsAfterSomeRecordsKeepsThemAndIsLimitedByTheFailure()
    {
        var into = new List<AuthFailure>();
        var coverage = Drain(() => new FakeReader(3, new WindowsEventLogError(QueryResultStale)), into);

        Assert.Equal("limited", coverage.Status);
        Assert.Equal("query-failed", coverage.Reason);
        Assert.Equal(3, coverage.Count);
        Assert.Equal(3, into.Count);
        Assert.Equal(new DateTimeOffset(When).AddMinutes(-3), coverage.OldestRead);
        Assert.Equal(LogStart, coverage.LogStartsAt);
        Assert.StartsWith("WindowsEventLogError 0x", coverage.Detail, StringComparison.Ordinal);
        Assert.EndsWith(new System.ComponentModel.Win32Exception(QueryResultStale).Message, coverage.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void AQueryThatFailsBeforeAnyRecordIsUnavailable()
    {
        var into = new List<AuthFailure>();
        var failed = Drain(() => new FakeReader(0, new WindowsEventLogError(QueryResultStale)), into);
        var refused = Drain(() => throw new WindowsEventLogError(6), into);

        Assert.Equal(("unavailable", "query-failed", 0), (failed.Status, failed.Reason, failed.Count));
        Assert.Null(failed.LogStartsAt);
        Assert.Equal(("unavailable", "query-failed"), (refused.Status, refused.Reason));
        Assert.Empty(into);
    }

    [Fact]
    public void AccessRefusedPartWayStaysUnavailable()
    {
        var coverage = Drain(() => new FakeReader(2, new UnauthorizedAccessException()), []);

        Assert.Equal(("unavailable", "access-denied"), (coverage.Status, coverage.Reason));
    }

    [Fact]
    public void AReadThatGotNothingFromAFailedQueryIsAskedOnceMore()
    {
        var calls = 0;
        ChannelCoverage Failed() { calls++; return new(AuthFailureFeed.SecurityChannel, "unavailable", "query-failed", null, null, 0); }
        ChannelCoverage Read() { calls++; return new(AuthFailureFeed.SecurityChannel, "read", null, null, LogStart, 12); }

        var first = true;
        var coverage = AuthFailureFeed.OnceMore(() => { if (!first) return Read(); first = false; return Failed(); }, () => true);
        Assert.Equal(("read", 2), (coverage.Status, calls));

        calls = 0;
        Assert.Equal("unavailable", AuthFailureFeed.OnceMore(Failed, () => true).Status);
        Assert.Equal(2, calls);

        calls = 0;
        AuthFailureFeed.OnceMore(Failed, () => false);
        Assert.Equal(1, calls);
    }

    [Theory]
    [InlineData("unavailable", "access-denied", 0)]
    [InlineData("unavailable", "channel-missing", 0)]
    [InlineData("limited", "query-failed", 3)]
    [InlineData("read", null, 5)]
    public void OnlyAFailedQueryThatReadNothingIsAskedAgain(string status, string? reason, int count)
    {
        var calls = 0;
        AuthFailureFeed.OnceMore(() => { calls++; return new(AuthFailureFeed.SecurityChannel, status, reason, null, null, count); }, () => true);
        Assert.Equal(1, calls);
    }

    [Fact]
    public void TheDetailIsBoundedAndClean()
    {
        var detail = AuthFailureFeed.Describe(new InvalidOperationException("bad\u001b[31m\r\n" + new string('x', 500)));

        Assert.StartsWith("InvalidOperationException 0x", detail, StringComparison.Ordinal);
        Assert.DoesNotContain(detail, char.IsControl);
        Assert.True(detail.Length < 220);
    }

    [Fact]
    public void ReadsAnRdpFailureWithItsAddressAndAccount()
    {
        var failure = AuthFailureFeed.From4625(7, When, Values("administrator", 0xC000006D, 0xC000006A, 10, "203.0.113.7", "51234"));
        Assert.NotNull(failure);
        Assert.Equal(IPAddress.Parse("203.0.113.7"), failure.Address);
        Assert.Equal(51234, failure.Port);
        Assert.Equal("administrator", failure.Account);
        Assert.Equal("bad-password", failure.Reason);
        Assert.Equal(10, failure.LogonType);
        Assert.Equal("security-4625", failure.Channel);
        Assert.Equal(7, failure.RecordId);
        Assert.Equal(TimeSpan.Zero, failure.Timestamp.Offset);
    }

    [Fact]
    public void AnNlaFailureWithoutAddressStaysUnattributed()
    {
        var failure = AuthFailureFeed.From4625(8, When, Values("admin", 0xC000006D, 0xC0000064, 3, "-", "-"));
        Assert.NotNull(failure);
        Assert.Null(failure.Address);
        Assert.Null(failure.Port);
        Assert.Equal("unknown-account", failure.Reason);
        Assert.Equal(3, failure.LogonType);
    }

    [Theory]
    [InlineData(0xC000006Du, 0xC0000064u, "unknown-account")]
    [InlineData(0xC000006Du, 0xC000006Au, "bad-password")]
    [InlineData(0xC0000234u, 0u, "locked-out")]
    [InlineData(0xC000006Eu, 0xC0000072u, "disabled")]
    [InlineData(0xC000006Du, 0u, "bad-credentials")]
    [InlineData(0xC000006Eu, 0xC000015Bu, "logon-type-denied")]
    [InlineData(0x12345678u, 0u, "other")]
    public void MapsStatusCodesToStableReasons(uint status, uint subStatus, string reason) =>
        Assert.Equal(reason, AuthFailureFeed.Reason(status, subStatus));

    [Fact]
    public void AcceptsStatusCodesSpelledAsHexText()
    {
        object?[] values = ["admin", "0xC000006D", "0xc0000064", "3", "198.51.100.4", "0"];
        var failure = AuthFailureFeed.From4625(9, When, values);
        Assert.NotNull(failure);
        Assert.Equal("unknown-account", failure.Reason);
        Assert.Equal(3, failure.LogonType);
        Assert.Null(failure.Port);
    }

    [Theory]
    [InlineData("-")]
    [InlineData("")]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    [InlineData("1")]
    [InlineData("010.1.1.1")]
    [InlineData("not an address")]
    public void RejectsAddressesThatNameNobody(string text) => Assert.Null(AuthFailureFeed.ParseAddress(text));

    [Fact]
    public void MapsIPv4InIPv6BackToIPv4() =>
        Assert.Equal(IPAddress.Parse("192.0.2.9"), AuthFailureFeed.ParseAddress("::ffff:192.0.2.9"));

    [Fact]
    public void CleansAndBoundsTheAttackerChosenAccountName()
    {
        Assert.Equal("adm�in", AuthFailureFeed.CleanAccount("adm\u001bin"));
        Assert.Equal("evil�gpj", AuthFailureFeed.CleanAccount("evil‮gpj"));
        Assert.Equal("José", AuthFailureFeed.CleanAccount("José"));
        Assert.Equal("", AuthFailureFeed.CleanAccount("-"));
        Assert.Equal(AuthFailureFeed.MaxAccountLength, AuthFailureFeed.CleanAccount(new string('a', 500)).Length);
    }

    [Fact]
    public void ReadsRemoteDesktopsOwnRecordOfABadPassword()
    {
        var failure = AuthFailureFeed.From140(11, When, ["198.51.100.20"]);
        Assert.NotNull(failure);
        Assert.Equal("rdpcorets-140", failure.Channel);
        Assert.Equal(IPAddress.Parse("198.51.100.20"), failure.Address);
        Assert.Equal("", failure.Account);
        Assert.Equal(10, failure.LogonType);
        Assert.Null(AuthFailureFeed.From140(12, When, ["-"]));
        Assert.Null(AuthFailureFeed.From140(13, When, []));
    }

    [Fact]
    public void ShortRecordsAreSkippedNotGuessed() =>
        Assert.Null(AuthFailureFeed.From4625(1, When, ["admin", 0xC000006Du]));
}
