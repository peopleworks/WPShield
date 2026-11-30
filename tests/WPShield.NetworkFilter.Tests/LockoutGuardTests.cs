using System.Net;

namespace WPShield.NetworkFilter.Tests;

public sealed class LockoutGuardTests
{
    private static LockoutSessions Sessions(params string[] addresses) => new([.. addresses.Select(IPAddress.Parse)]);

    [Fact]
    public void AnEmptyAllowList_IsRefused()
    {
        var result = LockoutGuard.Evaluate(Sessions(), []);

        Assert.False(result.MayBlock);
        Assert.Contains("--allow", result.Refusal, StringComparison.Ordinal);
    }

    [Fact]
    public void ASessionOnTheAllowList_MayBlock()
    {
        var result = LockoutGuard.Evaluate(Sessions("203.0.113.50"), [Ranges.Allow("203.0.113.50")]);

        Assert.True(result.MayBlock);
    }

    [Fact]
    public void ASessionNotOnTheAllowList_IsRefusedAndNamed()
    {
        var result = LockoutGuard.Evaluate(Sessions("203.0.113.50", "198.51.100.9"), [Ranges.Allow("203.0.113.50")]);

        Assert.False(result.MayBlock);
        Assert.Equal("198.51.100.9", Assert.Single(result.UnlistedRdpClients).ToString());
        Assert.Contains("198.51.100.9", result.Refusal, StringComparison.Ordinal);
        Assert.Contains("do not allow it, investigate it", result.Refusal, StringComparison.Ordinal);
    }

    /// <summary>An unchecked connection can be an attacker's, so the refusal never presents it as one to allow.</summary>
    [Fact]
    public void WhenSessionsCouldNotBeChecked_TheRefusalSaysWhyAndWarnsAboutAttackers()
    {
        var sessions = Sessions("203.0.113.50", "198.51.100.9") with { Unchecked = "its logons could not be checked (log-too-short)" };

        var result = LockoutGuard.Evaluate(sessions, [Ranges.Allow("203.0.113.50")]);

        Assert.False(result.MayBlock);
        Assert.Contains("198.51.100.9", result.Refusal, StringComparison.Ordinal);
        Assert.Contains("log-too-short", result.Refusal, StringComparison.Ordinal);
        Assert.Contains("any of them can be an attacker's attempt", result.Refusal, StringComparison.Ordinal);
        Assert.Contains("never just to make Block start", result.Refusal, StringComparison.Ordinal);
        Assert.True(LockoutGuard.Evaluate(sessions, [Ranges.Allow("203.0.113.50"), Ranges.Allow("198.51.100.9")]).MayBlock);
    }

    [Fact]
    public void AMappedAddressInsideAnAllowListedRange_IsRecognised()
    {
        var result = LockoutGuard.Evaluate(Sessions("::ffff:203.0.113.77"), [Ranges.Allow("203.0.113.0/24")]);

        Assert.True(result.MayBlock);
    }

    [Fact]
    public void ALoopbackRdpSession_IsIgnored()
    {
        var result = LockoutGuard.Evaluate(Sessions("127.0.0.1"), [Ranges.Allow("203.0.113.50")]);

        Assert.True(result.MayBlock);
    }
}
