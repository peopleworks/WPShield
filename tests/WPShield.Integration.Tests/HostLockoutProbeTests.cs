using System;
using System.Linq;
using System.Net;
using WPShield.Evidence.Decisions;

namespace WPShield.Integration.Tests;

/// <summary>
/// The enforcer's guard answers with the decision engine's own facts and rule: for the same host, the two
/// must agree on which addresses hold a Remote Desktop session.
/// </summary>
public sealed class HostLockoutProbeTests
{
    private static readonly IPAddress Operator = IPAddress.Parse("203.0.113.50");
    private static readonly IPAddress Attacker = IPAddress.Parse("198.51.100.9");

    public static TheoryData<string> Hosts => ["checked", "nobody-logged-on", "unusable", "unmatched", "short"];

    private static RemoteDesktopLogons Logons(string host) => host switch
    {
        "checked" => RemoteDesktopLogons.Of([Operator], [Operator]),
        "nobody-logged-on" => RemoteDesktopLogons.Of([], []),
        "unusable" => RemoteDesktopLogons.Unusable("access-denied"),
        "short" => RemoteDesktopLogons.Short("log-truncated", [Operator], DateTimeOffset.UnixEpoch),
        _ => RemoteDesktopLogons.Of([Operator], [IPAddress.Parse("192.168.1.20")]),
    };

    [Theory]
    [MemberData(nameof(Hosts))]
    public void TheGuardAndTheEngineAgreeOnEveryConnection(string host)
    {
        var snapshot = RemoteDesktopSnapshot.Of([Operator, Attacker]);
        var probe = HostLockoutProbe.From(() => snapshot, () => Logons(host));
        var engine = new AddressProtection(() => [], () => snapshot, () => Logons(host)).Begin(DefenseOptions.Default);

        var sessions = probe.Sessions(probe.Connected()!).Addresses;

        foreach (var address in new[] { Operator, Attacker })
            Assert.Equal(engine.Check(AddressRanges.Single(address)).Verdict == ProtectionVerdict.Protected, sessions.Contains(address));
    }

    [Fact]
    public void AnAttackersConnectionIsNotASessionAndTheOperatorsIs()
    {
        var probe = HostLockoutProbe.From(() => RemoteDesktopSnapshot.Of([Operator, Attacker]), () => Logons("checked"));

        var sessions = probe.Sessions(probe.Connected()!);

        Assert.Equal(new[] { Operator }, sessions.Addresses);
        Assert.Null(sessions.Unchecked);
    }

    [Fact]
    public void WhyTheSessionsCouldNotBeCheckedReachesTheGuard()
    {
        Assert.Contains("access-denied", HostLockoutProbe.From(() => RemoteDesktopSnapshot.Of([Attacker]), () => Logons("unusable"))
            .Sessions([Attacker]).Unchecked, StringComparison.Ordinal);
        Assert.Contains("matches no connection", HostLockoutProbe.From(() => RemoteDesktopSnapshot.Of([Attacker]), () => Logons("unmatched"))
            .Sessions([Attacker]).Unchecked, StringComparison.Ordinal);
    }

    /// <summary>An unreadable Remote Desktop port is unknown here too, never 3389.</summary>
    [Fact]
    public void AnUnreadablePortOrTableIsUnknown()
    {
        var probe = HostLockoutProbe.From(() => RemoteDesktopSnapshot.Unreadable("rdp-port-unreadable"),
            () => throw new InvalidOperationException("The logons do not matter when the connections are unknown."));

        Assert.Null(probe.Connected());
    }
}
