using WPShield.Evidence.Decisions;
using WPShield.NetworkFilter;
using WPShield.SecurityMonitor;

namespace WPShield.Integration;

/// <summary>
/// The lockout guard's view of this host (ADR 0006, section 3): the same connections, logons and session
/// rule the decision engine uses (ADR 0009, amendment 2).
/// </summary>
public static class HostLockoutProbe
{
    public static LockoutProbe Create() => From(HostProbes.RemoteDesktop, HostProbes.RemoteDesktopLogons);

    internal static LockoutProbe From(Func<RemoteDesktopSnapshot> connections, Func<RemoteDesktopLogons> logons) => new(
        () => connections().Clients,
        connected =>
        {
            var sessions = RemoteDesktopSessions.Of(connected, logons());
            return new LockoutSessions(sessions.Addresses, sessions.Unchecked);
        });
}
