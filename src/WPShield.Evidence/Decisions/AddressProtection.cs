using System.Net;

namespace WPShield.Evidence.Decisions;

/// <summary>
/// Whether an address or network has a connection to the Remote Desktop port, or whether nobody could
/// tell. A connection alone is not a session: <see cref="RemoteDesktopLogons"/> says which ones are.
/// </summary>
public enum RemoteDesktopState
{
    NotConnected,
    Connected,

    /// <summary>The connection table or the listener's port could not be read. Refuses the decision.</summary>
    Unknown
}

/// <summary>
/// The remote addresses of the established TCP connections to the host's Remote Desktop port, read once,
/// or why they could not be read.
/// </summary>
public sealed record RemoteDesktopSnapshot(IReadOnlyCollection<IPAddress>? Clients, string? Problem)
{
    public static RemoteDesktopSnapshot Of(IEnumerable<IPAddress> clients) =>
        new(clients.Select(AddressRanges.Canonical).Distinct().ToArray(), null);

    public static RemoteDesktopSnapshot Unreadable(string problem) => new(null, problem);

    public RemoteDesktopState For(IPNetwork target) =>
        Clients is null ? RemoteDesktopState.Unknown
        : Clients.Any(target.Contains) ? RemoteDesktopState.Connected
        : RemoteDesktopState.NotConnected;
}

/// <summary>
/// The addresses Windows recorded a Remote Desktop logon or reconnection from since it started, or why
/// that record could not be used.
/// </summary>
/// <param name="LoggedOn">Addresses with a logon or reconnection; <see langword="null"/> when the record could not be used.</param>
/// <param name="Open">The address each session that is still open last arrived from.</param>
public sealed record RemoteDesktopLogons(IReadOnlyCollection<IPAddress>? LoggedOn, IReadOnlyCollection<IPAddress> Open, string? Problem)
{
    public static RemoteDesktopLogons Of(IEnumerable<IPAddress> loggedOn, IEnumerable<IPAddress> open) =>
        new(Comparable(loggedOn), Comparable(open), null);

    public static RemoteDesktopLogons Unusable(string problem) => new(null, [], problem);

    /// <summary>A record that does not reach back to when Windows started, and is complete since <paramref name="since"/>.</summary>
    public static RemoteDesktopLogons Short(string problem, IEnumerable<IPAddress> recent, DateTimeOffset since) =>
        new(null, [], problem) { Recent = Comparable(recent), Since = since };

    private IReadOnlyCollection<IPAddress>? Recent { get; init; }
    private DateTimeOffset? Since { get; init; }

    /// <summary>
    /// The addresses somebody logged on from at least since <paramref name="from"/>, or <see langword="null"/> when the record
    /// does not reach back that far. A smaller question than <see cref="LoggedOn"/>, for an answer about one window of time:
    /// the engine never asks it, because a session as old as Windows itself is still one it must not cut.
    /// </summary>
    public IReadOnlyCollection<IPAddress>? LoggedOnSince(DateTimeOffset from) => LoggedOn ?? (Since <= from ? Recent : null);

    /// <summary>IPv4-mapped IPv6 as IPv4 and no IPv6 scope, so a record and a connection compare equal.</summary>
    private static IPAddress[] Comparable(IEnumerable<IPAddress> addresses) =>
        addresses.Select(a => new IPAddress(AddressRanges.Canonical(a).GetAddressBytes())).Distinct().ToArray();
}

/// <summary>
/// Which connections to the Remote Desktop port are sessions (ADR 0009, amendment 2). The decision engine
/// and the enforcer's lockout guard (ADR 0006) both ask here, so they cannot come to disagree.
/// </summary>
/// <param name="Addresses">The connected addresses that count as sessions.</param>
/// <param name="Unchecked">Why every connection counts as one; <see langword="null"/> when each has a recorded logon.</param>
public sealed record RemoteDesktopSessions(IReadOnlyCollection<IPAddress> Addresses, string? Unchecked)
{
    /// <summary>
    /// A connection is a session when Windows recorded a logon or reconnection from its address since it
    /// started. Unsure, every connection is one.
    /// </summary>
    public static RemoteDesktopSessions Of(IReadOnlyCollection<IPAddress> connected, RemoteDesktopLogons logons)
    {
        ArgumentNullException.ThrowIfNull(connected);
        ArgumentNullException.ThrowIfNull(logons);
        if (logons.LoggedOn is null)
            return new(connected, $"its logons could not be checked ({EvidenceText.Clean(logons.Problem, 24)})");
        // A session that arrives through something else, such as a Remote Desktop Gateway, can be recorded
        // under an address that is not the one connected. Any connection may then be that session.
        if (logons.Open.Any(open => !connected.Contains(open)))
            return new(connected, "an open session matches no connection");
        return new(connected.Where(logons.LoggedOn.Contains).ToArray(), null);
    }
}

/// <summary>What the engine may do about a target that triggered a rule.</summary>
public enum ProtectionVerdict
{
    /// <summary>Nothing protects it: decide.</summary>
    Decide,

    /// <summary>The target is one the engine never decides against. Recorded as <c>protected</c>.</summary>
    Protected,

    /// <summary>A fact needed to decide could not be read. Recorded as <c>refused</c>.</summary>
    Refused
}

public sealed record Protection(ProtectionVerdict Verdict, string? Reason)
{
    public static readonly Protection None = new(ProtectionVerdict.Decide, null);
}

/// <summary>
/// The addresses the engine never decides against (ADR 0009, section 4), as one check. The host-specific
/// facts - the host's own addresses, its Remote Desktop connections and logons - are injected, so the
/// rules are tested anywhere and the Windows readers live with the other Windows code.
/// </summary>
/// <remarks>
/// <para>
/// A network target is protected when <b>any</b> address in it would be: a /24 that contains the host's
/// own address, an allow-listed address or a Remote Desktop session is never decided against as a whole.
/// </para>
/// <para>
/// A Remote Desktop session is a connection open now from an address Windows recorded a logon or
/// reconnection from since it started (ADR 0009, amendment 2). A connection alone is not one: an
/// attacker's own attempt opens it. When the logons cannot say which connections are sessions, every
/// connection counts as one, and the reason says why.
/// </para>
/// <para>
/// Addresses or connections that cannot be read refuse the decision. "Nobody could look" is not "nobody is connected":
/// deciding against an address whose Remote Desktop session nobody could see is how an administrator
/// locks themselves out of the session they would fix it from.
/// </para>
/// </remarks>
/// <param name="hostAddresses">The host's own unicast addresses, or <see langword="null"/> when they could not be read.</param>
/// <param name="remoteDesktop">The established connections to the Remote Desktop port, read once per evaluation.</param>
/// <param name="logons">
/// The recorded Remote Desktop logons, read at most once per evaluation, after the connections, and only
/// when the target has one: a session among those connections has its logon recorded by then.
/// </param>
public sealed class AddressProtection(Func<IReadOnlyCollection<IPAddress>?> hostAddresses, Func<RemoteDesktopSnapshot> remoteDesktop,
    Func<RemoteDesktopLogons> logons)
{
    private readonly Func<IReadOnlyCollection<IPAddress>?> hostAddresses = hostAddresses ?? throw new ArgumentNullException(nameof(hostAddresses));
    private readonly Func<RemoteDesktopSnapshot> remoteDesktop = remoteDesktop ?? throw new ArgumentNullException(nameof(remoteDesktop));
    private readonly Func<RemoteDesktopLogons> logons = logons ?? throw new ArgumentNullException(nameof(logons));

    /// <summary>
    /// Starts one evaluation. Each fact about the host is read at most once per evaluation, and only if a
    /// rule fired: most batches decide nothing and read nothing.
    /// </summary>
    public Pass Begin(DefenseOptions options) => new(this, options ?? throw new ArgumentNullException(nameof(options)));

    public sealed class Pass
    {
        private readonly AddressProtection owner;
        private readonly DefenseOptions options;
        private bool hostRead;
        private IReadOnlyCollection<IPAddress>? host;
        private RemoteDesktopSnapshot? connections;
        private RemoteDesktopSessions? sessions;

        internal Pass(AddressProtection owner, DefenseOptions options)
        {
            this.owner = owner;
            this.options = options;
        }

        public Protection Check(IPNetwork target)
        {
            foreach (var allowed in options.Allow)
                if (AddressRanges.Overlaps(allowed, target))
                    return new(ProtectionVerdict.Protected, $"on the allow-list ({AddressRanges.Text(allowed)})");

            if (AddressRanges.SpecialKind(target) is { } kind) return new(ProtectionVerdict.Protected, kind);

            if (!options.IncludePrivate && AddressRanges.PrivateRangeOf(target) is { } range)
                return new(ProtectionVerdict.Protected, $"in the private range {range} (defense.include_private is false)");

            var own = Host();
            if (own is null)
                return new(ProtectionVerdict.Refused, "the host's own addresses could not be read");
            if (own.Any(target.Contains))
                return new(ProtectionVerdict.Protected, target.PrefixLength is 32 or 128 ? "an address of this host" : "contains an address of this host");

            connections ??= ReadConnections();
            return connections.For(target) switch
            {
                RemoteDesktopState.Connected => Session(target, connections.Clients!),
                // Short on purpose, as every reason here: one is stored at most 200 characters, and the trigger comes first.
                RemoteDesktopState.Unknown => new(ProtectionVerdict.Refused,
                    $"the Remote Desktop connections could not be read ({EvidenceText.Clean(connections.Problem, 24)})"),
                _ => Protection.None
            };
        }

        /// <summary>Whether a connection of <paramref name="target"/> is a session. Unsure, it is one.</summary>
        private Protection Session(IPNetwork target, IReadOnlyCollection<IPAddress> clients)
        {
            sessions ??= RemoteDesktopSessions.Of(clients, ReadLogons());
            if (!sessions.Addresses.Any(target.Contains)) return Protection.None;
            return new(ProtectionVerdict.Protected,
                sessions.Unchecked is { } why ? $"connected to Remote Desktop; {why}" : "holds a Remote Desktop session");
        }

        private IReadOnlyCollection<IPAddress>? Host()
        {
            if (hostRead) return host;
            hostRead = true;
            try
            {
                host = owner.hostAddresses()?.Select(AddressRanges.Canonical).ToArray();
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                host = null;
            }
            return host;
        }

        private RemoteDesktopLogons ReadLogons()
        {
            try
            {
                return owner.logons() ?? RemoteDesktopLogons.Unusable("no-answer");
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return RemoteDesktopLogons.Unusable(exception.GetType().Name);
            }
        }

        private RemoteDesktopSnapshot ReadConnections()
        {
            try
            {
                return owner.remoteDesktop() ?? RemoteDesktopSnapshot.Unreadable("no-answer");
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return RemoteDesktopSnapshot.Unreadable(exception.GetType().Name);
            }
        }
    }
}
