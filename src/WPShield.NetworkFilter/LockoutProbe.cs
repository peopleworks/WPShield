using System.Net;

namespace WPShield.NetworkFilter;

/// <summary>
/// What the lockout guard asks the host (ADR 0006, section 3). The caller supplies it, so what counts as a
/// Remote Desktop session is decided in one place (ADR 0009, amendment 2) and this project reads neither
/// the port, the connections nor the logons itself.
/// </summary>
/// <param name="Connected">
/// The addresses connected to the Remote Desktop port now; <see langword="null"/> when the port or the
/// connections could not be read. The port is never assumed.
/// </param>
/// <param name="Sessions">Which of those addresses count as sessions. Asked only when the answer can matter.</param>
public sealed record LockoutProbe(
    Func<IReadOnlyCollection<IPAddress>?> Connected,
    Func<IReadOnlyCollection<IPAddress>, LockoutSessions> Sessions);

/// <summary>The connected addresses that count as Remote Desktop sessions.</summary>
/// <param name="Unchecked">
/// Why every connection counts as a session; <see langword="null"/> when each has a recorded logon. When it
/// is set, an address here can be an attacker's own attempt.
/// </param>
public sealed record LockoutSessions(IReadOnlyCollection<IPAddress> Addresses, string? Unchecked = null);
