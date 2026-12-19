using System.Globalization;
using System.Net;

namespace WPShield.NetworkFilter;

/// <summary>
/// Refuses Block mode when it could lock the operator out (ADR 0006, section 3).
/// </summary>
/// <remarks>
/// <para>
/// On a remote server the RDP session used to fix a wrong block is the first thing a wrong block takes
/// away, and the only way back is the hosting provider's console. So Block mode does not start unless
/// the allow-list is non-empty and every address that holds a Remote Desktop session is on it. The
/// refusal names the others.
/// </para>
/// <para>
/// A connection alone is not a session: an attacker's own attempt opens one, and must neither stop Block
/// nor be offered for the allow-list. When the logons cannot say which connections are sessions, every
/// connection counts as one, and the refusal says that any of them can be an attacker's.
/// </para>
/// </remarks>
public static class LockoutGuard
{
    public static LockoutGuardResult Evaluate(LockoutSessions sessions, IReadOnlyList<IpRange> allowList)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(allowList);

        if (allowList.Count == 0)
        {
            return new LockoutGuardResult(
                false,
                [],
                "Block mode needs an allow-list. Name the addresses that must never be blocked - at least the " +
                "one you administer this server from - with --allow.");
        }

        var unlisted = sessions.Addresses
            .Select(Normalize)
            .Where(address => !IPAddress.IsLoopback(address))
            .Where(address => !allowList.Any(range => range.Contains(address)))
            .Distinct()
            .OrderBy(address => address.ToString(), StringComparer.Ordinal)
            .ToList();

        if (unlisted.Count == 0)
        {
            return new LockoutGuardResult(true, [], null);
        }

        var named = string.Join(", ", unlisted);
        return new LockoutGuardResult(
            false,
            unlisted,
            sessions.Unchecked is { } why
                ? string.Create(
                    CultureInfo.InvariantCulture,
                    $"Block mode refused: connected to Remote Desktop and not on the allow-list: {named}. Which of them are sessions is unknown ({why}), so any of them can be an attacker's attempt. Use --allow only for an address you know is yours, never just to make Block start.")
                : string.Create(
                    CultureInfo.InvariantCulture,
                    $"Block mode refused: holding a Remote Desktop session and not on the allow-list: {named}. Use --allow for the ones you know are yours, or you may lose your session. An address you do not recognise here has logged on: do not allow it, investigate it."));
    }

    internal static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}

public sealed record LockoutGuardResult(bool MayBlock, IReadOnlyList<IPAddress> UnlistedRdpClients, string? Refusal);
