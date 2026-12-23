namespace WPShield.Cli.Preflight;

/// <summary>One line of the <c>IP Address and Domain Restrictions</c> page of IIS.</summary>
internal sealed record IisAddressEntry(string Address, string Mask, bool Allowed);

/// <summary>What IIS decides by a visitor's address, for one folder of a site.</summary>
/// <param name="Location">The site and the folder, as IIS names it: <c>shop/wp-admin</c>.</param>
/// <param name="AllowUnlisted">Whether an address that is not listed may enter.</param>
/// <param name="LimitsRequests">Whether IIS refuses an address that asks too often or too much at once.</param>
internal sealed record IisAddressRule(
    string Location, bool AllowUnlisted, IReadOnlyList<IisAddressEntry> Entries, bool LimitsRequests);

/// <summary>
/// What an address rule of IIS does to a site behind WPShield. Measured on a real IIS by
/// <c>.github/scripts/gateway-in-path.ps1</c>.
/// </summary>
/// <remarks>
/// IIS sees each request twice: from the visitor on the public address, and from WPShield on the private one, where it comes
/// from 127.0.0.1. Both are checked. So a folder open to one address is closed to that one too, until 127.0.0.1 is allowed;
/// allowing it opens nothing, because the visitor was checked at the public address. A limit per address counts every
/// visitor as one.
/// </remarks>
internal static class AddressRestrictions
{
    /// <summary>
    /// The folders that some visitor may enter today and none could with WPShield in front. One closed to everybody is closed
    /// on purpose, and stays as it is.
    /// </summary>
    public static IReadOnlyList<string> ClosedToWPShield(IisSite site) =>
        [.. site.AddressRules.Where(rule => RefusesLoopback(rule) && AllowsSomebody(rule)).Select(rule => rule.Location)];

    /// <summary>The folders with a limit that every visitor would share.</summary>
    public static IReadOnlyList<string> SharedLimits(IisSite site) =>
        [.. site.AddressRules.Where(rule => rule.LimitsRequests).Select(rule => rule.Location)];

    public const string ClosedDetail =
        "IIS checks the address twice for a site behind WPShield: the visitor's, and then 127.0.0.1, which is where WPShield's own " +
        "requests come from. 127.0.0.1 is not allowed there, so the addresses that are would get a 403 as well.";

    public const string LimitDetail =
        "Behind WPShield every request reaches the site from 127.0.0.1, so all visitors would share one limit and ordinary ones would be refused.";

    public const string LimitRemedy =
        "Turn the limit off for this site: IIS Manager, the site, IP Address and Domain Restrictions, Edit Dynamic Restriction Settings. " +
        "WPShield has its own limit for sign-in requests, per visitor, in Block mode.";

    /// <summary>The same words wherever it is asked for, with the line to paste in an elevated PowerShell.</summary>
    public static string ClosedRemedy(IEnumerable<string> locations) =>
        "Allow 127.0.0.1 there too, and keep the rest of the list: IIS Manager, that folder, IP Address and Domain Restrictions, Add Allow " +
        "Entry. If there is a Deny entry for it, remove that first. It lets nobody else in: a visitor is still checked at the public address. In an elevated PowerShell:" +
        string.Concat(locations.Select(location => Environment.NewLine + "          " + AllowCommand(location)));

    internal static string AllowCommand(string location) =>
        $"& \"$env:windir\\System32\\inetsrv\\appcmd.exe\" set config '{location.Replace("'", "''", StringComparison.Ordinal)}' " +
        "-section:system.webServer/security/ipSecurity \"/+[ipAddress='127.0.0.1',allowed='true']\" /commit:apphost";

    // IIS takes every 127.x.x.x for the same address: denying 127.0.0.2 was measured to refuse 127.0.0.1.
    private static bool RefusesLoopback(IisAddressRule rule) =>
        !(rule.Entries.FirstOrDefault(CoversLoopback)?.Allowed ?? rule.AllowUnlisted);

    private static bool AllowsSomebody(IisAddressRule rule) =>
        rule.AllowUnlisted || rule.Entries.Any(entry => entry.Allowed);

    private static bool CoversLoopback(IisAddressEntry entry)
    {
        if (!System.Net.IPAddress.TryParse(entry.Address, out var address) ||
            address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        // The first part is all there is to compare: 127/8 is one address to IIS, and a wider mask covers it whole.
        var mask = System.Net.IPAddress.TryParse(entry.Mask, out var parsed) ? parsed.GetAddressBytes()[0] : (byte)255;
        return (address.GetAddressBytes()[0] & mask) == (127 & mask);
    }
}
