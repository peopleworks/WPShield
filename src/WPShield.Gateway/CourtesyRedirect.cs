namespace WPShield.Gateway;

/// <summary>
/// Gives back the visitor's https on the one redirect IIS builds from the connection it was asked on: the courtesy
/// redirect that adds the slash to a folder.
/// </summary>
/// <remarks>
/// <para>
/// Behind WPShield, IIS is asked for the site over plain HTTP, on the site's private loopback binding. It answers a folder
/// asked for without its slash, <c>/wp-admin</c>, with a redirect to <c>/wp-admin/</c>, and writes that redirect as an
/// absolute address with the scheme of the connection it was asked on. A visitor who came over https is sent to
/// <c>http://</c>, where a site without an http binding is not there at all. ARR cannot correct it: the setting that would
/// is the one that has to stay off, because it turns every redirect to https back into http (ADR 0001, amendment 1).
/// </para>
/// <para>
/// So the gateway corrects that redirect, and only where it can be nothing else: a redirect status, a single
/// <c>Location</c> over <c>http://</c> that names the request's own host and the request's own path with a slash added,
/// on a request the visitor made over https. The scheme is all that changes; the rest of the address stays as IIS wrote
/// it. Every other redirect leaves as the site wrote it, one from https to http included: that can be the site's decision,
/// and a gateway that reversed it would send visitors where the site did not (ADR 0001, amendment 3).
/// </para>
/// <para>
/// The scheme is the one <see cref="ClientAddressResolver"/> resolved, so only a trusted proxy can say that the visitor
/// came over https. A peer that is not one cannot make the gateway rewrite anything.
/// </para>
/// </remarks>
internal static class CourtesyRedirect
{
    private const string Insecure = "http://";
    private const string Secure = "https://";

    /// <summary>
    /// The longest address that is even looked at: far above any folder IIS writes a redirect for, and a bound on the work
    /// one answer can ask for.
    /// </summary>
    internal const int MaximumLocationLength = 8 * 1024;

    /// <summary>
    /// The redirect's address with the visitor's https, or <see langword="null"/> when it leaves as it is.
    /// </summary>
    /// <param name="statusCode">The status the site answered with.</param>
    /// <param name="location">The site's <c>Location</c>.</param>
    /// <param name="host">The request's <c>Host</c>, which is the one WPShield forwards and IIS writes into the address.</param>
    /// <param name="path">The request's path, decoded, as ASP.NET Core holds it.</param>
    /// <param name="visitorScheme">The scheme the visitor used, as it was resolved for this request.</param>
    internal static string? WithVisitorScheme(
        int statusCode,
        string? location,
        string? host,
        string? path,
        string? visitorScheme)
    {
        if (!IsRedirect(statusCode)
            || !string.Equals(visitorScheme, "https", StringComparison.Ordinal)
            || string.IsNullOrEmpty(location)
            || location.Length > MaximumLocationLength
            || string.IsNullOrEmpty(host)
            || string.IsNullOrEmpty(path)
            || path[^1] == '/'
            || !location.StartsWith(Insecure, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var address = location.AsSpan(Insecure.Length);
        if (!address.StartsWith(host, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        // The host has to end where the path starts. A port, a user name or a longer name such as site.example.net is
        // another address, whatever it begins with.
        var target = address[host.Length..];
        if (target.IsEmpty || target[0] != '/')
        {
            return null;
        }

        var end = target.IndexOfAny('?', '#');
        var targetPath = Uri.UnescapeDataString((end < 0 ? target : target[..end]).ToString());
        if (targetPath.Length != path.Length + 1
            || targetPath[^1] != '/'
            || !targetPath.AsSpan(0, path.Length).Equals(path, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return string.Concat(Secure, address);
    }

    private static bool IsRedirect(int statusCode) => statusCode is 301 or 302 or 303 or 307 or 308;
}
