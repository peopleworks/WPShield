using System.Net;
using WPShield.Evidence.Decisions;

namespace WPShield.Evidence.Proposals;

/// <summary>
/// The addresses Cloudflare publishes as the ones its network connects from (ADR 0014, amendment 11). One of them stands
/// for every visitor of every site that uses Cloudflare, so the web block list never holds one.
/// </summary>
/// <remarks>
/// Copied on 2026-12-19 from <c>https://www.cloudflare.com/ips-v4</c> and <c>/ips-v6</c>. It is never fetched: WPShield asks
/// nobody outside the server. A range Cloudflare adds later is not known until a release carries it, and until then
/// <c>http.proxied_sites</c> is what keeps a site's proxy out of the list, as it is for any other proxy.
/// </remarks>
public static class CloudflareRanges
{
    /// <summary>Why one of these addresses is refused. The desktop translates it.</summary>
    public const string Reason = "a Cloudflare address, shared by the visitors of every site behind it";

    private static readonly IPNetwork[] Ranges = [.. new[]
    {
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
        "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"
    }.Select(range => IPNetwork.Parse(range))];

    /// <summary>Whether an address or a network touches one of the ranges.</summary>
    public static bool Contains(IPNetwork network) => Ranges.Any(range => AddressRanges.Overlaps(range, network));
}
