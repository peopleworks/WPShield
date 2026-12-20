using System.Globalization;

namespace WPShield.Cli.Enable;

/// <summary>
/// Asks a site whether it still works, and is the reason automating this is safer than doing it by
/// hand.
/// </summary>
/// <remarks>
/// <para>
/// A person types a rewrite rule, saves, and finding out whether the site broke requires them to
/// check, notice, diagnose which change did it, and undo the right one under pressure. This closes
/// that window: the request happens immediately after the change and the revert happens before the
/// command returns.
/// </para>
/// <para>
/// <b>Redirects are followed by hand, with a hop limit.</b> The failure this exists to catch is
/// <c>ERR_TOO_MANY_REDIRECTS</c> — WordPress seeing plain HTTP behind an HTTPS site and redirecting
/// to itself forever. An automatic redirect follower reports that as an exception whose message
/// varies by platform; counting hops reports it as what it is.
/// </para>
/// <para>
/// <b>A 421 is a failure, not an answer.</b> That is the gateway's own "I have no site for this
/// Host", so it means the request arrived and WPShield refused to own it — the site is down. See
/// <see cref="Classify"/>; reading it as healthy was a real hole.
/// </para>
/// <para>
/// <b>An answer is not enough either: it has to be WPShield's.</b> The gateway writes its own header on every response, so
/// a page without it did not pass through, and a site that works while nothing is inspected looks exactly like success.
/// </para>
/// <para>
/// It records the status line and nothing else. No body, no headers beyond it — the same rule
/// everything in this project that writes evidence follows.
/// </para>
/// </remarks>
internal sealed class SiteProbe : ISiteProbe
{
    /// <summary>
    /// Enough hops for a legitimate canonical redirect or two, few enough that a loop is obvious.
    /// </summary>
    private const int MaximumHops = 5;

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    /// <summary>
    /// Turns one status code into a verdict, or <see langword="null"/> to follow a redirect.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Pure, so the decision this verb reverts on can be stated in a test rather than reproduced with
    /// a live server.
    /// </para>
    /// <para>
    /// <b>421 is a failure, and reading it as one is the whole point of this method existing.</b>
    /// <c>421 Misdirected Request</c> is what the WPShield gateway answers for a <c>Host</c> it has no
    /// site for. It used to fall into the "not a 5xx, not a redirect, so the site answered" branch,
    /// which meant putting IIS in front of a gateway that did not know the site produced a 421 to
    /// every visitor while this verb reported <i>enabled and verified</i> and reverted nothing. It is
    /// the one status code that is strictly more suspicious after this change than before it: nothing
    /// else returns 421 in this path, so seeing one means the request reached the gateway and the
    /// gateway refused to own it.
    /// </para>
    /// </remarks>
    internal static SiteHealth? Classify(int status, int hop, string url)
    {
        if (status == 421)
        {
            return new SiteHealth(
                false,
                $"HTTP 421 from {url}. That is WPShield answering for a host it has no site for, so the " +
                "request reached the gateway and the gateway refused to own it.");
        }

        if (status >= 500)
        {
            return new SiteHealth(false, $"HTTP {status} from {url}");
        }

        if (status is < 300 or >= 400)
        {
            return new SiteHealth(true, $"HTTP {status} after {hop + 1} request(s)");
        }

        return null;
    }

    internal const string StampHeader = "X-WPShield-Request-ID";

    /// <summary>What a visitor would send to pass for a request WPShield already inspected.</summary>
    internal const string ForgedStamp = "00000000000000000000000000000000";

    private readonly Func<HttpMessageHandler> _handler;

    public SiteProbe() : this(CreateHandler)
    {
    }

    /// <summary>Exposed for tests, which answer instead of a server.</summary>
    internal SiteProbe(Func<HttpMessageHandler> handler) => _handler = handler;

    private static HttpClientHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,

        // The site's certificate is not what is being tested, and a host that answers its own
        // name with a name-mismatched certificate is a pre-existing condition rather than
        // something this change caused. Refusing here would revert a change that worked.
        ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
    };

    public SiteHealth Check(string url) => Follow(url, out _);

    public SiteHealth CheckInPath(string url)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);

        var health = Follow(url, out var stamped);
        if (!health.Healthy)
        {
            return health;
        }

        if (!stamped)
        {
            return new SiteHealth(
                false,
                $"{health.Detail}, but the answer did not come through WPShield: it has no {StampHeader} header. Another " +
                "rewrite rule or module answers first, so nothing would be inspected.");
        }

        return Ask(() =>
        {
            using var client = Client();
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation(StampHeader, ForgedStamp);
            using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead);

            return IsStamped(response)
                ? new SiteHealth(true, $"{health.Detail}, through WPShield, and a request that claims to be inspected already is not let past")
                : new SiteHealth(
                    false,
                    $"a request that carries a forged {StampHeader} header skips WPShield, so anyone could. The rewrite rule must " +
                    "decide by the connection, never by a header.");
        });
    }

    public SiteHealth CheckGateway(int gatewayPort, string publicHost, string scheme)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(publicHost);

        return Ask(() =>
        {
            using var client = Client();
            using var request = new HttpRequestMessage(
                HttpMethod.Get, FormattableString.Invariant($"http://127.0.0.1:{gatewayPort}/"));
            request.Headers.Host = publicHost;
            request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", scheme);
            using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead);

            return ClassifyGateway((int)response.StatusCode, IsStamped(response), response.Headers.Location, publicHost, scheme);
        });
    }

    /// <summary>What the running gateway's answer for this site means, before any visitor is sent to it.</summary>
    internal static SiteHealth ClassifyGateway(int status, bool stamped, Uri? location, string publicHost, string scheme)
    {
        if (!stamped)
        {
            return new SiteHealth(false, $"HTTP {status} from the gateway's port, but not from WPShield. Another program is listening there.");
        }

        if (status == 421)
        {
            return new SiteHealth(
                false,
                $"the running gateway has no site for {publicHost} and answers 421. Its configuration names it, so it has not been " +
                "read: restart the WPShield service.");
        }

        if (status >= 500)
        {
            return new SiteHealth(
                false, $"HTTP {status} when WPShield asks the site on its private port. 502 means that nothing answered there.");
        }

        // Asked for its home page over https, a site that sends the visitor to that same page did not learn the scheme, and
        // would send them there for ever.
        if (status is >= 300 and < 400 && location is not null)
        {
            var home = new Uri($"{scheme}://{publicHost}/");
            if (new Uri(home, location) == home)
            {
                return new SiteHealth(
                    false,
                    $"asked for {home}, the site redirects to {home}: it does not know that the visitor used {scheme}, and the browser " +
                    "would say ERR_TOO_MANY_REDIRECTS. Check that wp-config.php translates X-Forwarded-Proto and that " +
                    "Gateway:TrustedProxies holds 127.0.0.1, and restart the WPShield service if you changed either.");
            }
        }

        return new SiteHealth(true, $"HTTP {status} through WPShield");
    }

    private static bool IsStamped(HttpResponseMessage response) => response.Headers.Contains(StampHeader);

    private HttpClient Client() => new(_handler()) { Timeout = Timeout };

    private static SiteHealth Ask(Func<SiteHealth> question)
    {
        try
        {
            return question();
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            return new SiteHealth(false, $"the site could not be reached: {exception.Message}");
        }
    }

    /// <param name="stamped">Whether the first answer, the one of the address asked for, came through WPShield.</param>
    private SiteHealth Follow(string url, out bool stamped)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);

        var first = false;
        var health = Ask(() =>
        {
            using var client = Client();
            var seen = new List<string>();
            var next = url;

            for (var hop = 0; hop < MaximumHops; hop++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, next);
                using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead);

                first |= hop == 0 && IsStamped(response);

                var status = (int)response.StatusCode;
                seen.Add(status.ToString(CultureInfo.InvariantCulture));

                if (Classify(status, hop, next) is { } verdict)
                {
                    return verdict;
                }

                var location = response.Headers.Location;
                if (location is null)
                {
                    return new SiteHealth(false, $"HTTP {status} with no Location header");
                }

                next = new Uri(new Uri(next), location).ToString();
            }

            return new SiteHealth(
                false,
                $"the site redirected {MaximumHops} times without settling ({string.Join(" -> ", seen)}). " +
                "That is the shape of a WordPress site that has not been told the original request was HTTPS.");
        });

        stamped = first;
        return health;
    }
}

internal interface ISiteProbe
{
    /// <summary>Whether the site answers at its public address.</summary>
    SiteHealth Check(string url);

    /// <summary>
    /// Whether the running gateway can serve this site, asked on its private port. It changes nothing for any visitor, which
    /// is why it comes before the rule.
    /// </summary>
    SiteHealth CheckGateway(int gatewayPort, string publicHost, string scheme);

    /// <summary>Whether the site answers at its public address, through WPShield, and a forged header does not skip it.</summary>
    SiteHealth CheckInPath(string url);
}
