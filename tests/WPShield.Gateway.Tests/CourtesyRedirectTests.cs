using System.Net;
using Microsoft.AspNetCore.Http;

namespace WPShield.Gateway.Tests;

/// <summary>
/// The one answer the gateway changes on the way back: the redirect IIS adds a folder's slash with, which it writes with the
/// scheme of the private connection. Every other case here is an answer that has to leave as the site wrote it.
/// </summary>
public sealed class CourtesyRedirectTests
{
    [Theory]
    [InlineData(301, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https://site-one.test/wp-admin/")]
    [InlineData(302, "http://site-one.test/wp-content/uploads/2026/", "site-one.test", "/wp-content/uploads/2026", "https://site-one.test/wp-content/uploads/2026/")]
    [InlineData(303, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https://site-one.test/wp-admin/")]
    [InlineData(307, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https://site-one.test/wp-admin/")]
    [InlineData(308, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https://site-one.test/wp-admin/")]
    // The rest of the address stays as IIS wrote it.
    [InlineData(301, "http://site-one.test/wp-admin/?a=b&c", "site-one.test", "/wp-admin", "https://site-one.test/wp-admin/?a=b&c")]
    [InlineData(301, "http://site-one.test/wp-admin/#top", "site-one.test", "/wp-admin", "https://site-one.test/wp-admin/#top")]
    // IIS echoes the name and the path as they were asked for, and Windows does not tell their case apart.
    [InlineData(301, "HTTP://Site-One.test/WP-Admin/", "site-one.test", "/wp-admin", "https://Site-One.test/WP-Admin/")]
    // A port the visitor named is part of the host.
    [InlineData(301, "http://site-one.test:8443/wp-admin/", "site-one.test:8443", "/wp-admin", "https://site-one.test:8443/wp-admin/")]
    // An escaped path is compared with the decoded one ASP.NET Core holds, and kept escaped.
    [InlineData(301, "http://site-one.test/new%20folder/", "site-one.test", "/new folder", "https://site-one.test/new%20folder/")]
    public void TheFolderRedirect_GetsTheVisitorsHttpsBack(
        int status,
        string location,
        string host,
        string path,
        string expected)
    {
        Assert.Equal(expected, CourtesyRedirect.WithVisitorScheme(status, location, host, path, "https"));
    }

    [Theory]
    // The visitor came over http, so IIS's address was right. Only the canonical literal a resolution produces is https.
    [InlineData(301, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "http")]
    [InlineData(301, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", null)]
    [InlineData(301, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "HTTPS")]
    // Another address: another host, a longer name, a port or a user name the request did not carry, another scheme.
    [InlineData(301, "http://site-two.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "http://site-one.test.example/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "http://site-one.test:8081/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "http://site-one.test@attacker.example/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "http://user@site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "ftp://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "http:/site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "http://site-one.test", "site-one.test", "/wp-admin", "https")]
    // Another path: a redirect the site wrote leaves as it was written, to http included.
    [InlineData(302, "http://site-one.test/elsewhere/", "site-one.test", "/wp-admin", "https")]
    [InlineData(302, "http://site-one.test/wp-admin", "site-one.test", "/wp-admin", "https")]
    [InlineData(302, "http://site-one.test/wp-admin//", "site-one.test", "/wp-admin", "https")]
    [InlineData(302, "http://site-one.test/wp-admin/index.php", "site-one.test", "/wp-admin", "https")]
    [InlineData(302, "http://site-one.test/wp-admin/", "site-one.test", "/wp-adm", "https")]
    [InlineData(302, "http://site-one.test/", "site-one.test", "/", "https")]
    [InlineData(302, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin/", "https")]
    // Already https, or relative: the browser keeps the visitor's scheme by itself.
    [InlineData(301, "https://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "//site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    // Not a redirect.
    [InlineData(200, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(201, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(300, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(304, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    [InlineData(404, "http://site-one.test/wp-admin/", "site-one.test", "/wp-admin", "https")]
    // Nothing to compare with.
    [InlineData(301, "", "site-one.test", "/wp-admin", "https")]
    [InlineData(301, null, "site-one.test", "/wp-admin", "https")]
    [InlineData(301, "http://site-one.test/wp-admin/", "", "/wp-admin", "https")]
    [InlineData(301, "http://site-one.test/wp-admin/", null, "/wp-admin", "https")]
    [InlineData(301, "http://site-one.test/wp-admin/", "site-one.test", "", "https")]
    [InlineData(301, "http://site-one.test/wp-admin/", "site-one.test", null, "https")]
    public void EveryOtherAnswer_LeavesAsTheSiteWroteIt(
        int status,
        string? location,
        string? host,
        string? path,
        string? visitorScheme)
    {
        Assert.Null(CourtesyRedirect.WithVisitorScheme(status, location, host, path, visitorScheme));
    }

    [Fact]
    public void TheBound_IsTheLongestAddressLookedAt()
    {
        const string Origin = "http://site-one.test";
        var path = "/" + new string('a', CourtesyRedirect.MaximumLocationLength - Origin.Length - 2);
        var location = Origin + path + "/";

        Assert.Equal(CourtesyRedirect.MaximumLocationLength, location.Length);
        Assert.Equal(
            "https://site-one.test" + path + "/",
            CourtesyRedirect.WithVisitorScheme(301, location, "site-one.test", path, "https"));

        var longer = path + "a";
        Assert.Null(CourtesyRedirect.WithVisitorScheme(301, Origin + longer + "/", "site-one.test", longer, "https"));
    }

    /// <summary>
    /// The transformer takes the scheme from the client resolved for the request, the one it forwarded as
    /// <c>X-Forwarded-Proto</c>, so the redirect a visitor gets cannot disagree with what the site was told.
    /// </summary>
    [Fact]
    public async Task TheTransformer_RestoresTheSchemeTheRequestWasResolvedWith()
    {
        var context = FolderRequest();
        context.Features.Set(new ResolvedClient(IPAddress.Parse("203.0.113.99"), "https", ViaTrustedProxy: true));
        using var response = FolderRedirect("http://site-one.test/wp-admin/");

        var copyBody = await new WPShieldTransformer().TransformResponseAsync(context, response, CancellationToken.None);

        Assert.True(copyBody);
        Assert.Equal("https://site-one.test/wp-admin/", context.Response.Headers.Location.ToString());
    }

    /// <summary>
    /// Where nothing resolved the client, the transformer falls back to the connection, the answer that trusts nothing, and
    /// the redirect leaves as IIS wrote it.
    /// </summary>
    [Fact]
    public async Task TheTransformer_WithoutAResolvedClient_LeavesTheRedirectAlone()
    {
        var context = FolderRequest();
        using var response = FolderRedirect("http://site-one.test/wp-admin/");

        await new WPShieldTransformer().TransformResponseAsync(context, response, CancellationToken.None);

        Assert.Equal("http://site-one.test/wp-admin/", context.Response.Headers.Location.ToString());
    }

    /// <summary>
    /// An answer with two addresses is not a redirect IIS wrote, and the gateway does not choose one for it.
    /// </summary>
    [Fact]
    public async Task TheTransformer_LeavesAnAnswerWithTwoLocationsAlone()
    {
        var context = FolderRequest();
        context.Features.Set(new ResolvedClient(IPAddress.Parse("203.0.113.99"), "https", ViaTrustedProxy: true));
        using var response = FolderRedirect("http://site-one.test/wp-admin/", "http://site-one.test/wp-admin/");

        await new WPShieldTransformer().TransformResponseAsync(context, response, CancellationToken.None);

        var location = context.Response.Headers.Location;
        Assert.Equal(2, location.Count);
        Assert.All(location, value => Assert.Equal("http://site-one.test/wp-admin/", value));
    }

    private static DefaultHttpContext FolderRequest()
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "http";
        context.Request.Host = new HostString("site-one.test");
        context.Request.Path = "/wp-admin";

        // The forwarder sets the status before it asks the transformer for the headers.
        context.Response.StatusCode = StatusCodes.Status301MovedPermanently;
        return context;
    }

    private static HttpResponseMessage FolderRedirect(params string[] locations)
    {
        var response = new HttpResponseMessage(HttpStatusCode.MovedPermanently);
        Assert.True(response.Headers.TryAddWithoutValidation("Location", locations));
        return response;
    }
}
