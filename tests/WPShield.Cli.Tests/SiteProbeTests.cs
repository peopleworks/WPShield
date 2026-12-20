using WPShield.Cli.Enable;

namespace WPShield.Cli.Tests;

/// <summary>
/// The decision <c>enable</c> reverts on, stated directly rather than reproduced with a live server.
/// </summary>
public sealed class SiteProbeTests
{
    private const string Url = "https://example.test/";

    /// <summary>
    /// The hole. <c>421 Misdirected Request</c> is what the WPShield gateway answers for a Host it
    /// has no site for, and it used to land in the "not a 5xx, not a redirect, so the site answered"
    /// branch — so putting IIS in front of a gateway that did not know the site produced a 421 to
    /// every visitor while the verb reported success and reverted nothing.
    /// </summary>
    [Fact]
    public void A_421_is_a_failure_because_it_is_the_gateway_refusing_to_own_the_host()
    {
        var verdict = SiteProbe.Classify(421, hop: 0, Url);

        Assert.NotNull(verdict);
        Assert.False(verdict!.Healthy);
        Assert.Contains("421", verdict.Detail);
        Assert.Contains("no site for", verdict.Detail);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(502)]
    [InlineData(503)]
    public void A_5xx_is_a_failure(int status)
    {
        var verdict = SiteProbe.Classify(status, hop: 0, Url);

        Assert.NotNull(verdict);
        Assert.False(verdict!.Healthy);
    }

    [Theory]
    [InlineData(200)]
    [InlineData(204)]
    [InlineData(401)] // a site behind auth is still a site that answered
    [InlineData(403)]
    [InlineData(404)]
    public void Anything_else_that_settles_is_the_site_answering(int status)
    {
        var verdict = SiteProbe.Classify(status, hop: 0, Url);

        Assert.NotNull(verdict);
        Assert.True(verdict!.Healthy);
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(307)]
    [InlineData(308)]
    public void A_redirect_is_not_a_verdict_yet_so_the_hop_is_followed(int status)
    {
        // Null means "keep going" - the hop limit, not this method, is what catches a loop.
        Assert.Null(SiteProbe.Classify(status, hop: 0, Url));
    }

    [Fact]
    public void The_healthy_detail_counts_requests_not_hops()
    {
        Assert.Contains("after 1 request(s)", SiteProbe.Classify(200, hop: 0, Url)!.Detail);
        Assert.Contains("after 3 request(s)", SiteProbe.Classify(200, hop: 2, Url)!.Detail);
    }

    // =============================================================================================
    //  Through WPShield, or only working.
    // =============================================================================================

    private sealed class Answers(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) => answer(request);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(answer(request));
    }

    private static SiteProbe Probe(Func<HttpRequestMessage, HttpResponseMessage> answer) => new(() => new Answers(answer));

    private static HttpResponseMessage Answer(int status, bool stamped, string? location = null)
    {
        var response = new HttpResponseMessage((System.Net.HttpStatusCode)status);
        if (stamped) response.Headers.Add(SiteProbe.StampHeader, "a-request");
        if (location is not null) response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
        return response;
    }

    private static bool IsForged(HttpRequestMessage request) => request.Headers.Contains(SiteProbe.StampHeader);

    /// <summary>The bypass itself: a rule that believes a header lets anyone who sends it straight to the site.</summary>
    [Fact]
    public void A_forged_header_that_skips_WPShield_is_a_failure()
    {
        var health = Probe(request => Answer(200, stamped: !IsForged(request))).CheckInPath(Url);

        Assert.False(health.Healthy);
        Assert.Contains("forged", health.Detail, StringComparison.Ordinal);
    }

    /// <summary>The site works and nothing is inspected, which is what success used to look like.</summary>
    [Fact]
    public void An_answer_that_did_not_come_through_WPShield_is_a_failure()
    {
        var health = Probe(_ => Answer(200, stamped: false)).CheckInPath(Url);

        Assert.False(health.Healthy);
        Assert.Contains("did not come through WPShield", health.Detail, StringComparison.Ordinal);
        Assert.True(Probe(_ => Answer(200, stamped: false)).Check(Url).Healthy);
    }

    [Fact]
    public void Through_WPShield_with_the_forged_one_refused_by_it_is_healthy() =>
        Assert.True(Probe(request => Answer(IsForged(request) ? 508 : 200, stamped: true)).CheckInPath(Url).Healthy);

    [Theory]
    [InlineData(200, true, null, true, "")]
    [InlineData(404, true, null, true, "")]
    [InlineData(302, true, "/welcome/", true, "")]
    [InlineData(301, true, "https://www.example.test/", true, "")]
    [InlineData(301, true, "https://example.test/", false, "ERR_TOO_MANY_REDIRECTS")]
    [InlineData(301, true, "/", false, "ERR_TOO_MANY_REDIRECTS")]
    [InlineData(421, true, null, false, "restart the WPShield service")]
    [InlineData(502, true, null, false, "private port")]
    [InlineData(200, false, null, false, "Another program")]
    public void The_rehearsal_says_what_the_running_gateway_would_do(int status, bool stamped, string? location, bool healthy, string says)
    {
        HttpRequestMessage? asked = null;
        var health = Probe(request => { asked = request; return Answer(status, stamped, location); }).CheckGateway(10000, "example.test", "https");

        Assert.Equal(healthy, health.Healthy);
        Assert.Contains(says, health.Detail, StringComparison.Ordinal);
        Assert.Equal("http://127.0.0.1:10000/", asked!.RequestUri!.ToString());
        Assert.Equal("example.test", asked.Headers.Host);
        Assert.Equal("https", asked.Headers.GetValues("X-Forwarded-Proto").Single());
    }
}
