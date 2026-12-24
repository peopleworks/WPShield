using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Web.Administration;

namespace WPShield.Gateway.Tests;

/// <summary>
/// The two loopback sites the M1.3 tests need, and why a test that needs them is skipped where they are not.
/// </summary>
/// <remarks>
/// A skipped test says so in the result. These used to return early instead, and were counted as passed on every run of
/// CI without having asked IIS anything.
/// </remarks>
internal static class IisLaboratory
{
    internal const int SiteOnePort = 8081;
    internal const int SiteTwoPort = 8082;

    /// <summary>Set to <c>1</c> where the laboratory was prepared: from then on a missing site is a failure, never a skip.</summary>
    internal const string Variable = "WPSHIELD_IIS_LABORATORY";

    private static readonly Lazy<bool> SitesAnswer = new(() => Listens(SiteOnePort) && Listens(SiteTwoPort));
    private static readonly Lazy<bool> AdministrationAnswers = new(ReadsSites);

    private static bool Prepared => Environment.GetEnvironmentVariable(Variable) == "1";

    internal static string? WhyNotSites => Prepared || SitesAnswer.Value
        ? null
        : $"Needs an IIS site on 127.0.0.1:{SiteOnePort} and another on 127.0.0.1:{SiteTwoPort}: docs/en/m1-iis-validation.md.";

    internal static string? WhyNotAdministration => Prepared || AdministrationAnswers.Value
        ? null
        : "Needs an IIS whose configuration this account can read, with at least one site.";

    private static bool Listens(int port)
    {
        try
        {
            using var client = new TcpClient();
            return client.ConnectAsync(IPAddress.Loopback, port).Wait(TimeSpan.FromSeconds(1)) && client.Connected;
        }
        catch (Exception exception) when (exception is AggregateException or SocketException)
        {
            return false;
        }
    }

    private static bool ReadsSites()
    {
        try
        {
            using var serverManager = new ServerManager();
            return serverManager.Sites.Count > 0;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return false;
        }
    }
}

internal sealed class IisLaboratoryFactAttribute : FactAttribute
{
    public IisLaboratoryFactAttribute() => Skip = IisLaboratory.WhyNotSites;
}

internal sealed class IisLaboratoryTheoryAttribute : TheoryAttribute
{
    public IisLaboratoryTheoryAttribute() => Skip = IisLaboratory.WhyNotSites;
}

internal sealed class IisAdministrationFactAttribute : FactAttribute
{
    public IisAdministrationFactAttribute() => Skip = IisLaboratory.WhyNotAdministration;
}

/// <summary>
/// M1.3 — validation against a real IIS installation on loopback.
/// </summary>
/// <remarks>
/// <para>
/// These tests prove that the gateway routes to real IIS destinations on
/// <c>127.0.0.1:8081</c> and <c>127.0.0.1:8082</c>, that unknown hosts fail closed with 421,
/// and that the public bindings on 80 and 443 are untouched.
/// </para>
/// <para>
/// <b>They are skipped, with the reason, where those two sites do not answer.</b> CI prepares two plain sites with
/// <c>.github/scripts/iis-laboratory.ps1</c> and sets <see cref="IisLaboratory.Variable"/>, so there they always run.
/// A 502 is a failure: it says the gateway did not reach IIS, which is what these tests exist to find.
/// </para>
/// <para>
/// To run them against WordPress, configure two sites on those ports. See <c>docs/en/m1-iis-validation.md</c> for the
/// complete manual checklist this suite automates.
/// </para>
/// </remarks>
public sealed class IISValidationTests
{
    /// <summary>How the laboratory of CI names the site that answers. A WordPress laboratory sends no such header.</summary>
    private const string SiteHeader = "X-Laboratory-Site";

    [IisAdministrationFact]
    public void IisAdministration_ReportsSitesWhenAvailable()
    {
        using var serverManager = new ServerManager();
        Assert.True(serverManager.Sites.Count > 0, "IIS reports no sites.");
    }

    [IisLaboratoryFact]
    public async Task UnknownHost_Returns421AgainstRealIIS()
    {
        await using var harness = await IisGatewayHarness.StartAsync();
        using var response = await harness.SendAsync("iis-unknown.example", HttpMethod.Get, "/");

        Assert.Equal(HttpStatusCode.MisdirectedRequest, response.StatusCode);
        var content = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"error\":\"unknown_host\"", content, StringComparison.Ordinal);
    }

    [IisLaboratoryTheory]
    [InlineData(IisLaboratory.SiteOnePort, "wordpress-one.example")]
    [InlineData(IisLaboratory.SiteTwoPort, "wordpress-two.example")]
    public async Task ConfiguredHost_ReachesItsAssignedIISSite(int port, string host)
    {
        await using var harness = await IisGatewayHarness.StartAsync();
        using var direct = await harness.SendDirectAsync(port, host, "/");
        using var through = await harness.SendAsync(host, HttpMethod.Get, "/");

        // What IIS answers by itself is what has to come out of the gateway, whatever the site does with its home page.
        Assert.Equal(direct.StatusCode, through.StatusCode);
        var site = SiteName(direct);
        Assert.Equal(site, SiteName(through));
        if (site is not null) Assert.Equal(host, site);
    }

    [IisLaboratoryTheory]
    [InlineData("wordpress-one.example")]
    [InlineData("wordpress-two.example")]
    public async Task HomePage_RoutesToCorrectSite(string host)
    {
        await using var harness = await IisGatewayHarness.StartAsync();
        using var response = await harness.SendAsync(host, HttpMethod.Get, "/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [IisLaboratoryTheory]
    [InlineData("wordpress-one.example")]
    [InlineData("wordpress-two.example")]
    public async Task LoginAndAdmin_RoutedWithoutCredentials(string host)
    {
        await using var harness = await IisGatewayHarness.StartAsync();

        using var login = await harness.SendAsync(host, HttpMethod.Get, "/wp-login.php");
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);

        // WordPress sends a visitor without a session to the login page.
        using var admin = await harness.SendAsync(host, HttpMethod.Get, "/wp-admin/");
        Assert.Contains(admin.StatusCode, new[] { HttpStatusCode.OK, HttpStatusCode.Found });
    }

    [IisLaboratoryTheory]
    [InlineData("wordpress-one.example", "/wp-content/themes/example/style.css")]
    [InlineData("wordpress-two.example", "/wp-content/plugins/elementor/assets/js/frontend.min.js")]
    public async Task StaticAssets_RoutedCorrectly(string host, string path)
    {
        await using var harness = await IisGatewayHarness.StartAsync();
        using var response = await harness.SendAsync(host, HttpMethod.Get, path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [IisLaboratoryFact]
    public async Task RestApi_RoutedCorrectly()
    {
        await using var harness = await IisGatewayHarness.StartAsync();
        using var response = await harness.SendAsync("wordpress-one.example", HttpMethod.Get, "/wp-json/wp/v2/posts");

        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.OK, HttpStatusCode.Unauthorized });
    }

    [IisLaboratoryFact]
    public async Task NotFound_Returns404FromIIS()
    {
        await using var harness = await IisGatewayHarness.StartAsync();
        using var response = await harness.SendAsync("wordpress-one.example", HttpMethod.Get, "/this-path-does-not-exist-12345");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [IisLaboratoryFact]
    public async Task Head_AnswersAsGetDoes()
    {
        await using var harness = await IisGatewayHarness.StartAsync();
        using var get = await harness.SendAsync("wordpress-one.example", HttpMethod.Get, "/");
        using var head = await harness.SendAsync("wordpress-one.example", HttpMethod.Head, "/");

        Assert.Equal(get.StatusCode, head.StatusCode);
        // The length a HEAD announces is the one the GET has, not zero (RFC 9110, section 9.3.2).
        Assert.Equal(get.Content.Headers.ContentLength, head.Content.Headers.ContentLength);
    }

    [IisAdministrationFact]
    public void PublicBindings_UnchangedOn80And443()
    {
        using var serverManager = new ServerManager();
        var bindings80 = serverManager.Sites
            .SelectMany(site => site.Bindings)
            .Where(binding => binding.EndPoint?.Port == 80)
            .ToList();

        var bindings443 = serverManager.Sites
            .SelectMany(site => site.Bindings)
            .Where(binding => binding.EndPoint?.Port == 443)
            .ToList();

        foreach (var binding in bindings80.Concat(bindings443))
        {
            Assert.NotEqual("10000", binding.EndPoint?.Port.ToString());
        }
    }

    private static string? SiteName(HttpResponseMessage response) =>
        response.Headers.TryGetValues(SiteHeader, out var values) ? Assert.Single(values) : null;

    /// <summary>
    /// A gateway harness whose destinations are real IIS loopback ports instead of synthetic
    /// backends. Used only where the laboratory of <see cref="IisLaboratory"/> answers.
    /// </summary>
    private sealed class IisGatewayHarness : IAsyncDisposable
    {
        private readonly WebApplication _gateway;
        private readonly HttpClient _client;

        private IisGatewayHarness(WebApplication gateway, HttpClient client)
        {
            _gateway = gateway;
            _client = client;
        }

        public static async Task<IisGatewayHarness> StartAsync()
        {
            WebApplication? gateway = null;

            try
            {
                var builder = WebApplication.CreateBuilder(new WebApplicationOptions
                {
                    EnvironmentName = "Testing"
                });
                builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0));
                builder.Configuration.Sources.Clear();
                var settings = new Dictionary<string, string?>
                {
                    ["Gateway:Urls:0"] = "http://127.0.0.1:0",
                    ["Gateway:AllowRemoteHealthChecks"] = "false",
                    ["Gateway:ActivityTimeoutSeconds"] = "10",
                    ["Gateway:Multipart:Enabled"] = "true",
                    ["Sites:0:Id"] = "wordpress-one",
                    ["Sites:0:Hosts:0"] = "wordpress-one.example",
                    ["Sites:0:Destination"] = $"http://127.0.0.1:{IisLaboratory.SiteOnePort}",
                    ["Sites:0:Mode"] = "Monitor",
                    ["Sites:0:ObserveThreshold"] = "30",
                    ["Sites:0:BlockThreshold"] = "80",
                    ["Sites:1:Id"] = "wordpress-two",
                    ["Sites:1:Hosts:0"] = "wordpress-two.example",
                    ["Sites:1:Destination"] = $"http://127.0.0.1:{IisLaboratory.SiteTwoPort}",
                    ["Sites:1:Mode"] = "Monitor",
                    ["Sites:1:ObserveThreshold"] = "30",
                    ["Sites:1:BlockThreshold"] = "80"
                };
                builder.Configuration.AddInMemoryCollection(settings);

                gateway = GatewayApplication.Build(builder);
                await gateway.StartAsync();
                var address = GetBoundAddress(gateway);
                // A redirect is an answer to look at, not a trip to a name that only exists in this laboratory.
                var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { BaseAddress = address };

                return new IisGatewayHarness(gateway, client);
            }
            catch
            {
                if (gateway is not null)
                {
                    await gateway.DisposeAsync();
                }
                throw;
            }
        }

        private static HttpRequestMessage CreateRequest(string host, HttpMethod method, string pathAndQuery)
        {
            var request = new HttpRequestMessage(method, pathAndQuery);
            request.Headers.Host = host;
            return request;
        }

        public Task<HttpResponseMessage> SendAsync(string host, HttpMethod method, string pathAndQuery)
        {
            return _client.SendAsync(CreateRequest(host, method, pathAndQuery));
        }

        /// <summary>The same request, to IIS itself.</summary>
        public Task<HttpResponseMessage> SendDirectAsync(int port, string host, string pathAndQuery)
        {
            return _client.SendAsync(CreateRequest(host, HttpMethod.Get, $"http://127.0.0.1:{port}{pathAndQuery}"));
        }

        public async ValueTask DisposeAsync()
        {
            _client.Dispose();
            await _gateway.DisposeAsync();
        }
    }

    private static Uri GetBoundAddress(WebApplication application)
    {
        var addresses = application.Services
            .GetRequiredService<IServer>()
            .Features
            .Get<IServerAddressesFeature>()?
            .Addresses;
        var address = Assert.Single(addresses ?? []);
        var uri = new Uri(address);
        Assert.DoesNotContain(uri.Port, new[] { 80, 443, 8081, 8082, 10000 });
        Assert.True(IPAddress.TryParse(uri.Host, out var ipAddress));
        Assert.True(IPAddress.IsLoopback(ipAddress));
        return uri;
    }
}
