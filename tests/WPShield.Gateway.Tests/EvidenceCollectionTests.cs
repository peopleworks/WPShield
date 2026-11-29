using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using WPShield.Evidence;

namespace WPShield.Gateway.Tests;

/// <summary>
/// The evidence collector as the gateway hosts it: configured by the <c>Evidence</c> section, off in
/// code and on in the shipped file, and never able to take the gateway down.
/// </summary>
public sealed class EvidenceCollectionTests : IDisposable
{
    private readonly string root = Path.Combine(Path.GetTempPath(), "wpshield-gateway-evidence-tests", Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(root)) Directory.Delete(root, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    /// <summary>
    /// Off in code, so a test host that supplies its configuration in memory never subscribes to the
    /// real Security log or opens the real store; on in the shipped file, which a deployment reads.
    /// </summary>
    [Fact]
    public void Enabled_IsOffInCodeAndOnInTheShippedConfiguration()
    {
        Assert.False(new EvidenceCollectionOptions().Enabled);
        Assert.False(new EvidenceCollectionOptions().CollectorOnly);

        var shipped = new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json", optional: false)
            .Build()
            .GetSection(EvidenceCollectionOptions.SectionName)
            .Get<EvidenceCollectionOptions>();

        Assert.NotNull(shipped);
        Assert.True(shipped.Enabled);
        Assert.Equal(EvidenceStore.DefaultPath, shipped.Path);
        EvidenceCollectionOptions.Validate(shipped);
    }

    [Theory]
    [InlineData(@"evidence\wpshield-evidence.db")]
    [InlineData("")]
    [InlineData(@"C:\ProgramData\WPShield\evidence\")]
    public void Validate_RefusesAPathThatIsNotAnAbsoluteFile(string path)
    {
        var exception = Assert.Throws<InvalidOperationException>(
            () => EvidenceCollectionOptions.Validate(new EvidenceCollectionOptions { Enabled = true, Path = path }));

        Assert.Contains("Evidence:Path", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnInvalidPathStopsStartupLikeAnyOtherConfiguration()
    {
        var exception = Assert.Throws<InvalidOperationException>(
            () => Build(new() { ["Evidence:Enabled"] = "true", ["Evidence:Path"] = "relative.db" }, new Logs()));

        Assert.Contains("Evidence:Path", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CollectorOnlyRequiresEvidenceCollection()
    {
        var exception = Assert.Throws<InvalidOperationException>(
            () => Build(new() { ["Evidence:CollectorOnly"] = "true" }, new Logs(), configureSite: false));

        Assert.Contains("Evidence:CollectorOnly requires Evidence:Enabled", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WhenDisabledNoCollectorIsRegisteredAndStartupSaysSo()
    {
        var logs = new Logs();
        await using var app = Build(new(), logs);

        Assert.DoesNotContain(app.Services.GetServices<IHostedService>(), service => service.GetType().Name == "EvidenceCollectorService");
        Assert.Contains(logs.Messages, message => message.StartsWith("Evidence collection is off", StringComparison.Ordinal));
    }

    /// <summary>
    /// Enabled, against a directory that does not exist: the collector says so, creates nothing, and
    /// the gateway keeps answering. Run on Windows only, where the collector is registered.
    /// </summary>
    [Fact]
    public async Task WhenEnabledTheCollectorRunsBesideTheGatewayAndNeverCreatesTheDirectory()
    {
        if (!OperatingSystem.IsWindows()) return;

        var missing = Path.Combine(root, "missing");
        var logs = new Logs();
        await using var app = Build(new()
        {
            ["Evidence:Enabled"] = "true",
            ["Evidence:Path"] = Path.Combine(missing, EvidenceStore.FileName)
        }, logs);

        Assert.Contains(app.Services.GetServices<IHostedService>(), service => service.GetType().Name == "EvidenceCollectorService");

        await app.StartAsync();
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (!logs.Messages.Any(message => message.Contains("does not exist", StringComparison.Ordinal)))
        {
            Assert.True(DateTime.UtcNow < deadline, "The collector never reported the missing directory.");
            await Task.Delay(20);
        }

        Assert.False(Directory.Exists(missing));
        using var client = app.GetTestClient();
        Assert.Equal(System.Net.HttpStatusCode.OK, (await client.GetAsync("/_wpshield/health/live")).StatusCode);
        await app.StopAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CollectorOnlyStartsTheFullWindowsCollectorAndHasNoRoutes(bool configureSite)
    {
        if (!OperatingSystem.IsWindows()) return;

        var path = Path.Combine(root, "missing", EvidenceStore.FileName);
        var logs = new Logs();
        await using var app = Build(new()
        {
            ["Evidence:CollectorOnly"] = "true",
            ["Evidence:Enabled"] = "true",
            ["Evidence:Path"] = path
        }, logs, configureSite);
        var hosted = Assert.Single(app.Services.GetServices<IHostedService>().OfType<EvidenceCollectorService>());
        var collector = hosted.CreateCollector();
        Assert.Equal(path, collector.StorePath);
        Assert.NotNull(collector.Web);
        Assert.NotNull(collector.HostFacts);
        Assert.Empty(app.Services.GetRequiredService<IReadOnlyList<WPShield.Core.SiteOptions>>());

        await app.StartAsync();
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (!logs.Messages.Any(message => message.Contains("does not exist", StringComparison.Ordinal)))
        {
            Assert.True(DateTime.UtcNow < deadline, "The collector did not start in collector-only mode.");
            await Task.Delay(20);
        }

        Assert.False(Directory.Exists(root));
        Assert.Contains(logs.Messages, message => message.StartsWith("Collector-only mode is active", StringComparison.Ordinal));
        using var client = app.GetTestClient();
        using var ready = await client.GetAsync("/_wpshield/health/ready");
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"sites\":0", await ready.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/") { Headers = { Host = "one.example" } };
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.MisdirectedRequest, response.StatusCode);
        await app.StopAsync();
    }

    private static WebApplication Build(Dictionary<string, string?> settings, Logs logs, bool configureSite = true)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.WebHost.UseTestServer();
        builder.Configuration.Sources.Clear();
        var configuration = new Dictionary<string, string?>
        {
            ["Gateway:Urls:0"] = "http://127.0.0.1:0",
            ["Gateway:AllowRemoteHealthChecks"] = "true"
        };
        if (configureSite)
        {
            configuration["Sites:0:Id"] = "one";
            configuration["Sites:0:Hosts:0"] = "one.example";
            configuration["Sites:0:Destination"] = "http://127.0.0.1:51001";
            configuration["Sites:0:Mode"] = "Monitor";
        }
        builder.Configuration.AddInMemoryCollection(configuration);
        builder.Configuration.AddInMemoryCollection(settings);
        builder.Logging.AddProvider(logs);
        return GatewayApplication.Build(builder);
    }

    private sealed class Logs : ILoggerProvider
    {
        private readonly ConcurrentQueue<string> messages = new();

        public IReadOnlyCollection<string> Messages => messages;

        public ILogger CreateLogger(string categoryName) => new Logger(messages);

        public void Dispose()
        {
        }

        private sealed class Logger(ConcurrentQueue<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter) => messages.Enqueue(formatter(state, exception));
        }
    }
}
