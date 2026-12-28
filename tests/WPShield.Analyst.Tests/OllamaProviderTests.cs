using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using WPShield.Evidence;

namespace WPShield.Analyst.Tests;

public sealed class OllamaProviderTests : IDisposable
{
    private const string Show = """{"capabilities":["tools","thinking"],"thinking":{"values":["low","medium","high"]}}""";
    private const string Tools = """
        {"model":"fixture:latest","done":true,"done_reason":"stop","prompt_eval_count":300,"eval_count":40,
         "message":{"role":"assistant","content":"","thinking":"fixture reasoning","tool_calls":[
            {"id":"fixture-call","function":{"index":0,"name":"coverage","arguments":{"range":"24h"}}},
            {"function":{"index":1,"name":"signals","arguments":{}}}]}}
        """;
    private const string Final = """
        {"model":"fixture:latest","done":true,"done_reason":"stop","prompt_eval_count":700,"eval_count":25,
         "message":{"role":"assistant","content":"Coverage was partial."}}
        """;

    private readonly TempDirectory directory = new();

    public void Dispose() => directory.Dispose();

    // A chat goes out only when its input fits beside the output reserve, which is half of a context this small. At the
    // smallest setting, 8,192, the opening no longer fits beside it even with no tools, and the real tools alone never
    // did. The runs below that need a small context use 16,384, and whatever must not fit there is too large by itself.
    private const int FittingContext = 16_384;

    [Fact]
    public async Task TwoParallelToolsReplayTheTranscriptAndRecordUsageAtZeroCost()
    {
        using var handler = new Handler().Then(Show).Then(Tools).Then(Final);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var configuration = Configuration() with { Effort = "max" };
        using var provider = new OllamaProvider(configuration, handler);
        var runner = new AnalystRunner(provider, [new Tool("coverage"), new Tool("signals")], store, new FixedClock(Fixtures.Now));

        var id = await runner.RunAsync(Request(configuration), CancellationToken.None);

        using var reader = AnalystReportStore.OpenReadOnly(directory.ReportStore)!;
        var report = reader.Get(id)!;
        Assert.Equal(ReportStatus.Completed, report.Status);
        Assert.Equal("Coverage was partial.", report.Text);
        Assert.Equal("fixture:latest", report.AnsweredBy);
        Assert.Equal(["coverage", "signals"], report.ToolCalls.Select(call => call.Name));
        Assert.All(report.ToolCalls, call => Assert.False(call.IsError));
        Assert.Equal(1000, report.InputTokens);
        Assert.Equal(65, report.OutputTokens);
        Assert.False(report.OperatorPays);
        Assert.Equal(0, reader.UsageOn(Fixtures.Now).InputTokens);
        Assert.Equal(1, reader.UsageOn(Fixtures.Now).Runs);
        Assert.Equal([300L, 700L], report.OllamaContext.Select(turn => turn.ReportedInputTokens));
        Assert.All(report.OllamaContext, turn => Assert.Equal("think=high", turn.Thinking));
        Assert.True(report.OllamaContext[1].EstimatedInputTokens > report.OllamaContext[0].EstimatedInputTokens);
        Assert.DoesNotContain("fixture reasoning", report.Text, StringComparison.Ordinal);

        Assert.Equal(["/ollama/api/show", "/ollama/api/chat", "/ollama/api/chat"], handler.Requests.Select(request => request.Path));
        Assert.All(handler.Requests, request => Assert.Equal(HttpMethod.Post, request.Method));
        var first = handler.Requests[1].Body!;
        var second = handler.Requests[2].Body!;
        foreach (var chat in new[] { first, second })
        {
            Assert.False(chat["stream"]!.GetValue<bool>());
            Assert.False(chat["truncate"]!.GetValue<bool>());
            Assert.False(chat["shift"]!.GetValue<bool>());
            Assert.Equal(32_768, chat["options"]!["num_ctx"]!.GetValue<int>());
            Assert.Equal(16_000, chat["options"]!["num_predict"]!.GetValue<int>());
            Assert.Equal("high", chat["think"]!.GetValue<string>());
            var definitions = chat["tools"]!.AsArray();
            Assert.Equal(["coverage", "signals"], definitions.Select(tool => tool!["function"]!["name"]!.GetValue<string>()));
            Assert.All(definitions, tool => Assert.Equal("function", tool!["type"]!.GetValue<string>()));
            Assert.Equal("object", definitions[0]!["function"]!["parameters"]!["type"]!.GetValue<string>());
        }
        Assert.Equal(["system", "user"], Roles(first));
        Assert.Equal(["system", "user", "assistant", "tool", "tool"], Roles(second));
        var messages = second["messages"]!.AsArray();
        Assert.True(JsonNode.DeepEquals(first["messages"]![0], messages[0]));
        Assert.True(JsonNode.DeepEquals(first["messages"]![1], messages[1]));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(Tools)!["message"]!["tool_calls"], messages[2]!["tool_calls"]));
        Assert.Equal("fixture reasoning", messages[2]!["thinking"]!.GetValue<string>());
        Assert.Equal("coverage", messages[3]!["tool_name"]!.GetValue<string>());
        Assert.Equal("signals", messages[4]!["tool_name"]!.GetValue<string>());
        Assert.Equal("fixture-call", messages[3]!["tool_call_id"]!.GetValue<string>());
        Assert.Null(messages[4]!["tool_call_id"]);
        Assert.Equal(Tool.Result, messages[3]!["content"]!.GetValue<string>());
        Assert.Equal(Tool.Result + "\n\nWPShield: 10 of 12 tool calls remain in this run.", messages[4]!["content"]!.GetValue<string>());
    }

    [Fact]
    public async Task OversizeResultsStopTheRunBeforeTheNextChat()
    {
        using var handler = new Handler().Then(Show).Then(Tools);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var configuration = Configuration() with { OllamaContext = FittingContext };
        using var provider = new OllamaProvider(configuration, handler);
        var runner = new AnalystRunner(provider, [new Tool("coverage", new string('x', 30_000)), new Tool("signals")], store);

        var report = store.Get(await runner.RunAsync(Request(configuration), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Stopped, report.Status);
        Assert.Contains("analyst.ollama_context = 16384", report.Bound, StringComparison.Ordinal);
        Assert.Empty(report.Text);
        Assert.Equal(2, report.ToolCalls.Count);
        Assert.Equal(8192, Assert.Single(report.OllamaContext).OutputReserve);
        Assert.Equal(["/ollama/api/show", "/ollama/api/chat"], handler.Requests.Select(request => request.Path));
    }

    [Fact]
    public async Task OversizeOpeningSendsNothing()
    {
        using var handler = new Handler();
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var configuration = Configuration() with { OllamaContext = FittingContext };
        using var provider = new OllamaProvider(configuration, handler);
        var runner = new AnalystRunner(provider, [], store);
        var request = Request(configuration) with { FirstMessage = new string('x', 30_000) };

        var report = store.Get(await runner.RunAsync(request, CancellationToken.None))!;

        Assert.Equal(ReportStatus.Stopped, report.Status);
        Assert.Empty(report.OllamaContext);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task ThirteenCallsInOneResponseRunTwelveAndTheLastChatSendsNoTools()
    {
        var response = JsonNode.Parse(Tools)!.AsObject();
        var calls = response["message"]!["tool_calls"]!.AsArray();
        while (calls.Count <= AnalystSettings.DefaultMaxToolCalls) calls.Add(calls[0]!.DeepClone());
        using var handler = new Handler().Then(Show).Then(response.ToJsonString()).Then(Final);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var configuration = Configuration();
        using var provider = new OllamaProvider(configuration, handler);
        var runner = new AnalystRunner(provider, [new Tool("coverage"), new Tool("signals")], store);

        var report = store.Get(await runner.RunAsync(Request(configuration), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Partial, report.Status);
        Assert.Equal("Coverage was partial.", report.Text);
        Assert.Equal("12 tool calls per run (analyst.max_tool_calls), 1 more not run", report.Bound);
        Assert.Equal(12, report.ToolCalls.Count);
        Assert.Equal(2, handler.Requests[1].Body!["tools"]!.AsArray().Count);
        var last = handler.Requests[2].Body!.AsObject();
        Assert.False(last.ContainsKey("tools"));
        var results = last["messages"]!.AsArray().Where(message => message!["role"]!.GetValue<string>() == "tool").ToArray();
        Assert.Equal(13, results.Length);
        Assert.Contains("tool-call-limit", results[^1]!["content"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Contains("This is your last turn", results[^1]!["content"]!.GetValue<string>(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExplicitThinkingRejectionRetriesOnceAndOmitsThinkingForLaterChats()
    {
        using var handler = new Handler().Then(Show)
            .Then("""{"error":"fixture does not support thinking"}""", HttpStatusCode.BadRequest)
            .Then(Tools).Then(Final);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var configuration = Configuration();
        using var provider = new OllamaProvider(configuration, handler);
        var runner = new AnalystRunner(provider, [new Tool("coverage"), new Tool("signals")], store);

        var report = store.Get(await runner.RunAsync(Request(configuration), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Completed, report.Status);
        Assert.Equal("medium", handler.Requests[1].Body!["think"]!.GetValue<string>());
        var first = handler.Requests[1].Body!.DeepClone().AsObject();
        first.Remove("think");
        Assert.True(JsonNode.DeepEquals(first, handler.Requests[2].Body));
        Assert.Null(handler.Requests[3].Body!["think"]);
        Assert.Equal(2, report.OllamaContext.Count);
        Assert.All(report.OllamaContext, turn => Assert.Equal("model default after think was rejected", turn.Thinking));
    }

    [Theory]
    [InlineData("""{"capabilities":["tools","thinking"],"thinking":{"values":[true,false]}}""", true)]
    [InlineData("""{"capabilities":["tools","thinking"]}""", true)]
    [InlineData("""{"capabilities":["tools"],"thinking":{"values":[false]}}""", false)]
    public async Task BooleanThinkingIsEnabledOnlyWhenTheModelSupportsIt(string show, bool enabled)
    {
        using var handler = new Handler().Then(show).Then(Final);
        using var provider = new OllamaProvider(Configuration(), handler);

        var turn = await provider.Begin(new("system", "question", [], 16_000)).NextAsync([], CancellationToken.None);

        Assert.Equal(enabled ? true : (bool?)null, handler.Requests[1].Body!["think"]?.GetValue<bool>());
        Assert.Equal(enabled ? "think=true" : "model default", turn.OllamaContext!.Thinking);
    }

    [Theory]
    [InlineData("http://[::1]:11434", false, "nothing leaves this server", "follows rules")]
    [InlineData("http://localhost:11434", true, "nada sale de este servidor", "seguir peor las reglas")]
    [InlineData("https://ollama.example/ollama", false, "WPShield does not control", "follows rules")]
    [InlineData("https://ollama.example/ollama", true, "WPShield no controla", "seguir peor las reglas")]
    public void DisclosureNamesTheDestinationAndQualityInBothLanguages(string url, bool spanish, string destination, string quality)
    {
        var text = string.Join("\n", ProviderDisclosure.Lines("ollama", null, detailedRecords: false, spanish, ollamaUrl: new Uri(url)));

        Assert.Contains(url, text, StringComparison.Ordinal);
        Assert.Contains(destination, text, StringComparison.Ordinal);
        Assert.Contains(quality, text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TestChecksVersionTagsAndCapabilitiesWithoutChat()
    {
        using var handler = new Handler().Then("""{"version":"0.0.1"}""")
            .Then("""{"models":[{"name":"another:latest"},{"name":"fixture:latest"}]}""").Then(Show);
        using var provider = new OllamaProvider(Configuration(), handler);

        var check = await provider.TestAsync(CancellationToken.None);

        Assert.True(check.Ok);
        Assert.Contains("fixture is pulled and supports tools", check.Summary, StringComparison.Ordinal);
        Assert.Equal(["/ollama/api/version", "/ollama/api/tags", "/ollama/api/show"], handler.Requests.Select(request => request.Path));
        Assert.Equal([HttpMethod.Get, HttpMethod.Get, HttpMethod.Post], handler.Requests.Select(request => request.Method));
        Assert.Equal("fixture", handler.Requests[2].Body!["model"]!.GetValue<string>());
    }

    [Fact]
    public async Task AModelWithANamespaceCanUseItsImplicitLatestTag()
    {
        using var handler = new Handler().Then("""{"version":"0.0.1"}""")
            .Then("""{"models":[{"name":"team/fixture:latest"}]}""").Then(Show);
        using var provider = new OllamaProvider(Configuration() with { Model = "team/fixture" }, handler);

        var check = await provider.TestAsync(CancellationToken.None);

        Assert.True(check.Ok);
        Assert.Equal("team/fixture", handler.Requests[2].Body!["model"]!.GetValue<string>());
    }

    [Fact]
    public async Task TestReportsConnectionRefusalAndTheConfiguredAddress()
    {
        using var handler = new Handler().ThenRefusal();
        using var provider = new OllamaProvider(Configuration(), handler);

        var check = await provider.TestAsync(CancellationToken.None);

        Assert.False(check.Ok);
        Assert.Contains("reachability (/api/version)", check.Summary, StringComparison.Ordinal);
        Assert.Contains("Ollama is not running at https://ollama.example/ollama", check.Summary, StringComparison.Ordinal);
        Assert.Contains("analyst.ollama_url", check.Summary, StringComparison.Ordinal);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task TestNamesTheMissingModelAndStopsBeforeShow()
    {
        using var handler = new Handler().Then("""{"version":"0.0.1"}""").Then("""{"models":[{"model":"different:latest"}]}""");
        using var provider = new OllamaProvider(Configuration(), handler);

        var check = await provider.TestAsync(CancellationToken.None);

        Assert.False(check.Ok);
        Assert.Contains("pulled model (/api/tags)", check.Summary, StringComparison.Ordinal);
        Assert.Contains("ollama pull fixture", check.Summary, StringComparison.Ordinal);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task TestNamesTheAbsentToolCapability()
    {
        using var handler = new Handler().Then("""{"version":"0.0.1"}""")
            .Then("""{"models":[{"model":"fixture:latest"}]}""").Then("""{"capabilities":["completion"]}""");
        using var provider = new OllamaProvider(Configuration(), handler);

        var check = await provider.TestAsync(CancellationToken.None);

        Assert.False(check.Ok);
        Assert.Contains("tool capability (/api/show)", check.Summary, StringComparison.Ordinal);
        Assert.Contains("fixture cannot call tools", check.Summary, StringComparison.Ordinal);
        Assert.Contains("ollama show", check.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ACloudModelOnLoopbackGetsNoEvidence()
    {
        using var handler = new Handler().Then("""{"capabilities":["tools"],"remote_host":"https://upstream.example"}""");
        using var provider = new OllamaProvider(Configuration() with { OllamaUrl = new Uri("http://localhost:11434") }, handler);

        var error = await Assert.ThrowsAsync<AnalystProviderException>(() =>
            provider.Begin(new("private synthetic evidence", "question", [], 16_000)).NextAsync([], CancellationToken.None));

        Assert.Contains("Ollama Cloud", error.Message, StringComparison.Ordinal);
        Assert.Equal("""{"model":"fixture"}""", Assert.Single(handler.Requests).Body!.ToJsonString());
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "ollama pull fixture")]
    [InlineData(HttpStatusCode.BadRequest, "Ollama answered 400 for /api/chat")]
    [InlineData(HttpStatusCode.ServiceUnavailable, "Ollama answered 503 for /api/chat")]
    public async Task ChatErrorsAreBoundedScrubbedAndOnlyAnExplicitThinkingRejectionRetries(HttpStatusCode status, string text)
    {
        const string secret = "pwr_FIXTURE01234567890123";
        var description = status == HttpStatusCode.NotFound ? "model 'fixture' not found" : "fixture unavailable";
        using var handler = new Handler().Then(Show).Then($$"""{"error":"{{description}} {{secret}} \u001b {{new string('x', 600)}}"}""", status);
        using var provider = new OllamaProvider(Configuration(), handler);

        var error = await Assert.ThrowsAsync<AnalystProviderException>(() =>
            provider.Begin(new("system", "question", [], 16_000)).NextAsync([], CancellationToken.None));

        Assert.Contains(text, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", error.Message, StringComparison.Ordinal);
        Assert.True(error.Message.Length < 360);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task ANotFoundEndpointKeepsItsHttpStatusAndExcerpt()
    {
        using var handler = new Handler().Then(Show).Then("""{"error":"no such endpoint"}""", HttpStatusCode.NotFound);
        using var provider = new OllamaProvider(Configuration(), handler);

        var error = await Assert.ThrowsAsync<AnalystProviderException>(() =>
            provider.Begin(new("system", "question", [], 16_000)).NextAsync([], CancellationToken.None));

        Assert.Equal("Ollama answered 404 for /api/chat: no such endpoint", error.Message);
    }

    [Fact]
    public async Task CancellingTheRunCancelsAnInFlightChat()
    {
        using var cancellation = new CancellationTokenSource();
        using var handler = new Handler().Then(Show).ThenCancellation(cancellation);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var configuration = Configuration();
        using var provider = new OllamaProvider(configuration, handler);
        var runner = new AnalystRunner(provider, [], store);

        var report = store.Get(await runner.RunAsync(Request(configuration), cancellation.Token))!;

        Assert.Equal(ReportStatus.Cancelled, report.Status);
        Assert.Empty(report.OllamaContext);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task ALengthStopReportsTheConfiguredOutputReserve()
    {
        using var handler = new Handler().Then(Show).Then(Final.Replace("\"stop\"", "\"length\"", StringComparison.Ordinal));
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var configuration = Configuration() with { OllamaContext = FittingContext };
        using var provider = new OllamaProvider(configuration, handler);
        var runner = new AnalystRunner(provider, [], store);

        var report = store.Get(await runner.RunAsync(Request(configuration), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Truncated, report.Status);
        Assert.Contains("8,192 output tokens per turn", report.Bound, StringComparison.Ordinal);
    }

    private static AnalystConfiguration Configuration() => new()
    {
        Provider = OllamaProvider.ProviderName,
        Model = "fixture",
        OllamaUrl = new Uri("https://ollama.example/ollama/")
    };

    private static AnalystRunRequest Request(AnalystConfiguration configuration) =>
        new(AnalystRole.Digest, "24h", null, configuration);

    private static IEnumerable<string> Roles(JsonNode chat) => chat["messages"]!.AsArray().Select(m => m!["role"]!.GetValue<string>());

    private sealed class Tool(string name, string json = Tool.Result) : IAnalystTool
    {
        public const string Result = """{"untrusted":{"count":3}}""";
        public string Name => name;
        public string Description => "Read a synthetic count.";
        public JsonObject InputSchema => new() { ["type"] = "object" };
        public AnalystToolResult Invoke(JsonObject arguments, CancellationToken cancellationToken) => new(json, false);
    }

    private sealed record RequestCapture(HttpMethod Method, string Path, JsonNode? Body);

    private sealed class Handler : HttpMessageHandler
    {
        private readonly Queue<Func<CancellationToken, Task<HttpResponseMessage>>> responses = new();

        public List<RequestCapture> Requests { get; } = [];

        public Handler Then(string body, HttpStatusCode status = HttpStatusCode.OK)
        {
            responses.Enqueue(_ => Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            }));
            return this;
        }

        public Handler ThenRefusal()
        {
            responses.Enqueue(_ => throw new HttpRequestException("fixture", new SocketException((int)SocketError.ConnectionRefused)));
            return this;
        }

        public Handler ThenCancellation(CancellationTokenSource cancellation)
        {
            responses.Enqueue(token =>
            {
                cancellation.Cancel();
                Assert.True(token.IsCancellationRequested);
                return Task.FromCanceled<HttpResponseMessage>(token);
            });
            return this;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Null(request.Headers.Authorization);
            var body = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken));
            Requests.Add(new(request.Method, request.RequestUri!.AbsolutePath, body));
            Assert.NotEmpty(responses);
            return await responses.Dequeue()(cancellationToken);
        }
    }
}
