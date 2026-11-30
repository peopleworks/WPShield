using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using WPShield.Evidence;

namespace WPShield.Analyst.Tests;

public sealed class OpenAIResponsesProviderTests : IDisposable
{
    private const string Key = "test-key-not-real-0123456789";
    private const string Model = "synthetic-openai-model";
    private readonly TempDirectory directory = new();

    public void Dispose() => directory.Dispose();

    [Fact]
    public async Task TheStatelessLoopReplaysBothCallsAndTheirOutputsAndRecordsUsage()
    {
        using var handler = new FakeHandler()
            .ThenJson(Result([Reasoning("1"), Call("1", "coverage", """{"range":"24h"}""")], input: 250, outputTokens: 40))
            .ThenJson(Result([Reasoning("2"), Call("2", "source_history", """{"range":"7d"}""")], input: 350, outputTokens: 60))
            .ThenJson(Result([Text("Synthetic answer.")], input: 450, outputTokens: 90));
        using var provider = new OpenAIResponsesProvider(Key, Model, "max", handler);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var coverage = new FakeTool("coverage", """{"untrusted":"synthetic coverage"}""");
        var source = new FakeTool("source_history", """{"error":{"code":"synthetic"}}""", isError: true);
        source.InputSchema["required"] = new JsonArray("range");
        var runner = new AnalystRunner(provider, [coverage, source], store, new FixedClock(Fixtures.Now));

        var id = await runner.RunAsync(Request(), CancellationToken.None);

        Assert.Equal(3, handler.Requests.Count);
        Assert.All(handler.Requests, request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("https://api.openai.com/v1/responses", request.Uri.AbsoluteUri);
            Assert.Equal("Bearer " + Key, request.Headers["Authorization"]);
            var body = request.Json;
            Assert.False(body["store"]!.GetValue<bool>());
            Assert.False(body.ContainsKey("previous_response_id"));
            Assert.Equal(AnalystPrompts.System(AnalystRole.Ask, spanish: false, AnalystSettings.DefaultMaxToolCalls), body["instructions"]!.GetValue<string>());
            Assert.Equal(Model, body["model"]!.GetValue<string>());
            Assert.Equal("auto", body["tool_choice"]!.GetValue<string>());
            Assert.Equal("high", body["reasoning"]!["effort"]!.GetValue<string>());
            Assert.Equal(AnalystRunner.MaxOutputTokensPerTurn, body["max_output_tokens"]!.GetValue<int>());
            Assert.Equal("reasoning.encrypted_content", Assert.Single(body["include"]!.AsArray())!.GetValue<string>());
            var tools = body["tools"]!.AsArray();
            Assert.Equal(["coverage", "source_history"], tools.Select(tool => tool!["name"]!.GetValue<string>()));
            Assert.All(tools, tool => Assert.Equal("function", tool!["type"]!.GetValue<string>()));
            Assert.False(tools[0]!["strict"]!.GetValue<bool>());
            Assert.True(tools[1]!["strict"]!.GetValue<bool>());
            Assert.Empty(tools[0]!["parameters"]!["required"]!.AsArray());
            Assert.Equal("range", Assert.Single(tools[1]!["parameters"]!["required"]!.AsArray())!.GetValue<string>());
        });

        var opening = handler.Requests[0].Json["input"]!.AsArray();
        Assert.Contains("Did the synthetic site see this?", Assert.Single(opening)!["content"]![0]!["text"]!.GetValue<string>(), StringComparison.Ordinal);
        var second = handler.Requests[1].Json["input"]!.AsArray();
        Assert.Equal(4, second.Count);
        const string firstResult = """{"untrusted":"synthetic coverage"}""" + "\n\nWPShield: 11 of 12 tool calls remain in this run.";
        AssertToolExchange(second, 1, "1", "coverage", "24h", firstResult);
        var third = handler.Requests[2].Json["input"]!.AsArray();
        Assert.Equal(7, third.Count);
        AssertToolExchange(third, 1, "1", "coverage", "24h", firstResult);
        AssertToolExchange(third, 4, "2", "source_history", "7d",
            """{"error":{"code":"synthetic"}}""" + "\n\nWPShield: 10 of 12 tool calls remain in this run.");

        Assert.Single(coverage.Calls);
        Assert.Single(source.Calls);
        var report = store.Get(id)!;
        Assert.Equal(ReportStatus.Completed, report.Status);
        Assert.Equal("openai", report.Provider);
        Assert.True(report.OperatorPays);
        Assert.Equal("Synthetic answer.", report.Text);
        Assert.Equal(1_050, report.InputTokens);
        Assert.Equal(190, report.OutputTokens);
        Assert.Equal(["coverage", "source_history"], report.ToolCalls.Select(call => call.Name));
        Assert.True(report.ToolCalls[1].IsError);
        Assert.Equal(1_050, store.UsageOn(Fixtures.Now).InputTokens);
    }

    [Fact]
    public async Task ParallelCallsCountTowardsTheSameTwelveCallBoundAcrossResponses()
    {
        using var handler = new FakeHandler()
            .ThenJson(Result([.. Enumerable.Range(1, 11).Select(id => Call($"earlier-{id}", "coverage", "{}"))]))
            .ThenJson(Result([Call("12", "coverage", "{}"), Call("13", "coverage", "{}")]))
            .ThenJson(Result([Text("A partial answer.")]));
        using var provider = new OpenAIResponsesProvider(Key, Model, "low", handler);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var tool = new FakeTool("coverage");
        var runner = new AnalystRunner(provider, [tool], store, new FixedClock(Fixtures.Now));

        var id = await runner.RunAsync(Request(), CancellationToken.None);

        Assert.Equal(3, handler.Requests.Count);
        Assert.Equal("low", handler.Requests[0].Json["reasoning"]!["effort"]!.GetValue<string>());
        Assert.Equal(12, tool.Calls.Count);
        var report = store.Get(id)!;
        Assert.Equal(ReportStatus.Partial, report.Status);
        Assert.Equal("A partial answer.", report.Text);
        Assert.Equal("12 tool calls per run (analyst.max_tool_calls), 1 more not run", report.Bound);
        Assert.Equal(12, report.ToolCalls.Count);
        Assert.Equal(22, handler.Requests[1].Json["input"]!.AsArray().Count - 1);
        // The last turn keeps the tools, turns them off, and answers both calls, run or not.
        Assert.Equal(["auto", "auto", "none"], handler.Requests.Select(request => request.Json["tool_choice"]!.GetValue<string>()));
        Assert.True(JsonNode.DeepEquals(handler.Requests[0].Json["tools"], handler.Requests[2].Json["tools"]));
        var outputs = handler.Requests[2].Json["input"]!.AsArray().TakeLast(2).ToArray();
        Assert.Equal(["call_12", "call_13"], outputs.Select(output => output!["call_id"]!.GetValue<string>()));
        Assert.Contains("tool-call-limit", outputs[1]!["output"]!.GetValue<string>(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("max_output_tokens", ReportStatus.Truncated, "max_tokens")]
    [InlineData("content_filter", ReportStatus.Refused, "refusal")]
    public async Task AnIncompleteResponseRecordsItsOwnOutcomeAndNeverRunsItsCalls(string reason, string status, string stopReason)
    {
        using var handler = new FakeHandler()
            .ThenJson(Result([Text("Partial text."), Call("1", "coverage", "{}")], status: "incomplete", incompleteReason: reason));
        using var provider = new OpenAIResponsesProvider(Key, Model, "medium", handler);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var tool = new FakeTool("coverage");
        var runner = new AnalystRunner(provider, [tool], store, new FixedClock(Fixtures.Now));

        var report = store.Get(await runner.RunAsync(Request(), CancellationToken.None))!;

        Assert.Equal(status, report.Status);
        Assert.Equal(stopReason, report.StopReason);
        Assert.Equal(100, report.InputTokens);
        Assert.Empty(tool.Calls);
        if (status == ReportStatus.Truncated)
        {
            Assert.Equal("Partial text.", report.Text);
            Assert.Contains("output tokens per turn", Render(report), StringComparison.Ordinal);
        }
        else
        {
            Assert.Empty(report.Text);
            Assert.Equal("content_filter", report.RefusalCategory);
            Assert.Contains("content filter interrupted", Render(report), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RefusalTextIsScrubbedAndCleanedBeforeItIsStoredOrRendered()
    {
        var refusal = "OpenAI declined and echoed " + Key + "\nsecond line\u001b";
        using var handler = new FakeHandler().ThenJson(Result([Message("refusal", "refusal", refusal)]));
        using var provider = new OpenAIResponsesProvider(Key, Model, "medium", handler);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var runner = new AnalystRunner(provider, [], store, new FixedClock(Fixtures.Now));

        var report = store.Get(await runner.RunAsync(Request(), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Refused, report.Status);
        Assert.Equal("refusal", report.RefusalCategory);
        Assert.Contains("OpenAI declined and echoed [redacted]", report.RefusalExplanation, StringComparison.Ordinal);
        Assert.DoesNotContain(Key, Render(report), StringComparison.Ordinal);
        Assert.DoesNotContain('\u001b', report.RefusalExplanation!);
        Assert.DoesNotContain('\n', report.RefusalExplanation!);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "refused the API key (401)")]
    [InlineData(HttpStatusCode.Forbidden, "refused this key for the request (403)")]
    [InlineData(HttpStatusCode.NotFound, "unavailable to this account (404). Choose an available model in analyst.model")]
    [InlineData(HttpStatusCode.TooManyRequests, "rate-limited the request (429)")]
    [InlineData(HttpStatusCode.ServiceUnavailable, "failed on its side (5xx)")]
    public async Task HttpFailuresHaveFriendlyMessagesAndTheWireErrorIsOmitted(HttpStatusCode status, string message)
    {
        using var handler = new FakeHandler()
            .Then((request, _) => Error(status, request.Headers.Authorization!.Parameter!))
            .Then((request, _) => Error(status, request.Headers.Authorization!.Parameter!));
        using var provider = new OpenAIResponsesProvider(Key, Model, "medium", handler);
        using var store = AnalystReportStore.Open(directory.ReportStore);

        var conversation = provider.Begin(new("System", "Question", [], 100));
        var exception = await Assert.ThrowsAsync<AnalystProviderException>(() => conversation.NextAsync([], CancellationToken.None));
        Assert.Contains(message, exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Key, exception.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("RAW-ERROR-MARKER", exception.Message, StringComparison.Ordinal);

        var runner = new AnalystRunner(provider, [], store, new FixedClock(Fixtures.Now));
        var report = store.Get(await runner.RunAsync(Request(), CancellationToken.None))!;
        Assert.Equal(ReportStatus.Failed, report.Status);
        Assert.Equal(exception.Message, report.Error);
        Assert.DoesNotContain(Key, Render(report), StringComparison.Ordinal);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task TestConnectionRetrievesOnlyTheConfiguredModel()
    {
        using var handler = new FakeHandler().ThenJson($$"""
            {"id":"{{Model}}","object":"model","created":1,"owned_by":"synthetic"}
            """);
        using var provider = new OpenAIResponsesProvider(Key, Model, "medium", handler);

        var check = await provider.TestAsync(CancellationToken.None);

        Assert.True(check.Ok);
        Assert.Contains("accepted the key", check.Summary, StringComparison.Ordinal);
        Assert.Equal(KeyValuePair.Create("model", Model), Assert.Single(check.Details));
        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Get, request.Method);
        Assert.Equal($"https://api.openai.com/v1/models/{Model}", request.Uri.AbsoluteUri);
        Assert.Empty(request.Body);
        Assert.Equal("Bearer " + Key, request.Headers["Authorization"]);
    }

    [Theory]
    [InlineData("low", "low")]
    [InlineData("medium", "medium")]
    [InlineData("high", "high")]
    [InlineData("xhigh", "high")]
    [InlineData("max", "high")]
    public async Task TheConfiguredEffortMapsToTheExpectedWireValue(string requested, string sent)
    {
        using var handler = new FakeHandler().ThenJson(Result([Text("Synthetic answer.")]));
        using var provider = new OpenAIResponsesProvider(Key, Model, requested, handler);

        await provider.Begin(new("System", "Question", [], 111)).NextAsync([], CancellationToken.None);

        var body = Assert.Single(handler.Requests).Json;
        Assert.Equal(sent, body["reasoning"]!["effort"]!.GetValue<string>());
        Assert.Equal(111, body["max_output_tokens"]!.GetValue<int>());
        Assert.False(body["store"]!.GetValue<bool>());
    }

    [Fact]
    public async Task CallerCancellationFlowsThroughTheTransport()
    {
        using var cancellation = new CancellationTokenSource();
        using var handler = new FakeHandler().Then((_, _) =>
        {
            cancellation.Cancel();
            throw new OperationCanceledException(cancellation.Token);
        });
        using var provider = new OpenAIResponsesProvider(Key, Model, "medium", handler);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            provider.Begin(new("System", "Question", [], 100)).NextAsync([], cancellation.Token));

        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task AToolRequestRequiringUnreadableReasoningDoesNotRunOrRetry()
    {
        using var handler = new FakeHandler().ThenJson(Result([
            """{"type":"reasoning","id":"rs_1","summary":[]}""",
            Call("1", "coverage", "{}")]));
        using var provider = new OpenAIResponsesProvider(Key, Model, "medium", handler);
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var tool = new FakeTool("coverage");
        var runner = new AnalystRunner(provider, [tool], store, new FixedClock(Fixtures.Now));

        var report = store.Get(await runner.RunAsync(Request(), CancellationToken.None))!;

        Assert.Empty(tool.Calls);
        Assert.Equal(ReportStatus.Failed, report.Status);
        Assert.Equal("openai_missing_encrypted_reasoning", report.StopReason);
        Assert.Single(handler.Requests);
    }

    [Theory]
    [InlineData(false, "It goes to OpenAI", "checked", "every tool result")]
    [InlineData(true, "Se envía a OpenAI", "consultados el", "cada resultado de herramienta")]
    public void DisclosureNamesOpenAITheDataAndTheStorageFlag(bool spanish, string destination, string checkedLabel, string data)
    {
        var text = string.Join('\n', ProviderDisclosure.Lines("openai", null, false, spanish));

        Assert.Equal("OPENAI_API_KEY", ProviderDisclosure.KeyVariable("openai"));
        Assert.Contains(destination, text, StringComparison.Ordinal);
        Assert.Contains(data, text, StringComparison.Ordinal);
        Assert.Contains("store: false", text, StringComparison.Ordinal);
        Assert.Contains(checkedLabel + " 2026-11-30", text, StringComparison.Ordinal);
        Assert.Contains("https://developers.openai.com/api/docs/guides/your-data", text, StringComparison.Ordinal);
    }

    private static AnalystRunRequest Request() => new(AnalystRole.Ask, null, "Did the synthetic site see this?",
        Fixtures.Configuration() with { Provider = "openai", Model = Model });

    private static void AssertToolExchange(JsonArray input, int start, string id, string name, string range, string output)
    {
        Assert.Equal("reasoning", input[start]!["type"]!.GetValue<string>());
        Assert.Equal("opaque-synthetic-" + id, input[start]!["encrypted_content"]!.GetValue<string>());
        var call = input[start + 1]!;
        Assert.Equal("function_call", call["type"]!.GetValue<string>());
        Assert.Equal("call_" + id, call["call_id"]!.GetValue<string>());
        Assert.Equal(name, call["name"]!.GetValue<string>());
        Assert.Equal(range, JsonNode.Parse(call["arguments"]!.GetValue<string>())!["range"]!.GetValue<string>());
        var result = input[start + 2]!;
        Assert.Equal("function_call_output", result["type"]!.GetValue<string>());
        Assert.Equal("call_" + id, result["call_id"]!.GetValue<string>());
        Assert.Equal(output, result["output"]!.GetValue<string>());
    }

    private static string Render(AnalystReport report)
    {
        using var text = new StringWriter();
        ReportRenderer.Render(report, text);
        return text.ToString();
    }

    private static string Result(string[] items, string status = "completed", string? incompleteReason = null, int input = 100, int outputTokens = 50)
    {
        var details = incompleteReason is null ? "null" : $$"""{"reason":"{{incompleteReason}}"}""";
        return $$$"""
            {"id":"resp_synthetic","object":"response","created_at":1,"model":"{{{Model}}}","status":"{{{status}}}",
             "output":[{{{string.Join(',', items)}}}],"error":null,"incomplete_details":{{{details}}},
             "usage":{"input_tokens":{{{input}}},"output_tokens":{{{outputTokens}}},"total_tokens":{{{input + outputTokens}}},
                      "input_tokens_details":{"cached_tokens":0},"output_tokens_details":{"reasoning_tokens":3} } }
            """;
    }

    private static string Reasoning(string id) =>
        $$"""{"type":"reasoning","id":"rs_{{id}}","summary":[],"encrypted_content":"opaque-synthetic-{{id}}"}""";

    private static string Call(string id, string name, string arguments) =>
        $$"""{"type":"function_call","id":"fc_{{id}}","call_id":"call_{{id}}","name":"{{name}}","arguments":{{JsonSerializer.Serialize(arguments)}},"status":"completed"}""";

    private static string Text(string text) => Message("output_text", "text", text);

    private static string Message(string type, string field, string text) =>
        $$$"""
        {"type":"message","id":"msg_synthetic","role":"assistant","status":"completed",
         "content":[{"type":"{{{type}}}","{{{field}}}":{{{JsonSerializer.Serialize(text)}}},"annotations":[]}]}
        """;

    private static HttpResponseMessage Error(HttpStatusCode status, string key) => new(status)
    {
        Content = new StringContent($$$"""
            {"error":{"type":"synthetic_error","message":"RAW-ERROR-MARKER {{{key}}}"}}
            """, Encoding.UTF8, "application/json")
    };
}
