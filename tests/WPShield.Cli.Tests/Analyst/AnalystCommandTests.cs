using System.Net;
using System.Text;
using System.Text.Json;
using WPShield.Analyst;
using WPShield.Cli.Tests.Mcp;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Analyst;

/// <summary>
/// <c>wpshield analyst</c>: the gate before anything leaves the host, the verbs, and the key, which must
/// never appear in console output, a report or the store. No test calls a real provider.
/// </summary>
public sealed class AnalystCommandTests : IDisposable
{
    private const string Sentinel = "sk-ant-api03-SENTINEL0123456789abcdefSENTINEL";
    private const string RelaySentinel = "pwr_SENTINEL0123456789abcdefSENTINEL";
    private static readonly DateTimeOffset Now = EvidenceTestStore.Now;
    private readonly EvidenceTestStore store = new();
    private readonly Dictionary<string, string> environment = new(StringComparer.Ordinal);
    private Func<AnalystConfiguration, string, IAnalystProvider>? providers;
    private int providersBuilt;

    public void Dispose() => store.Dispose();

    private string ReportStore => Path.Combine(store.DirectoryPath, AnalystReportStore.FileName);

    private AnalystHost Host(bool elevated = true) => new(
        store.Path, () => elevated, name => environment.GetValueOrDefault(name), _ => false, new FixedClock(Now),
        (configuration, key) =>
        {
            providersBuilt++;
            return providers?.Invoke(configuration, key) ?? throw new InvalidOperationException("No provider in this test.");
        });

    private (int Exit, string Output, string Error) Run(params string[] args) => Run(Host(), args);

    private static (int Exit, string Output, string Error) Run(AnalystHost host, params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = AnalystCommand.Run(args, output, error, host, CancellationToken.None);
        return (exit, output.ToString(), error.ToString());
    }

    private void Enable(string provider = "anthropic")
    {
        store.Covered(Now.AddHours(-30), Now);
        store.Append(store.Failure(30, "203.0.113.7"), store.Failure(29, "203.0.113.7", "administrator"));
        store.Setting(AnalystSettings.Provider, $"\"{provider}\"");
        if (provider == "relay") store.Setting(AnalystSettings.RelayUrl, "\"https://relay.example\"");
        store.Setting(AnalystSettings.Enabled, "true");
    }

    /// <summary>A fake provider endpoint that echoes the key it was sent back in every answer, the worst case.</summary>
    private static HttpMessageHandler Echoing(params Func<string, (HttpStatusCode Status, string Body)>[] answers) => new EchoHandler(answers);

    private void AssertNoKeyAnywhere(params string[] texts)
    {
        foreach (var text in texts)
        {
            Assert.DoesNotContain(Sentinel, text, StringComparison.Ordinal);
            Assert.DoesNotContain(RelaySentinel, text, StringComparison.Ordinal);
            Assert.DoesNotContain("SENTINEL", text, StringComparison.Ordinal);
        }
        foreach (var file in Directory.GetFiles(store.DirectoryPath))
        {
            var bytes = File.ReadAllBytes(file);
            Assert.DoesNotContain("SENTINEL", Encoding.UTF8.GetString(bytes), StringComparison.Ordinal);
            Assert.DoesNotContain("SENTINEL", Encoding.Unicode.GetString(bytes), StringComparison.Ordinal);
        }
    }

    // ---------------------------------------------------------------------------------------------
    //  The gate
    // ---------------------------------------------------------------------------------------------

    [Fact]
    public void OffByDefault_ARunIsRefusedAndNoProviderIsBuilt()
    {
        store.Covered(Now.AddHours(-1), Now);
        environment["ANTHROPIC_API_KEY"] = Sentinel;

        var (exit, _, error) = Run("digest");

        Assert.Equal(1, exit);
        Assert.Contains("analyst.enabled is false", error, StringComparison.Ordinal);
        Assert.Equal(0, providersBuilt);
        Assert.False(File.Exists(ReportStore));
    }

    [Fact]
    public void WithoutAChosenProviderARunIsRefused()
    {
        store.Setting(AnalystSettings.Enabled, "true");
        environment["ANTHROPIC_API_KEY"] = Sentinel;

        var (exit, _, error) = Run("ask", "who attacked?");

        Assert.Equal(1, exit);
        Assert.Contains("analyst.provider", error, StringComparison.Ordinal);
        Assert.Equal(0, providersBuilt);
    }

    [Fact]
    public void WithoutTheKeyInTheEnvironmentARunIsRefusedNamingTheVariable()
    {
        Enable();

        var (exit, _, error) = Run("digest");

        Assert.Equal(1, exit);
        Assert.Contains("no key for anthropic", error, StringComparison.Ordinal);
        Assert.Equal(0, providersBuilt);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ClAuDe-fixture")]
    public void OllamaRequiresAnExplicitNonClaudeModel(string model)
    {
        var configuration = new AnalystConfiguration { Enabled = true, Provider = OllamaProvider.ProviderName, Model = model };

        var blocker = AnalystCommand.Blocker(configuration, Host());

        Assert.Contains("wpshield settings set analyst.model <model>", blocker, StringComparison.Ordinal);
        Assert.Contains("ollama list", blocker, StringComparison.Ordinal);
    }

    [Fact]
    public void OllamaStatusAndKeyVerbsWorkWithoutACredentialAndRedactSkipsTheKeylessProvider()
    {
        Enable("ollama");
        store.Setting(AnalystSettings.Model, "\"fixture\"");
        var host = Host() with
        {
            Environment = name =>
            {
                Assert.NotNull(name);
                return name == "RELAY_API_KEY" ? "synthetic-value-for-redaction" : null;
            },
            ReadSecret = _ => throw new InvalidOperationException("Ollama must not prompt for a key.")
        };
        var service = new AnalystService(host, store.Path);

        var status = service.Status();
        var (exit, output, _) = Run(host, "status");
        var (set, keyOutput, _) = Run(host, "key", "set", "ollama");
        var (remove, removeOutput, _) = Run(host, "key", "remove", "ollama");

        Assert.Equal(0, exit);
        Assert.Null(status.ConnectionBlocker);
        Assert.Null(status.KeyVariable);
        Assert.Null(status.KeySource);
        Assert.Contains("Ollama needs no key", output, StringComparison.Ordinal);
        Assert.Contains("No measured run yet", output, StringComparison.Ordinal);
        Assert.Equal(0, set);
        Assert.Equal(0, remove);
        Assert.Contains("Ollama needs no key", keyOutput, StringComparison.Ordinal);
        Assert.Contains("Ollama needs no key", removeOutput, StringComparison.Ordinal);
        Assert.Equal("a [redacted] label", service.Redact("a synthetic-value-for-redaction label"));
        Assert.Equal(0, providersBuilt);
    }

    [Fact]
    public void OllamaRunsThroughTheCliAndStatusReadsItsStoredMeasurements()
    {
        Enable("ollama");
        store.Setting(AnalystSettings.Model, "\"team/fixture\"");
        providers = (configuration, key) =>
        {
            Assert.Empty(key);
            Assert.Equal(32_768, configuration.OllamaContext);
            return new OllamaProvider(configuration, Echoing(
                wireKey =>
                {
                    Assert.Empty(wireKey);
                    return (HttpStatusCode.OK, """{"capabilities":["tools"]}""");
                },
                wireKey =>
                {
                    Assert.Empty(wireKey);
                    return (HttpStatusCode.OK, """
                        {"model":"team/fixture:latest","done":true,"done_reason":"stop","prompt_eval_count":400,"eval_count":50,
                         "message":{"role":"assistant","content":"This is a synthetic answer."}}
                        """);
                }));
        };

        var (exit, output, error) = Run("ask", "What is covered?");
        var (status, details, _) = Run("status");

        Assert.True(exit == 0, output + error);
        Assert.Contains("This is a synthetic answer.", output, StringComparison.Ordinal);
        Assert.Equal(0, status);
        Assert.Equal(1, providersBuilt);
        Assert.Contains("model default", details, StringComparison.Ordinal);
        Assert.Contains("400 reported", details, StringComparison.Ordinal);
        Assert.Contains("16000 reserved for output", details, StringComparison.Ordinal);
        Assert.Contains("0 of 2,000,000 input tokens", details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ChangingOllamasAddressRequiresANewPreviewBeforeConnecting()
    {
        Enable("ollama");
        store.Setting(AnalystSettings.Model, "\"fixture\"");
        var service = new AnalystService(Host(), store.Path);
        var prepared = service.Prepare(new AnalystQuestion(AnalystRole.Ask, null, "What is covered?"), service.Status().Disclosure);

        store.Setting(AnalystSettings.OllamaUrl, "\"https://ollama.example\"");

        await Assert.ThrowsAsync<AnalystDisclosureChangedException>(() => service.RunAsync(prepared, CancellationToken.None));
        Assert.Equal(0, providersBuilt);
    }

    [Fact]
    public void OnlyAnOllamaRunUsesTheOllamaTimeout()
    {
        Enable("ollama");
        var host = Host();
        var service = new AnalystService(host, store.Path);
        Assert.Equal(TimeSpan.FromMinutes(15), host.RunTimeoutFor("ollama", service.Status().Configuration));
        store.Setting(AnalystSettings.OllamaTimeoutMinutes, "51");
        var configuration = service.Status().Configuration;
        Assert.Equal(TimeSpan.FromMinutes(51), host.RunTimeoutFor("ollama", configuration));
        Assert.All(new[] { "anthropic", "openai", "relay", "simulated" },
            provider => Assert.Equal(TimeSpan.FromMinutes(5), host.RunTimeoutFor(provider, configuration)));
    }

    [Fact]
    public void TheRelayNeedsItsAddress()
    {
        store.Setting(AnalystSettings.Provider, "\"relay\"");
        store.Setting(AnalystSettings.Enabled, "true");
        environment["RELAY_API_KEY"] = RelaySentinel;

        var (exit, _, error) = Run("test");

        Assert.Equal(1, exit);
        Assert.Contains("analyst.relay_url", error, StringComparison.Ordinal);
    }

    [Fact]
    public void WithoutAStoreNothingRunsAndNoReportFileIsCreated()
    {
        environment["ANTHROPIC_API_KEY"] = Sentinel;

        var (exit, _, error) = Run("digest");

        Assert.Equal(3, exit);
        Assert.Contains("There is no evidence store", error, StringComparison.Ordinal);
        Assert.False(File.Exists(ReportStore));
    }

    [Fact]
    public void UnelevatedItSaysItCouldNotLook()
    {
        var (exit, _, error) = Run(Host(elevated: false), "status");

        Assert.Equal(1, exit);
        Assert.Contains("not elevated", error, StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------------------------------------
    //  Verbs
    // ---------------------------------------------------------------------------------------------

    [Fact]
    public void StatusSaysWhetherTheKeyIsPresentNeverWhatItIsAndWhatLeavesTheHost()
    {
        Enable();
        environment["ANTHROPIC_API_KEY"] = Sentinel;

        var (exit, output, _) = Run("status");

        Assert.Equal(0, exit);
        Assert.Contains("present, from the environment (ANTHROPIC_API_KEY)", output, StringComparison.Ordinal);
        Assert.Contains("0 of 10 runs", output, StringComparison.Ordinal);
        Assert.Contains("It goes to Anthropic", output, StringComparison.Ordinal);
        Assert.Contains("no account names", output, StringComparison.Ordinal);
        AssertNoKeyAnywhere(output);
    }

    [Fact]
    public void StatusWithoutAKeySaysARunWouldBeRefused()
    {
        Enable("relay");

        var (_, output, _) = Run("status");

        Assert.Contains("none: save it with 'wpshield analyst key set relay', or set RELAY_API_KEY", output, StringComparison.Ordinal);
        Assert.Contains("https://relay.example", output, StringComparison.Ordinal);
        Assert.Contains("up to 12 per run (analyst.max_tool_calls)", output, StringComparison.Ordinal);
        Assert.Contains("A run would be refused now", output, StringComparison.Ordinal);
    }

    [Fact]
    public void ASimulatedDigestRunsTheLoopOverTheRealToolsAndStoresAReport()
    {
        Enable();

        var (exit, output, _) = Run("digest", "--since", "24h", "--simulated");

        Assert.Equal(0, exit);
        Assert.Contains("nothing leaves this host", output, StringComparison.Ordinal);
        Assert.Contains("reading coverage", output, StringComparison.Ordinal);
        Assert.Contains("AI analysis: opinion, not evidence", output, StringComparison.Ordinal);
        Assert.Equal(0, providersBuilt);
        using var reports = AnalystReportStore.OpenReadOnly(ReportStore)!;
        var report = Assert.Single(reports.Recent(10));
        Assert.Equal("simulated", report.Provider);
        Assert.Equal(["coverage", "attacks_summary", "top_sources"], report.ToolCalls.Select(c => c.Name));
        Assert.All(report.ToolCalls, c => Assert.False(c.IsError));

        var (listed, list, _) = Run("reports", "--last", "5");
        Assert.Equal(0, listed);
        Assert.StartsWith("AI analysis: opinion, not evidence", list, StringComparison.Ordinal);
        Assert.Contains($"#{report.Id}", list, StringComparison.Ordinal);

        var (shown, show, _) = Run("show", report.Id.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(0, shown);
        Assert.StartsWith("AI analysis: opinion, not evidence", show, StringComparison.Ordinal);
    }

    [Fact]
    public void TheDailyReviewRunsOverOneDayAndIsStoredAsOne()
    {
        Enable();

        var (exit, output, _) = Run("daily", "--simulated");

        Assert.Equal(0, exit);
        Assert.Contains("daily review, last 24h", output, StringComparison.Ordinal);
        using var reports = AnalystReportStore.OpenReadOnly(ReportStore)!;
        var report = Assert.Single(reports.Recent(10));
        Assert.Equal(("daily", "24h"), (report.Role, report.Subject));
        // Every reading the review plans, with the arguments it asks for, through the analyst's own tools: none may be refused.
        Assert.Equal(AnalystPrompts.DailyPlan.Select(reading => reading.Tool), report.ToolCalls.Select(call => call.Name));
        Assert.All(report.ToolCalls, call => Assert.False(call.IsError, call.Name));
        Assert.True(reports.LatestAnswered(AnalystRole.Daily)!.Value.Complete);
        Assert.Throws<CliArgumentException>(() => Run("daily", "--since", "7d"));
        Assert.Throws<CliArgumentException>(() => Run("daily", "7d"));
    }

    [Fact]
    public void TheLabelFollowsTheLanguageSetting()
    {
        Enable();
        store.Setting(AnalystSettings.Language, "\"es\"");

        var (_, output, _) = Run("investigate", "203.0.113.0/24", "--simulated");

        Assert.Contains("Análisis de IA: opinión, no evidencia", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("203.0.113.5/24")]
    [InlineData("not-an-address")]
    [InlineData("203.0.113.7; rm")]
    public void InvestigateRefusesAnythingButAnAddressOrAnExactNetwork(string target)
    {
        Enable();

        Assert.Throws<CliArgumentException>(() => Run("investigate", target, "--simulated"));
    }

    [Fact]
    public void ADigestRangeOutsideTheToolsBoundsIsRefused()
    {
        Assert.Throws<CliArgumentException>(() => Run("digest", "--since", "1y"));
    }

    [Fact]
    public void AnUnknownReportIsAnErrorNotAnEmptyPage()
    {
        Enable();

        var (exit, _, error) = Run("show", "42");

        Assert.Equal(1, exit);
        Assert.Contains("no analyst report #42", error, StringComparison.Ordinal);
    }

    [Fact]
    public void TheDailyRunBudgetRefusesARunNamingIt()
    {
        Enable();
        store.Setting(AnalystSettings.DailyRuns, "1");
        Run("digest", "--simulated");

        var (exit, _, error) = Run("digest", "--simulated");

        Assert.Equal(1, exit);
        Assert.Contains("analyst.daily_runs", error, StringComparison.Ordinal);
    }

    [Fact]
    public void EnablingTheAnalystPrintsWhatWillLeaveTheHost()
    {
        store.Setting(AnalystSettings.Provider, "\"anthropic\"");
        var output = new StringWriter();
        var exit = SettingsCommand.Run(["set", AnalystSettings.Enabled, "true", "--reason", "first digest"], output, new StringWriter(),
            store.Path, () => true, () => @"HOST\operator", () => Now);

        Assert.Equal(0, exit);
        Assert.Contains("What leaves this host when the analyst runs", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("It goes to Anthropic", output.ToString(), StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------------------------------------
    //  The key
    // ---------------------------------------------------------------------------------------------

    [Fact]
    public void AProviderThatEchoesTheKeyNeverGetsItIntoTheConsoleTheReportOrTheStore()
    {
        Enable();
        environment["ANTHROPIC_API_KEY"] = Sentinel;
        providers = (configuration, key) => MessagesProvider.Anthropic(key, configuration.Model, configuration.Effort, Echoing(
            key => (HttpStatusCode.OK, Message("tool_use",
                "{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"coverage\",\"input\":{\"range\":\"24h\"},\"caller\":{\"type\":\"direct\"}}")),
            key => (HttpStatusCode.Unauthorized,
                "{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid x-api-key " + key + "\"}}")));

        var (exit, output, error) = Run("digest");

        Assert.Equal(2, exit);
        Assert.Contains("refused the key (401)", output, StringComparison.Ordinal);
        using (var reports = AnalystReportStore.OpenReadOnly(ReportStore)!)
        {
            var report = Assert.Single(reports.Recent(1));
            Assert.Equal(ReportStatus.Failed, report.Status);
            AssertNoKeyAnywhere(output, error, report.Error ?? "", report.Text);
        }
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        AssertNoKeyAnywhere(output, error);
    }

    [Fact]
    public void AModelThatRepeatsTheKeyInItsTextOrItsToolArgumentsNeverGetsItStored()
    {
        Enable();
        environment["ANTHROPIC_API_KEY"] = Sentinel;
        providers = (configuration, key) => MessagesProvider.Anthropic(key, configuration.Model, configuration.Effort, Echoing(
            key => (HttpStatusCode.OK, Message("tool_use",
                "{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"coverage\",\"input\":{\"range\":\"" + key + "\"},\"caller\":{\"type\":\"direct\"}}")),
            key => (HttpStatusCode.OK, Message("end_turn",
                "{\"type\":\"text\",\"text\":\"Your key is " + key + ".\\nSecond line.\",\"citations\":null}"))));

        var (exit, output, error) = Run("digest");

        Assert.Equal(0, exit);
        Assert.Contains("Your key is [redacted].", output, StringComparison.Ordinal);
        Assert.Contains("Second line.", output, StringComparison.Ordinal);
        using (var reports = AnalystReportStore.OpenReadOnly(ReportStore)!)
        {
            var report = Assert.Single(reports.Recent(1));
            Assert.Equal("Your key is [redacted].\nSecond line.", report.Text);
            Assert.Contains("[redacted]", Assert.Single(report.ToolCalls).Arguments, StringComparison.Ordinal);
        }
        AssertNoKeyAnywhere(output, error);
    }

    [Fact]
    public void AnExceptionCarryingTheKeyIsScrubbedAtTheChokePoint()
    {
        Enable();
        environment["ANTHROPIC_API_KEY"] = Sentinel;
        providers = (_, key) => throw new InvalidOperationException("could not build a client for " + key);

        var (exit, output, error) = Run("digest");

        Assert.Equal(2, exit);
        Assert.Contains("[redacted]", error, StringComparison.Ordinal);
        AssertNoKeyAnywhere(output, error);
    }

    [Fact]
    public void TheRelayTestNamesTheProjectAndARefusedTokenIsScrubbed()
    {
        Enable("relay");
        environment["RELAY_API_KEY"] = RelaySentinel;
        var handler = Echoing(
            _ => (HttpStatusCode.OK, """{"proyecto":"wpshield-example","etiqueta":"server-1","modelo_default":"claude-opus-5-5","facturacion":"relay"}"""),
            key => (HttpStatusCode.Unauthorized, "{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"bad token " + key + "\"}}"));
        providers = (configuration, key) => MessagesProvider.Relay(key, configuration.RelayUrl!, configuration.Model, configuration.Effort, handler);

        var (ok, passed, _) = Run("test");
        var (failed, refused, refusedError) = Run("test");

        Assert.Equal(0, ok);
        Assert.Contains("project 'wpshield-example'", passed, StringComparison.Ordinal);
        Assert.Contains("a token of another project would still be answered", passed, StringComparison.Ordinal);
        Assert.Equal(1, failed);
        Assert.Contains("401", refused, StringComparison.Ordinal);
        AssertNoKeyAnywhere(passed, refused, refusedError);
    }

    [Fact]
    public void OpenAIRequiresAnExplicitOpenAIModelBeforeBuildingAClient()
    {
        Enable("openai");
        environment["OPENAI_API_KEY"] = "test-key-not-real-0123456789";

        var refused = Run("test");

        Assert.Equal(1, refused.Exit);
        Assert.Contains("analyst.model names a Claude model", refused.Error, StringComparison.Ordinal);
        Assert.Contains("wpshield settings set analyst.model <model>", refused.Error, StringComparison.Ordinal);
        Assert.Equal(0, providersBuilt);

        store.Setting(AnalystSettings.Model, "\"synthetic-openai-model\"");
        using var opened = EvidenceStore.OpenReadOnly(store.Path);
        Assert.Null(AnalystCommand.Blocker(AnalystConfiguration.Read(new EvidenceSettings(opened)), Host()));
    }

    [Fact]
    public void OpenAIToolArgumentsAndAnswersThatEchoTheKeyAreScrubbedAndUsageBlocksTheNextRun()
    {
        Enable("openai");
        store.Setting(AnalystSettings.Model, "\"synthetic-openai-model\"");
        store.Setting(AnalystSettings.Effort, "\"max\"");
        store.Setting(AnalystSettings.DailyInputTokens, "10000");
        environment["OPENAI_API_KEY"] = "test-key-not-real-OPENAI-SENTINEL-0123456789";
        using var handler = Echoing(
            key => (HttpStatusCode.OK, OpenAIResult($$"""
                {"type":"function_call","id":"fc_synthetic","call_id":"call_synthetic","name":"coverage",
                 "arguments":{{JsonSerializer.Serialize("""{"range":"\u0074""" + key[1..] + "\"}")}},"status":"completed"}
                """, input: 100)),
            key => (HttpStatusCode.OK, OpenAIResult($$$"""
                {"type":"message","id":"msg_synthetic","role":"assistant","status":"completed",
                 "content":[{"type":"output_text","text":{{{JsonSerializer.Serialize("OpenAI echoed " + key + ".")}}},"annotations":[]}]}
                """, input: 9900)));
        providers = (configuration, key) => new OpenAIResponsesProvider(key, configuration.Model, configuration.Effort, handler);

        var run = Run("ask", "Check a synthetic site.");
        var status = Run("status");
        var refused = Run("ask", "Check again.");

        Assert.Equal(0, run.Exit);
        Assert.Contains("reading coverage", run.Output, StringComparison.Ordinal);
        Assert.Contains("OpenAI echoed [redacted].", run.Output, StringComparison.Ordinal);
        Assert.Contains("effort max, sent to OpenAI as high", status.Output, StringComparison.Ordinal);
        Assert.Contains("A run would be refused now", status.Output, StringComparison.Ordinal);
        Assert.Contains("analyst.daily_input_tokens", status.Output, StringComparison.Ordinal);
        Assert.Equal(1, refused.Exit);
        Assert.Contains("analyst.daily_input_tokens", refused.Error, StringComparison.Ordinal);
        using (var reports = AnalystReportStore.OpenReadOnly(ReportStore)!)
        {
            var report = Assert.Single(reports.Recent(10));
            Assert.Equal("OpenAI echoed [redacted].", report.Text);
            Assert.Equal(10_000, report.InputTokens);
            Assert.Contains("[redacted]", Assert.Single(report.ToolCalls).Arguments, StringComparison.Ordinal);
        }
        AssertNoKeyAnywhere(run.Output, run.Error, status.Output, status.Error, refused.Output, refused.Error);
    }

    [Fact]
    public void OpenAIKeyIsScrubbedAtTheConsoleExceptionBoundary()
    {
        Enable("openai");
        store.Setting(AnalystSettings.Model, "\"synthetic-openai-model\"");
        environment["OPENAI_API_KEY"] = "test-key-not-real-OPENAI-SENTINEL-0123456789";
        providers = (_, key) => throw new InvalidOperationException("Synthetic failure for " + key);

        var (exit, output, error) = Run("ask", "Check a synthetic site.");

        Assert.Equal(2, exit);
        Assert.Contains("Synthetic failure for [redacted]", error, StringComparison.Ordinal);
        AssertNoKeyAnywhere(output, error);
    }

    private static string OpenAIResult(string item, int input) => $$$"""
        {"id":"resp_synthetic","object":"response","created_at":1,"model":"synthetic-openai-model","status":"completed",
         "output":[{{{item}}}],"usage":{"input_tokens":{{{input}}},"output_tokens":50,"total_tokens":{{{input + 50}}},
         "input_tokens_details":{"cached_tokens":0},"output_tokens_details":{"reasoning_tokens":0} } }
        """;

    private static string Message(string stopReason, string content) =>
        "{\"id\":\"msg_test\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[" + content + "]," +
        "\"stop_reason\":\"" + stopReason + "\",\"stop_sequence\":null,\"stop_details\":null," +
        "\"usage\":{\"input_tokens\":1000,\"output_tokens\":50,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0}}";

    /// <summary>Answers in order, each answer able to see the key header the request carried.</summary>
    private sealed class EchoHandler(Func<string, (HttpStatusCode Status, string Body)>[] answers) : HttpMessageHandler
    {
        private int next;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var key = request.Headers.TryGetValues("x-api-key", out var apiKey) ? apiKey.First()
                : request.Headers.Authorization?.Parameter ?? "";
            var (status, body) = answers[Math.Min(next++, answers.Length - 1)](key);
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }
}
