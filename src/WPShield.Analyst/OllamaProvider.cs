using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace WPShield.Analyst;

/// <summary>Ollama's native, non-streaming chat API. Each run owns its transcript and thinking choice.</summary>
internal sealed class OllamaProvider : IAnalystProvider, IDisposable
{
    public const string ProviderName = "ollama";
    public const string ThinkingPolicy = "mapped to a supported level or enabled when supported; model default otherwise";

    private const int MaxResponseBytes = 2 * 1024 * 1024;
    private static readonly string[] EffortLevels = ["low", "medium", "high", "xhigh", "max"];

    private readonly HttpClient http;
    private readonly AnalystConfiguration configuration;
    private readonly Uri baseUrl;

    public OllamaProvider(AnalystConfiguration configuration, HttpMessageHandler? handler = null)
    {
        this.configuration = configuration;
        baseUrl = new Uri(configuration.OllamaUrl.AbsoluteUri.TrimEnd('/') + "/");
        http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false })
        {
            // The caller applies the run or connection-check deadline, including time spent reading.
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public string Name => ProviderName;

    public bool OperatorPays => false;

    public IAnalystConversation Begin(AnalystConversationSpec spec) => new Conversation(this, spec);

    public async Task<ProviderCheck> TestAsync(CancellationToken cancellationToken)
    {
        var check = "reachability (/api/version)";
        try
        {
            var version = await SendAsync(HttpMethod.Get, "api/version", null, cancellationToken);
            var build = Text(version["version"]);
            if (string.IsNullOrWhiteSpace(build)) throw new AnalystProviderException("Ollama did not return a version.");

            check = "pulled model (/api/tags)";
            var tags = await SendAsync(HttpMethod.Get, "api/tags", null, cancellationToken);
            if (tags["models"] is not JsonArray models) throw new AnalystProviderException("Ollama did not return a model list.");
            if (!models.OfType<JsonObject>().Any(candidate => MatchesModel(Text(candidate["name"])) || MatchesModel(Text(candidate["model"]))))
                throw ModelMissing();

            check = "tool capability (/api/show)";
            var model = await ShowAsync(cancellationToken);
            var think = SelectThinking(model);
            return new(true, $"Ollama is reachable. {ModelLabel} is pulled and supports tools.",
                [new("Version", SecretScrubber.Scrub(build, null, 60)), new("Thinking", Text(think) ?? (think is null ? "model default" : "think=true"))]);
        }
        catch (AnalystProviderException exception)
        {
            return new(false, $"Ollama {check} check failed. {exception.Message}", []);
        }
        catch (ArgumentException)
        {
            return new(false, $"Ollama {check} check failed. Ollama returned malformed JSON.", []);
        }
    }

    private bool MatchesModel(string? name) => string.Equals(name, configuration.Model, StringComparison.OrdinalIgnoreCase) ||
        (configuration.Model.LastIndexOf(':') <= configuration.Model.LastIndexOf('/') &&
            string.Equals(name, configuration.Model + ":latest", StringComparison.OrdinalIgnoreCase));

    private async Task<JsonObject> ShowAsync(CancellationToken cancellationToken)
    {
        if (configuration.Model.EndsWith(":cloud", StringComparison.OrdinalIgnoreCase)) throw CloudModel();
        var show = JsonSerializer.SerializeToUtf8Bytes(new JsonObject { ["model"] = configuration.Model });
        var model = await SendAsync(HttpMethod.Post, "api/show", show, cancellationToken);
        if (!string.IsNullOrEmpty(Text(model["remote_host"])) || !string.IsNullOrEmpty(Text(model["remote_model"]))) throw CloudModel();
        if (!HasCapability(model, "tools"))
            throw new AnalystProviderException($"{ModelLabel} cannot call tools, and the analyst needs them. Pull a model whose 'ollama show' lists tools.");
        return model;
    }

    private static bool HasCapability(JsonObject model, string capability) =>
        model["capabilities"] is JsonArray capabilities && capabilities.Any(value => Text(value) == capability);

    private JsonNode? SelectThinking(JsonObject model)
    {
        if (model["thinking"] is JsonObject thinking && thinking["values"] is JsonArray values)
        {
            var target = Math.Max(0, Array.IndexOf(EffortLevels, configuration.Effort));
            // Prefer the greatest supported level at or below the requested effort. If none is that low,
            // use the lowest supported named level. Boolean models can only turn thinking on or off.
            var levels = EffortLevels.Where(level => values.Any(value => Text(value) == level)).ToArray();
            var level = levels.LastOrDefault(value => Array.IndexOf(EffortLevels, value) <= target) ?? levels.FirstOrDefault();
            if (level is not null) return JsonValue.Create(level);
            return values.Any(IsTrue) ? JsonValue.Create(true) : null;
        }
        return HasCapability(model, "thinking") ? JsonValue.Create(true) : null;
    }

    private string ModelLabel => SecretScrubber.Scrub(configuration.Model, null, 100);

    private AnalystProviderException ModelMissing() =>
        new($"{ModelLabel} is not pulled. Run 'ollama pull {ModelLabel}' on the Ollama host.");

    private AnalystProviderException CloudModel() =>
        new($"{ModelLabel} uses Ollama Cloud. Choose a pulled model that runs on the configured Ollama host.");

    private async Task<JsonObject> SendAsync(HttpMethod method, string endpoint, byte[]? body,
        CancellationToken cancellationToken, bool mayRejectThinking = false)
    {
        try
        {
            using var request = new HttpRequestMessage(method, new Uri(baseUrl, endpoint));
            if (body is not null)
            {
                request.Content = new ByteArrayContent(body);
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            }
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                var error = await ProviderHttpError.ReadBoundedAsync(response.Content, 16 * 1024, cancellationToken);
                var excerpt = ProviderHttpError.Excerpt(error, response.Content.Headers.ContentType?.MediaType, null);
                if (response.StatusCode == HttpStatusCode.NotFound && endpoint is "api/show" or "api/chat" &&
                    excerpt.Contains("model ", StringComparison.OrdinalIgnoreCase) &&
                    excerpt.Contains("not found", StringComparison.OrdinalIgnoreCase))
                    throw ModelMissing();
                if (mayRejectThinking && response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity &&
                    (excerpt.Contains("does not support thinking", StringComparison.OrdinalIgnoreCase) ||
                     excerpt.Contains("invalid think value", StringComparison.OrdinalIgnoreCase)))
                    throw new ThinkingRejectedException();
                throw new AnalystProviderException($"Ollama answered {(int)response.StatusCode} for /{endpoint}: {excerpt}");
            }

            var json = await ProviderHttpError.ReadBoundedAsync(response.Content, MaxResponseBytes, cancellationToken, rejectOverflow: true);
            return JsonNode.Parse(json) as JsonObject ?? throw new AnalystProviderException($"Ollama returned an unexpected answer for /{endpoint}.");
        }
        catch (HttpRequestException exception) when (exception.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionRefused })
        {
            throw new AnalystProviderException($"Ollama is not running at {AddressLabel}: start it, or check 'analyst.ollama_url'.");
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            throw new AnalystProviderException($"Ollama at {AddressLabel} could not be reached or the connection ended. Check 'analyst.ollama_url'.");
        }
        catch (JsonException)
        {
            throw new AnalystProviderException($"Ollama returned malformed JSON for /{endpoint}.");
        }
    }

    private string AddressLabel => SecretScrubber.Scrub(configuration.OllamaUrl.AbsoluteUri.TrimEnd('/'), null, 200);

    private static string? Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    private static bool IsTrue(JsonNode? node) => node is JsonValue value && value.TryGetValue<bool>(out var result) && result;

    private static long Count(JsonNode? node) => node is JsonValue value && value.TryGetValue<int>(out var result) && result >= 0 ? result : 0;

    private sealed class ThinkingRejectedException : Exception;

    private sealed class Conversation : IAnalystConversation
    {
        private readonly OllamaProvider provider;
        private readonly JsonObject request;
        private readonly JsonArray messages;
        private readonly int outputReserve;
        private IReadOnlyList<(string Id, string Name, string? WireId)> pending = [];
        private bool initialized;
        private string thinking = "model default";

        public Conversation(OllamaProvider provider, AnalystConversationSpec spec)
        {
            this.provider = provider;
            outputReserve = Math.Min(spec.MaxOutputTokens, provider.configuration.OllamaContext / 2);
            messages = [Message("system", spec.SystemPrompt), Message("user", spec.FirstMessage)];
            request = new JsonObject
            {
                ["model"] = provider.configuration.Model,
                ["stream"] = false,
                ["truncate"] = false,
                ["shift"] = false,
                ["messages"] = messages,
                ["tools"] = new JsonArray([.. spec.Tools.Select(Tool)]),
                ["options"] = new JsonObject
                {
                    ["num_ctx"] = provider.configuration.OllamaContext,
                    ["num_predict"] = outputReserve
                }
            };
        }

        /// <summary>The native chat has no tool choice, so this turn sends no tools.</summary>
        public Task<ProviderTurn> FinishAsync(IReadOnlyList<AnalystToolOutcome> outcomes, CancellationToken cancellationToken)
        {
            request.Remove("tools");
            return NextAsync(outcomes, cancellationToken);
        }

        public async Task<ProviderTurn> NextAsync(IReadOnlyList<AnalystToolOutcome> outcomes, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AppendOutcomes(outcomes);
            try
            {
                if (!initialized)
                {
                    // Check the opening before even looking up the model's capabilities.
                    RequestBody(out _);
                    var model = await provider.ShowAsync(cancellationToken);
                    if (provider.SelectThinking(model) is { } think)
                    {
                        request["think"] = think;
                        thinking = $"think={Text(think) ?? "true"}";
                    }
                    initialized = true;
                }

                try
                {
                    return await ChatAsync(cancellationToken);
                }
                catch (ThinkingRejectedException)
                {
                    request.Remove("think");
                    thinking = "model default after think was rejected";
                    return await ChatAsync(cancellationToken);
                }
            }
            catch (ArgumentException)
            {
                throw new AnalystProviderException("Ollama returned malformed JSON.");
            }
        }

        private async Task<ProviderTurn> ChatAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var body = RequestBody(out var estimate);
            var response = await provider.SendAsync(HttpMethod.Post, "api/chat", body, cancellationToken, request.ContainsKey("think"));
            if (!IsTrue(response["done"]) || response["message"] is not JsonObject assistant || Text(assistant["role"]) != "assistant")
                throw new AnalystProviderException("Ollama did not return a complete assistant message.");

            var reason = Text(response["done_reason"]);
            var calls = reason is null or "stop" ? ReadCalls(assistant) : [];
            var input = Count(response["prompt_eval_count"]);
            return new(
                SecretScrubber.Scrub(Text(response["model"]) ?? provider.configuration.Model, null, 100),
                reason switch { "length" => "max_tokens", null or "stop" => calls.Count > 0 ? "tool_use" : "end_turn", _ => "unknown" },
                null, null, SecretScrubber.Redact(Text(assistant["content"]) ?? "", null), calls, input, Count(response["eval_count"]),
                OllamaContext: new(estimate, input, outputReserve, thinking));
        }

        private byte[] RequestBody(out int estimate)
        {
            var body = JsonSerializer.SerializeToUtf8Bytes(request);
            // Count the complete wire JSON (including escaping), then leave room for the model's chat template.
            estimate = (body.Length + 2) / 3 + 32 * messages.Count + 256;
            var context = provider.configuration.OllamaContext;
            if (estimate + outputReserve > context)
                throw new AnalystProviderBoundException(provider.configuration.Spanish
                    ? $"La conversación ya no cabe en el contexto de Ollama (analyst.ollama_context = {context}). Amplíalo o acota la pregunta."
                    : $"The conversation no longer fits Ollama's context (analyst.ollama_context = {context}). Raise it or ask a narrower question.");
            return body;
        }

        private IReadOnlyList<AnalystToolCall> ReadCalls(JsonObject assistant)
        {
            if (assistant["tool_calls"] is null) return [];
            if (assistant["tool_calls"] is not JsonArray rawCalls)
                throw new AnalystProviderException("Ollama returned a malformed tool call list.");

            var calls = new List<AnalystToolCall>();
            var names = new List<(string Id, string Name, string? WireId)>();
            foreach (var raw in rawCalls)
            {
                if (raw is not JsonObject call || call["function"] is not JsonObject function ||
                    Text(function["name"]) is not { Length: > 0 } name || function["arguments"] is not JsonObject arguments)
                    throw new AnalystProviderException("Ollama returned a malformed tool call.");
                var id = calls.Count.ToString(CultureInfo.InvariantCulture);
                calls.Add(new(id, SecretScrubber.Redact(name, null), SecretScrubber.RedactArguments(arguments, null)));
                names.Add((id, name, Text(call["id"])));
            }
            if (calls.Count > 0)
            {
                var message = Message("assistant", Text(assistant["content"]) ?? "");
                if (Text(assistant["thinking"]) is { } thought) message["thinking"] = thought;
                message["tool_calls"] = rawCalls.DeepClone();
                messages.Add(message);
                pending = names;
            }
            return calls;
        }

        private void AppendOutcomes(IReadOnlyList<AnalystToolOutcome> outcomes)
        {
            if (outcomes.Count != pending.Count || !outcomes.Select(outcome => outcome.CallId).SequenceEqual(pending.Select(call => call.Id)))
                throw new InvalidOperationException("Ollama tool results must match the previous calls in order.");

            for (var i = 0; i < outcomes.Count; i++)
            {
                var message = Message("tool", outcomes[i].Json);
                message["tool_name"] = pending[i].Name;
                if (pending[i].WireId is { Length: > 0 } wireId) message["tool_call_id"] = wireId;
                messages.Add(message);
            }
            pending = [];
        }

        private static JsonObject Message(string role, string content) => new() { ["role"] = role, ["content"] = content };

        private static JsonObject Tool(IAnalystTool tool) => new()
        {
            ["type"] = "function",
            ["function"] = new JsonObject
            {
                ["name"] = tool.Name,
                ["description"] = tool.Description,
                ["parameters"] = tool.InputSchema.DeepClone()
            }
        };
    }

    public void Dispose() => http.Dispose();
}
