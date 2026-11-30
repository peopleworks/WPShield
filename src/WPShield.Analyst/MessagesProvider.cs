using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using Anthropic;
using Anthropic.Exceptions;
using Anthropic.Models.Beta.Messages;
using WPShield.Evidence;

namespace WPShield.Analyst;

/// <summary>
/// The Anthropic Messages API, through the official SDK: the Anthropic provider, and the PeopleWorks
/// Relay, which is the same SDK pointed at <c>analyst.relay_url</c> (ADR 0010, section 7).
/// </summary>
/// <remarks>
/// <para>
/// <b>The client is never built bare.</b> Left to itself the SDK resolves a credential from
/// <c>ANTHROPIC_AUTH_TOKEN</c>, from profiles on disk and from workload-identity variables, and a base
/// address from <c>ANTHROPIC_BASE_URL</c>. The key here is passed explicitly, which the SDK documents as
/// reading nothing else, and so is the base address. Redirects are refused: a redirect would carry the
/// key's header to an address nobody chose.
/// </para>
/// <para>
/// Requests are not streamed. The Relay's responder lane answers in one piece and refuses
/// <c>stream: true</c>, and a turn's output is capped well under the SDK's non-streaming limits.
/// </para>
/// </remarks>
internal sealed class MessagesProvider : IAnalystProvider, IDisposable
{
    public const string FallbackBeta = "server-side-fallback-2026-07-01";
    public static readonly Uri AnthropicBaseUrl = new("https://api.anthropic.com");

    private readonly AnthropicClient client;
    private readonly HttpClient http;
    private readonly string key;
    private readonly Uri baseUrl;
    private readonly string model;
    private readonly string effort;

    private MessagesProvider(string name, string key, Uri baseUrl, string model, string effort, HttpMessageHandler? handler)
    {
        Name = name;
        this.key = key;
        this.baseUrl = baseUrl;
        this.model = model;
        this.effort = effort;
        http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false }, disposeHandler: handler is null)
        {
            // The SDK applies its own timeout; HttpClient's 100-second default would cut a long turn short.
            Timeout = Timeout.InfiniteTimeSpan
        };
        client = new AnthropicClient
        {
            ApiKey = key,
            BaseUrl = baseUrl.ToString().TrimEnd('/'),
            HttpClient = http,
            MaxRetries = 2,
            Timeout = AnalystRunner.RunTimeout
        };
    }

    public string Name { get; }

    public bool OperatorPays => Name == "anthropic";

    private bool IsRelay => Name == "relay";

    /// <summary>The Anthropic API, with server-side fallback on a refusal.</summary>
    public static MessagesProvider Anthropic(string key, string model, string effort, HttpMessageHandler? handler = null, Uri? baseUrl = null) =>
        new("anthropic", key, baseUrl ?? AnthropicBaseUrl, model, effort, handler);

    /// <summary>The PeopleWorks Relay's <c>/v1/messages</c> lane. No server-side fallback through it.</summary>
    public static MessagesProvider Relay(string key, Uri relayUrl, string model, string effort, HttpMessageHandler? handler = null)
    {
        if (AnalystSettings.ValidateRelayUrl(relayUrl.ToString()) is { } problem)
            throw new ArgumentException("analyst.relay_url must be " + problem + ".", nameof(relayUrl));
        return new("relay", key, relayUrl, model, effort, handler);
    }

    public IAnalystConversation Begin(AnalystConversationSpec spec) => new Conversation(this, spec);

    public async Task<ProviderCheck> TestAsync(CancellationToken cancellationToken)
    {
        try
        {
            return IsRelay ? await WhoAmIAsync(cancellationToken) : await ModelCheckAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new ProviderCheck(false, IsRelay ? "The Relay did not answer within 30 seconds." : "The Anthropic API did not answer in time.", []);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return new ProviderCheck(false, Describe(exception), []);
        }
    }

    /// <summary>The Anthropic API: reading the model's entry proves the key and the model without spending a token.</summary>
    private async Task<ProviderCheck> ModelCheckAsync(CancellationToken cancellationToken)
    {
        var info = await client.Models.Retrieve(model, cancellationToken: cancellationToken);
        return new ProviderCheck(true, "The Anthropic API accepted the key and knows the model.",
        [
            new("model", Clean(info.ID, 100)),
            new("display name", Clean(info.DisplayName, 100))
        ]);
    }

    /// <summary>
    /// The Relay: <c>GET /v1/auth/whoami</c>. A Relay token issued for another project still answers
    /// <c>200</c> on <c>/v1/messages</c>, so naming the project the token belongs to is the only cheap way
    /// to see that it is the wrong one.
    /// </summary>
    private async Task<ProviderCheck> WhoAmIAsync(CancellationToken cancellationToken)
    {
        // Resolved against the base with a trailing slash, so a Relay under a path prefix keeps its prefix.
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(new Uri(baseUrl.ToString().TrimEnd('/') + "/"), "v1/auth/whoami"));
        // The Relay's contract documents whoami with a bearer token. /v1/messages takes either form, and the SDK
        // sends x-api-key there; whoami given only x-api-key answered 500 on a real Relay.
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        var body = await ReadBoundedAsync(response.Content, 16 * 1024, timeout.Token);
        if (response.StatusCode != HttpStatusCode.OK)
            return new ProviderCheck(false,
                $"The Relay answered {(int)response.StatusCode} {Clean(response.ReasonPhrase, 60)}: {RelayError(body, response.Content.Headers.ContentType?.MediaType)}{RelayHint(response.StatusCode)}", []);
        return RelayIdentity.Parse(body) is { } identity
            ? new ProviderCheck(true, $"The Relay accepted the token. It belongs to project '{identity.Project}'.", identity.Details())
            : new ProviderCheck(false, "The Relay answered 200, but not with a project: this is not the WPShield-compatible whoami answer.", []);
    }

    /// <summary>
    /// What the Relay said when it refused, in whichever common shape it used: Anthropic's <c>error.message</c>, a
    /// bare <c>error</c> string, <c>message</c> or <c>mensaje</c>, <c>detail</c> or <c>detalle</c>, or <c>title</c>.
    /// A body in none of them (an HTML page from a proxy, plain text) is shown as a bounded, cleaned excerpt, because
    /// "no error message" leaves the operator nothing to act on. Always scrubbed of the key.
    /// </summary>
    internal string RelayError(string body, string? mediaType = null)
    {
        if (string.IsNullOrWhiteSpace(body)) return "an empty answer";
        try
        {
            if (JsonNode.Parse(body) is JsonObject json)
            {
                var error = json["error"];
                var message = Text(error is JsonObject inner ? inner["message"] : null) ?? Text(error) ?? Text(json["message"]) ??
                    Text(json["mensaje"]) ?? Text(json["detail"]) ?? Text(json["detalle"]) ?? Text(json["title"]);
                if (!string.IsNullOrWhiteSpace(message)) return Clean(message, 300);
            }
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or FormatException)
        {
        }
        var excerpt = Clean(mediaType is "text/html" ? WithoutTags(body) : body, 200);
        return excerpt.Length == 0
            ? "an answer with no readable text"
            : $"its answer{(mediaType is null ? "" : $" ({Clean(mediaType, 60)})")} begins: {excerpt}";
    }

    /// <summary>What a whoami status usually means on the PeopleWorks Relay, after what it said. Empty when unknown.</summary>
    internal static string RelayHint(HttpStatusCode status) => status switch
    {
        HttpStatusCode.BadRequest => ". The Relay expects a project token (pwr_...) issued from the Launcher, not the owner's sign-in token",
        HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
            ". The token is invalid or revoked: issue a new one in the Launcher (App access tokens) and save it with 'wpshield analyst key set relay'",
        HttpStatusCode.NotFound => ". This Relay does not offer /v1/auth/whoami: it predates the contract and needs updating",
        HttpStatusCode.TooManyRequests => ". The Relay is at its limit of simultaneous requests; try again in a few seconds",
        HttpStatusCode.ServiceUnavailable => ". The Relay is up, but no brain is online for this project, or its lane is off on the server",
        _ => ""
    };

    private static string? Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    /// <summary>
    /// The text of an HTML error page, with tags dropped, <c>style</c> and <c>script</c> contents skipped (IIS's own
    /// 500.30 page opens with its stylesheet) and whitespace collapsed. No parser, no regex.
    /// </summary>
    private static string WithoutTags(string html)
    {
        var text = new System.Text.StringBuilder(Math.Min(html.Length, 4096));
        var space = false;
        var i = 0;
        while (i < html.Length)
        {
            var c = html[i];
            if (c == '<')
            {
                var skipTo = SkippedElementEnd(html, i);
                var close = html.IndexOf('>', skipTo);
                i = close < 0 ? html.Length : close + 1;
                space = true;
                continue;
            }
            i++;
            if (char.IsWhiteSpace(c)) { space = true; continue; }
            if (space && text.Length > 0) text.Append(' ');
            space = false;
            text.Append(c);
        }
        return text.ToString();
    }

    /// <summary>Where the closing tag of a <c>style</c> or <c>script</c> element opened at <paramref name="at"/> starts; otherwise <paramref name="at"/>.</summary>
    private static int SkippedElementEnd(string html, int at)
    {
        foreach (var name in new[] { "style", "script" })
        {
            if (string.Compare(html, at + 1, name, 0, name.Length, StringComparison.OrdinalIgnoreCase) != 0) continue;
            var end = html.IndexOf("</" + name, at, StringComparison.OrdinalIgnoreCase);
            return end < 0 ? html.Length : end;
        }
        return at;
    }
    private static async Task<string> ReadBoundedAsync(HttpContent content, int max, CancellationToken cancellationToken)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[max];
        var total = 0;
        int read;
        while (total < max && (read = await stream.ReadAsync(buffer.AsMemory(total, max - total), cancellationToken)) > 0) total += read;
        return System.Text.Encoding.UTF8.GetString(buffer, 0, total);
    }

    private string Clean(string? text, int max) => SecretScrubber.Scrub(text, key, max);

    /// <summary>Every provider failure, in words the operator can act on and with the key removed.</summary>
    internal string Describe(Exception exception)
    {
        var what = exception switch
        {
            AnthropicUnauthorizedException => IsRelay ? "The Relay refused the token (401)." : "The Anthropic API refused the key (401).",
            AnthropicForbiddenException => "The provider refused this key for that request (403).",
            AnthropicNotFoundException => "The provider does not know that model or address (404).",
            AnthropicRateLimitException => "The provider is rate limiting this key (429). Try again later.",
            Anthropic5xxException => "The provider failed on its side (5xx). Try again later.",
            AnthropicApiException => "The provider refused the request.",
            HttpRequestException => IsRelay ? "The Relay could not be reached." : "The Anthropic API could not be reached.",
            _ => "The request to the provider failed."
        };
        return $"{what} {Clean(exception.Message, 300)} ({exception.GetType().Name})".TrimEnd();
    }

    public void Dispose()
    {
        client.Dispose();
        http.Dispose();
    }

    /// <summary>
    /// One run's conversation. The system prompt and the tool list are fixed at the start, and every
    /// block of every response is echoed back unchanged - thinking blocks with their signatures, and a
    /// fallback marker where it appeared - so the history is append-only.
    /// </summary>
    private sealed class Conversation(MessagesProvider provider, AnalystConversationSpec spec) : IAnalystConversation
    {
        private readonly List<BetaMessageParam> messages = [];
        private readonly List<BetaToolUnion> tools = [.. spec.Tools.Select(Tool)];
        private IReadOnlyList<string> pending = [];

        public async Task<ProviderTurn> NextAsync(IReadOnlyList<AnalystToolOutcome> outcomes, CancellationToken cancellationToken)
        {
            if (messages.Count == 0)
                messages.Add(new BetaUserMessageParam { Content = spec.FirstMessage });
            else
                messages.Add(new BetaUserMessageParam { Content = Results(outcomes) });

            BetaMessage response;
            try
            {
                response = await provider.client.Beta.Messages.Create(Request(), cancellationToken: cancellationToken);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                throw new AnalystProviderException(provider.Describe(exception));
            }

            var (echo, calls, text, fellBack) = Read(response);
            messages.Add(new BetaAssistantMessageParam { Content = echo });
            pending = [.. calls.Select(c => c.Id)];
            var refusal = response.StopDetails;
            var stopReason = response.StopReason?.Raw() ?? "unknown";
            fellBack |= response.Usage.Iterations?.Any(i => i.TryPickBetaFallbackMessageIterationUsage(out _)) == true;
            var (input, output) = Tokens(response.Usage);
            // What the model wrote is the operator's to read and the store's to keep, so the key is
            // removed from it here too: a model can be led to repeat anything that reached its context.
            return new ProviderTurn(
                Model: provider.Clean(response.Model.Raw(), 100),
                StopReason: provider.Clean(stopReason, 40),
                RefusalCategory: refusal?.Category is { } category ? provider.Clean(category.Raw(), 60) : null,
                RefusalExplanation: refusal?.Explanation is { } explanation ? provider.Clean(explanation, 500) : null,
                Text: SecretScrubber.Redact(text, provider.key),
                ToolCalls: [.. calls.Select(c => c with
                {
                    Name = SecretScrubber.Redact(c.Name, provider.key),
                    Arguments = (JsonNode.Parse(SecretScrubber.Redact(c.Arguments.ToJsonString(), provider.key)) as JsonObject) ?? []
                })],
                InputTokens: input,
                OutputTokens: output,
                FellBack: fellBack);
        }

        /// <summary>
        /// Every attempt this response cost. After a fallback the top-level usage covers only the attempt
        /// that answered; the per-attempt entries cover the declined one too, so they are summed when present.
        /// </summary>
        private static (long Input, long Output) Tokens(BetaUsage usage)
        {
            var total = (usage.InputTokens + (usage.CacheCreationInputTokens ?? 0) + (usage.CacheReadInputTokens ?? 0), usage.OutputTokens);
            long input = 0, output = 0;
            var counted = false;
            try
            {
                foreach (var iteration in usage.Iterations ?? [])
                {
                    if (iteration.TryPickBetaMessageIterationUsage(out var message))
                    {
                        input += message.InputTokens + message.CacheCreationInputTokens + message.CacheReadInputTokens;
                        output += message.OutputTokens;
                        counted = true;
                    }
                    else if (iteration.TryPickBetaFallbackMessageIterationUsage(out var fallback))
                    {
                        input += fallback.InputTokens + fallback.CacheCreationInputTokens + fallback.CacheReadInputTokens;
                        output += fallback.OutputTokens;
                        counted = true;
                    }
                }
            }
            catch (AnthropicInvalidDataException)
            {
                // An entry without the fields the API always sends (a proxy's rewrite, say): the
                // top-level usage is what remains, and it is never less than the attempt that answered.
                return total;
            }
            // Never count less than the top level: a malformed breakdown must not shrink the budget's view.
            return counted ? (Math.Max(input, total.Item1), Math.Max(output, total.Item2)) : total;
        }

        private MessageCreateParams Request() => new()
        {
            Model = provider.model,
            MaxTokens = spec.MaxOutputTokens,
            System = spec.SystemPrompt,
            Messages = messages,
            Tools = tools,
            ToolChoice = new BetaToolChoiceAuto(),
            Thinking = new BetaThinkingConfigAdaptive(),
            OutputConfig = new BetaOutputConfig { Effort = EffortOf(provider.effort) },
            // Every turn re-sends the conversation; caching its prefix makes those re-reads cheaper. The
            // budget still counts cached input tokens as input tokens.
            CacheControl = new BetaCacheControlEphemeral(),
            // Server-side fallback on a refusal, on the Anthropic API only: the Relay forwards to a host
            // whose configuration WPShield does not know, and it offers no such retry.
            Betas = provider.IsRelay ? null : [FallbackBeta],
            Fallbacks = provider.IsRelay ? null : (BetaFallbacksParam)new Default()
        };

        private List<BetaContentBlockParam> Results(IReadOnlyList<AnalystToolOutcome> outcomes)
        {
            // Every tool_use in the previous turn needs exactly one tool_result, or the API refuses the request.
            if (outcomes.Count != pending.Count || outcomes.Select(o => o.CallId).Except(pending).Any())
                throw new InvalidOperationException("Every tool call of the previous turn needs exactly one result.");
            return [.. outcomes.Select(o => (BetaContentBlockParam)new BetaToolResultBlockParam
            {
                ToolUseID = o.CallId,
                Content = o.Json,
                IsError = o.IsError
            })];
        }

        /// <summary>
        /// The response as a message to echo, the tool calls to run and the text to report. After a
        /// mid-output fallback, the declined model's thinking and tool calls before the last fallback
        /// marker are not echoed and not run; the marker itself stays where it was.
        /// </summary>
        private (List<BetaContentBlockParam> Echo, List<AnalystToolCall> Calls, string Text, bool FellBack) Read(BetaMessage response)
        {
            var blocks = response.Content;
            var boundary = -1;
            for (var i = 0; i < blocks.Count; i++)
                if (blocks[i].TryPickFallback(out _)) boundary = i;
            var echo = new List<BetaContentBlockParam>();
            var calls = new List<AnalystToolCall>();
            var text = new List<string>();
            for (var i = 0; i < blocks.Count; i++)
            {
                var block = blocks[i];
                var beforeBoundary = i < boundary;
                if (block.TryPickText(out var t))
                {
                    echo.Add(new BetaTextBlockParam { Text = t.Text });
                    text.Add(t.Text);
                }
                else if (block.TryPickThinking(out var thinking))
                {
                    if (!beforeBoundary) echo.Add(new BetaThinkingBlockParam { Thinking = thinking.Thinking, Signature = thinking.Signature });
                }
                else if (block.TryPickRedactedThinking(out var redacted))
                {
                    if (!beforeBoundary) echo.Add(new BetaRedactedThinkingBlockParam { Data = redacted.Data });
                }
                else if (block.TryPickToolUse(out var use))
                {
                    if (beforeBoundary) continue;
                    echo.Add(new BetaToolUseBlockParam { ID = use.ID, Name = use.Name, Input = use.Input });
                    calls.Add(new AnalystToolCall(use.ID, use.Name, ToObject(use.Input)));
                }
                else if (block.TryPickFallback(out var fallback))
                {
                    echo.Add(new BetaFallbackBlockParam
                    {
                        From = new BetaFallbackInfoParam { Model = fallback.From.Model },
                        To = new BetaFallbackInfoParam { Model = fallback.To.Model }
                    });
                }
                else
                {
                    // The analyst declares no server tool, so nothing else should arrive. Dropping an
                    // unknown block would make the next request's history differ from what the model wrote.
                    throw new AnalystProviderException("The provider returned a content block this version does not know; the run was stopped rather than continued with an altered history.");
                }
            }
            return (echo, calls, string.Join("\n\n", text.Where(s => s.Length > 0)), boundary >= 0);
        }

        private static JsonObject ToObject(IReadOnlyDictionary<string, JsonElement> input)
        {
            var result = new JsonObject();
            foreach (var (name, value) in input) result[name] = JsonNode.Parse(value.GetRawText());
            return result;
        }

        private static BetaToolUnion Tool(IAnalystTool tool) => new BetaTool
        {
            Name = tool.Name,
            Description = tool.Description,
            InputSchema = InputSchema.FromRawUnchecked(tool.InputSchema.ToDictionary(p => p.Key, p => JsonSerializer.SerializeToElement(p.Value))),
            Strict = true
        };

        private static Effort EffortOf(string effort) => effort switch
        {
            "low" => Effort.Low,
            "high" => Effort.High,
            "xhigh" => Effort.Xhigh,
            "max" => Effort.Max,
            _ => Effort.Medium
        };
    }
}

/// <summary>The Relay's answer to <c>GET /v1/auth/whoami</c>: which project the token belongs to.</summary>
internal sealed record RelayIdentity(string Project, string? Label, string? DefaultModel, string? Billing)
{
    /// <summary>
    /// Parses <c>{"proyecto": ..., "etiqueta": ..., "modelo_default": ..., "facturacion": ...}</c>. Every
    /// value is cleaned before it can reach a terminal. Null when the body names no project.
    /// </summary>
    public static RelayIdentity? Parse(string body)
    {
        JsonObject? json;
        try
        {
            json = JsonNode.Parse(body) as JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }
        if (json is null) return null;
        string? Text(string name) => json[name] is JsonValue v && v.TryGetValue<string>(out var s) && s.Length > 0
            ? EvidenceText.Clean(s, 100) : null;
        var project = Text("proyecto");
        return project is null ? null : new RelayIdentity(project, Text("etiqueta"), Text("modelo_default"), Text("facturacion"));
    }

    public IReadOnlyList<KeyValuePair<string, string>> Details()
    {
        var details = new List<KeyValuePair<string, string>> { new("project", Project) };
        if (Label is not null) details.Add(new("token label", Label));
        if (DefaultModel is not null) details.Add(new("relay default model", DefaultModel));
        if (Billing is not null) details.Add(new("billing", Billing));
        return details;
    }
}
