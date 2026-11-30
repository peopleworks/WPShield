using System.ClientModel;
using System.ClientModel.Primitives;
using System.Text.Json;
using System.Text.Json.Nodes;
using OpenAI;
using OpenAI.Models;
using OpenAI.Responses;

// The pinned SDK marks its typed Responses client as experimental.
#pragma warning disable OPENAI001

namespace WPShield.Analyst;

/// <summary>Direct, stateless OpenAI Responses API calls for the optional analyst (ADR 0010).</summary>
internal sealed class OpenAIResponsesProvider : IAnalystProvider, IDisposable
{
    public const string ProviderName = "openai";

    private static readonly Uri Endpoint = new("https://api.openai.com/v1");

    private readonly HttpClient http;
    private readonly ResponsesClient responses;
    private readonly OpenAIModelClient models;
    private readonly string key;
    private readonly string model;
    private readonly string effort;

    public OpenAIResponsesProvider(string key, string model, string effort, HttpMessageHandler? handler = null)
    {
        this.key = key;
        this.model = model;
        this.effort = MappedEffort(effort);
        var credential = new ApiKeyCredential(key);
        http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false }, disposeHandler: handler is null)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
        var client = new OpenAIClient(credential, new OpenAIClientOptions
        {
            Endpoint = Endpoint,
            Transport = new HttpClientPipelineTransport(http),
            NetworkTimeout = AnalystRunner.RunTimeout,
            // Retrying an ambiguous POST can spend tokens outside the run's accounting.
            RetryPolicy = new ClientRetryPolicy(0),
            ClientLoggingOptions = new ClientLoggingOptions
            {
                EnableLogging = false,
                EnableMessageLogging = false,
                EnableMessageContentLogging = false
            }
        });
        responses = client.GetResponsesClient();
        models = client.GetOpenAIModelClient();
    }

    public string Name => ProviderName;
    public bool OperatorPays => true;

    /// <summary>Use the effort levels shared by the supported reasoning models.</summary>
    internal static string MappedEffort(string effort) => effort switch
    {
        "low" => "low",
        "high" or "xhigh" or "max" => "high",
        _ => "medium"
    };

    public IAnalystConversation Begin(AnalystConversationSpec spec) => new Conversation(this, spec);

    public async Task<ProviderCheck> TestAsync(CancellationToken cancellationToken)
    {
        try
        {
            var result = await models.GetModelAsync(model, cancellationToken).ConfigureAwait(false);
            using var response = result.GetRawResponse();
            return new(true, "OpenAI accepted the key and knows the model.", [new("model", Clean(result.Value.Id, 100))]);
        }
        catch (Exception exception) when (IsProviderFailure(exception, cancellationToken))
        {
            return new(false, Describe(exception), []);
        }
    }

    private string Clean(string? text, int max) => SecretScrubber.Scrub(text, key, max);

    private string Describe(Exception exception)
    {
        var clientFailure = exception as ClientResultException;
        var status = clientFailure?.Status;
        using var response = clientFailure?.GetRawResponse();
        var message = status switch
        {
            400 => "OpenAI refused the request (400). Check that analyst.model supports Responses, function calling and the reasoning effort.",
            401 => "OpenAI refused the API key (401). Check the key for this account.",
            403 => "OpenAI refused this key for the request (403). Check the project's permissions.",
            404 => "The OpenAI model is unavailable to this account (404). Choose an available model in analyst.model.",
            429 => "OpenAI rate-limited the request (429). Check the project's quota and try again later.",
            >= 500 and < 600 => "OpenAI failed on its side (5xx). Try again later.",
            _ when exception is HttpRequestException or IOException => "OpenAI could not be reached.",
            _ when exception is OperationCanceledException => "OpenAI did not answer within the time limit.",
            _ => "The OpenAI request failed. Check the model and account, then try again."
        };
        return Clean(message, 400);
    }

    private static bool IsProviderFailure(Exception exception, CancellationToken token) =>
        exception is ClientResultException or HttpRequestException or IOException or JsonException or FormatException or InvalidOperationException ||
        (exception is OperationCanceledException && !token.IsCancellationRequested);

    public void Dispose() => http.Dispose();

    private sealed class Conversation(OpenAIResponsesProvider provider, AnalystConversationSpec spec) : IAnalystConversation
    {
        private readonly List<ResponseItem> input = [ResponseItem.CreateUserMessageItem(spec.FirstMessage)];
        private readonly ResponseTool[] tools = [.. spec.Tools.Select(Tool)];
        private readonly HashSet<string> pending = new(StringComparer.Ordinal);

        public async Task<ProviderTurn> NextAsync(IReadOnlyList<AnalystToolOutcome> outcomes, CancellationToken cancellationToken)
        {
            if (outcomes.Count != pending.Count || !pending.SetEquals(outcomes.Select(o => o.CallId)))
                throw new InvalidOperationException("Every tool call of the previous turn needs exactly one result.");
            input.AddRange(outcomes.Select(o => ResponseItem.CreateFunctionCallOutputItem(o.CallId, o.Json)));
            pending.Clear();

            try
            {
                var result = await provider.responses.CreateResponseAsync(Request(), cancellationToken).ConfigureAwait(false);
                using var response = result.GetRawResponse();
                return Read(result.Value);
            }
            catch (Exception exception) when (IsProviderFailure(exception, cancellationToken))
            {
                throw new AnalystProviderException(provider.Describe(exception));
            }
        }

        private CreateResponseOptions Request()
        {
            var options = new CreateResponseOptions(provider.model, input)
            {
                Instructions = spec.SystemPrompt,
                StoredOutputEnabled = false,
                ToolChoice = ResponseToolChoice.CreateAutoChoice(),
                MaxOutputTokenCount = spec.MaxOutputTokens,
                ReasoningOptions = new ResponseReasoningOptions { ReasoningEffortLevel = new ResponseReasoningEffortLevel(provider.effort) }
            };
            options.IncludedProperties.Add(IncludedResponseProperty.ReasoningEncryptedContent);
            foreach (var tool in tools) options.Tools.Add(tool);
            return options;
        }

        private ProviderTurn Read(ResponseResult response)
        {
            var turn = new ProviderTurn(provider.Clean(response.Model ?? provider.model, 100), "end_turn", null, null,
                SecretScrubber.Redact(response.GetOutputText() ?? "", provider.key), [],
                Math.Max(0, response.Usage?.InputTokenCount ?? 0), Math.Max(0, response.Usage?.OutputTokenCount ?? 0));
            var refusal = response.OutputItems.OfType<MessageResponseItem>().SelectMany(m => m.Content)
                .FirstOrDefault(part => part.Kind == ResponseContentPartKind.Refusal);
            if (refusal is not null)
                return Refusal(turn, "refusal", provider.Clean(refusal.Refusal, 500));

            if (response.Status == ResponseStatus.Incomplete)
            {
                var reason = response.IncompleteStatusDetails?.Reason;
                if (reason == ResponseIncompleteStatusReason.MaxOutputTokens)
                    return turn with { StopReason = "max_tokens" };
                if (reason == ResponseIncompleteStatusReason.ContentFilter)
                    return Refusal(turn, "content_filter", "OpenAI's content filter interrupted the response.");
                return Failed(turn, "openai_incomplete");
            }

            if (response.Status != ResponseStatus.Completed)
                return Failed(turn, "openai_response_failed");

            if (response.OutputItems.Any(item => item is not (MessageResponseItem or ReasoningResponseItem or FunctionCallResponseItem)))
                return Failed(turn, "openai_unsupported_output");

            var calls = new List<AnalystToolCall>();
            foreach (var call in response.OutputItems.OfType<FunctionCallResponseItem>())
            {
                if (string.IsNullOrEmpty(call.CallId) || string.IsNullOrEmpty(call.FunctionName) || !pending.Add(call.CallId))
                    return Failed(turn, "openai_invalid_tool_call");
                JsonObject? arguments;
                try
                {
                    arguments = JsonNode.Parse(call.FunctionArguments?.ToString() ?? "") as JsonObject;
                }
                catch (JsonException)
                {
                    return Failed(turn, "openai_invalid_tool_arguments");
                }
                if (arguments is null) return Failed(turn, "openai_invalid_tool_arguments");
                calls.Add(new(call.CallId, SecretScrubber.Redact(call.FunctionName, provider.key), RedactArguments(arguments, provider.key)));
            }

            if (calls.Count == 0) return turn;
            if (response.OutputItems.OfType<ReasoningResponseItem>().Any(item => string.IsNullOrEmpty(item.EncryptedContent)))
                return Failed(turn, "openai_missing_encrypted_reasoning");

            // Keep the API items in memory for this run. Only the scrubbed projection above reaches reports and tools.
            input.AddRange(response.OutputItems);
            return turn with { StopReason = "tool_use", ToolCalls = calls };
        }

        private static ProviderTurn Refusal(ProviderTurn turn, string category, string explanation) =>
            turn with { StopReason = "refusal", RefusalCategory = category, RefusalExplanation = explanation, Text = "" };

        private static ProviderTurn Failed(ProviderTurn turn, string reason) => turn with { StopReason = reason, Text = "" };

        private static JsonObject RedactArguments(JsonObject arguments, string key)
        {
            var clean = new JsonObject();
            foreach (var (name, value) in arguments)
                clean[SecretScrubber.Redact(name, key)] = RedactArgument(value, key);
            return clean;
        }

        // Decode before scrubbing so JSON escapes cannot hide a key in an argument.
        private static JsonNode? RedactArgument(JsonNode? argument, string key) => argument switch
        {
            JsonObject obj => RedactArguments(obj, key),
            JsonArray array => new JsonArray([.. array.Select(value => RedactArgument(value, key))]),
            JsonValue value when value.TryGetValue<string>(out var text) => JsonValue.Create(SecretScrubber.Redact(text, key)),
            _ => argument?.DeepClone()
        };

        private static ResponseTool Tool(IAnalystTool tool) => ResponseTool.CreateFunctionTool(
            tool.Name, BinaryData.FromString(tool.InputSchema.ToJsonString()), CanUseStrictSchema(tool.InputSchema), tool.Description);

        private static bool CanUseStrictSchema(JsonObject schema)
        {
            if (schema["type"]?.GetValue<string>() != "object" ||
                schema["properties"] is not JsonObject properties || schema["required"] is not JsonArray required ||
                schema["additionalProperties"] is not JsonValue additional || !additional.TryGetValue<bool>(out var allowsExtra) || allowsExtra)
                return false;

            // The shared tool catalog has scalar parameters. Optional keys must retain their original meaning.
            return required.Count == properties.Count &&
                required.Select(n => n?.GetValue<string>()).ToHashSet(StringComparer.Ordinal).SetEquals(properties.Select(p => p.Key)) &&
                properties.All(p => p.Value?["type"]?.GetValue<string>() is "string" or "integer" or "number" or "boolean");
        }
    }
}
