using System.Text.Json.Nodes;
using WPShield.Evidence;

namespace WPShield.Analyst;

/// <summary>What the operator asked for: the role, and its subject or question.</summary>
/// <param name="Subject">The digest's range (<c>24h</c>) or the address or network to investigate.</param>
internal sealed record AnalystRunRequest(AnalystRole Role, string? Subject, string? Question, AnalystConfiguration Configuration,
    string? FirstMessage = null, AnalystConversationContext? Conversation = null);

/// <summary>Only the stored question and cleaned answer can travel to a follow-up.</summary>
/// <param name="Incomplete">
/// The run reached a limit, its text was cut when stored, or a daily review never got some of its readings: the follow-up
/// must not read its answer as a complete one.
/// </param>
internal sealed record AnalystConversationTurn(string? Question, string Answer, bool Incomplete = false);

internal sealed record AnalystConversationContext(long Id, IReadOnlyList<AnalystConversationTurn> EarlierTurns,
    bool EarlierTurnsRemoved = false);

internal sealed class AnalystConversationUnavailableException(long id)
    : Exception($"Conversation #{id} has no retained turns. Use 'wpshield analyst conversations' to list available conversations.");

/// <summary>A daily bound refused the run before anything was sent (ADR 0010, section 8).</summary>
/// <param name="Bound">The setting that bounds it, such as <c>analyst.daily_runs</c>.</param>
internal sealed class AnalystBudgetException(string bound, string message) : Exception(message)
{
    public string Bound { get; } = bound;
}

/// <summary>
/// The analyst's loop: a few dozen lines, auditable call by call (ADR 0010, sections 3 and 8).
/// </summary>
/// <remarks>
/// <para>
/// <b>Bounded.</b> At most <c>analyst.max_tool_calls</c> tool calls, never above <see cref="AnalystSettings.ToolCallCeiling"/>, <see cref="MaxOutputTokensPerTurn"/>
/// output tokens per turn, <see cref="RunTimeout"/> for the whole run, and the caller's cancellation
/// token. The daily budgets are checked before anything is sent. Reaching a bound ends the run as
/// stopped, naming the bound, and keeps none of the model's text: a smaller analysis presented as a
/// complete one is exactly what this must never produce.
/// </para>
/// <para>
/// <b>One exception, and it says so</b> (ADR 0010, amendment 6). A run that uses all its tool calls gets one
/// last turn without tools, and its answer is stored as <see cref="ReportStatus.Partial"/>. That includes a run
/// that used exactly its limit: nothing can show whether it would have read more. A tool asked for in that turn
/// is never run, and if it gives no answer, the run stops as it does at any other bound.
/// </para>
/// <para>
/// <b>Started only by a person.</b> A desktop run starts with a click, a CLI run with a command, and
/// a scheduled task runs only if the operator creates it.
/// </para>
/// </remarks>
internal sealed class AnalystRunner(IAnalystProvider provider, IReadOnlyList<IAnalystTool> tools, AnalystReportStore store,
    TimeProvider? clock = null)
{
    public const int MaxOutputTokensPerTurn = 16_000;
    public static readonly TimeSpan RunTimeout = TimeSpan.FromMinutes(5);

    private readonly TimeProvider clock = clock ?? TimeProvider.System;
    private readonly Dictionary<string, IAnalystTool> byName = tools.ToDictionary(t => t.Name, StringComparer.Ordinal);

    /// <summary>The run's wall-clock bound. Five minutes; tests shorten it.</summary>
    public TimeSpan Timeout { get; init; } = RunTimeout;

    /// <summary>Called as each tool call runs, so the operator can watch what the model reads.</summary>
    public Action<AnalystToolCall>? OnToolCall { get; init; }

    /// <summary>
    /// Runs one analysis and returns its report's ID. Throws <see cref="AnalystBudgetException"/> when a
    /// daily bound refuses it, before anything is sent.
    /// </summary>
    public async Task<long> RunAsync(AnalystRunRequest request, CancellationToken cancellationToken)
    {
        var configuration = request.Configuration;
        var maxToolCalls = Math.Clamp(configuration.MaxToolCalls, 1, AnalystSettings.ToolCallCeiling);
        var now = clock.GetUtcNow();
        var usage = store.UsageOn(now);
        CheckBudget(configuration, usage, provider.OperatorPays);

        var spec = new AnalystConversationSpec(
            AnalystPrompts.System(request.Role, configuration.Spanish, maxToolCalls),
            request.FirstMessage ?? AnalystPrompts.Opening(request.Role, request.Subject, request.Question, now, request.Conversation),
            tools, MaxOutputTokensPerTurn);
        var id = store.Begin(new ReportStart(now, provider.Name, provider.OperatorPays, configuration.Model, request.Role,
            request.Subject, request.Question ?? AnalystPrompts.SubjectQuestion(request.Role, request.Subject), configuration.Language),
            request.Conversation?.Id);

        using var timeout = new CancellationTokenSource(Timeout, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        long spent = 0;
        var calls = 0;
        var notRun = 0;
        var lastTurn = false;
        var outcomes = (IReadOnlyList<AnalystToolOutcome>)[];
        try
        {
            var conversation = provider.Begin(spec);
            while (true)
            {
                if (provider.OperatorPays && usage.InputTokens + spent >= configuration.DailyInputTokens)
                    return Stop(id, null, $"analyst.daily_input_tokens ({configuration.DailyInputTokens:N0} input tokens per UTC day) was reached during the run.");

                var turn = lastTurn
                    ? await conversation.FinishAsync(outcomes, linked.Token)
                    : await conversation.NextAsync(outcomes, linked.Token);
                store.AddTurn(id, turn);
                spent += turn.InputTokens;

                if (turn.StopReason == "refusal")
                {
                    store.Finish(id, new ReportEnd(clock.GetUtcNow(), ReportStatus.Refused, turn.StopReason,
                        RefusalCategory: turn.RefusalCategory ?? "none given", RefusalExplanation: turn.RefusalExplanation));
                    return id;
                }
                var limit = $"{maxToolCalls} tool calls per run ({AnalystSettings.MaxToolCalls})" + (notRun > 0 ? $", {notRun} more not run" : "");
                // Whatever the stop reason: there is one last turn, never two.
                if (lastTurn && turn.ToolCalls.Count > 0)
                    return Stop(id, turn.StopReason, $"{limit}: the model still asked for a tool in its last turn, which has none.");
                if (lastTurn && string.IsNullOrWhiteSpace(turn.Text) && turn.StopReason is "end_turn" or "stop_sequence" or "max_tokens")
                    return Stop(id, turn.StopReason, $"{limit}: the model wrote nothing in its last turn.");
                if (turn.StopReason == "max_tokens")
                {
                    var output = $"{turn.OllamaContext?.OutputReserve ?? MaxOutputTokensPerTurn:N0} output tokens per turn";
                    store.Finish(id, new ReportEnd(clock.GetUtcNow(), lastTurn ? ReportStatus.Partial : ReportStatus.Truncated, turn.StopReason,
                        Bound: lastTurn ? $"{limit} and {output}" : output, Text: turn.Text));
                    return id;
                }
                if (turn.ToolCalls.Count == 0 && turn.StopReason is "end_turn" or "stop_sequence" && string.IsNullOrWhiteSpace(turn.Text))
                {
                    // An empty answer reviewed nothing: never stored as a completed analysis (ADR 0010, amendment 15).
                    store.Finish(id, new ReportEnd(clock.GetUtcNow(), ReportStatus.Failed, turn.StopReason,
                        Error: configuration.Spanish ? "El modelo terminó sin escribir una respuesta." : "The model finished without writing an answer."));
                    return id;
                }
                if (turn.ToolCalls.Count == 0)
                {
                    var finished = turn.StopReason is "end_turn" or "stop_sequence";
                    store.Finish(id, new ReportEnd(clock.GetUtcNow(),
                        !finished ? ReportStatus.Failed : lastTurn ? ReportStatus.Partial : ReportStatus.Completed, turn.StopReason,
                        Bound: finished && lastTurn ? limit : null,
                        Error: finished ? null : $"The provider stopped with '{turn.StopReason}', which this version does not continue from.",
                        Text: finished ? turn.Text : null));
                    return id;
                }
                var results = new List<AnalystToolOutcome>(turn.ToolCalls.Count);
                foreach (var call in turn.ToolCalls)
                {
                    linked.Token.ThrowIfCancellationRequested();
                    if (calls == maxToolCalls)
                    {
                        // Not run, so never recorded as a call. The provider still needs a result for every call it made.
                        notRun++;
                        var refused = Error(call.Name, "tool-call-limit", $"WPShield did not run this call: all {maxToolCalls} tool calls of this run are used.");
                        results.Add(new AnalystToolOutcome(call.Id, refused.Json, refused.IsError));
                        continue;
                    }
                    OnToolCall?.Invoke(call);
                    var result = Invoke(call, linked.Token);
                    store.AddToolCall(id, ++calls, call.Name, call.Arguments.ToJsonString(), result.IsError);
                    results.Add(new AnalystToolOutcome(call.Id, result.Json, result.IsError));
                }
                lastTurn = calls == maxToolCalls;
                results[^1] = results[^1] with
                {
                    Json = results[^1].Json + "\n\n" + AnalystPrompts.AfterResults(maxToolCalls - calls, maxToolCalls, configuration.Spanish)
                };
                outcomes = results;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            store.Finish(id, new ReportEnd(clock.GetUtcNow(), ReportStatus.Cancelled,
                Error: configuration.Spanish ? "El operador canceló la ejecución." : "Cancelled by the operator."));
            return id;
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            store.Finish(id, new ReportEnd(clock.GetUtcNow(), ReportStatus.TimedOut,
                Bound: $"{Timeout.TotalMinutes:0.##} minutes per run", Error: "The run reached its time bound and was stopped."));
            return id;
        }
        catch (AnalystProviderBoundException exception)
        {
            return Stop(id, null, exception.Message);
        }
        catch (AnalystProviderException exception)
        {
            store.Finish(id, new ReportEnd(clock.GetUtcNow(), ReportStatus.Failed, Error: exception.Message));
            return id;
        }
        catch (Exception exception)
        {
            // Anything else is a defect here, not a provider answer. The row says so by type only - the
            // message could carry text from anywhere - and the caller sees the exception.
            store.Finish(id, new ReportEnd(clock.GetUtcNow(), ReportStatus.Failed, Error: $"The run failed with {exception.GetType().Name}."));
            throw;
        }
    }

    private long Stop(long id, string? stopReason, string bound)
    {
        store.Finish(id, new ReportEnd(clock.GetUtcNow(), ReportStatus.Stopped, stopReason, Bound: bound,
            Error: "A bound stopped the run before the model finished. Nothing the model wrote is kept: it would read as a complete analysis."));
        return id;
    }

    /// <summary>
    /// Every run counts against the run budget. The input-token budget bounds what the operator pays, so
    /// it refuses only a run on a provider the operator pays; the Relay's tokens are counted as zero.
    /// </summary>
    internal static void CheckBudget(AnalystConfiguration configuration, AnalystUsage usage, bool operatorPays)
    {
        if (usage.Runs >= configuration.DailyRuns)
            throw new AnalystBudgetException("analyst.daily_runs",
                $"Refused: analyst.daily_runs allows {configuration.DailyRuns} runs per UTC day, and {usage.Runs} have started today " +
                $"(since {usage.DayStart:yyyy-MM-dd} 00:00 UTC). Nothing was sent. Raise the setting or wait for the next UTC day.");
        if (operatorPays && usage.InputTokens >= configuration.DailyInputTokens)
            throw new AnalystBudgetException("analyst.daily_input_tokens",
                $"Refused: analyst.daily_input_tokens allows {configuration.DailyInputTokens:N0} input tokens per UTC day on a provider you pay, " +
                $"and {usage.InputTokens:N0} were spent today (since {usage.DayStart:yyyy-MM-dd} 00:00 UTC). Nothing was sent. " +
                "Raise the setting or wait for the next UTC day.");
    }

    private AnalystToolResult Invoke(AnalystToolCall call, CancellationToken cancellationToken)
    {
        if (!byName.TryGetValue(call.Name, out var tool))
            return Error(call.Name, "unknown-tool", "There is no tool with that name. Use only the tools listed in this conversation.");
        try
        {
            return tool.Invoke(call.Arguments, cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return Error(call.Name, "internal-error", $"The tool failed with {exception.GetType().Name}.");
        }
    }

    private static AnalystToolResult Error(string tool, string code, string message) => new(new JsonObject
    {
        ["answer"] = ReportText.Line(tool, 64),
        ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
        ["notes"] = new JsonArray("No evidence was read. This is not an empty result: it says nothing about whether attacks happened.")
    }.ToJsonString(), IsError: true);
}
