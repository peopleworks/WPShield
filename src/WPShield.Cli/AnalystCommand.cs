using System.Globalization;
using Spectre.Console;
using WPShield.Analyst;
using WPShield.Cli.Analyst;
using WPShield.Evidence;

namespace WPShield.Cli;

/// <summary>
/// <c>wpshield analyst</c> - the optional AI analyst (ADR 0010): it reads the evidence store through the
/// MCP server's read-only tools and writes a report for the operator. It never acts.
/// </summary>
/// <remarks>
/// <para>
/// <b>Nothing leaves the host</b> until <c>analyst.enabled</c> is true, <c>analyst.provider</c> names a
/// provider and any key it requires is available. The key comes from the account's environment
/// (<c>ANTHROPIC_API_KEY</c>, <c>OPENAI_API_KEY</c> or <c>RELAY_API_KEY</c>) or its Windows Credential
/// Manager. Provider messages are scrubbed of the key before they are shown or stored.
/// </para>
/// <para>
/// <b>A person starts every run.</b> Nothing event-driven calls the analyst, and
/// a scheduled review exists only if the operator creates the scheduled task by hand.
/// </para>
/// </remarks>
internal static class AnalystCommand
{
    public const string Help = """
        wpshield analyst - an optional AI analyst over the evidence store (ADR 0010). It reads, explains
        and recommends; it never blocks, unblocks or changes a setting.

        Usage:
          wpshield analyst status                     settings, where the key comes from, today's usage, and
                                                      what leaves this host for the chosen provider
          wpshield analyst test                       check the provider and the key without a model call
                                                      where the provider allows it (Relay: whoami)
          wpshield analyst daily                      the whole server over the last 24 hours, the most
                                                      critical first: the page to read every day
          wpshield analyst digest [--since 24h]       what happened, what changed, what matters, the gaps
          wpshield analyst investigate <ip|network>   one source in depth, such as 203.0.113.7 or 203.0.113.0/24
          wpshield analyst ask "<question>"           an answer to your question from the evidence
          wpshield analyst ask --continue <id> "<question>"  a follow-up in a saved conversation
          wpshield analyst conversations [--last 20]  the latest conversations and their retained turns
          wpshield analyst reports [--last 20]        the latest stored reports, newest first
          wpshield analyst show <id>                  one stored report
          wpshield analyst key set <provider>         save the provider's key in this account's Windows Credential
                                                      Manager, typed at a prompt that does not show it
          wpshield analyst key remove <provider>      remove the saved key

          Every form takes --store <path> (the evidence store). daily, digest, investigate and
          ask take --simulated: the whole loop against the real tools with a scripted provider that sends nothing.
          ask, daily, digest, investigate and show take --plain. Redirecting standard output also prints plain text.

        Off by default. Before a run: an elevated prompt, and
          wpshield settings set analyst.provider anthropic --reason "..."   (anthropic, openai, ollama or relay)
          for openai, set analyst.model to a model your account can use. For ollama, name a pulled model
          with tool support and check analyst.ollama_url. For relay, set analyst.relay_url.
          wpshield settings set analyst.enabled true --reason "..."
          if the provider requires a key: wpshield analyst key set <provider> (asked for without showing it, saved in this
          account's Windows Credential Manager), or ANTHROPIC_API_KEY / OPENAI_API_KEY / RELAY_API_KEY
          in this account's environment, which is read first. Never on the command line, never in a file.

        Bounds: analyst.max_tool_calls tool calls per run (12 by default, 30 at most), up to 16,000
        output tokens per turn and 5 minutes per run, except Ollama, which uses
        analyst.ollama_timeout_minutes and analyst.ollama_context. Ctrl+C cancels.
        analyst.daily_runs (10) and analyst.daily_input_tokens (2,000,000) per UTC day.
        A run that uses all its tool calls gets one last turn without tools. Its answer is kept as a
        partial analysis, under a notice from WPShield. Past any other bound, a run is refused, stopped
        or cut off, and says which bound. None of these is shown as a complete analysis.

        Reports go to wpshield-analyst.db beside the evidence store, 90 days and 1,000 reports at most.
        A follow-up also sends bounded earlier questions and answers. Each answer is an opinion.
        Tool results travel only in the run that requested them. Every turn counts against the same budgets.
        Every report is an opinion, not evidence.

        Exit codes:
          0   done; for a run, the report is complete
          1   an argument was wrong, the analyst is off or has no key, a budget refused the run, the
              provider check failed, or the store could not be opened (not elevated)
          2   the run ended without a complete analysis (partial, declined, stopped by a bound, cut
              off, timed out, cancelled or failed), or a store cannot be read by this build
          3   there is no evidence store
        """;

    private static readonly string[] ValueOptions = ["--store", "--since", "--last", "--continue"];
    private static readonly string[] Ranges = ["1h", "6h", "24h", "7d", "30d", "90d"];

    public static int Run(IReadOnlyList<string> args, TextWriter output, TextWriter error) =>
        Run(args, output, error, AnalystHost.System, CancellationToken.None,
            ReferenceEquals(output, Console.Out) && !Console.IsOutputRedirected ? AnsiConsole.Console : null);

    internal static int Run(IReadOnlyList<string> args, TextWriter output, TextWriter error, AnalystHost host, CancellationToken token,
        IAnsiConsole? console = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(host);

        var (positionals, options) = Split(args);
        options.RejectRepeated();
        var verb = positionals.Count > 0 ? positionals[0].Trim().ToLowerInvariant() : "status";
        var path = AttacksCommand.StorePath(options, host.DefaultStore);
        var service = new AnalystService(host, path);
        if (options.Get("--plain") is not null) throw new CliArgumentException("--plain takes no value.");
        var reportOutput = new AnalystConsoleReport(output, options.Has("--plain") ? null : console, service.Redact);
        try
        {
            return verb switch
            {
                "status" => Status(positionals, options, output, service),
                "test" => Test(positionals, options, output, service, token),
                "daily" or "digest" or "investigate" or "ask" => Analyse(verb, positionals, options, reportOutput, service, token),
                "conversations" => Conversations(positionals, options, output, service),
                "reports" => Reports(positionals, options, output, service),
                "show" => Show(positionals, options, reportOutput, error, service),
                "key" => Key(positionals, options, output, host),
                _ => throw new CliArgumentException(
                    $"Unknown analyst action '{NetworkMonitorCommand.ConsoleLabel(verb)}'. Use status, test, daily, digest, investigate, ask, reports, show or key.")
            };
        }
        catch (EvidenceAccessException ex)
        {
            error.WriteLine("ERROR: " + service.Redact(ex.Message));
            return ex.ExitCode;
        }
        catch (Exception ex) when (ex is AnalystBlockedException or AnalystBudgetException or AnalystConversationUnavailableException)
        {
            error.WriteLine("ERROR: " + service.Redact(ex.Message));
            return 1;
        }
        catch (CliArgumentException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // One choke point for everything else: the message may carry provider text, so it is scrubbed
            // of the key before it reaches the console, and only this command's own words are added.
            error.WriteLine($"ERROR: the analyst failed ({ex.GetType().Name}): {ReportText.Line(service.Redact(ex.Message), 400)}");
            return 2;
        }
    }

    // ---------------------------------------------------------------------------------------------
    //  Verbs
    // ---------------------------------------------------------------------------------------------

    private static int Status(List<string> positionals, CliOptions options, TextWriter output, AnalystService service)
    {
        options.RejectUnknown("--store");
        Positionals(positionals, 1, "analyst status takes no argument.");
        var status = service.Status();
        var configuration = status.Configuration;
        var usage = status.Usage;

        output.WriteLine("WPShield analyst (ADR 0010). It reads and recommends; it never acts.");
        output.WriteLine($"  Enabled          {(configuration.Enabled ? "yes" : "no (analyst.enabled is false: nothing leaves this host)")}");
        output.WriteLine($"  Provider         {(configuration.Provider.Length == 0 ? "none chosen (analyst.provider)" : configuration.Provider)}");
        var effort = configuration.Effort;
        var mappedEffort = configuration.Provider == OpenAIResponsesProvider.ProviderName ? OpenAIResponsesProvider.MappedEffort(effort) : effort;
        var effortNote = effort == mappedEffort ? "" : $", sent to OpenAI as {mappedEffort}";
        output.WriteLine($"  Model            {service.Redact(configuration.Model)}, effort {effort}{effortNote}");
        output.WriteLine($"  Language         {configuration.Language}");
        output.WriteLine($"  Tool calls       up to {configuration.MaxToolCalls} per run ({AnalystSettings.MaxToolCalls})");
        if (configuration.Provider == "relay")
            output.WriteLine($"  Relay            {service.Redact(configuration.RelayUrl?.ToString() ?? "not set (analyst.relay_url): a run is refused")}");
        if (configuration.Provider == OllamaProvider.ProviderName)
        {
            output.WriteLine($"  Ollama           {service.Redact(configuration.OllamaUrl.AbsoluteUri)}");
            output.WriteLine($"  Bounds           {configuration.OllamaContext} context tokens, {configuration.OllamaTimeoutMinutes} minutes per run");
            output.WriteLine("  Key              Ollama needs no key");
            output.WriteLine($"  Thinking         {OllamaProvider.ThinkingPolicy}");
            if (status.LatestOllamaContext is { } latestContext)
            {
                output.WriteLine($"  Ollama report    #{latestContext.Id} (last measured run for this model)");
                var number = 0;
                foreach (var reading in latestContext.Readings)
                {
                    output.WriteLine($"    Chat {++number}: {reading.Thinking}; input {reading.EstimatedInputTokens} estimated / " +
                        $"{reading.ReportedInputTokens} reported; {reading.OutputReserve} reserved for output");
                }
            }
            else
            {
                output.WriteLine("                   No measured run yet. 'wpshield analyst test' checks model support.");
            }
        }
        if (status.KeyVariable is { } variable)
        {
            output.WriteLine($"  Key              {KeyLine(status, variable)}");
            if (status.BothKeys)
                output.WriteLine($"                   A key is also saved in the Windows Credential Manager; {variable} is used while it is set.");
            if (status is { KeySource: AnalystKeyLookup.CredentialManager, KeyVariableProblem: { } ignored })
                output.WriteLine($"                   {variable} is also set, but {ignored}: it is ignored and the saved key is used. " +
                    $"To remove it: {AnalystKeys.VariableRemoval(variable, status.KeyVariableMachineWide).English}, then open a new console.");
            if (status.KeyProblem is { } problem)
                output.WriteLine($"                   {service.Redact(problem)}");
            if (status.MachineScoped)
                output.WriteLine($"                   WARNING: {variable} is also set for the whole machine, where every process on this host can read it. Keep it in the user scope only.");
        }
        output.WriteLine($"  Today (UTC)      {usage.Runs} of {configuration.DailyRuns} runs; {usage.InputTokens.ToString("N0", CultureInfo.InvariantCulture)} of " +
            $"{configuration.DailyInputTokens.ToString("N0", CultureInfo.InvariantCulture)} input tokens on a provider you pay");
        output.WriteLine($"  Reports          {service.Redact(service.ReportPath)}");
        if (status.LastReport is { } latest) output.WriteLine($"  Last report      {latest.UtcDateTime:yyyy-MM-dd HH:mm} UTC");
        output.WriteLine();
        foreach (var line in status.Disclosure.Lines(configuration.Spanish))
            output.WriteLine(service.Redact(line));
        if (status.RunBlocker is { } blocker)
        {
            output.WriteLine();
            output.WriteLine("A run would be refused now: " + blocker);
        }
        return 0;
    }

    private static string KeyLine(AnalystStatus status, string variable) => status.KeySource switch
    {
        AnalystKeyLookup.Environment => $"present, from the environment ({variable})",
        AnalystKeyLookup.CredentialManager => "present, from the Windows Credential Manager" +
            (status.KeySavedAt is { } saved ? $" (saved {saved.UtcDateTime:yyyy-MM-dd HH:mm} UTC)" : ""),
        _ => $"none: save it with 'wpshield analyst key set {status.Configuration.Provider}', or set {variable}"
    };

    /// <summary>
    /// <c>wpshield analyst key set|remove &lt;provider&gt;</c> (ADR 0010, amendment 1): the key goes to this account's Windows
    /// Credential Manager, typed at a prompt that does not echo it - never an argument, never a setting.
    /// </summary>
    private static int Key(List<string> positionals, CliOptions options, TextWriter output, AnalystHost host)
    {
        options.RejectUnknown();
        if (positionals.Count > 3 && positionals[1].Trim().ToLowerInvariant() == "set")
        {
            // Never echo what followed: it is most likely the key itself.
            var named = ProviderDisclosure.KeyVariable(positionals[2].Trim().ToLowerInvariant()) is null
                ? "<provider>" : positionals[2].Trim().ToLowerInvariant();
            throw new CliArgumentException(
                $"Nothing was saved: the key is never typed on the command line. Run 'wpshield analyst key set {named}' and paste " +
                "the key when it asks (it shows a * per character). If what you typed was a real key, PowerShell has kept that " +
                "line: delete it from the file that (Get-PSReadLineOption).HistorySavePath names.");
        }
        if (positionals.Count != 3 || positionals[1].Trim().ToLowerInvariant() is not ("set" or "remove"))
            throw new CliArgumentException("Use 'wpshield analyst key set <provider>' or 'wpshield analyst key remove <provider>'; the provider is anthropic, openai, ollama or relay. The key is typed at a prompt, never on the command line.");
        var action = positionals[1].Trim().ToLowerInvariant();
        var provider = positionals[2].Trim().ToLowerInvariant();
        if (!AnalystSettings.Providers.Contains(provider))
            throw new CliArgumentException($"'{NetworkMonitorCommand.ConsoleLabel(provider)}' is not a provider. Use anthropic, openai, ollama or relay.");
        if (ProviderDisclosure.KeyVariable(provider) is not { } variable)
        {
            output.WriteLine("Ollama needs no key.");
            return 0;
        }

        if (action == "remove")
        {
            output.WriteLine(host.Keys.Remove(provider)
                ? $"Removed the saved {provider} key from this account's Windows Credential Manager."
                : $"There was no saved {provider} key in this account's Windows Credential Manager.");
            var left = host.ResolveKey(provider);
            if (left.Source == AnalystKeyLookup.Environment)
                output.WriteLine($"{variable} is still set in this account's environment, and the analyst keeps using it.");
            else if (left.VariableProblem is { } unused)
                output.WriteLine($"{variable} is set in this account's environment, but {unused}, so the analyst ignores it.");
            return 0;
        }

        var key = AnalystKeys.Normalize(host.ReadSecret($"{provider} key (it is not shown as you type): "));
        if (AnalystKeys.Problem(key) is { } problem)
            throw new CliArgumentException(problem.English + " Nothing was saved.");
        host.Keys.Save(provider, key!);
        var saved = host.Keys.SavedAt(provider);
        output.WriteLine($"Saved the {provider} key in this account's Windows Credential Manager as {AnalystKeys.TargetName(provider)}" +
            (saved is { } at ? $" on {at.UtcDateTime:yyyy-MM-dd HH:mm} UTC." : ".") + " It is never shown again.");
        var lookup = host.ResolveKey(provider);
        if (lookup.Source == AnalystKeyLookup.Environment)
            output.WriteLine($"{variable} is also set in this account's environment, and it is read first. Remove it to use the saved key.");
        else if (lookup.VariableProblem is { } unusable)
            output.WriteLine($"{variable} is also set in this account's environment, but {unusable}: it is ignored and the saved key is used.");
        output.WriteLine("Check it with 'wpshield analyst test'.");
        return 0;
    }

    private static int Test(List<string> positionals, CliOptions options, TextWriter output, AnalystService service, CancellationToken token)
    {
        options.RejectUnknown("--store");
        Positionals(positionals, 1, "analyst test takes no argument.");
        using var cancel = new CtrlC(token);
        var check = service.TestAsync(cancel.Token).GetAwaiter().GetResult();
        output.WriteLine($"{check.Provider}: {check.Summary}");
        foreach (var (label, value) in check.Details) output.WriteLine($"  {label,-20} {value}");
        if (check.Ok && check.Provider == "relay")
            output.WriteLine("Check that this is the project you meant: a token of another project would still be answered.");
        return check.Ok ? 0 : 1;
    }

    private static int Analyse(string verb, List<string> positionals, CliOptions options, AnalystConsoleReport output, AnalystService service,
        CancellationToken token)
    {
        var simulated = options.Has("--simulated");
        if (options.Get("--simulated") is not null) throw new CliArgumentException("--simulated takes no value.");
        var (role, subject, question) = Request(verb, positionals, options);
        var conversationId = ContinuedConversation(options);

        using var cancel = new CtrlC(token);
        var report = service.RunAsync(role, subject, question, simulated, cancel.Token,
            (provider, model) => output.Progress(simulated
                ? "Simulated run: a scripted provider, nothing leaves this host."
                : $"Sending to {provider} ({service.Redact(model)}): the analyst's instructions, your request and every tool result the model asks for." +
                    (conversationId is null ? "" : " This follow-up also carries earlier question and answer text.") +
                    " 'wpshield analyst status' lists what that includes."),
            (name, arguments) => output.Progress($"  reading {name} {arguments}"), conversationId).GetAwaiter().GetResult();
        output.Progress("");
        output.Render(report);
        return report.Status == ReportStatus.Completed && DailyEvidence.Gaps(report).Count == 0 ? 0 : 2;
    }

    private static int Conversations(List<string> positionals, CliOptions options, TextWriter output, AnalystService service)
    {
        options.RejectUnknown("--store", "--last");
        Positionals(positionals, 1, "analyst conversations takes no argument. Use --last N.");
        if (options.Has("--last") && string.IsNullOrWhiteSpace(options.Get("--last")))
            throw new CliArgumentException("--last requires a number from 1 to 100.");
        var last = options.Integer("--last", 20);
        if (last is < 1 or > 100) throw new CliArgumentException("--last must be a number from 1 to 100.");

        var (es, conversations) = service.Conversations(last);
        output.WriteLine(ReportRenderer.Label(es));
        if (conversations.Count == 0)
        {
            output.WriteLine(es ? "No hay conversaciones guardadas." : "There are no saved conversations.");
            return 0;
        }
        foreach (var conversation in conversations)
            output.WriteLine(ReportRenderer.Summary(conversation, es));
        return 0;
    }

    private static int Reports(List<string> positionals, CliOptions options, TextWriter output, AnalystService service)
    {
        options.RejectUnknown("--store", "--last");
        Positionals(positionals, 1, "analyst reports takes no argument; use --last N.");
        var last = options.Integer("--last", 20);
        if (last is < 1 or > 100) throw new CliArgumentException("--last must be a number from 1 to 100.");
        var (spanish, list, count) = service.Reports(last);
        output.WriteLine(ReportRenderer.Label(spanish));
        if (list.Count == 0)
        {
            output.WriteLine("No analyst report has been written on this host.");
            return 0;
        }
        foreach (var report in list) output.WriteLine(ReportRenderer.Summary(report));
        output.WriteLine();
        output.WriteLine($"{count} report(s) stored, 90 days and 1,000 at most. 'wpshield analyst show <id>' prints one.");
        return 0;
    }

    private static int Show(List<string> positionals, CliOptions options, AnalystConsoleReport output, TextWriter error, AnalystService service)
    {
        options.RejectUnknown("--store", "--plain");
        if (positionals.Count != 2 || !long.TryParse(positionals[1].TrimStart('#'), NumberStyles.None, CultureInfo.InvariantCulture, out var id))
            throw new CliArgumentException("analyst show takes one report number, as 'wpshield analyst reports' lists it.");
        if (service.Report(id) is not { } report)
        {
            error.WriteLine($"ERROR: there is no analyst report #{id} on this host. 'wpshield analyst reports' lists them.");
            return 1;
        }
        output.Render(report);
        return 0;
    }

    // ---------------------------------------------------------------------------------------------
    //  Shared
    // ---------------------------------------------------------------------------------------------

    /// <summary>Why a run would be refused now, or null. The same gate for <c>test</c> and for every run.</summary>
    internal static string? Blocker(AnalystConfiguration configuration, AnalystHost host) =>
        Blocker(configuration, host, out _);

    internal static string? Blocker(AnalystConfiguration configuration, AnalystHost host, out AnalystKeyLookup? lookup)
    {
        lookup = null;
        if (!configuration.Enabled)
            return "the analyst is off (analyst.enabled is false). Read 'wpshield analyst status' for what would leave this host, then set it.";
        if (!AnalystSettings.Providers.Contains(configuration.Provider))
            return "no provider is chosen (analyst.provider: anthropic, openai, ollama or relay).";
        if (configuration.Provider == OllamaProvider.ProviderName)
        {
            var name = configuration.Model.AsSpan(configuration.Model.LastIndexOf('/') + 1);
            return name.IsEmpty || name.IsWhiteSpace() || name.StartsWith("claude-", StringComparison.OrdinalIgnoreCase)
                ? """Name an Ollama model you have pulled with 'wpshield settings set analyst.model <model> --reason "..."'. 'ollama list' shows them."""
                : null;
        }
        var variable = ProviderDisclosure.KeyVariable(configuration.Provider);
        if (configuration.Provider == OpenAIResponsesProvider.ProviderName && configuration.Model.StartsWith("claude-", StringComparison.OrdinalIgnoreCase))
            return """analyst.model names a Claude model. Choose an OpenAI model your account can use: wpshield settings set analyst.model <model> --reason "...".""";
        if (configuration.Provider == "relay" && configuration.RelayUrl is null)
            return "analyst.relay_url is not set; there is no default Relay host.";
        lookup = host.ResolveKey(configuration.Provider);
        if (lookup is { Key: null, VariableProblem: { } unusable })
            return $"{variable} is set in this account's environment, but {unusable}, so it is ignored, and " +
                (lookup.Problem is { } unreadable ? $"no saved key could be read: {unreadable} " : "no key is saved. ") +
                $"Save the key with 'wpshield analyst key set {configuration.Provider}' or in the desktop's Settings: the saved key is used instead. " +
                $"To remove the variable: {AnalystKeys.VariableRemoval(variable!, lookup.VariableMachineWide).English}, then open a new console.";
        if (lookup.Key is null)
            return lookup.Problem is { } problem
                ? $"no key for {configuration.Provider}: {variable} is not set in this account's environment, and {problem}"
                : $"no key for {configuration.Provider}. Save it with 'wpshield analyst key set {configuration.Provider}' (it asks without showing it) or in the desktop's Settings, or set {variable} as a user variable. It is never read from a setting or an argument.";
        return null;
    }

    /// <summary>The address, network, range or question a run is about, validated before anything is opened.</summary>
    private static (AnalystRole Role, string? Subject, string? Question) Request(string verb, List<string> positionals, CliOptions options)
    {
        switch (verb)
        {
            case "daily":
                options.RejectUnknown("--store", "--simulated", "--plain");
                Positionals(positionals, 1, "analyst daily takes no argument: it always reviews the last 24 hours.");
                return (AnalystRole.Daily, AnalystQuestions.DailyRange, null);
            case "digest":
                options.RejectUnknown("--store", "--since", "--simulated", "--plain");
                Positionals(positionals, 1, "analyst digest takes no argument; use --since.");
                var since = (options.Get("--since") ?? "24h").Trim().ToLowerInvariant();
                if (!Ranges.Contains(since, StringComparer.Ordinal))
                    throw new CliArgumentException("--since must be one of 1h, 6h, 24h, 7d, 30d or 90d.");
                return (AnalystRole.Digest, since, null);
            case "investigate":
                options.RejectUnknown("--store", "--simulated", "--plain");
                if (positionals.Count != 2) throw new CliArgumentException("analyst investigate takes one address or network, such as 203.0.113.7 or 203.0.113.0/24.");
                return (AnalystRole.Investigate, Target(positionals[1]), null);
            default:
                options.RejectUnknown("--store", "--simulated", "--continue", "--plain");
                var text = string.Join(' ', positionals.Skip(1)).Trim();
                if (text.Length == 0) throw new CliArgumentException("analyst ask takes a question: wpshield analyst ask \"who attacked RDP last night?\"");
                if (text.Length > AnalystLimits.MaxQuestionChars)
                    throw new CliArgumentException($"A question is at most {AnalystLimits.MaxQuestionChars} characters.");
                return (AnalystRole.Ask, null, ReportText.Line(text, AnalystLimits.MaxQuestionChars));
        }
    }

    private static long? ContinuedConversation(CliOptions options)
    {
        if (!options.Has("--continue")) return null;
        if (!long.TryParse(options.Get("--continue")?.TrimStart('#'), NumberStyles.None, CultureInfo.InvariantCulture, out var id) || id <= 0)
            throw new CliArgumentException("--continue requires a positive conversation ID from 'wpshield analyst conversations'.");
        return id;
    }

    /// <summary>One canonical address, or a network with no host bits set, as the tools accept them.</summary>
    internal static string Target(string text)
    {
        if (AnalystQuestions.TryTarget(text, out var target)) return target;
        throw new CliArgumentException($"'{NetworkMonitorCommand.ConsoleLabel(text.Trim())}' is not an IP address or a network with no host bits set, such as 203.0.113.0/24.");
    }

    private static void Positionals(List<string> positionals, int max, string message)
    {
        if (positionals.Count > max) throw new CliArgumentException(message);
    }

    /// <summary>
    /// Separates the verb and its argument from the options. Only the options that take a value consume
    /// the token after them, so a question is never mistaken for a flag's value.
    /// </summary>
    private static (List<string> Positionals, CliOptions Options) Split(IReadOnlyList<string> args)
    {
        var positionals = new List<string>();
        var options = new List<string>();
        for (var i = 0; i < args.Count; i++)
        {
            var token = args[i];
            if (!token.StartsWith("--", StringComparison.Ordinal))
            {
                positionals.Add(token);
                continue;
            }
            options.Add(token);
            if (!token.Contains('=', StringComparison.Ordinal) && ValueOptions.Contains(token, StringComparer.OrdinalIgnoreCase) &&
                i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                options.Add(args[++i]);
        }
        return (positionals, CliOptions.Parse(options));
    }

    /// <summary>
    /// Prints what leaves the host after an <c>analyst.*</c> setting changes while the analyst is enabled,
    /// so turning it on, or changing where it sends, shows exactly what will leave (ADR 0010, section 1).
    /// </summary>
    internal static void AfterSettingChange(string key, EvidenceStore store, TextWriter output)
    {
        if (!key.StartsWith("analyst.", StringComparison.Ordinal) && key is not ("mcp.detailed_records" or "mcp.host_details")) return;
        var settings = new EvidenceSettings(store);
        var configuration = AnalystConfiguration.Read(settings);
        if (!configuration.Enabled) return;
        output.WriteLine();
        foreach (var line in ProviderDisclosure.Lines(configuration.Provider, configuration.RelayUrl,
            settings.Get<bool>("mcp.detailed_records"), configuration.Spanish, settings.Get<bool>("mcp.host_details"), configuration.OllamaUrl))
            output.WriteLine(line);
    }

    /// <summary>A token that Ctrl+C cancels, linked to the caller's, unhooked from the console when disposed.</summary>
    private sealed class CtrlC : IDisposable
    {
        private readonly CancellationTokenSource source;

        public CtrlC(CancellationToken token)
        {
            source = CancellationTokenSource.CreateLinkedTokenSource(token);
            Console.CancelKeyPress += Cancel;
        }

        public CancellationToken Token => source.Token;

        private void Cancel(object? sender, ConsoleCancelEventArgs e)
        {
            e.Cancel = true;
            try { source.Cancel(); } catch (ObjectDisposedException) { }
        }

        public void Dispose()
        {
            Console.CancelKeyPress -= Cancel;
            source.Dispose();
        }
    }
}
