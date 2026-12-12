using System.Globalization;
using Microsoft.Data.Sqlite;
using WPShield.Analyst;
using WPShield.Cli.Analyst;
using WPShield.Cli.Mcp;
using WPShield.Evidence;

namespace WPShield.Cli;

internal sealed record AnalystHost(string DefaultStore, Func<bool> Elevated, Func<string, string?> Environment,
    Func<string, bool> MachineScoped, TimeProvider Clock, Func<AnalystConfiguration, string, IAnalystProvider> Providers)
{
    public TimeSpan Timeout { get; init; } = AnalystRunner.RunTimeout;

    public TimeSpan RunTimeoutFor(string provider, AnalystConfiguration configuration) =>
        provider == OllamaProvider.ProviderName ? TimeSpan.FromMinutes(configuration.OllamaTimeoutMinutes) : Timeout;

    /// <summary>Where keys may be saved (ADR 0010, amendment 1). A host given none reads no saved key.</summary>
    public IAnalystKeyStore Keys { get; init; } = NoAnalystKeys.Instance;

    /// <summary>Reads a key typed by the operator without echoing it; <see langword="null"/> when nothing was typed.</summary>
    public Func<string, string?> ReadSecret { get; init; } = ConsoleSecret.Read;

    // Building an injected host must not even construct the production credential store.
    private static readonly Lazy<AnalystHost> Production = new(() => new(
            EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, global::System.Environment.GetEnvironmentVariable,
            name => !string.IsNullOrEmpty(global::System.Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.Machine)),
            TimeProvider.System, DefaultProvider)
    { Keys = new WindowsCredentialStore() });

    public static AnalystHost System => Production.Value;

    /// <summary>
    /// The key for a provider: the environment variable of ADR 0010, section 4, first - so existing setups and scheduled
    /// digests keep working - then the Windows Credential Manager (amendment 1). Never what either holds in a message.
    /// </summary>
    public AnalystKeyLookup ResolveKey(string provider)
    {
        var variable = ProviderDisclosure.KeyVariable(provider);
        var fromEnvironment = AnalystKeys.Normalize(variable is null ? null : Environment(variable));
        string? stored = null;
        string? problem = null;
        if (variable is not null)
        {
            try { stored = Keys.Read(provider); }
            catch (InvalidOperationException ex) { problem = ex.Message; }
        }
        var unusable = string.IsNullOrEmpty(fromEnvironment) ? null : AnalystKeys.VariableProblem(fromEnvironment);
        if (!string.IsNullOrEmpty(fromEnvironment) && unusable is null)
            return new(fromEnvironment, AnalystKeyLookup.Environment, !string.IsNullOrEmpty(stored), problem);

        // A value that cannot be a key (a failed paste can leave one invisible character) is never sent: in a header it
        // earned a 400 with no explanation on a real Relay. It must not hide a good saved key either, so it counts as
        // not set, and every caller says it was ignored.
        var machineWide = unusable is not null && MachineScoped(variable!);
        return string.IsNullOrEmpty(stored)
            ? new(null, null, false, problem, unusable, machineWide)
            : new(stored, AnalystKeyLookup.CredentialManager, false, problem, unusable, machineWide);
    }

    public AnalystKeyStatus KeyStatus(string provider)
    {
        var variable = ProviderDisclosure.KeyVariable(provider);
        if (variable is null) return new(null, null, null, false, null);
        var lookup = ResolveKey(provider);
        var problem = lookup.Problem;
        DateTimeOffset? savedAt = null;
        if (problem is null && (lookup.Both || lookup.Source == AnalystKeyLookup.CredentialManager))
        {
            try { savedAt = Keys.SavedAt(provider); }
            catch (InvalidOperationException ex) { problem = ex.Message; }
        }
        return new(variable, lookup.Source, savedAt, lookup.Both, problem, lookup.VariableProblem, lookup.VariableMachineWide);
    }

    internal static IAnalystProvider DefaultProvider(AnalystConfiguration configuration, string key) => configuration.Provider switch
    {
        "anthropic" => MessagesProvider.Anthropic(key, configuration.Model, configuration.Effort),
        OpenAIResponsesProvider.ProviderName => new OpenAIResponsesProvider(key, configuration.Model, configuration.Effort),
        OllamaProvider.ProviderName => new OllamaProvider(configuration),
        "relay" => MessagesProvider.Relay(key, configuration.RelayUrl!, configuration.Model, configuration.Effort),
        _ => throw new InvalidOperationException("No provider is chosen.")
    };
}

/// <summary>Which key a provider would use, and where it came from. <see cref="Key"/> is never printed.</summary>
/// <param name="Both">A key is also saved in the Credential Manager, unused while the environment variable is set.</param>
/// <param name="Problem">The Credential Manager could not be read; the message names no key.</param>
/// <param name="VariableProblem">The provider's environment variable is set but cannot be a key, and why; never its value. It is ignored.</param>
/// <param name="VariableMachineWide">The ignored variable is also set for the whole machine.</param>
internal sealed record AnalystKeyLookup(string? Key, string? Source, bool Both, string? Problem, string? VariableProblem = null,
    bool VariableMachineWide = false)
{
    public const string Environment = "environment";
    public const string CredentialManager = "credential-manager";
}

internal sealed record AnalystKeyStatus(string? Variable, string? Source, DateTimeOffset? SavedAt, bool Both, string? Problem,
    string? VariableProblem = null, bool VariableMachineWide = false);

internal sealed record AnalystDisclosure(string Provider, Uri? RelayUrl, bool DetailedRecords, bool HostDetails, bool Spanish, Uri? OllamaUrl = null)
{
    public IReadOnlyList<string> Lines(bool spanish) => ProviderDisclosure.Lines(Provider, RelayUrl, DetailedRecords, spanish, HostDetails, OllamaUrl);
}

/// <param name="KeySource">Where the key would come from (<see cref="AnalystKeyLookup"/>), or <see langword="null"/>.</param>
/// <param name="KeySavedAt">When the provider's key was saved in the Credential Manager, if it is.</param>
/// <param name="BothKeys">Both an environment variable and a saved key exist; the variable is used.</param>
/// <param name="KeyProblem">The Credential Manager could not be read.</param>
internal sealed record AnalystStatus(AnalystConfiguration Configuration, AnalystDisclosure Disclosure, string? KeyVariable,
    bool KeyPresent, bool MachineScoped, AnalystUsage Usage, string? ConnectionBlocker, string? RunBlocker, DateTimeOffset? LastReport,
    string? KeySource = null, DateTimeOffset? KeySavedAt = null, bool BothKeys = false, string? KeyProblem = null,
    string? KeyVariableProblem = null, (long Id, IReadOnlyList<OllamaContextReading> Readings)? LatestOllamaContext = null,
    bool KeyVariableMachineWide = false);

internal sealed record PreparedAnalystQuestion(AnalystQuestion Question, AnalystDisclosure Disclosure, string Message,
    DateTimeOffset PreparedAt, long? ConversationId);

internal sealed record AnalystConnection(string Provider, bool Ok, string Summary, IReadOnlyList<KeyValuePair<string, string>> Details,
    string? KeySource = null);

internal sealed class AnalystBlockedException(string message) : Exception(message);

internal sealed class AnalystProviderChangedException : Exception;

internal sealed class AnalystDisclosureChangedException : Exception;

internal sealed class AnalystService(AnalystHost host, string path)
{
    public string ReportPath => AnalystReportStore.PathBeside(path);

    public AnalystStatus Status()
    {
        using var access = Access();
        var (configuration, disclosure) = Read(access);
        using var reports = OpenReports(readOnly: true);
        var now = host.Clock.GetUtcNow();
        var usage = reports?.UsageOn(now) ?? new AnalystUsage(0, 0, new DateTimeOffset(now.UtcDateTime.Date, TimeSpan.Zero));
        var key = host.KeyStatus(configuration.Provider);
        var blocker = AnalystCommand.Blocker(configuration, host);
        string? budgetBlocker = null;
        if (blocker is null)
        {
            try { AnalystRunner.CheckBudget(configuration, usage, configuration.Provider is "anthropic" or OpenAIResponsesProvider.ProviderName); }
            catch (AnalystBudgetException ex) { budgetBlocker = ex.Message; }
        }
        return new(configuration, disclosure, key.Variable, key.Source is not null,
            key.Variable is not null && key.Source == AnalystKeyLookup.Environment && host.MachineScoped(key.Variable),
            usage, blocker, blocker ?? budgetBlocker, reports?.LatestStarted(), key.Source, key.SavedAt, key.Both, key.Problem, key.VariableProblem,
            configuration.Provider == OllamaProvider.ProviderName ? reports?.LatestOllamaContext(configuration.Model) : null,
            key.VariableMachineWide);
    }

    public (bool Spanish, IReadOnlyList<AnalystReport> Recent, int Count) Reports(int last)
    {
        using var access = Access();
        var (configuration, _) = Read(access);
        using var reports = OpenReports(readOnly: true);
        return (configuration.Spanish, reports?.Recent(last) ?? [], reports?.Count() ?? 0);
    }

    public AnalystReport? Report(long id)
    {
        using (EvidenceAccess.OpenReadOnly(path, host.Elevated()))
        {
        }
        using var reports = OpenReports(readOnly: true);
        return reports?.Get(id);
    }

    public (bool Spanish, IReadOnlyList<AnalystConversationSummary> Recent) Conversations(int last)
    {
        using var access = Access();
        var (configuration, _) = Read(access);
        using var reports = OpenReports(readOnly: true);
        return (configuration.Spanish, reports?.Conversations(last) ?? []);
    }

    public IReadOnlyList<AnalystReport> Turns(long id)
    {
        using var evidence = EvidenceAccess.OpenReadOnly(path, host.Elevated());
        using var reports = OpenReports(readOnly: true);
        return reports?.Turns(id) ?? [];
    }

    public PreparedAnalystQuestion Prepare(AnalystQuestion question, AnalystDisclosure disclosure, long? conversationId = null)
    {
        var safe = question with
        {
            Subject = question.Subject is null ? null : Redact(question.Subject),
            Text = Redact(question.Text)
        };
        var now = host.Clock.GetUtcNow();
        AnalystConversationContext? conversation = null;
        if (conversationId is { } id)
        {
            using var evidence = EvidenceAccess.OpenReadOnly(path, host.Elevated());
            conversation = ReadConversation(id, now);
        }
        var message = AnalystPrompts.Opening(safe.Role, safe.Subject, safe.Text, now, conversation);
        return new(safe, disclosure, message, now, conversationId);
    }

    private AnalystConversationContext ReadConversation(long id, DateTimeOffset now)
    {
        using var reports = OpenReports(readOnly: true);
        var history = reports?.History(id, now) ?? throw new AnalystConversationUnavailableException(id);
        return history with
        {
            EarlierTurns = [.. history.EarlierTurns.Select(turn => turn with
            {
                Question = turn.Question is null ? null : Redact(turn.Question),
                Answer = Redact(turn.Answer)
            })]
        };
    }

    public async Task<AnalystConnection> TestAsync(CancellationToken token, string? expectedProvider = null)
    {
        token.ThrowIfCancellationRequested();
        using var access = Access();
        var (configuration, _) = Read(access);
        if (expectedProvider is not null && configuration.Provider != expectedProvider)
            throw new AnalystProviderChangedException();
        if (AnalystCommand.Blocker(configuration, host, out var lookup) is { } blocker)
            throw new AnalystBlockedException(blocker);
        var key = lookup?.Key ?? "";
        var provider = host.Providers(configuration, key);
        try
        {
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(token);
            cancel.CancelAfter(TimeSpan.FromSeconds(60));
            ProviderCheck check;
            try { check = await provider.TestAsync(cancel.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                throw new AnalystBlockedException($"{provider.Name} did not answer within 60 seconds, or the check was cancelled.");
            }
            return new(provider.Name, check.Ok, SecretScrubber.Scrub(check.Summary, key, 400),
                [.. check.Details.Select(pair => KeyValuePair.Create(SecretScrubber.Scrub(pair.Key, key, 60),
                    SecretScrubber.Scrub(pair.Value, key, 200)))], lookup?.Source);
        }
        finally
        {
            (provider as IDisposable)?.Dispose();
        }
    }

    public Task<AnalystReport> RunAsync(PreparedAnalystQuestion prepared, CancellationToken token) =>
        RunAsync(prepared, token, onSending: null, onTool: null);

    public Task<AnalystReport> RunAsync(PreparedAnalystQuestion prepared, CancellationToken token,
        Action<string, string>? onSending, Action<string, string>? onTool) =>
        RunCoreAsync(prepared.Question.Role, prepared.Question.Subject, prepared.Question.Text, simulated: false, token,
            prepared, prepared.ConversationId, onSending, onTool);

    public Task<AnalystReport> RunAsync(AnalystRole role, string? subject, string? question, bool simulated, CancellationToken token,
        Action<string, string> onSending, Action<string, string> onTool, long? conversationId = null) =>
        RunCoreAsync(role, subject, question, simulated, token, prepared: null, conversationId, onSending, onTool);

    private async Task<AnalystReport> RunCoreAsync(AnalystRole role, string? subject, string? question, bool simulated,
        CancellationToken token, PreparedAnalystQuestion? prepared, long? conversationId,
        Action<string, string>? onSending, Action<string, string>? onTool)
    {
        token.ThrowIfCancellationRequested();
        using var access = Access();
        var (configuration, disclosure) = Read(access);
        if (prepared is not null && prepared.Disclosure != disclosure)
            throw new AnalystDisclosureChangedException();

        var key = simulated ? null : RequiredKey(configuration);
        var safeSubject = subject is null ? null : Redact(subject);
        var safeQuestion = question is null ? null : Redact(question);
        if (prepared is not null && (safeSubject != subject || safeQuestion != question))
            throw new AnalystDisclosureChangedException();

        var conversation = conversationId is { } id ? ReadConversation(id, host.Clock.GetUtcNow()) : null;
        if (conversation is not null && prepared is not null &&
            prepared.Message != AnalystPrompts.Opening(role, safeSubject, safeQuestion, prepared.PreparedAt, conversation))
            throw new AnalystBlockedException("The retained conversation changed after the preview. Preview the follow-up again.");

        var provider = simulated
            ? role == AnalystRole.Daily ? SimulatedProvider.DailyDemonstration()
                : SimulatedProvider.Demonstration(role == AnalystRole.Digest ? subject! : "7d")
            : host.Providers(configuration, key!);
        if (simulated) configuration = configuration with { Model = SimulatedProvider.ModelName };

        try
        {
            using var reports = OpenReports(readOnly: false)!;
            var tools = McpAnalystTools.Create(new EvidenceTools(access, host.Clock));
            onSending?.Invoke(provider.Name, configuration.Model);
            var runner = new AnalystRunner(provider, tools, reports, host.Clock)
            {
                Timeout = host.RunTimeoutFor(provider.Name, configuration),
                OnToolCall = onTool is null ? null : call => onTool(call.Name, SecretScrubber.Scrub(call.Arguments.ToJsonString(), key, 200))
            };
            var reportId = await runner.RunAsync(new(role, safeSubject, safeQuestion, configuration, prepared?.Message, conversation), token)
                .ConfigureAwait(false);
            return reports.Get(reportId)!;
        }
        finally
        {
            (provider as IDisposable)?.Dispose();
        }
    }

    public string Redact(string text)
    {
        foreach (var provider in AnalystSettings.Providers)
        {
            if (ProviderDisclosure.KeyVariable(provider) is not { } name) continue;
            var variable = host.Environment(name);
            text = SecretScrubber.Redact(SecretScrubber.Redact(text, variable), AnalystKeys.Normalize(variable));
            // A saved key is scrubbed too, wherever the run's key came from (ADR 0010, amendment 1).
            string? saved = null;
            try { saved = host.Keys.Read(provider); }
            catch (InvalidOperationException) { saved = null; }
            text = SecretScrubber.Redact(text, saved);
        }
        return text;
    }

    private string RequiredKey(AnalystConfiguration configuration)
    {
        if (AnalystCommand.Blocker(configuration, host, out var lookup) is { } blocker)
            throw new AnalystBlockedException(blocker);
        return lookup?.Key ?? "";
    }

    private McpEvidenceAccess Access() => new(path, p => EvidenceAccess.OpenReadOnly(p, host.Elevated()), host.Elevated);

    private static (AnalystConfiguration Configuration, AnalystDisclosure Disclosure) Read(McpEvidenceAccess access)
    {
        // The same access that reads this disclosure supplies the run's tools, freezing the two privacy gates.
        var (configuration, problem) = access.Use(store => AnalystConfiguration.Read(new EvidenceSettings(store)));
        if (problem is not null) throw new EvidenceAccessException(EvidenceProblem.Unreadable, problem.Message);
        return (configuration!, new(configuration!.Provider, configuration.RelayUrl, access.DetailedRecords, access.HostDetails, configuration.Spanish,
            configuration.Provider == OllamaProvider.ProviderName ? configuration.OllamaUrl : null));
    }

    private AnalystReportStore? OpenReports(bool readOnly)
    {
        var shown = NetworkMonitorCommand.ConsoleLabel(ReportPath);
        try { return readOnly ? AnalystReportStore.OpenReadOnly(ReportPath) : AnalystReportStore.Open(ReportPath); }
        catch (UnauthorizedAccessException)
        {
            throw new EvidenceAccessException(EvidenceProblem.AccessDenied,
                $"The analyst's report store at {shown} could not be {(readOnly ? "read" : "written")}. Check the evidence folder's permissions.");
        }
        catch (DirectoryNotFoundException ex)
        {
            throw new EvidenceAccessException(EvidenceProblem.Missing, NetworkMonitorCommand.ConsoleLabel(ex.Message));
        }
        catch (Exception ex) when (ex is SqliteException or InvalidDataException)
        {
            throw new EvidenceAccessException(EvidenceProblem.Unreadable,
                $"The analyst's report store at {shown} could not be {(readOnly ? "read" : "opened")}: {NetworkMonitorCommand.ConsoleLabel(ex.Message)}");
        }
    }
}
