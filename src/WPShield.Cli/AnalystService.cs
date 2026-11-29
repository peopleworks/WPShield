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

    public static AnalystHost System { get; } = new(
        EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, global::System.Environment.GetEnvironmentVariable,
        name => !string.IsNullOrEmpty(global::System.Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.Machine)),
        TimeProvider.System, DefaultProvider);

    internal static IAnalystProvider DefaultProvider(AnalystConfiguration configuration, string key) => configuration.Provider switch
    {
        "anthropic" => MessagesProvider.Anthropic(key, configuration.Model, configuration.Effort),
        "relay" => MessagesProvider.Relay(key, configuration.RelayUrl!, configuration.Model, configuration.Effort),
        _ => throw new InvalidOperationException("No provider is chosen.")
    };
}

internal sealed record AnalystDisclosure(string Provider, Uri? RelayUrl, bool DetailedRecords, bool HostDetails, bool Spanish)
{
    public IReadOnlyList<string> Lines(bool spanish) => ProviderDisclosure.Lines(Provider, RelayUrl, DetailedRecords, spanish, HostDetails);
}

internal sealed record AnalystStatus(AnalystConfiguration Configuration, AnalystDisclosure Disclosure, string? KeyVariable,
    bool KeyPresent, bool MachineScoped, AnalystUsage Usage, string? ConnectionBlocker, string? RunBlocker, DateTimeOffset? LastReport);

internal sealed record PreparedAnalystQuestion(AnalystQuestion Question, AnalystDisclosure Disclosure, string Message);

internal sealed record AnalystConnection(string Provider, bool Ok, string Summary, IReadOnlyList<KeyValuePair<string, string>> Details);

internal sealed class AnalystBlockedException(string message) : Exception(message);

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
        var variable = ProviderDisclosure.KeyVariable(configuration.Provider);
        var present = variable is not null && !string.IsNullOrEmpty(host.Environment(variable));
        var blocker = AnalystCommand.Blocker(configuration, host);
        string? budgetBlocker = null;
        if (blocker is null)
        {
            try { AnalystRunner.CheckBudget(configuration, usage, configuration.Provider == "anthropic"); }
            catch (AnalystBudgetException ex) { budgetBlocker = ex.Message; }
        }
        return new(configuration, disclosure, variable, present, variable is not null && present && host.MachineScoped(variable),
            usage, blocker, blocker ?? budgetBlocker, reports?.LatestStarted());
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

    public PreparedAnalystQuestion Prepare(AnalystQuestion question, AnalystDisclosure disclosure)
    {
        var safe = question with { Text = Redact(question.Text) };
        var message = AnalystPrompts.FirstMessage(AnalystRole.Ask, null, safe.Text, host.Clock.GetUtcNow());
        return new(safe, disclosure, message);
    }

    public async Task<AnalystConnection> TestAsync(CancellationToken token)
    {
        using var access = Access();
        var (configuration, _) = Read(access);
        var key = RequiredKey(configuration);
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
                [.. check.Details.Select(pair => KeyValuePair.Create(SecretScrubber.Scrub(pair.Key, key, 60), SecretScrubber.Scrub(pair.Value, key, 200)))]);
        }
        finally
        {
            (provider as IDisposable)?.Dispose();
        }
    }

    public Task<AnalystReport> RunAsync(PreparedAnalystQuestion prepared, CancellationToken token) =>
        RunCoreAsync(prepared.Question.Role, prepared.Question.Subject, prepared.Question.Text, simulated: false, token,
            prepared, onSending: null, onTool: null);

    public Task<AnalystReport> RunAsync(AnalystRole role, string? subject, string? question, bool simulated, CancellationToken token,
        Action<string, string> onSending, Action<string, string> onTool) =>
        RunCoreAsync(role, subject, question, simulated, token, prepared: null, onSending, onTool);

    private async Task<AnalystReport> RunCoreAsync(AnalystRole role, string? subject, string? question, bool simulated,
        CancellationToken token, PreparedAnalystQuestion? prepared, Action<string, string>? onSending, Action<string, string>? onTool)
    {
        token.ThrowIfCancellationRequested();
        using var access = Access();
        var (configuration, disclosure) = Read(access);
        if (prepared is not null && prepared.Disclosure != disclosure)
            throw new AnalystDisclosureChangedException();

        var key = simulated ? null : RequiredKey(configuration);
        var safeQuestion = question is null ? null : Redact(question);
        if (prepared is not null && safeQuestion != question)
            throw new AnalystDisclosureChangedException();
        var provider = simulated
            ? SimulatedProvider.Demonstration(role == AnalystRole.Digest ? subject! : "7d")
            : host.Providers(configuration, key!);
        if (simulated) configuration = configuration with { Model = SimulatedProvider.ModelName };

        try
        {
            using var reports = OpenReports(readOnly: false)!;
            var tools = McpAnalystTools.Create(new EvidenceTools(access, host.Clock));
            onSending?.Invoke(provider.Name, configuration.Model);
            var runner = new AnalystRunner(provider, tools, reports, host.Clock)
            {
                Timeout = host.Timeout,
                OnToolCall = onTool is null ? null : call => onTool(call.Name, SecretScrubber.Scrub(call.Arguments.ToJsonString(), key, 200))
            };
            var id = await runner.RunAsync(new(role, subject, safeQuestion, configuration, prepared?.Message), token).ConfigureAwait(false);
            return reports.Get(id)!;
        }
        finally
        {
            (provider as IDisposable)?.Dispose();
        }
    }

    public string Redact(string text)
    {
        foreach (var provider in new[] { "anthropic", "relay" })
            text = SecretScrubber.Redact(text, host.Environment(ProviderDisclosure.KeyVariable(provider)!));
        return text;
    }

    private string RequiredKey(AnalystConfiguration configuration)
    {
        if (AnalystCommand.Blocker(configuration, host) is { } blocker)
            throw new AnalystBlockedException(blocker);
        return host.Environment(ProviderDisclosure.KeyVariable(configuration.Provider)!)!;
    }

    private McpEvidenceAccess Access() => new(path, p => EvidenceAccess.OpenReadOnly(p, host.Elevated()), host.Elevated);

    private static (AnalystConfiguration Configuration, AnalystDisclosure Disclosure) Read(McpEvidenceAccess access)
    {
        // The same access that reads this disclosure supplies the run's tools, freezing the two privacy gates.
        var (configuration, problem) = access.Use(store => AnalystConfiguration.Read(new EvidenceSettings(store)));
        if (problem is not null) throw new EvidenceAccessException(EvidenceProblem.Unreadable, problem.Message);
        return (configuration!, new(configuration!.Provider, configuration.RelayUrl, access.DetailedRecords, access.HostDetails, configuration.Spanish));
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
