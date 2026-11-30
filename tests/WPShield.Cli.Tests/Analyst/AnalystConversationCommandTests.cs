using System.Globalization;
using System.Text.Json.Nodes;
using WPShield.Analyst;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Analyst;

public sealed class AnalystConversationCommandTests : IDisposable
{
    private const string FakeKey = "test-key-not-real";
    private static readonly DateTimeOffset Now = EvidenceTestStore.Now;
    private readonly EvidenceTestStore evidence = new();
    private readonly TestClock clock = new();

    public void Dispose() => evidence.Dispose();

    private string ReportPath => AnalystReportStore.PathBeside(evidence.Path);

    private AnalystHost Host(SimulatedProvider? provider = null) => new(
        evidence.Path, () => true, name => name == "ANTHROPIC_API_KEY" ? FakeKey : null, _ => false, clock,
        (_, _) => provider ?? throw new InvalidOperationException("The test only allows a simulated provider."));

    private (int Exit, string Output, string Error) Run(params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = AnalystCommand.Run(args, output, error, Host(), CancellationToken.None);
        return (exit, output.ToString(), error.ToString());
    }

    [Fact]
    public void AskContinuesTheChosenConversationAndConversationsListsTheLatestActivity()
    {
        evidence.Covered(Now.AddHours(-24), Now);
        Assert.Equal(0, Run("ask", "What happened in the lab?", "--simulated").Exit);
        Assert.Equal(0, Run("ask", "A separate question.", "--simulated").Exit);
        long id;
        using (var store = AnalystReportStore.OpenReadOnly(ReportPath)!)
            id = store.Conversations(10).Single(row => row.FirstQuestion == "What happened in the lab?").Id;

        var continued = Run("ask", "--continue", $"#{id}", "Did the IIS site see this too?", "--simulated");

        Assert.Equal(0, continued.Exit);
        Assert.Contains($"Conversation #{id}, turn 2.", continued.Output, StringComparison.Ordinal);
        var list = Run("conversations", "--last", "1");
        Assert.Equal(0, list.Exit);
        Assert.Contains($"#{id}", list.Output, StringComparison.Ordinal);
        Assert.Contains("2 turn(s)", list.Output, StringComparison.Ordinal);
        Assert.Contains("completed", list.Output, StringComparison.Ordinal);
        Assert.Contains("What happened in the lab?", list.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("A separate question.", list.Output, StringComparison.Ordinal);

        using var reader = AnalystReportStore.OpenReadOnly(ReportPath)!;
        var second = reader.Turns(id)[1];
        var shown = Run("show", second.Id.ToString(CultureInfo.InvariantCulture));
        Assert.Equal(0, shown.Exit);
        Assert.Contains($"Conversation #{id}, turn 2.", shown.Output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AContinuationWithoutRetainedTurnsIsRefusedWithoutStartingARun(bool pruned)
    {
        evidence.Covered(Now.AddHours(-1), Now);
        var id = 42L;
        if (pruned)
        {
            using var reports = AnalystReportStore.Open(ReportPath);
            id = reports.Begin(Start(Now.AddDays(-91), "Expired question."));
            reports.Prune(Now);
        }

        var result = Run("ask", "--continue", id.ToString(CultureInfo.InvariantCulture), "A follow-up?", "--simulated");

        Assert.Equal(1, result.Exit);
        Assert.Contains($"Conversation #{id} has no retained turns", result.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("Simulated run", result.Output, StringComparison.Ordinal);
        if (pruned)
        {
            using var reports = AnalystReportStore.OpenReadOnly(ReportPath)!;
            Assert.Equal(0, reports.Count());
        }
        else
        {
            Assert.False(File.Exists(ReportPath));
        }
    }

    [Theory]
    [InlineData("ask", "--continue")]
    [InlineData("ask", "--continue", "0", "Question")]
    [InlineData("ask", "--continue", "-1", "Question")]
    [InlineData("ask", "--continue", "not-an-id", "Question")]
    [InlineData("ask", "--continue", "5")]
    [InlineData("ask", "--continue", "5", "--continue", "6", "Question")]
    [InlineData("digest", "--continue", "5")]
    [InlineData("conversations", "5")]
    [InlineData("conversations", "--last")]
    [InlineData("conversations", "--last", "101")]
    [InlineData("conversations", "--last", "many")]
    public void ConversationArgumentsAreValidatedBeforeReadingTheStore(params string[] args)
    {
        Assert.Throws<CliArgumentException>(() => Run(args));
        Assert.False(File.Exists(ReportPath));
    }

    [Theory]
    [InlineData("digest", "It is 2026-11-24T12:00:00Z. Write the digest for the last 24h.")]
    [InlineData("investigate-target", "It is 2026-11-24T12:00:00Z. Investigate 203.0.113.7.")]
    [InlineData("free", "It is 2026-11-24T12:00:00Z. The operator asks:\n\nWhat happened?")]
    public void PrepareUsesTheTemplateRoleAndSubject(string templateId, string message)
    {
        var template = AnalystQuestions.Catalog.Single(template => template.Id == templateId);
        var question = template.Compose(new("24h", "203.0.113.7", "", "What happened?"), spanish: false)!;
        var service = new AnalystService(Host(), evidence.Path);
        var disclosure = new AnalystDisclosure("anthropic", null, false, false, false);

        var prepared = service.Prepare(question, disclosure);

        Assert.Equal(template.Role, prepared.Question.Role);
        Assert.Equal(message, prepared.Message);
    }

    [Fact]
    public async Task APreparedFollowUpSendsExactlyThePreviewIncludingRedactedHistory()
    {
        Enable();
        var provider = SimulatedProvider.Scripted(
            SimulatedProvider.Turn("tool_use", "", SimulatedProvider.Call("one", "coverage", new JsonObject { ["range"] = "24h" })),
            SimulatedProvider.Turn("end_turn", "Follow-up opinion."));
        var service = new AnalystService(Host(provider), evidence.Path);
        long id;
        using (var reports = AnalystReportStore.Open(ReportPath))
        {
            id = reports.Begin(Start(Now, "Earlier question."));
            reports.AddToolCall(id, 1, "coverage", """{"range":"ARGUMENT-MARKER"}""", false);
            reports.Finish(id, new ReportEnd(Now, ReportStatus.Completed, Text: $"Earlier opinion with {FakeKey}."));
        }

        var prepared = service.Prepare(new(AnalystRole.Ask, null, "Was IIS affected?"), service.Status().Disclosure, id);
        clock.Now = Now.AddMinutes(1);
        var callbacks = new List<string>();
        var followUp = await service.RunAsync(prepared, CancellationToken.None,
            (providerName, _) => callbacks.Add("sending: " + providerName),
            (tool, arguments) => callbacks.Add($"{tool}: {arguments}"));

        Assert.Equal(["sending: simulated", "coverage: {\"range\":\"24h\"}"], callbacks);
        Assert.Contains("Earlier question.", prepared.Message, StringComparison.Ordinal);
        Assert.Contains("Earlier opinion with [redacted].", prepared.Message, StringComparison.Ordinal);
        Assert.Contains("Was IIS affected?", prepared.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(FakeKey, prepared.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("ARGUMENT-MARKER", prepared.Message, StringComparison.Ordinal);
        Assert.Equal(prepared.Message, Assert.Single(provider.Started).FirstMessage);
        Assert.Equal(id, followUp.ConversationId);
        Assert.Equal(2, followUp.Turn);
        Assert.Equal([1, 2], service.Turns(id).Select(report => report.Turn));
    }

    [Fact]
    public async Task ChangedHistoryRequiresANewPreviewBeforeAnythingIsSent()
    {
        Enable();
        var provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", "Follow-up opinion."));
        var service = new AnalystService(Host(provider), evidence.Path);
        using var reports = AnalystReportStore.Open(ReportPath);
        var id = reports.Begin(Start(Now, "First question."));
        var prepared = service.Prepare(new(AnalystRole.Ask, null, "Follow-up?"), service.Status().Disclosure, id);
        reports.Begin(Start(Now, "A new question from another operator."), id);

        var callbacks = new List<string>();
        var refused = await Assert.ThrowsAsync<AnalystBlockedException>(() => service.RunAsync(prepared, CancellationToken.None,
            (name, _) => callbacks.Add(name), (name, _) => callbacks.Add(name)));

        Assert.Contains("Preview the follow-up again", refused.Message, StringComparison.Ordinal);
        Assert.Empty(callbacks);
        Assert.Empty(provider.Started);
        Assert.Equal(2, reports.Count());
    }

    private void Enable()
    {
        evidence.Setting(AnalystSettings.Provider, "\"anthropic\"");
        evidence.Setting(AnalystSettings.Enabled, "true");
    }

    private static ReportStart Start(DateTimeOffset now, string question) =>
        new(now, "simulated", false, "simulated", AnalystRole.Ask, null, question, "en");

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = EvidenceTestStore.Now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
