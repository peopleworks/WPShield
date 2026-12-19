using System.Text.Json.Nodes;
using Xunit;

namespace WPShield.Analyst.Tests;

/// <summary>
/// ADR 0010, amendment 15: a daily review that says FINE is checked against the readings it actually made. Decided from the
/// calls the store recorded, never from the model's text. Synthetic answers only.
/// </summary>
public sealed class DailyEvidenceTests : IDisposable
{
    private readonly TempDirectory directory = new();
    private readonly AnalystReportStore store;
    private readonly FixedClock clock = new(Fixtures.Now);

    private const string FineTable = "| Area | State | Evidence |\n| --- | --- | --- |\n| What WPShield recorded | FINE | complete |";

    public DailyEvidenceTests() => store = AnalystReportStore.Open(directory.ReportStore);

    public void Dispose()
    {
        store.Dispose();
        directory.Dispose();
    }

    private static AnalystReportToolCall Call(int sequence, string name, string arguments, bool isError = false) =>
        new(sequence, name, arguments, isError);

    private static AnalystReportToolCall[] EveryReading() =>
        [.. AnalystPrompts.DailyPlan.Select((reading, index) => Call(index + 1, reading.Tool, reading.Arguments))];

    private static AnalystRunRequest Daily(string language = "en") =>
        new(AnalystRole.Daily, "24h", null, Fixtures.Configuration(language: language));

    private AnalystRunner Runner(IAnalystProvider provider, params IAnalystTool[] tools) =>
        new(provider, tools.Length > 0 ? tools : [.. AnalystPrompts.DailyPlan.Select(reading => new FakeTool(reading.Tool))], store, clock);

    private static ProviderTurn Answer(string text) => new("claude-opus-5-5", "end_turn", null, null, text, [], 2000, 400);

    [Fact]
    public void EveryPlannedReadingThatAnsweredLeavesNoGap() =>
        Assert.Empty(DailyEvidence.Gaps("daily", EveryReading()));

    [Fact]
    public void OnlyTheDailyReviewHasAPlan() =>
        Assert.Empty(DailyEvidence.Gaps("ask", []));

    [Fact]
    public void WithNoCallEveryReadingIsMissingAndEveryAreaUnchecked()
    {
        var gaps = DailyEvidence.Gaps("daily", []);

        Assert.Equal(AnalystPrompts.DailyPlan.Select(reading => reading.Tool), gaps.Select(gap => gap.Reading.Tool));
        Assert.All(gaps, gap => Assert.False(gap.Failed));
        Assert.Equal(AnalystPrompts.DailyAreas(spanish: false), DailyEvidence.UncheckedAreas(gaps, spanish: false));
    }

    /// <summary>One call that answered is enough; a reading whose every call failed was not read.</summary>
    [Fact]
    public void AReadingWhoseEveryCallFailedIsMissing()
    {
        var calls = EveryReading();
        calls[0] = calls[0] with { IsError = true };
        var gap = Assert.Single(DailyEvidence.Gaps("daily", calls));
        Assert.Equal("coverage", gap.Reading.Tool);
        Assert.True(gap.Failed);
        Assert.Equal(["What WPShield recorded"], DailyEvidence.UncheckedAreas([gap], spanish: false));
        Assert.Equal(["Lo que WPShield registró"], DailyEvidence.UncheckedAreas([gap], spanish: true));

        Assert.Empty(DailyEvidence.Gaps("daily", [.. calls, Call(10, "coverage", """{"range":"24h"}""")]));
    }

    /// <summary>A left-out key takes the tool's default and a limit may be any size; another range or site is another reading.</summary>
    [Theory]
    [InlineData("top_sources", """{"range":"24h","limit":25}""", true)]
    [InlineData("coverage", "{}", true)]
    [InlineData("coverage", """{"range":null,"from":null,"to":null}""", true)]
    [InlineData("web_summary", """{"range":"24h"}""", true)]
    [InlineData("web_summary", """{"range":"24h","site":null}""", true)]
    [InlineData("web_summary", """{"range":"24h","site":3}""", false)]
    [InlineData("attack_timeline", """{"range":"24h"}""", false)]
    [InlineData("attack_timeline", "{}", false)]
    [InlineData("attack_timeline", """{"range":"7d","bucket":"6h"}""", true)]
    [InlineData("rdp_sessions", "{}", false)]
    [InlineData("coverage", """{"from":"2026-11-23T00:00:00Z","to":"2026-11-24T00:00:00Z"}""", false)]
    [InlineData("host_inventory", """{"kind":"accounts"}""", false)]
    [InlineData("coverage", "not json", false)]
    public void ACallCountsWhenItAsksWhatThePlanAsks(string tool, string arguments, bool counts)
    {
        var calls = EveryReading().Where(call => call.Name != tool).Append(Call(20, tool, arguments)).ToArray();

        Assert.Equal(counts, DailyEvidence.Gaps("daily", calls).Count == 0);
    }

    /// <summary>The assessment's first case: FINE with no reading at all.</summary>
    [Fact]
    public async Task AReviewThatSaysFineWithoutReadingIsToldSoAboveItsAnswer()
    {
        var report = store.Get(await Runner(SimulatedProvider.Scripted(Answer(FineTable))).RunAsync(Daily(), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Completed, report.Status);
        Assert.Equal(FineTable, report.Text);
        var notice = ReportRenderer.DailyNotice(report, es: false)!;
        Assert.StartsWith("DAILY REVIEW NOT FULLY READ. This notice is from WPShield, not from the model. 9 of its 9 readings", notice, StringComparison.Ordinal);
        Assert.Contains("coverage (not made)", notice, StringComparison.Ordinal);
        Assert.Contains("Read FINE there as UNKNOWN", notice, StringComparison.Ordinal);

        using var rendered = new StringWriter();
        ReportRenderer.Render(report, rendered);
        var text = rendered.ToString();
        Assert.True(text.IndexOf("DAILY REVIEW NOT FULLY READ", StringComparison.Ordinal) < text.IndexOf("| What WPShield recorded | FINE", StringComparison.Ordinal));
        Assert.Contains("Daily review not fully read: read WPShield's notice at the top of the report.", text, StringComparison.Ordinal);
        Assert.Contains("[9 of 9 readings missing]", ReportRenderer.Summary(report), StringComparison.Ordinal);

        Assert.False(store.LatestAnswered(AnalystRole.Daily)!.Value.Complete);
        var listed = Assert.Single(store.Conversations(10));
        Assert.True(listed.MissingReadings);
        Assert.Contains("[Daily review readings missing.]", ReportRenderer.Summary(listed, spanish: false), StringComparison.Ordinal);
        var history = store.History(report.ConversationId, Fixtures.Now);
        Assert.True(Assert.Single(history.EarlierTurns).Incomplete);
        Assert.Contains("some of its readings never answered", AnalystPrompts.FollowUp(history.EarlierTurns, "What now?", Fixtures.Now, false),
            StringComparison.Ordinal);
    }

    /// <summary>The assessment's second case: FINE after the coverage reading failed.</summary>
    [Theory]
    [InlineData("en", "coverage (failed)", "What WPShield recorded")]
    [InlineData("es", "coverage (falló)", "Lo que WPShield registró")]
    public async Task AReviewThatSaysFineAfterAReadingFailedNamesItAndItsArea(string language, string reading, string area)
    {
        IAnalystTool[] tools = [.. AnalystPrompts.DailyPlan.Select(r => new FakeTool(r.Tool, isError: r.Tool == "coverage"))];
        AnalystToolCall[] planned = [.. AnalystPrompts.DailyPlan.Select((r, i) => new AnalystToolCall($"c{i}", r.Tool, JsonNode.Parse(r.Arguments)!.AsObject()))];
        var provider = new SimulatedProvider((turn, _, _) => Task.FromResult(turn == 0 ? SimulatedProvider.Turn("tool_use", "", planned) : Answer(FineTable)));

        var report = store.Get(await Runner(provider, tools).RunAsync(Daily(language), CancellationToken.None))!;

        var notice = ReportRenderer.Notice(report, report.Spanish)!;
        Assert.Contains(language == "es" ? "1 de sus 9 lecturas" : "1 of its 9 readings", notice, StringComparison.Ordinal);
        Assert.Contains(reading, notice, StringComparison.Ordinal);
        Assert.Contains(area, notice, StringComparison.Ordinal);
        Assert.Equal([area], DailyEvidence.UncheckedAreas(DailyEvidence.Gaps(report), report.Spanish));
    }

    /// <summary>The assessment's third case: an empty answer reviewed nothing, whatever the role.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("   \n ")]
    public async Task AnEmptyAnswerIsNeverStoredAsCompleted(string text)
    {
        var report = store.Get(await Runner(SimulatedProvider.Scripted(Answer(text))).RunAsync(Daily(), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Failed, report.Status);
        Assert.Equal("The model finished without writing an answer.", report.Error);
        Assert.Null(ReportRenderer.DailyNotice(report, es: false));
        Assert.DoesNotContain("readings missing", ReportRenderer.Summary(report), StringComparison.Ordinal);
        Assert.Null(store.LatestAnswered(AnalystRole.Daily));
    }

    /// <summary>The simulated run plays every reading, so the review it shows is never flagged.</summary>
    [Fact]
    public async Task TheSimulatedDailyRunIsNeverFlagged()
    {
        var report = store.Get(await Runner(SimulatedProvider.DailyDemonstration()).RunAsync(Daily(), CancellationToken.None))!;

        Assert.Equal(ReportStatus.Completed, report.Status);
        Assert.Empty(DailyEvidence.Gaps(report));
        Assert.Null(ReportRenderer.Notice(report, es: false));
        Assert.True(store.LatestAnswered(AnalystRole.Daily)!.Value.Complete);
        Assert.DoesNotContain("readings missing", ReportRenderer.Summary(report), StringComparison.Ordinal);
        Assert.False(Assert.Single(store.Conversations(10)).MissingReadings);
    }

    /// <summary>A question asked after the review has no plan of its own and is never flagged.</summary>
    [Fact]
    public async Task AFollowUpQuestionIsNeverFlagged()
    {
        var daily = store.Get(await Runner(SimulatedProvider.DailyDemonstration()).RunAsync(Daily(), CancellationToken.None))!;
        var conversation = store.History(daily.ConversationId, Fixtures.Now);
        var ask = new AnalystRunRequest(AnalystRole.Ask, null, "What changed?", Fixtures.Configuration(), Conversation: conversation);

        var report = store.Get(await Runner(SimulatedProvider.Scripted(Answer("Nothing new."))).RunAsync(ask, CancellationToken.None))!;

        Assert.Equal("ask", report.Role);
        Assert.Null(ReportRenderer.Notice(report, es: false));
        Assert.All(store.History(daily.ConversationId, Fixtures.Now).EarlierTurns, turn => Assert.False(turn.Incomplete));
    }
}
