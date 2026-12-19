using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace WPShield.Analyst.Tests;

public sealed class AnalystConversationTests : IDisposable
{
    private readonly TempDirectory directory = new();

    public void Dispose() => directory.Dispose();

    [Fact]
    public void SchemaOneIsReadableWithoutWritesAndMigratesWithEveryReportAndToolCall()
    {
        BuildSchemaOne();
        var before = File.ReadAllBytes(directory.ReportStore);

        using (var reader = AnalystReportStore.OpenReadOnly(directory.ReportStore)!)
        {
            Assert.True(reader.ReadOnly);
            AssertSchemaOneReports(reader);
            var history = reader.History(4, DateTimeOffset.FromUnixTimeMilliseconds(2_000));
            Assert.Equal(new AnalystConversationTurn("First question", "First answer"), Assert.Single(history.EarlierTurns));
        }
        Assert.Equal(before, File.ReadAllBytes(directory.ReportStore));

        using (var writer = AnalystReportStore.Open(directory.ReportStore))
        {
            AssertSchemaOneReports(writer);
            var followUp = writer.Begin(Start(DateTimeOffset.FromUnixTimeMilliseconds(3_000), "Follow-up"), 4);
            Assert.Equal(10, followUp);
            Assert.Equal([1, 2], writer.Turns(4).Select(report => report.Turn));
        }

        using var migrated = AnalystReportStore.OpenReadOnly(directory.ReportStore)!;
        Assert.Equal(3, migrated.Count());
        Assert.Equal([4L, 10L], migrated.Turns(4).Select(report => report.Id));
        using var connection = new SqliteConnection($"Data Source={directory.ReportStore};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA user_version;";
        Assert.Equal(3L, command.ExecuteScalar());
    }

    [Fact]
    public void SchemaTwoOpensReadOnlyAndMigratesWithoutChangingItsConversations()
    {
        var now = Fixtures.Now;
        long first;
        long second;
        using (var original = AnalystReportStore.Open(directory.ReportStore))
        {
            first = original.Begin(Start(now, "First question"));
            second = original.Begin(Start(now.AddSeconds(1), "Follow-up"), first);
        }
        using (var connection = new SqliteConnection($"Data Source={directory.ReportStore};Pooling=False"))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "DROP TABLE ollama_context; PRAGMA user_version = 2;";
            command.ExecuteNonQuery();
        }

        var before = File.ReadAllBytes(directory.ReportStore);
        using (var reader = AnalystReportStore.OpenReadOnly(directory.ReportStore)!)
        {
            Assert.Equal([first, second], reader.Turns(first).Select(report => report.Id));
            Assert.Null(reader.LatestOllamaContext("fixture"));
        }
        Assert.Equal(before, File.ReadAllBytes(directory.ReportStore));

        using var migrated = AnalystReportStore.Open(directory.ReportStore);
        Assert.Equal([first, second], migrated.Turns(first).Select(report => report.Id));
        Assert.Equal(3, migrated.Begin(Start(now.AddSeconds(2), "Continued"), first));
        Assert.Equal([1, 2, 3], migrated.Turns(first).Select(report => report.Turn));
        Assert.Null(migrated.LatestOllamaContext("fixture"));
    }

    [Fact]
    public void RetentionLeavesTheRemainingTurnsWithTheirNumbersAndNotesEarlierLoss()
    {
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var now = Fixtures.Now;
        var id = store.Begin(Start(now.AddDays(-91), "Expired question"));
        var second = store.Begin(Start(now.AddDays(-89), "First retained question"), id);
        store.Finish(second, new ReportEnd(now.AddDays(-89), ReportStatus.Completed, Text: "Retained answer."));
        var newest = store.Begin(Start(now, "Newest question"), id);

        Assert.Null(store.Get(id));
        Assert.Equal([2, 3], store.Turns(id).Select(report => report.Turn));
        Assert.Equal(id, store.Get(newest)!.ConversationId);
        var summary = Assert.Single(store.Conversations(10));
        Assert.Equal(id, summary.Id);
        Assert.Equal("First retained question", summary.FirstQuestion);
        Assert.Equal(now.AddDays(-89), summary.Started);
        Assert.Equal(2, summary.TurnCount);
        Assert.Equal(ReportStatus.Running, summary.LatestStatus);
        Assert.True(summary.EarlierTurnsRemoved);
        Assert.Contains("Earlier turns were removed", ReportRenderer.Summary(summary, spanish: false), StringComparison.Ordinal);
        var history = store.History(id, now);
        Assert.True(history.EarlierTurnsRemoved);
        Assert.Contains("Earlier turns were removed by report retention",
            AnalystPrompts.FollowUp(history.EarlierTurns, "Follow-up", now, history.EarlierTurnsRemoved), StringComparison.Ordinal);
    }

    [Fact]
    public void PruningAnOutOfOrderTimestampDoesNotReuseATurnNumber()
    {
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var now = Fixtures.Now;
        var id = store.Begin(Start(now.AddDays(-89), "First question"));
        var expired = store.Begin(Start(now.AddDays(-91), "Question with an older timestamp"), id);
        store.Prune(now);

        Assert.Null(store.Get(expired));
        Assert.True(Assert.Single(store.Conversations(1)).EarlierTurnsRemoved);
        var next = store.Begin(Start(now, "A follow-up"), id);
        Assert.Equal(3, store.Get(next)!.Turn);
        Assert.Equal([1, 3], store.Turns(id).Select(report => report.Turn));
    }

    [Fact]
    public async Task TwoWritersAllocateConsecutiveTurnsForTheSameConversation()
    {
        using var firstStore = AnalystReportStore.Open(directory.ReportStore);
        using var secondStore = AnalystReportStore.Open(directory.ReportStore);
        var id = firstStore.Begin(Start(Fixtures.Now, "First question"));

        var reports = await Task.WhenAll(
            Task.Run(() => firstStore.Begin(Start(Fixtures.Now, "Follow-up A"), id)),
            Task.Run(() => secondStore.Begin(Start(Fixtures.Now, "Follow-up B"), id)));

        Assert.NotEqual(reports[0], reports[1]);
        Assert.Equal([1, 2, 3], firstStore.Turns(id).Select(report => report.Turn));
    }

    [Fact]
    public void APrunedConversationIdIsNeverReusedAndCannotBeContinued()
    {
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var id = store.Begin(Start(Fixtures.Now.AddDays(-91), "Expired question"));

        Assert.Throws<AnalystConversationUnavailableException>(() => store.Begin(Start(Fixtures.Now, "Follow-up"), id));
        store.Prune(Fixtures.Now);
        Assert.Equal(0, store.Count());
        var next = store.Begin(Start(Fixtures.Now, "A separate question"));

        Assert.True(next > id);
        Assert.Empty(store.Turns(id));
        Assert.Throws<AnalystConversationUnavailableException>(() => store.History(id, Fixtures.Now));
        Assert.Throws<AnalystConversationUnavailableException>(() => store.Begin(Start(Fixtures.Now, "Follow-up"), id));
        Assert.Equal(next, Assert.Single(store.Conversations(20)).Id);
    }

    [Fact]
    public void AFollowUpKeepsTheLatestSixTurnsInOrderAndLabelsTheEarlierOpinions()
    {
        var turns = Enumerable.Range(1, 8).Select(i => new AnalystConversationTurn($"Q{i}", $"A{i}")).ToArray();

        var message = AnalystPrompts.FollowUp(turns, "Current question", Fixtures.Now);

        Assert.Contains("Some earlier turns were left out", message, StringComparison.Ordinal);
        Assert.DoesNotContain("Earlier question: \"Q1\"", message, StringComparison.Ordinal);
        Assert.DoesNotContain("Earlier question: \"Q2\"", message, StringComparison.Ordinal);
        var previous = -1;
        for (var i = 3; i <= 8; i++)
        {
            var index = message.IndexOf($"Earlier question: \"Q{i}\"", StringComparison.Ordinal);
            Assert.True(index > previous);
            Assert.Contains($"The analyst's own earlier opinion (may quote untrusted data from tool results): {{\"untrusted\":\"A{i}\"}}",
                message, StringComparison.Ordinal);
            previous = index;
        }
        Assert.EndsWith("Current question", message, StringComparison.Ordinal);
    }

    /// <summary>A run that completed but whose text was cut when it was stored is just as incomplete.</summary>
    [Fact]
    public void AFollowUpSaysWhenTheEarlierOpinionWasCutWhenStored()
    {
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var id = store.Begin(Start(Fixtures.Now, "First"));
        store.Finish(id, new ReportEnd(Fixtures.Now, ReportStatus.Completed, "end_turn", Text: new string('x', ReportText.MaxLineChars + 1)));

        var turn = Assert.Single(store.History(id, Fixtures.Now).EarlierTurns);
        Assert.True(turn.Incomplete);
        Assert.Contains("INCOMPLETE because its run reached a limit, its stored text was cut or, for a daily review, some of its readings never answered",
            AnalystPrompts.FollowUp([turn], "Next", Fixtures.Now), StringComparison.Ordinal);
    }

    /// <summary>A partial or cut-off answer must not reach the next question looking complete.</summary>
    [Theory]
    [InlineData(ReportStatus.Completed, false)]
    [InlineData(ReportStatus.Partial, true)]
    [InlineData(ReportStatus.Truncated, true)]
    public void AFollowUpSaysWhenTheEarlierOpinionWasIncomplete(string status, bool incomplete)
    {
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var id = store.Begin(Start(Fixtures.Now, "First"));
        store.Finish(id, new ReportEnd(Fixtures.Now, status, "end_turn", Text: "An opinion."));

        var turn = Assert.Single(store.History(id, Fixtures.Now).EarlierTurns);
        var message = AnalystPrompts.FollowUp([turn], "Next", Fixtures.Now);

        Assert.Equal(incomplete, turn.Incomplete);
        Assert.Contains(incomplete
            ? "opinion, INCOMPLETE because its run reached a limit, its stored text was cut or, for a daily review, some of its readings never answered: what it leaves out was not checked (may quote untrusted data from tool results): {\"untrusted\":\"An opinion.\"}"
            : "opinion (may quote untrusted data from tool results): {\"untrusted\":\"An opinion.\"}", message, StringComparison.Ordinal);
    }

    [Fact]
    public void TheCharacterBudgetDropsOldestTurnsAndCountsTheWholeMessage()
    {
        var turns = Enumerable.Range(1, 4).Select(i => new AnalystConversationTurn($"Q{i}", new string('a', 10_000))).ToArray();
        var question = new string('z', AnalystLimits.MaxQuestionChars);

        var message = AnalystPrompts.FollowUp(turns, question, Fixtures.Now);

        Assert.True(message.Length <= AnalystPrompts.MaxFollowUpChars);
        Assert.Contains("Some earlier turns were left out", message, StringComparison.Ordinal);
        Assert.DoesNotContain("Earlier question: \"Q1\"", message, StringComparison.Ordinal);
        Assert.DoesNotContain("Earlier question: \"Q2\"", message, StringComparison.Ordinal);
        Assert.Contains("Earlier question: \"Q3\"", message, StringComparison.Ordinal);
        Assert.Contains("Earlier question: \"Q4\"", message, StringComparison.Ordinal);
        Assert.EndsWith(question, message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AScriptedFollowUpStoresATurnAndCarriesOnlyTheQuestionAndCleanedAnswer()
    {
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var clock = new FixedClock(Fixtures.Now);
        var request = new AnalystRunRequest(AnalystRole.Ask, null, "Any failed logons?", Fixtures.Configuration(dailyRuns: 2));
        var first = SimulatedProvider.Scripted(
            SimulatedProvider.Turn("tool_use", "", SimulatedProvider.Call("call-1", "coverage", new JsonObject { ["range"] = "ARGUMENT-MARKER" })),
            SimulatedProvider.Turn("end_turn", "Earlier opinion.\r\nOnly synthetic data."));
        var firstRunner = new AnalystRunner(first, [new FakeTool("coverage", """{"untrusted":"RESULT-MARKER"}""")], store, clock);
        var id = await firstRunner.RunAsync(request, CancellationToken.None);
        var history = store.History(id, clock.Now);
        var next = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", "Follow-up answer."));
        var runner = new AnalystRunner(next, [], store, clock);
        var followUp = request with { Question = "Any matching IIS traffic?", Conversation = history };

        var followUpId = await runner.RunAsync(followUp, CancellationToken.None);

        var spec = Assert.Single(next.Started);
        Assert.Equal(Assert.Single(first.Started).SystemPrompt, spec.SystemPrompt);
        Assert.Contains("Any failed logons?", spec.FirstMessage, StringComparison.Ordinal);
        Assert.Contains("Earlier opinion.\\nOnly synthetic data.", spec.FirstMessage, StringComparison.Ordinal);
        Assert.Contains("Any matching IIS traffic?", spec.FirstMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("ARGUMENT-MARKER", spec.FirstMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("RESULT-MARKER", spec.FirstMessage, StringComparison.Ordinal);
        Assert.Contains("ARGUMENT-MARKER", Assert.Single(store.Get(id)!.ToolCalls).Arguments, StringComparison.Ordinal);
        Assert.Equal([id, followUpId], store.Turns(id).Select(report => report.Id));
        Assert.All(store.Turns(id), report => Assert.Equal(id, report.ConversationId));
        Assert.Equal([1, 2], store.Turns(id).Select(report => report.Turn));
        Assert.Equal(2, store.UsageOn(clock.Now).Runs);
        var refused = await Assert.ThrowsAsync<AnalystBudgetException>(() => runner.RunAsync(followUp, CancellationToken.None));
        Assert.Equal("analyst.daily_runs", refused.Bound);
        Assert.Single(next.Started);
    }

    [Fact]
    public async Task AFollowUpStillHonoursThePaidInputTokenBudget()
    {
        using var store = AnalystReportStore.Open(directory.ReportStore);
        var clock = new FixedClock(Fixtures.Now);
        var provider = new SimulatedProvider((_, _, _) => Task.FromResult(
            SimulatedProvider.Turn("end_turn", "Answer.") with { InputTokens = 10_000 }))
        {
            OperatorPays = true
        };
        var runner = new AnalystRunner(provider, [], store, clock);
        var request = new AnalystRunRequest(AnalystRole.Ask, null, "Any failed logons?", Fixtures.Configuration(dailyInputTokens: 10_000));
        var id = await runner.RunAsync(request, CancellationToken.None);

        var refused = await Assert.ThrowsAsync<AnalystBudgetException>(() => runner.RunAsync(
            request with { Conversation = store.History(id, clock.Now) }, CancellationToken.None));

        Assert.Equal("analyst.daily_input_tokens", refused.Bound);
        Assert.Single(provider.Started);
        Assert.Single(store.Turns(id));
    }

    private static ReportStart Start(DateTimeOffset now, string question) =>
        new(now, "simulated", false, "simulated", AnalystRole.Ask, null, question, "en");

    private static void AssertSchemaOneReports(AnalystReportStore store)
    {
        Assert.Equal(2, store.Count());
        Assert.Equal([9L, 4L], store.Conversations(5).Select(conversation => conversation.Id));
        foreach (var id in new[] { 4L, 9L })
        {
            var report = Assert.Single(store.Turns(id));
            Assert.Equal(id, report.ConversationId);
            Assert.Equal(1, report.Turn);
        }
        var first = store.Get(4)!;
        Assert.Equal("First question", first.Question);
        Assert.Equal("First answer", first.Text);
        Assert.Equal("coverage", Assert.Single(first.ToolCalls).Name);
        Assert.Equal("Second answer", store.Get(9)!.Text);
    }

    private void BuildSchemaOne()
    {
        using var connection = new SqliteConnection($"Data Source={directory.ReportStore};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA user_version = 1;
            CREATE TABLE reports(
                id INTEGER PRIMARY KEY,
                started_ts INTEGER NOT NULL,
                finished_ts INTEGER,
                provider TEXT NOT NULL,
                operator_pays INTEGER NOT NULL,
                model TEXT NOT NULL,
                answered_by TEXT,
                role TEXT NOT NULL,
                subject TEXT,
                question TEXT,
                language TEXT NOT NULL,
                status TEXT NOT NULL,
                stop_reason TEXT,
                bound TEXT,
                refusal_category TEXT,
                refusal_explanation TEXT,
                fell_back INTEGER NOT NULL DEFAULT 0,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                text TEXT NOT NULL DEFAULT '',
                text_truncated INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX ix_reports_started ON reports(started_ts);
            CREATE TABLE tool_calls(
                id INTEGER PRIMARY KEY,
                report_id INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                name TEXT NOT NULL,
                arguments TEXT NOT NULL,
                is_error INTEGER NOT NULL);
            CREATE INDEX ix_tool_calls_report ON tool_calls(report_id, seq);
            INSERT INTO reports(id, started_ts, provider, operator_pays, model, role, question, language, status, text)
            VALUES (4, 1000, 'simulated', 0, 'simulated', 'ask', 'First question', 'en', 'completed', 'First answer'),
                   (9, 2000, 'simulated', 0, 'simulated', 'ask', 'Second question', 'en', 'completed', 'Second answer');
            INSERT INTO tool_calls(report_id, seq, name, arguments, is_error) VALUES (4, 1, 'coverage', '{}', 0);
            """;
        command.ExecuteNonQuery();
    }
}
