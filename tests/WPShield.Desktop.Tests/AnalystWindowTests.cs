using System.IO;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Data.Sqlite;
using WPShield.Analyst;
using WPShield.Cli;
using WPShield.Evidence;
using Xunit;

namespace WPShield.Desktop.Tests;

public sealed class AnalystWindowTests
{
    private const string TestKey = "test-key-not-real-0123456789";
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 15, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// How long one step may take before it is called hung. Like <see cref="DesktopDispatcher.HangGuard"/>, it
    /// does not measure speed: 10 seconds failed on a slow CI runner with nothing wrong.
    /// </summary>
    private static readonly TimeSpan Guard = TimeSpan.FromMinutes(1);

    [Theory]
    [InlineData("off", false, "analyst.enabled is false")]
    [InlineData("no-provider", false, "No provider is chosen")]
    [InlineData("no-key", false, "No key for relay")]
    [InlineData("bad-variable", false, "RELAY_API_KEY in this program's environment is not a usable key")]
    [InlineData("bad-variable", true, "RELAY_API_KEY en el entorno de este programa no es una clave válida")]
    [InlineData("no-store", false, "There is no evidence store")]
    [InlineData("not-elevated", true, "Vuelve a abrir el escritorio como administrador")]
    public Task UnusableConfigurationsOfferARemedyWithoutBuildingAProvider(string reason, bool spanish, string blocker) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture(create: reason is not ("no-store" or "not-elevated")) { Elevated = reason != "not-elevated" };
            if (reason == "no-provider") fixture.Set(AnalystSettings.Enabled, "true");
            if (reason is "no-key" or "bad-variable") fixture.Enable();
            if (reason == "bad-variable") fixture.Key = "test-key-not-real\u0016-pasted";
            using var window = fixture.Window(spanish);
            var view = window.Value;
            await view.LoadAsync();
            await Draft(view, "A synthetic question?");
            Assert.False(view.SendButton.IsEnabled);
            Assert.False(view.TestButton.IsEnabled);
            Assert.Contains(blocker, view.BlockerBox.Text, StringComparison.Ordinal);
            if (reason == "bad-variable")
            {
                Assert.Contains("SetEnvironmentVariable('RELAY_API_KEY', $null, 'User')", view.BlockerBox.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("not-real", view.BlockerBox.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("No key for relay", view.BlockerBox.Text, StringComparison.Ordinal);
            }
            if (reason == "no-key")
            {
                Assert.Contains("wpshield analyst key set relay", view.BlockerBox.Text, StringComparison.Ordinal);
                Assert.True(view.KeySettingsButton.IsVisible);
                Click(view.KeySettingsButton);
                Assert.Same(view, fixture.KeySettings!.Owner);
                Assert.Equal(0, fixture.ProvidersBuilt);
            }
            await view.SendAsync();
            Assert.Equal(0, fixture.ProvidersBuilt);
        });

    [Theory]
    [InlineData(false, "RELAY_API_KEY is set, but it is shorter than 8 characters: it is ignored and the saved key is used.")]
    [InlineData(true, "RELAY_API_KEY está definida, pero no es una clave válida: se ignora y se usa la clave guardada.")]
    public Task ASavedKeyAnswersAlthoughTheVariableHoldsOneLeftoverCharacter(bool spanish, string notice) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = "\u0016" };
            fixture.Enable();
            fixture.Keys.Save("relay", TestKey);
            using var window = fixture.Window(spanish);
            var view = window.Value;
            await view.LoadAsync();

            Assert.Contains(notice, view.StatusText.Text, StringComparison.Ordinal);
            Assert.Equal(Visibility.Collapsed, view.BlockerPanel.Visibility);
            Assert.True(view.TestButton.IsEnabled);
            await Draft(view, "What happened at 203.0.113.7?");
            view.ConsentBox.IsChecked = true;
            Assert.True(view.SendButton.IsEnabled);
            await view.SendAsync();
            Assert.Equal(1, fixture.ProvidersBuilt);
            Assert.Single(view.Transcript.Items);
        });

    [Fact]
    public Task EveryToolCallIsShownEvenAfterTheLimitIsLoweredAgain() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.MaxToolCalls, "15");
            var calls = Enumerable.Range(1, 15).Select(i => SimulatedProvider.Call($"c{i}", "coverage", new JsonObject { ["range"] = "24h" })).ToArray();
            fixture.Provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("tool_use", "", calls), SimulatedProvider.Turn("end_turn", "Fifteen readings."));
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await FirstTurn(view);
            fixture.Set(AnalystSettings.MaxToolCalls, "5");
            await view.LoadAsync();

            var turn = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
            Assert.Equal("Fifteen readings.", turn.Answer);
            Assert.Equal(15, turn.Tools.Count);
            Assert.Contains("15 tool calls", turn.Footer, StringComparison.Ordinal);
        });

    /// <summary>
    /// Seen on a server: a question ready to send, the disclosure collapsed and Send off. The one thing missing was the
    /// confirmation, which was hidden inside the collapsed section, and nothing said so.
    /// </summary>
    [Fact]
    public Task TheConfirmationStaysInReachWhenTheDisclosureIsCollapsed() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await view.TestConnectionAsync();
            view.DisclosurePanel.IsExpanded = false;
            Click(Chip(view, "digest"));
            await view.PreviewReady;
            await Layout(view);

            Assert.Contains("Write the digest for the last 24h.", view.QuestionPreview.Text, StringComparison.Ordinal);
            Assert.Equal(Visibility.Collapsed, view.BlockerPanel.Visibility);
            Assert.True(view.TestButton.IsEnabled);
            Assert.False(view.SendButton.IsEnabled);
            Assert.True(view.ConsentBox.IsEnabled);
            Assert.True(view.ConsentBox.IsVisible, "The confirmation is hidden, so Send can never be turned on.");

            Assert.True(view.SendHintPanel.IsVisible);
            Assert.Contains("check the confirmation", view.SendHint.Text, StringComparison.Ordinal);
            Click(view.ReviewConsentButton);
            await Layout(view);
            Assert.True(view.DisclosurePanel.IsExpanded);
            Assert.False(view.ConsentBox.IsChecked, "Only a person confirms what leaves the host.");
            Assert.False(view.SendButton.IsEnabled);
            await view.SendAsync();
            Assert.Empty(fixture.Provider.Started);

            view.ConsentBox.IsChecked = true;
            Assert.True(view.SendButton.IsEnabled);
            Assert.Equal(Visibility.Collapsed, view.SendHintPanel.Visibility);
            view.ConsentBox.IsChecked = false;
            Assert.False(view.SendButton.IsEnabled);
            Assert.Equal(Visibility.Visible, view.SendHintPanel.Visibility);
        });

    [Theory]
    [InlineData(false, "write a question", "check the confirmation")]
    [InlineData(true, "escribe una pregunta", "marca la confirmación")]
    public Task SendSaysWhatIsMissingAndABlockerSpeaksForItself(bool spanish, string question, string confirmation) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture();
            fixture.Enable();
            using var window = fixture.Window(spanish);
            var view = window.Value;
            await view.LoadAsync();
            Assert.Equal(Visibility.Visible, view.BlockerPanel.Visibility);
            Assert.Equal(Visibility.Collapsed, view.SendHintPanel.Visibility);

            fixture.Key = TestKey;
            await view.LoadAsync();
            Assert.Contains(confirmation, view.SendHint.Text, StringComparison.Ordinal);
            Assert.Equal(Visibility.Visible, view.ReviewConsentButton.Visibility);
            view.ConsentBox.IsChecked = true;
            Assert.Contains(question, view.SendHint.Text, StringComparison.Ordinal);
            Assert.Equal(Visibility.Collapsed, view.ReviewConsentButton.Visibility);

            Click(Chip(view, "investigate-target"));
            await view.PreviewReady;
            Assert.NotEmpty(view.InputHint.Text);
            Assert.Equal(Visibility.Collapsed, view.SendHintPanel.Visibility);
        });

    [Theory]
    [InlineData(false, "\"es\"", "Answers in Spanish", "what did attackers probe")]
    [InlineData(true, "\"en\"", "Respuestas en inglés", "qué sondearon los atacantes")]
    public Task GuidedQuestionsUseTheInterfaceLanguageAndTheHeaderNamesTheAnswerLanguage(bool spanish, string language, string header, string question) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.Language, language);
            using var window = fixture.Window(spanish);
            var view = window.Value;
            await view.LoadAsync();
            Assert.Contains(header, view.StatusText.Text, StringComparison.Ordinal);
            view.ConsentBox.IsChecked = true;
            Click(Chip(view, "site-attacks"));
            view.SiteBox.Text = "42";
            await view.PreviewReady;

            Assert.Contains(question, view.FreeBox.Text, StringComparison.Ordinal);
            Assert.Contains(question, view.QuestionPreview.Text, StringComparison.Ordinal);
            await view.SendAsync();
            Assert.Contains(question, Assert.Single(fixture.Provider.Started).FirstMessage, StringComparison.Ordinal);
        });
    [Fact]
    public Task TwoTurnsUseOneConversationAndSendExactlyThePreviewIncludingEarlierOpinion() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", "Synthetic opinion about logons."));
            fixture.Provider = provider;
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await Draft(view, "What happened at 203.0.113.7?");
            Assert.True(view.PreviewPanel.IsExpanded);
            Assert.Contains("mcp.host_details is false", view.DisclosureBox.Text, StringComparison.Ordinal);
            Assert.False(view.SendButton.IsEnabled);
            await view.SendAsync();
            Assert.Empty(provider.Started);

            view.ConsentBox.IsChecked = true;
            var opening = view.QuestionPreview.Text;
            await view.SendAsync();
            Assert.Equal(opening, Assert.Single(provider.Started).FirstMessage);
            var conversation = Assert.Single(fixture.Service.Conversations(50).Recent);
            Assert.NotNull(view.ConversationsGrid.SelectedItem);
            Assert.False(view.PreviewPanel.IsExpanded);
            Assert.True(view.ConsentBox.IsChecked);
            Assert.Contains("1 of 10 runs", view.StatusText.Text, StringComparison.Ordinal);

            const string followUp = "Did the same source appear in the web logs?";
            await Draft(view, followUp);
            var exact = fixture.Service.Prepare(new(AnalystRole.Ask, null, followUp), fixture.Service.Status().Disclosure, conversation.Id);
            Assert.Equal(exact.Message, view.QuestionPreview.Text);
            Assert.Contains("What happened at 203.0.113.7?", view.QuestionPreview.Text, StringComparison.Ordinal);
            Assert.Contains("Synthetic opinion about logons.", view.QuestionPreview.Text, StringComparison.Ordinal);
            Assert.True(view.SendButton.IsEnabled);
            await view.SendAsync();
            Assert.Equal(exact.Message, provider.Started[1].FirstMessage);

            Assert.Single(view.ConversationsGrid.Items.Cast<object>());
            Assert.Equal([1, 2], fixture.Service.Turns(conversation.Id).Select(report => report.Turn));
            Assert.Equal(2, view.Transcript.Items.Count);
            var bubbles = view.Transcript.Items.Cast<AnalystChatTurn>().ToArray();
            Assert.Equal("What happened at 203.0.113.7?", bubbles[0].Question);
            Assert.Equal(followUp, bubbles[1].Question);
            Assert.All(bubbles, turn => Assert.Equal("Synthetic opinion about logons.", turn.Answer));
            await Layout(view);
            var names = Descendants<FrameworkElement>(view.Transcript).Select(AutomationProperties.GetName).ToArray();
            Assert.Contains("Your question, turn 2", names);
            Assert.Contains("Analyst opinion, turn 2", names);
        });

    [Theory]
    [InlineData("mcp.host_details", "true")]
    [InlineData(AnalystSettings.Model, "\"synthetic-second-model\"")]
    [InlineData(AnalystSettings.RelayUrl, "\"https://other-relay.example\"")]
    public Task ChangedDisclosureRequiresConsentAgainAndNewConversationsNeverInheritIt(string key, string json) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await FirstTurn(view);
            await Draft(view, "A follow-up?");
            Assert.True(view.SendButton.IsEnabled);
            fixture.Set(key, json);
            await view.SendAsync();
            Assert.Equal(1, fixture.ProvidersBuilt);
            Assert.Contains("nothing was sent", view.OperationText.Text, StringComparison.Ordinal);
            Assert.True(view.DisclosurePanel.IsExpanded);
            Assert.False(view.ConsentBox.IsChecked);
            Assert.False(view.SendButton.IsEnabled);

            view.ConsentBox.IsChecked = true;
            await view.SendAsync();
            Assert.Equal(2, fixture.ProvidersBuilt);
            var conversation = Assert.Single(fixture.Service.Conversations(50).Recent);
            Click(view.NewButton);
            await Draft(view, "A different question?");
            Assert.False(view.ConsentBox.IsChecked);
            Assert.False(view.SendButton.IsEnabled);
            Assert.True(view.PreviewPanel.IsExpanded);
            await view.SelectConversationAsync(conversation.Id);
            await Draft(view, "Return to the first conversation?");
            Assert.True(view.SendButton.IsEnabled);

            using var reopened = fixture.Window();
            await reopened.Value.LoadAsync();
            await reopened.Value.SelectConversationAsync(conversation.Id);
            await Draft(reopened.Value, "After reopening?");
            Assert.False(reopened.Value.SendButton.IsEnabled);
        });

    [Fact]
    public Task LiveToolsAreDisplayedInOrderWithArgumentsCleanedAndUnknownNamesHidden() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var toolsRan = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var calls = SimulatedProvider.Turn("tool_use", "",
                SimulatedProvider.Call("one", "coverage", new JsonObject { ["range"] = "24h" }),
                SimulatedProvider.Call("two", "unknown-" + TestKey, new JsonObject { ["note"] = "lab \u001b[33m " + TestKey }),
                SimulatedProvider.Call("three", "web_summary", new JsonObject { ["range"] = new string('a', 100) }));
            fixture.Provider = new SimulatedProvider(async (index, results, token) =>
            {
                if (index == 0) return calls;
                Assert.Equal(3, results.Count);
                toolsRan.SetResult();
                await finish.Task.WaitAsync(token);
                return SimulatedProvider.Turn("end_turn", "Synthetic answer.");
            });
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            view.ConsentBox.IsChecked = true;
            await Draft(view, "Show me the recorded coverage.");
            var running = view.SendAsync();
            try
            {
                await toolsRan.Task.WaitAsync(Guard);
                await Layout(view);
                var pending = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
                Assert.Collection(pending.Tools,
                    tool => Assert.Equal("coverage · range: 24h", tool),
                    tool => Assert.StartsWith("tool · note: lab", tool, StringComparison.Ordinal),
                    tool => Assert.StartsWith("web_summary · ", tool, StringComparison.Ordinal));
                Assert.Contains("[redacted]", pending.Tools[1], StringComparison.Ordinal);
                Assert.All(pending.Tools, tool =>
                {
                    Assert.False(tool.Contains(TestKey, StringComparison.Ordinal), "A live tool chip exposed the fixture key.");
                    Assert.DoesNotContain('\u001b', tool);
                });
                Assert.Equal(80, pending.Tools[2][(pending.Tools[2].IndexOf('·') + 2)..].Length);
                Assert.Contains("3 tool calls", view.ThinkingText.Text, StringComparison.Ordinal);
                Assert.Equal(AutomationLiveSetting.Polite, AutomationProperties.GetLiveSetting(view.ThinkingText));
                Assert.False(pending.HasAnswer);
            }
            finally { finish.TrySetResult(); }
            await running.WaitAsync(Guard);
            Assert.False(view.ThinkingText.IsVisible);
            var stored = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
            Assert.StartsWith("tool · ", stored.Tools[1], StringComparison.Ordinal);
            Assert.DoesNotContain("\u001b", stored.Tools[1], StringComparison.Ordinal);
        });

    [Fact]
    public Task PlainTextAnswersRenderRealListsAndCopyWithTheOpinionLabel() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn",
                "Synthetic answer \u202e at https://link.example\n\n- One\n* Two\n• Three\n1. Four\n2. Five\n\nReview defense.failures.count.\n" + TestKey));
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await view.TestConnectionAsync();
            Assert.Contains("simulated provider answers", view.OperationText.Text, StringComparison.Ordinal);
            Assert.Empty(view.ConversationsGrid.Items);
            await FirstTurn(view);
            await Layout(view);

            var answer = Assert.Single(Descendants<RichTextBox>(view.Transcript));
            var lists = answer.Document.Blocks.OfType<List>().ToArray();
            Assert.Equal([3, 2], lists.Select(list => list.ListItems.Count));
            Assert.Equal(TextMarkerStyle.Decimal, lists[1].MarkerStyle);
            Assert.Empty(answer.Document.Blocks.OfType<Paragraph>().SelectMany(paragraph => paragraph.Inlines.OfType<Hyperlink>()));
            var rendered = new TextRange(answer.Document.ContentStart, answer.Document.ContentEnd).Text;
            Assert.Contains("https://link.example", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain('\u202e', rendered);
            Assert.False(rendered.Contains(TestKey, StringComparison.Ordinal), "An answer exposed the fixture key.");
            Assert.Contains(answer.Document.Blocks.OfType<Paragraph>().SelectMany(p => p.Inlines.OfType<Run>()),
                line => line.Text.Contains("defense.failures.count", StringComparison.Ordinal) && line.Background == AnalystChatText.Palette.WarningBackground);

            Click(Assert.Single(Descendants<Button>(view.Transcript), button => Equals(button.Content, "Copy answer")));
            var clipboard = Assert.IsType<string>(fixture.Clipboard);
            Assert.StartsWith(ReportRenderer.Label(false) + Environment.NewLine, clipboard, StringComparison.Ordinal);
            Assert.DoesNotContain("PARTIAL ANALYSIS", clipboard, StringComparison.Ordinal);
            Assert.DoesNotContain(Descendants<TextBlock>(view.Transcript), block => block.IsVisible && block.Text.Contains("PARTIAL ANALYSIS", StringComparison.Ordinal));
            Assert.Contains("https://link.example", clipboard, StringComparison.Ordinal);
            Assert.DoesNotContain('\u202e', clipboard);
            Assert.False(clipboard.Contains(TestKey, StringComparison.Ordinal), "Copy exposed the fixture key.");
        });

    /// <summary>WPShield's notice goes wherever the partial answer goes: the chat, the list, a copy and the next question.</summary>
    [Theory]
    [InlineData(false, "PARTIAL ANALYSIS. This notice is from WPShield, not from the model.", "partial analysis", "Copy answer")]
    [InlineData(true, "ANÁLISIS PARCIAL. Este aviso es de WPShield, no del modelo.", "análisis parcial", "Copiar respuesta")]
    public Task APartialAnswerIsNeverShownCopiedOrReusedAsComplete(bool spanish, string notice, string status, string copy) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.MaxToolCalls, "5");
            fixture.Provider = SimulatedProvider.Scripted(
                SimulatedProvider.Turn("tool_use", "", [.. Enumerable.Range(1, 5).Select(i => SimulatedProvider.Call($"c{i}", "coverage", new JsonObject { ["range"] = "24h" }))]),
                SimulatedProvider.Turn("end_turn", "This analysis is complete."));
            using var window = fixture.Window(spanish);
            var view = window.Value;
            await view.LoadAsync();
            await FirstTurn(view);
            await Layout(view);

            var turn = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
            Assert.True(turn.IsPartial);
            Assert.Equal("This analysis is complete.", turn.Answer);
            Assert.Contains(status, turn.Footer, StringComparison.Ordinal);
            Assert.Single(Descendants<TextBlock>(view.Transcript), block => block.IsVisible && block.Text.StartsWith(notice, StringComparison.Ordinal));
            Assert.Contains(Descendants<TextBlock>(view.ConversationsGrid), block => block.Text.Contains(status, StringComparison.Ordinal));

            Click(Assert.Single(Descendants<Button>(view.Transcript), button => Equals(button.Content, copy)));
            Assert.StartsWith(ReportRenderer.Label(spanish) + Environment.NewLine + notice, fixture.Clipboard, StringComparison.Ordinal);
            Assert.EndsWith("This analysis is complete.", fixture.Clipboard!.TrimEnd(), StringComparison.Ordinal);

            await Draft(view, "Next?");
            Assert.Contains("INCOMPLETE because its run reached a limit", view.QuestionPreview.Text, StringComparison.Ordinal);
        });

    [Fact]
    public Task ASpanishTableKeepsAddressesLeftNumbersRightAndEveryCellVisible() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            const string source = """
                ## Hallazgos
                | Origen | Intentos | Parte |
                |---|---|---|
                | 203.0.113.21 | 1.284 | 14,5 % |
                | 192.0.2.63 | 69 | 12,5 % |
                """;
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.Language, "\"es\"");
            fixture.Provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", source.ReplaceLineEndings("\n")));
            using var window = fixture.Window(spanish: true);
            var view = window.Value;
            await view.LoadAsync();
            await FirstTurn(view);
            await Layout(view);

            var table = Assert.Single(Descendants<RichTextBox>(view.Transcript).First().Document.Blocks.OfType<Table>());
            var rows = Assert.Single(table.RowGroups).Rows;
            Paragraph Cell(int row, int column) => Assert.IsType<Paragraph>(Assert.Single(rows[row].Cells[column].Blocks));
            for (var row = 0; row < rows.Count; row++)
            {
                Assert.Equal(TextAlignment.Left, Cell(row, 0).TextAlignment);
                Assert.Equal(TextAlignment.Right, Cell(row, 1).TextAlignment);
                Assert.Equal(TextAlignment.Right, Cell(row, 2).TextAlignment);
                for (var column = 0; column < 3; column++)
                    Assert.NotEqual(Brushes.Transparent, Cell(row, column).Foreground ?? Brushes.Transparent);
            }
            Assert.Equal("203.0.113.21", new TextRange(Cell(1, 0).ContentStart, Cell(1, 0).ContentEnd).Text);
            Assert.DoesNotContain(Descendants<RichTextBox>(view.Transcript).SelectMany(box => box.Document.Blocks.OfType<Paragraph>()),
                paragraph => new TextRange(paragraph.ContentStart, paragraph.ContentEnd).Text.Trim().Length == 0);
        });

    /// <summary>
    /// The shape that broke: eight columns, the last one the longest. At the width the operator used, every cell fits
    /// on one line; at the narrowest window, every column keeps some width and the last is not starved again. The
    /// window's content is laid out at a fixed width, as the screenshot tool does: a window cannot be wider than the
    /// screen it is on, and a CI runner's screen is smaller than the operator's.
    /// </summary>
    [Fact]
    public Task AnEightColumnTableGivesEveryColumnItsWordsAndTheLastOneItsRoom() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            const string source = """
                ## Hallazgos
                | Dirección | Red /24 | Fallidos | Inexistentes | Cuentas | Primera | Última | Decisión (Monitor) |
                |---|---|---|---|---|---|---|---|
                | 203.0.113.242 | 203.0.113.0/24 | 3102 | 0 | 1 | 2026-12-07T07:10:31Z | 2026-12-07T08:42:20Z | would-block 07:11:06Z (60 min) y 08:11:32Z (2 h por repetición) |
                | 198.51.100.247 | 198.51.100.0/24 | 89 | 0 | 1 | 2026-12-07T10:35:27Z | 2026-12-07T10:41:36Z | would-block 10:41:00Z (60 min) |
                | 192.0.2.36 | 192.0.2.0/24 | 12 | 12 | 2 | 2026-12-07T11:32:12Z | 2026-12-07T16:55:31Z | ninguna |
                """;
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.Language, "\"es\"");
            fixture.Provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", source.ReplaceLineEndings("\n")));
            using var window = fixture.Window(spanish: true);
            var view = window.Value;
            var content = (UIElement)view.Content;
            view.Content = null;
            var surface = new Border { Child = content, Width = 1720, Height = 1000 };
            view.Content = new Canvas { Children = { surface } };
            await view.LoadAsync();
            await FirstTurn(view);
            await Layout(view);

            var reader = Descendants<RichTextBox>(view.Transcript).First();
            Assert.True(reader.ActualWidth > 1000, $"the reader is {reader.ActualWidth} wide");
            var table = Assert.Single(reader.Document.Blocks.OfType<Table>());
            var needs = Assert.IsType<AnswerTableLayout.Source>(table.Tag)
                .Measure(reader.Document.FontFamily, reader.Document.FontSize, VisualTreeHelper.GetDpi(reader).PixelsPerDip);
            Assert.All(table.Columns, column => Assert.True(column.Width.IsAbsolute, $"{column.Width}"));
            for (var i = 0; i < needs.Length; i++)
                Assert.True(table.Columns[i].Width.Value >= Math.Floor(needs[i].Preferred),
                    $"column {i}: {table.Columns[i].Width.Value} < {needs[i].Preferred}");
            Assert.True(table.Columns.Sum(column => column.Width.Value) <= reader.ActualWidth, "the table is wider than its reader");

            surface.Width = view.MinWidth;
            await Layout(view);
            Assert.All(table.Columns, column => Assert.True(column.Width.IsAbsolute && column.Width.Value >= 1, $"{column.Width}"));
            Assert.True(table.Columns.Sum(column => column.Width.Value) <= reader.ActualWidth, "the narrow table is wider than its reader");
            Assert.True(table.Columns[^1].Width.Value > table.Columns.Min(column => column.Width.Value),
                "the last column is the narrowest again");
        });

    [Theory]
    [InlineData("2026-11-23T12:42:00Z", "2026-11-23 12:42 UTC")]
    [InlineData("2026-11-23T12:42:07.5Z", "2026-11-23 12:42 UTC")]
    [InlineData("24h", "24h")]
    [InlineData("2026-11-23", "2026-11-23")]
    [InlineData("2026-11-23T12:42:00+02:00", "2026-11-23T12:42:00+02:00")]
    public void AToolChipShowsAUtcTimeTheWayTheDesktopDoes(string value, string shown) =>
        Assert.Equal(shown, AnalystChatText.Moment(value));
    [Fact]
    public Task AFormattedAnswerHighlightsTheShortAnswerAndWarningsAndKeepsAllCoverageAndSourceText() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var source = $$"""
                ## Respuesta corta
                **Cobertura parcial** para `203.0.113.7`.

                ## Hallazgos
                | Ajuste | Total |
                |---|---:|
                | defense.**allow** | 42 |

                ## Qué revisar
                1) Desactive el *sensor*.
                2) Revise [esta fuente](https://link.example).

                ## Cobertura
                - Falta IIS.
                - Falta información: {{new string('x', 1050)}} Fin de la brecha.
                """.ReplaceLineEndings("\n");
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.Language, "\"es\"");
            fixture.Provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", source));
            using var window = fixture.Window(spanish: true);
            var view = window.Value;
            await view.LoadAsync();
            await FirstTurn(view);
            await Layout(view);

            var coverage = Assert.Single(Descendants<Expander>(view.Transcript));
            Assert.False(coverage.IsExpanded);
            Assert.Equal("Cobertura (2 brechas de cobertura)", coverage.Header);
            var answer = Descendants<RichTextBox>(view.Transcript).First();
            var summary = Assert.Single(answer.Document.Blocks.OfType<Section>());
            Assert.Equal(AnalystChatText.Palette.SummaryBackground, summary.Background);
            Assert.Contains("Respuesta corta", new TextRange(summary.ContentStart, summary.ContentEnd).Text, StringComparison.Ordinal);
            var summaryRuns = summary.Blocks.OfType<Paragraph>().SelectMany(paragraph => paragraph.Inlines.OfType<Run>()).ToArray();
            Assert.Contains(summaryRuns, run => run.Text == "Cobertura parcial" && run.FontWeight == FontWeights.Bold);
            Assert.Contains(summaryRuns, run => run.Text == "203.0.113.7" && run.FontFamily == AnalystChatText.Palette.Code);
            var table = Assert.Single(answer.Document.Blocks.OfType<Table>());
            var rows = Assert.Single(table.RowGroups).Rows;
            Assert.Equal(AnalystChatText.Palette.WarningBackground, rows[1].Background);
            Assert.Equal(TextAlignment.Right, Assert.IsType<Paragraph>(Assert.Single(rows[1].Cells[1].Blocks)).TextAlignment);
            Assert.Contains("puede aflojar la protección", new TextRange(rows[1].ContentStart, rows[1].ContentEnd).Text, StringComparison.Ordinal);
            var list = Assert.Single(answer.Document.Blocks.OfType<List>());
            var steps = list.ListItems.Select(item => Assert.IsType<Paragraph>(Assert.Single(item.Blocks))).ToArray();
            Assert.Equal(AnalystChatText.Palette.WarningBackground, steps[0].Background);
            Assert.Contains(steps[0].Inlines.OfType<Run>(), run => run.Text == "sensor" && run.FontStyle == FontStyles.Italic);
            Assert.Empty(steps[1].Inlines.OfType<Hyperlink>());
            Assert.Contains("[esta fuente](https://link.example)", new TextRange(steps[1].ContentStart, steps[1].ContentEnd).Text, StringComparison.Ordinal);

            coverage.IsExpanded = true;
            var details = Assert.IsType<RichTextBox>(coverage.Content).Document;
            Assert.Contains("Fin de la brecha.", new TextRange(details.ContentStart, details.ContentEnd).Text, StringComparison.Ordinal);
            Click(Assert.Single(Descendants<Button>(view.Transcript), button => Equals(button.Content, "Copiar respuesta")));
            Assert.Equal(ReportRenderer.Label(true) + Environment.NewLine + source, fixture.Clipboard);
        });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task StoppingOrClosingCancelsTheTurn(bool close) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            fixture.Provider = new SimulatedProvider(async (_, _, token) =>
            {
                entered.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                throw new InvalidOperationException("The scripted provider should be cancelled.");
            });
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await Draft(view, "Synthetic question?");
            view.ConsentBox.IsChecked = true;
            var running = view.SendAsync();
            await entered.Task.WaitAsync(Guard);
            Assert.True(view.StopButton.IsEnabled);
            Assert.False(view.SendButton.IsEnabled);
            Assert.False(view.FreeBox.IsEnabled);

            if (close) window.Dispose();
            else Click(view.StopButton);
            await running.WaitAsync(Guard);
            using var reports = AnalystReportStore.OpenReadOnly(fixture.ReportPath)!;
            Assert.Equal(ReportStatus.Cancelled, Assert.Single(reports.Recent(20)).Status);
            if (close) return;
            Assert.True(view.FreeBox.IsEnabled);
            var turn = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
            Assert.Contains("Cancelled by the operator", turn.Notice, StringComparison.Ordinal);
            Assert.False(turn.HasAnswer);
            await Draft(view, "Can I continue?");
            Assert.True(view.SendButton.IsEnabled);
        });

    [Fact]
    public Task ASpentBudgetDisablesSendAndNamesTheNextUtcReset() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.DailyRuns, "1");
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await FirstTurn(view);
            await Draft(view, "Could you say more?");
            Assert.False(view.SendButton.IsEnabled);
            Assert.Contains("analyst.daily_runs: 1", view.BlockerBox.Text, StringComparison.Ordinal);
            Assert.Contains("2026-11-30 00:00 UTC", view.BlockerBox.Text, StringComparison.Ordinal);
            await view.SendAsync();
            Assert.Equal(1, fixture.ProvidersBuilt);
        });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task MissingOrPrunedHistoryRequiresANewConversationInsteadOfSending(bool pruned) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            long id = 42;
            if (pruned) id = fixture.AddReport("An earlier synthetic question.", "An old answer.");
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await view.SelectConversationAsync(id);
            await Draft(view, "A follow-up after retention?");
            if (pruned)
            {
                view.ConsentBox.IsChecked = true;
                Assert.True(view.SendButton.IsEnabled);
                using (var reports = AnalystReportStore.Open(fixture.ReportPath))
                    reports.Prune(Now.AddDays(91));
            }
            await view.SendAsync();
            Assert.Contains("retention removed its turns. Start a new conversation.", view.RetentionNotice.Text, StringComparison.Ordinal);
            Assert.False(view.SendButton.IsEnabled);
            Assert.Equal(0, fixture.ProvidersBuilt);
            Assert.Empty(fixture.Service.Conversations(50).Recent);
        });

    [Fact]
    public Task ChangedHistoryRefreshesThePreviewWithoutSending() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await FirstTurn(view);
            await Draft(view, "Was there IIS evidence too?");
            var original = view.QuestionPreview.Text;
            var id = Assert.Single(fixture.Service.Conversations(50).Recent).Id;
            fixture.AddReport("Concurrent synthetic question.", "Concurrent synthetic opinion.", id);

            await view.SendAsync();
            Assert.Equal(1, fixture.ProvidersBuilt);
            Assert.Contains("The conversation changed since the preview", view.OperationText.Text, StringComparison.Ordinal);
            Assert.True(view.PreviewPanel.IsExpanded);
            Assert.NotEqual(original, view.QuestionPreview.Text);
            Assert.Contains("Concurrent synthetic opinion.", view.QuestionPreview.Text, StringComparison.Ordinal);
            Assert.Equal(2, fixture.Service.Turns(id).Count);
            Assert.True(view.SendButton.IsEnabled);
        });

    [Fact]
    public Task SiteTemplatePrefillsButOnlySendsTheNumericIdInTheInterfaceLanguage() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.Set(AnalystSettings.Language, "\"es\"");
            using var window = fixture.Window(spanish: true);
            var view = window.Value;
            await view.LoadAsync();
            view.ConsentBox.IsChecked = true;
            Click(Chip(view, "site-attacks"));
            view.SiteBox.Text = "shop.example";
            await view.PreviewReady;
            Assert.False(view.SendButton.IsEnabled);
            Assert.Empty(fixture.Provider.Started);
            view.SiteBox.Text = "0042";
            await view.PreviewReady;
            Assert.Contains("Para el sitio de IIS 42", view.FreeBox.Text, StringComparison.Ordinal);
            Assert.Empty(fixture.Provider.Started);
            await view.SendAsync();
            var sent = Assert.Single(fixture.Provider.Started).FirstMessage;
            Assert.Contains("Para el sitio de IIS 42", sent, StringComparison.Ordinal);
            Assert.DoesNotContain("shop.example", sent, StringComparison.Ordinal);
        });

    [Fact]
    public Task OpeningFromASourcePrefillsInvestigateAndWaitsForSend() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var owner = new Window();
            owner.Show();
            try
            {
                AnalystWindow? view = null;
                AnalystWindow.Open(owner, "203.0.113.7", () => view = fixture.Create());
                Assert.NotNull(view);
                await view.LoadAsync();
                Assert.Equal("203.0.113.7", view.TargetBox.Text);
                Assert.Equal("Investigate 203.0.113.7.", view.FreeBox.Text);
                Assert.True(Chip(view, "investigate-target").IsChecked);
                Assert.False(view.SendButton.IsEnabled);
                Assert.Empty(fixture.Provider.Started);
                view.TargetBox.Text = "203.0.113.1/24";
                await view.PreviewReady;
                Assert.False(view.SendButton.IsEnabled);
                await Draft(view, "Is this retained? " + TestKey);
                Assert.False(view.FreeBox.Text.Contains(TestKey, StringComparison.Ordinal));
                Assert.Contains("[redacted]", view.QuestionPreview.Text, StringComparison.Ordinal);
            }
            finally { owner.Close(); }
        });

    /// <summary>The right-click on a local port: the exposure guide is chosen, and nothing leaves until Send.</summary>
    [Fact]
    public Task OpeningWithAGuideChoosesItAndWaitsForSend() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var owner = new Window();
            owner.Show();
            try
            {
                AnalystWindow? view = null;
                AnalystWindow.Open(owner, null, "host-health", () => view = fixture.Create());
                Assert.NotNull(view);
                await view.LoadAsync();
                Assert.True(Chip(view, "host-health").IsChecked);
                Assert.StartsWith("Using the host facts:", view.FreeBox.Text, StringComparison.Ordinal);
                Assert.False(view.SendButton.IsEnabled);
                Assert.Empty(fixture.Provider.Started);

                // A second right-click on a source brings the same window forward with that source.
                AnalystWindow.Open(owner, "203.0.113.7", null, () => throw new InvalidOperationException("A second window."));
                await view.PreviewReady;
                Assert.True(Chip(view, "investigate-target").IsChecked);
                Assert.Equal("203.0.113.7", view.TargetBox.Text);

                // And one on a site of the attack map, with that site and the map's range.
                AnalystWindow.Open(owner, null, "site-attacks", () => throw new InvalidOperationException("A second window."), (7, "7d"));
                await view.PreviewReady;
                Assert.True(Chip(view, "site-attacks").IsChecked);
                Assert.StartsWith("For IIS site 7, over the last 7d:", view.FreeBox.Text, StringComparison.Ordinal);
                Assert.Empty(fixture.Provider.Started);
            }
            finally { owner.Close(); }
        });

    /// <summary>The attack map hands over its own range, so the question is about what the operator was looking at.</summary>
    [Fact]
    public Task OpeningFromASiteKeepsTheMapsRangeInANewWindow() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            Assert.Equal(AnalystQuestions.Ranges, Enum.GetValues<AttackRange>().Select(StoredAttackBoard.Name));
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var owner = new Window();
            owner.Show();
            try
            {
                AnalystWindow? view = null;
                AnalystWindow.Open(owner, null, "site-attacks", () => view = fixture.Create(), (7, StoredAttackBoard.Name(AttackRange.Month)));
                Assert.NotNull(view);
                await view.LoadAsync();
                Assert.True(Chip(view, "site-attacks").IsChecked);
                Assert.Equal(("7", "30d"), (view.SiteBox.Text, (string)view.Ranges.SelectedItem));
                Assert.StartsWith("For IIS site 7, over the last 30d:", view.FreeBox.Text, StringComparison.Ordinal);
                Assert.Empty(fixture.Provider.Started);
            }
            finally { owner.Close(); }
        });

    [Fact]
    public Task LegacyDigestsAppearAsOneTurnAndReadingDoesNotMigrateTheStore() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            fixture.SeedSchemaOne();
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await Layout(view);
            Assert.Contains(Descendants<TextBlock>(view.ConversationsGrid), item => item.Text == "Digest");
            Assert.Contains(Descendants<TextBlock>(view.ConversationsGrid), item => item.Text.Contains("1 turn(s)", StringComparison.Ordinal));
            view.ConversationsGrid.SelectedIndex = 0;
            await view.LoadAsync();
            var turn = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
            Assert.Equal("Your question, turn 1", turn.QuestionName);
            Assert.Equal("Legacy synthetic opinion.", turn.Answer);
            Assert.False(view.ConsentBox.IsChecked);
            Assert.Equal(1L, fixture.ReportSchema());
            Assert.Equal(0, fixture.ProvidersBuilt);
        });

    [Fact]
    public Task ConversationsFilterUsesCleanedTitlesAndDoesNotChangeTheOpenTranscript() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var older = fixture.AddReport("older synthetic question", "An older opinion.");
            fixture.Clock.Now = Now.AddMinutes(1);
            fixture.AddReport("newer \u001b[33m " + TestKey + new string('x', 90), "A newer opinion.");
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await Layout(view);
            var first = Assert.Single(Descendants<TextBlock>(view.ConversationsGrid),
                item => item.Text.StartsWith("newer", StringComparison.Ordinal));
            Assert.InRange(first.Text.Length, 1, 80);
            Assert.DoesNotContain('\u001b', first.Text);
            Assert.False(first.Text.Contains(TestKey, StringComparison.Ordinal));
            await view.SelectConversationAsync(older);
            view.ConversationFilter.Text = "newer";
            Assert.Single(view.ConversationsGrid.Items.Cast<object>());
            var turn = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
            Assert.Equal("An older opinion.", turn.Answer);
        });

    /// <summary>A daily review without its readings says so in the chat, its footer, the list and a copy (ADR 0010, amendment 15).</summary>
    [Fact]
    public Task ADailyReviewWithoutItsReadingsSaysSoEverywhereItIsShown() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var id = fixture.AddUnreadDailyReview("| Open ports | FINE |");
            using var window = fixture.Window();
            var view = window.Value;
            await view.LoadAsync();
            await view.SelectConversationAsync(id);
            await Layout(view);

            var turn = Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>()));
            Assert.True(turn.IsPartial);
            Assert.StartsWith("DAILY REVIEW NOT FULLY READ. This notice is from WPShield, not from the model.", turn.Partial, StringComparison.Ordinal);
            Assert.Contains("completed, readings missing", turn.Footer, StringComparison.Ordinal);
            Assert.Contains(Descendants<TextBlock>(view.ConversationsGrid), block => block.Text.Contains("readings missing", StringComparison.Ordinal));

            Click(Assert.Single(Descendants<Button>(view.Transcript), button => Equals(button.Content, "Copy answer")));
            Assert.StartsWith(ReportRenderer.Label(false) + Environment.NewLine + "DAILY REVIEW NOT FULLY READ", fixture.Clipboard, StringComparison.Ordinal);
        });

    [Theory]
    [InlineData(false, "Hide conversations", "Show conversations")]
    [InlineData(true, "Ocultar conversaciones", "Mostrar conversaciones")]
    public Task HidingTheConversationsGivesTheirSpaceToTheChatAndIsRemembered(bool spanish, string hide, string show) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            using (var window = fixture.Window(spanish))
            {
                var view = window.Value;
                await view.LoadAsync();
                await Layout(view);
                var (list, chat) = (view.ConversationsPanel.ActualWidth, view.Transcript.ActualWidth);
                Assert.True(list >= 210);
                Assert.Equal(hide, AutomationProperties.GetName(view.ConversationsToggle));
                Assert.False(view.CompactNewButton.IsVisible);

                Click(view.ConversationsToggle);
                await Layout(view);
                Assert.False(view.ConversationsPanel.IsVisible);
                Assert.InRange(view.Transcript.ActualWidth, chat + list + 11, chat + list + 13);
                Assert.Equal(show, AutomationProperties.GetName(view.ConversationsToggle));
                Assert.True(view.ConversationsToggle.IsVisible);

                Click(view.ConversationsToggle);
                await Layout(view);
                Assert.Equal(chat, view.Transcript.ActualWidth, 1);
                Assert.Equal(list, view.ConversationsPanel.ActualWidth, 1);
                Click(view.ConversationsToggle);
            }

            using (var window = fixture.Window(spanish))
            {
                await Layout(window.Value);
                Assert.False(window.Value.ConversationsPanel.IsVisible);
                Assert.Equal(show, AutomationProperties.GetName(window.Value.ConversationsToggle));
                Click(window.Value.ConversationsToggle);
            }

            using (var window = fixture.Window(spanish))
                Assert.True(window.Value.ConversationsPanel.IsVisible);
        });

    [Fact]
    public Task WithTheConversationsHiddenANewOneCanStartAndTheFilterBringsTheListBack() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new Fixture { Key = TestKey };
            fixture.Enable();
            var saved = fixture.AddReport("a synthetic question", "A saved opinion.");
            using (var window = fixture.Window())
            {
                var view = window.Value;
                await view.LoadAsync();
                await view.SelectConversationAsync(saved);
                Click(view.ConversationsToggle);
                await Layout(view);
                Assert.Equal("A saved opinion.", Assert.IsType<AnalystChatTurn>(Assert.Single(view.Transcript.Items.Cast<object>())).Answer);

                Assert.True(view.CompactNewButton.IsVisible);
                Assert.True(view.CompactNewButton.IsEnabled);
                Click(view.CompactNewButton);
                await view.PreviewReady;
                Assert.Equal("New conversation", view.ConversationTitle.Text);
                Assert.Empty(view.Transcript.Items);
                Assert.False(view.ConversationsPanel.IsVisible);

                view.FocusFilter();
                Assert.True(view.ConversationsPanel.IsVisible);
                Assert.Same(view.ConversationFilter, FocusManager.GetFocusedElement(view));
            }

            using (var window = fixture.Window())
                Assert.False(window.Value.ConversationsPanel.IsVisible);
        });

    private static async Task FirstTurn(AnalystWindow view)
    {
        await Draft(view, "First synthetic question?");
        view.ConsentBox.IsChecked = true;
        Assert.True(view.SendButton.IsEnabled);
        await view.SendAsync();
    }

    private static async Task Draft(AnalystWindow view, string value)
    {
        view.FreeBox.Text = value;
        await view.PreviewReady;
    }

    private static ToggleButton Chip(AnalystWindow view, string id) =>
        view.TemplateChips.Children.OfType<ToggleButton>().Single(button => Equals(button.Tag, id));

    private static void Click(ButtonBase button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    private static async Task Layout(AnalystWindow view) =>
        await view.Dispatcher.InvokeAsync(view.UpdateLayout, DispatcherPriority.ApplicationIdle);

    private static IEnumerable<T> Descendants<T>(DependencyObject root) where T : DependencyObject
    {
        if (root is T match) yield return match;
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
            foreach (var child in Descendants<T>(VisualTreeHelper.GetChild(root, i)))
                yield return child;
    }

    private sealed class Fixture : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("wpshield-analyst-chat-");

        public string Store => Path.Combine(directory.FullName, EvidenceStore.FileName);
        public string ReportPath => AnalystReportStore.PathBeside(Store);
        public bool Elevated { get; set; } = true;
        public string? Key { get; set; }
        public MemoryAnalystKeys Keys { get; } = new();
        public int ProvidersBuilt { get; private set; }
        public FixtureClock Clock { get; } = new();
        public SimulatedProvider Provider { get; set; } = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", "A synthetic opinion."));
        public string? Clipboard { get; private set; }
        public Window? KeySettings { get; private set; }
        public AnalystService Service { get; }

        public Fixture(bool create = true)
        {
            if (create) using (EvidenceStore.OpenForWriting(Store)) { }
            Service = new AnalystService(new AnalystHost(Store, () => Elevated, name => name == "RELAY_API_KEY" ? Key : null,
                _ => false, Clock, (_, _) =>
                {
                    ProvidersBuilt++;
                    return Provider;
                })
            { Keys = Keys }, Store);
        }

        public void Set(string key, string json)
        {
            using var store = EvidenceStore.OpenForWriting(Store);
            new EvidenceSettings(store).Set(key, json, "test-operator", "synthetic fixture");
        }

        public void Enable()
        {
            Set(AnalystSettings.Enabled, "true");
            Set(AnalystSettings.Provider, "\"relay\"");
            Set(AnalystSettings.RelayUrl, "\"https://relay.example\"");
        }

        /// <summary>A completed daily review that made none of its readings, as a model that skipped them would leave it.</summary>
        public long AddUnreadDailyReview(string answer)
        {
            using var store = AnalystReportStore.Open(ReportPath);
            var report = store.Begin(new(Clock.Now, "simulated", false, "simulated", AnalystRole.Daily, "24h", null, "en"));
            store.Finish(report, new(Clock.Now, ReportStatus.Completed, Text: answer));
            return store.Get(report)!.ConversationId;
        }

        public long AddReport(string question, string answer, long? id = null)
        {
            using var store = AnalystReportStore.Open(ReportPath);
            var report = store.Begin(new(Clock.Now, "simulated", false, "simulated", AnalystRole.Ask, null, question, "en"), id);
            store.Finish(report, new(Clock.Now, ReportStatus.Completed, Text: answer));
            return store.Get(report)!.ConversationId;
        }

        public AnalystWindow Create(bool spanish = false) => new(spanish, Service, text => Clipboard = text,
            () => KeySettings = new Window { Title = "Synthetic key settings", Width = 260, Height = 110 },
            new GridPreferences(Path.Combine(directory.FullName, "grids.json")));

        public OpenWindow Window(bool spanish = false) => new(Create(spanish));

        public void Dispose() => DesktopDispatcher.DeleteFixture(directory);

        public void SeedSchemaOne()
        {
            using var connection = new SqliteConnection($"Data Source={ReportPath};Pooling=False");
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                PRAGMA user_version=1;
                CREATE TABLE reports(id INTEGER PRIMARY KEY, started_ts INTEGER, finished_ts INTEGER,
                    provider TEXT, operator_pays INTEGER, model TEXT, answered_by TEXT, role TEXT, subject TEXT,
                    question TEXT, language TEXT, status TEXT, stop_reason TEXT, bound TEXT, refusal_category TEXT,
                    refusal_explanation TEXT, fell_back INTEGER, input_tokens INTEGER, output_tokens INTEGER, error TEXT,
                    text TEXT, text_truncated INTEGER);
                CREATE TABLE tool_calls(report_id INTEGER, seq INTEGER, name TEXT, arguments TEXT, is_error INTEGER);
                INSERT INTO reports VALUES (4,$time,$time,'simulated',0,'simulated','simulated','digest','24h',
                    NULL,'en','completed','end_turn',NULL,NULL,NULL,0,123,45,NULL,'Legacy synthetic opinion.',0);
                """;
            command.Parameters.AddWithValue("$time", Now.ToUnixTimeMilliseconds());
            command.ExecuteNonQuery();
        }

        public long ReportSchema()
        {
            using var connection = new SqliteConnection($"Data Source={ReportPath};Mode=ReadOnly;Pooling=False");
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA user_version;";
            return (long)command.ExecuteScalar()!;
        }
    }

    private sealed class FixtureClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = AnalystWindowTests.Now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class OpenWindow : IDisposable
    {
        private bool closed;
        public OpenWindow(AnalystWindow window)
        {
            Value = window;
            window.Show();
        }

        public AnalystWindow Value { get; }

        public void Dispose()
        {
            if (closed) return;
            closed = true;
            Value.Close();
        }
    }
}
