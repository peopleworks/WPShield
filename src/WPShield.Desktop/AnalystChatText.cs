using System.Collections.ObjectModel;
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using ModelContextProtocol.Server;
using WPShield.Analyst;
using WPShield.Cli;
using WPShield.Cli.Mcp;

namespace WPShield.Desktop;

internal sealed record AnalystChatTurn(string Question, string QuestionName, string AnswerName, string OpinionLabel, string CopyLabel,
    string Answer, string Notice, string Footer, ObservableCollection<string> Tools)
{
    public bool HasAnswer => Answer.Length > 0;
}

internal sealed class AnalystChatText(AnalystService service, bool spanish)
{
    private const int MaxLines = 2048;
    private const int MaxLineLength = 1024;
    private static readonly HashSet<string> ToolNames = typeof(WPShieldMcpTools).GetMethods(BindingFlags.Instance | BindingFlags.Public)
        .Select(method => method.GetCustomAttribute<McpServerToolAttribute>())
        .Where(attribute => attribute is { ReadOnly: true, Destructive: false })
        .Select(attribute => attribute!.Name).OfType<string>().ToHashSet(StringComparer.Ordinal);

    internal string Line(string? raw, int limit) => Clean(service.Redact(raw ?? ""), limit);

    internal string Lines(string? raw, int limit = MaxLineLength)
    {
        var lines = service.Redact(raw ?? "").Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').Split('\n', MaxLines + 1);
        var safe = string.Join("\n", lines.Take(MaxLines).Select(line => Clean(line, limit)));
        return lines.Length > MaxLines ? safe + "\n" + L("[Display shortened.]", "[Vista abreviada.]") : safe;
    }

    internal string Tool(string name, string arguments)
    {
        var tool = ToolNames.Contains(name) ? name : L("tool", "herramienta");
        try
        {
            // Decode escaped strings before redacting. A partial JSON value is not safe to reuse.
            using var json = JsonDocument.Parse(arguments, new JsonDocumentOptions { MaxDepth = 16 });
            if (json.RootElement.ValueKind == JsonValueKind.Object)
            {
                var summary = string.Join(", ", json.RootElement.EnumerateObject().Take(5)
                    .Select(property => $"{property.Name}: {Value(property.Value)}"));
                return summary.Length > 0 ? tool + " · " + Line(summary, 80) : tool;
            }
        }
        catch (JsonException)
        {
        }
        return tool + " · " + L("arguments omitted", "argumentos omitidos");

        static string? Value(JsonElement value) => value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.Array or JsonValueKind.Object => "…",
            _ => value.GetRawText()
        };
    }

    internal AnalystChatTurn Pending(string question, int turn) => new(Lines(question),
        L($"Your question, turn {turn}", $"Tu pregunta, turno {turn}"), "", "", "", "", "", "", []);

    internal AnalystChatTurn Stored(AnalystReport report)
    {
        var question = report.Question ?? report.Role switch
        {
            "digest" when report.Subject is { } range => L($"Write the digest for the last {range}.", $"Escribe el resumen de las últimas {range}."),
            "investigate" when report.Subject is { } target => L($"Investigate {target}.", $"Investiga {target}."),
            _ => Role(report.Role)
        };
        var duration = report.Finished is { } finished ? (finished - report.Started).ToString(@"mm\:ss", CultureInfo.InvariantCulture) : "—";
        var model = report.AnsweredBy is { } answeredBy ? Line(answeredBy, 100) : L("no model answered", "ningún modelo respondió");
        var outcome = Status(report.Status);
        var tools = report.ToolCalls.Take(AnalystRunner.MaxToolCalls).Select(call => Tool(call.Name, call.Arguments));
        var answer = report.Status is ReportStatus.Completed or ReportStatus.Truncated ? service.Redact(report.Text) : "";
        var notice = report.Status switch
        {
            ReportStatus.Completed when report.TextTruncated => L("The saved answer was shortened.", "La respuesta guardada se acortó."),
            ReportStatus.Completed => "",
            ReportStatus.Refused => string.Join(" ", new[]
            {
                L("The model declined this request.", "El modelo se negó a responder."),
                Line(report.RefusalCategory, 60), Line(report.RefusalExplanation, 500)
            }.Where(part => part.Length > 0)),
            ReportStatus.Cancelled => L("Cancelled by the operator.", "El operador canceló la ejecución."),
            ReportStatus.TimedOut => L("The analysis reached its time limit.", "El análisis alcanzó el límite de tiempo."),
            ReportStatus.Running => L("No final outcome has been recorded.", "Todavía no se registró un resultado final."),
            ReportStatus.Truncated => L("The answer is incomplete: it reached the output limit.", "La respuesta está incompleta: alcanzó el límite de salida."),
            ReportStatus.Stopped => L("Stopped by a limit: ", "Se detuvo por un límite: ") + Line(report.Bound ?? report.Error, 400),
            _ => L("The analysis failed.", "Falló el análisis.") + " " + Line(report.Error ?? report.StopReason, 400)
        };
        return new(Lines(question), L($"Your question, turn {report.Turn}", $"Tu pregunta, turno {report.Turn}"),
            L($"Analyst opinion, turn {report.Turn}", $"Opinión del analista, turno {report.Turn}"),
            ReportRenderer.Label(spanish), L("Copy answer", "Copiar respuesta"), answer, notice,
            L($"{model} · {outcome} · {N(report.InputTokens)} in / {N(report.OutputTokens)} out tokens · {report.ToolCalls.Count} tool calls · {duration}",
              $"{model} · {outcome} · {N(report.InputTokens)} tokens de entrada / {N(report.OutputTokens)} de salida · {report.ToolCalls.Count} llamadas · {duration}"),
            new(tools));
    }

    internal string AnswerSource(string answer) => string.Join("\n", service.Redact(answer).Split('\n').Select(CleanAnswerRun));

    internal FrameworkElement Answer(string source, string automationName, Func<FlowDocument, string, RichTextBox> createReader)
    {
        var blocks = AnalystMarkup.Parse(source).ToArray();
        var warnings = ReportRenderer.MarkFormatted(blocks, spanish);
        var coverage = Array.FindLastIndex(blocks, block => NamedHeading(block, AnalystPrompts.Coverage));
        if (coverage < 0) return createReader(Document(blocks, warnings, announce: true), automationName);

        var heading = (AnalystMarkup.Heading)blocks[coverage];
        var next = Array.FindIndex(blocks, coverage + 1, block => block is AnalystMarkup.Heading title && title.Level <= heading.Level);
        if (next < 0) next = blocks.Length;
        var details = blocks[(coverage + 1)..next];
        var lists = details.OfType<AnalystMarkup.List>().ToArray();
        var gapCount = lists.Length > 0 && details.All(block => block is AnalystMarkup.List || Blank(block))
            ? lists.Sum(list => list.Items.Count) : (int?)null;
        var header = CleanAnswerRun(heading.Line.Text.Trim());
        if (gapCount is { } count)
            header += count == 1 ? L(" (1 coverage gap)", " (1 brecha de cobertura)")
                : L($" ({N(count)} coverage gaps)", $" ({N(count)} brechas de cobertura)");
        var panel = new StackPanel();
        panel.Children.Add(createReader(Document(blocks[..coverage], warnings, announce: true), automationName));
        panel.Children.Add(new Expander
        {
            Header = header,
            Margin = new Thickness(0, 3, 0, 3),
            Content = createReader(Document(details, warnings), header)
        });
        if (next < blocks.Length) panel.Children.Add(createReader(Document(blocks[next..], warnings), automationName));
        return panel;
    }

    private FlowDocument Document(IEnumerable<AnalystMarkup.Block> blocks, IReadOnlyDictionary<int, string> warnings, bool announce = false)
    {
        var document = new FlowDocument { PagePadding = new Thickness(0) };
        if (announce && warnings.Count > 0)
            document.Blocks.Add(new Paragraph(new Run(ReportRenderer.LooseningNotice(warnings.Count, spanish)))
            { Margin = new Thickness(0, 3, 0, 4), FontWeight = FontWeights.SemiBold });

        Section? summary = null;
        foreach (var block in blocks)
        {
            if (block is AnalystMarkup.Heading)
            {
                summary = null;
                if (NamedHeading(block, AnalystPrompts.ShortAnswer))
                {
                    summary = new Section
                    {
                        Background = Brushes.Honeydew,
                        Padding = new Thickness(9, 5, 9, 5),
                        Margin = new Thickness(0, 0, 0, 5)
                    };
                    document.Blocks.Add(summary);
                }
            }

            var destination = summary?.Blocks ?? document.Blocks;
            switch (block)
            {
                case AnalystMarkup.Heading heading:
                    var title = new Paragraph { Margin = new Thickness(0, 4, 0, 3), FontWeight = FontWeights.SemiBold, FontSize = HeadingSize(heading.Level) };
                    AddRuns(title, heading.Line, warnings.GetValueOrDefault(heading.Line.Index));
                    destination.Add(title);
                    break;
                case AnalystMarkup.Paragraph paragraph:
                    var body = new Paragraph { Margin = new Thickness(0, 2, 0, 4) };
                    for (var index = 0; index < paragraph.Lines.Count; index++)
                    {
                        var line = paragraph.Lines[index];
                        var warning = warnings.GetValueOrDefault(line.Index);
                        if (index > 0) body.Inlines.Add(new LineBreak());
                        AddRuns(body, line, warning);
                    }
                    destination.Add(body);
                    break;
                case AnalystMarkup.List list:
                    AddList(destination, list, warnings);
                    break;
                case AnalystMarkup.Table table:
                    destination.Add(DrawTable(table, warnings));
                    break;
            }
        }
        return document;
    }

    private static bool Blank(AnalystMarkup.Block block) =>
        block is AnalystMarkup.Paragraph paragraph && paragraph.Lines.All(line => string.IsNullOrWhiteSpace(line.Text));

    private static bool NamedHeading(AnalystMarkup.Block block, Func<bool, string> name) =>
        block is AnalystMarkup.Heading heading &&
        (heading.Line.Text.Trim().Equals(name(false), StringComparison.OrdinalIgnoreCase) ||
         heading.Line.Text.Trim().Equals(name(true), StringComparison.OrdinalIgnoreCase));

    private static void AddList(BlockCollection destination, AnalystMarkup.List list, IReadOnlyDictionary<int, string> warnings)
    {
        List? rendered = null;
        foreach (var item in list.Items)
        {
            if (rendered is null || item.Number is { } number && number != (long)rendered.StartIndex + rendered.ListItems.Count)
            {
                rendered = new List
                {
                    MarkerStyle = list.Ordered ? TextMarkerStyle.Decimal : TextMarkerStyle.Disc,
                    StartIndex = item.Number ?? 1,
                    Margin = new Thickness(0, 2, 0, 3),
                    Padding = new Thickness(24, 0, 0, 0)
                };
                destination.Add(rendered);
            }
            var warning = warnings.GetValueOrDefault(item.Line.Index);
            var paragraph = new Paragraph { Margin = new Thickness(0) };
            if (warning is not null) paragraph.Background = Brushes.Moccasin;
            AddRuns(paragraph, item.Line, warning);
            rendered.ListItems.Add(new ListItem(paragraph));
        }
    }

    private Table DrawTable(AnalystMarkup.Table source, IReadOnlyDictionary<int, string> warnings)
    {
        var table = new Table { CellSpacing = 1, Margin = new Thickness(0, 3, 0, 5) };
        for (var i = 0; i < source.Header.Cells.Count; i++) table.Columns.Add(new TableColumn());
        var group = new TableRowGroup();
        table.RowGroups.Add(group);
        AddRow(source.Header, header: true);
        foreach (var row in source.Rows) AddRow(row, header: false);
        return table;

        void AddRow(AnalystMarkup.Row row, bool header)
        {
            var warning = warnings.GetValueOrDefault(row.Index);
            var rendered = new TableRow { Background = warning is not null ? Brushes.Moccasin : header ? Brushes.Gainsboro : Brushes.White };
            for (var i = 0; i < row.Cells.Count; i++)
            {
                var cell = row.Cells[i];
                var paragraph = new Paragraph
                {
                    Margin = new Thickness(0),
                    FontWeight = header ? FontWeights.SemiBold : FontWeights.Normal,
                    TextAlignment = !header && Numeric(cell.Text) ? TextAlignment.Right : TextAlignment.Left
                };
                AddRuns(paragraph, cell, i == 0 ? warning : null);
                rendered.Cells.Add(new TableCell(paragraph) { Padding = new Thickness(5, 2, 5, 2) });
            }
            group.Rows.Add(rendered);
        }
    }

    private bool Numeric(string value) =>
        decimal.TryParse(value, NumberStyles.Number, CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US"), out _);

    private static void AddRuns(Paragraph paragraph, AnalystMarkup.Line line, string? warning)
    {
        if (warning is not null)
            paragraph.Inlines.Add(new Run(warning) { Background = Brushes.Moccasin, FontWeight = FontWeights.SemiBold });
        foreach (var part in line.Runs)
        {
            var run = new Run(CleanAnswerRun(part.Text));
            if (warning is not null)
            {
                run.Background = Brushes.Moccasin;
                run.FontWeight = FontWeights.SemiBold;
            }
            switch (part.Style)
            {
                case AnalystInlineStyle.Bold:
                    run.FontWeight = FontWeights.Bold;
                    break;
                case AnalystInlineStyle.Italic:
                    run.FontStyle = FontStyles.Italic;
                    break;
                case AnalystInlineStyle.Code:
                    run.FontFamily = new FontFamily("Consolas");
                    break;
            }
            paragraph.Inlines.Add(run);
        }
    }

    private static string CleanAnswerRun(string value) => DisplayText.Clean(value, value.Length);

    private static double HeadingSize(int level) => level switch { 1 => 19.0, 2 => 17.0, _ => 15.0 };

    internal string Role(string? role) => role switch
    {
        "digest" => L("Digest", "Resumen"),
        "investigate" => L("Investigation", "Investigación"),
        _ => L("Question", "Pregunta")
    };

    internal string Status(string status) => status switch
    {
        ReportStatus.Running => L("running", "en curso"),
        ReportStatus.Completed => L("completed", "completado"),
        ReportStatus.Truncated => L("cut off", "incompleto"),
        ReportStatus.Refused => L("refused", "rechazado"),
        ReportStatus.Stopped => L("stopped", "detenido"),
        ReportStatus.TimedOut => L("timed out", "tiempo agotado"),
        ReportStatus.Cancelled => L("cancelled", "cancelado"),
        ReportStatus.Failed => L("failed", "fallido"),
        _ => L("unknown", "desconocido")
    };

    internal string N(long value) => value.ToString("N0", CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US"));

    private string L(string english, string es) => spanish ? es : english;

    private static string Clean(string value, int limit)
    {
        var text = DisplayText.Clean(value, limit);
        return text.Length <= limit ? text : text[..(char.IsHighSurrogate(text[limit - 1]) ? limit - 1 : limit)];
    }

}
