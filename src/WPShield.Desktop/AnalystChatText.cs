using System.Collections.ObjectModel;
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Windows;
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
        var answer = report.Status is ReportStatus.Completed or ReportStatus.Truncated ? Lines(report.Text) : "";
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

    internal FlowDocument Document(string answer)
    {
        var document = new FlowDocument { PagePadding = new Thickness(0) };
        var highlighted = new HashSet<int>();
        var (_, count) = ReportRenderer.Mark(answer, spanish, highlighted);
        if (count > 0)
            document.Blocks.Add(new Paragraph(new Run(L(
                "Highlighted lines may loosen protection. Check them against the evidence; do not apply them from this answer.",
                "Las líneas resaltadas pueden aflojar la protección. Contrástalas con la evidencia; no las apliques desde esta respuesta.")))
            { Margin = new Thickness(0, 3, 0, 4), FontWeight = FontWeights.SemiBold });

        Paragraph? paragraph = null;
        List? list = null;
        var lines = answer.Split('\n');
        for (var index = 0; index < lines.Length; index++)
        {
            var line = lines[index];
            if (string.IsNullOrWhiteSpace(line))
            {
                paragraph = null;
                list = null;
                continue;
            }
            var (style, body, number) = ListLine(line);
            var run = new Run(body);
            if (highlighted.Contains(index))
            {
                run.Background = Brushes.Moccasin;
                run.FontWeight = FontWeights.SemiBold;
            }
            if (style != TextMarkerStyle.None)
            {
                if (list?.MarkerStyle != style || (style == TextMarkerStyle.Decimal && number != list.StartIndex + list.ListItems.Count))
                {
                    list = new List { MarkerStyle = style, StartIndex = number, Margin = new Thickness(0, 2, 0, 3), Padding = new Thickness(24, 0, 0, 0) };
                    document.Blocks.Add(list);
                }
                list.ListItems.Add(new ListItem(new Paragraph(run) { Margin = new Thickness(0) }));
                paragraph = null;
                continue;
            }
            list = null;
            if (paragraph is null)
            {
                paragraph = new Paragraph { Margin = new Thickness(0, 2, 0, 4) };
                document.Blocks.Add(paragraph);
            }
            else paragraph.Inlines.Add(new LineBreak());
            paragraph.Inlines.Add(run);
        }
        return document;
    }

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

    private static (TextMarkerStyle Style, string Body, int Number) ListLine(string line)
    {
        var trimmed = line.TrimStart();
        if (trimmed.Length > 2 && trimmed[0] is '-' or '*' or '•' && trimmed[1] == ' ')
            return (TextMarkerStyle.Disc, trimmed[2..], 1);
        var dot = trimmed.IndexOf(". ", StringComparison.Ordinal);
        if (dot is > 0 and <= 3 && int.TryParse(trimmed.AsSpan(0, dot), NumberStyles.None, CultureInfo.InvariantCulture, out var item) && item > 0)
            return (TextMarkerStyle.Decimal, trimmed[(dot + 2)..], item);
        return (TextMarkerStyle.None, line, 1);
    }
}
