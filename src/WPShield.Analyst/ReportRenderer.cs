using System.Globalization;
using System.Text.RegularExpressions;
using WPShield.Evidence;

namespace WPShield.Analyst;

/// <summary>
/// Prints a stored report. Always from the stored row, so what the console shows and what the store
/// keeps cannot differ, and always under the label that says what it is: an opinion, not evidence.
/// </summary>
internal static partial class ReportRenderer
{
    public static string Label(bool spanish) => spanish ? "Análisis de IA: opinión, no evidencia" : "AI analysis: opinion, not evidence";

    public static void Render(AnalystReport report, TextWriter output) => Render(report, (line, _) => output.WriteLine(line));

    public static void Render(AnalystReport report, Action<string, bool> write)
    {
        var es = report.Spanish;
        write(Label(es), false);
        if (Notice(report, es) is { } partial)
        {
            write(partial, false);
            write("", false);
        }
        Header(report, line => write(line, false));

        var marked = new HashSet<int>();
        var (lines, loosening) = Mark(report.Text, es, marked);
        if (loosening > 0)
        {
            write(LooseningNotice(loosening, es), false);
            write("", false);
        }
        for (var i = 0; i < lines.Count; i++) write(lines[i], marked.Contains(i));
        Footer(report, line => write(line, false));
    }

    internal static void Header(AnalystReport report, Action<string> write)
    {
        var es = report.Spanish;
        void Line(string text = "") => write(text);
        Line(Heading(report));
        Line(es ? $"Conversación #{report.ConversationId}, turno {report.Turn}."
            : $"Conversation #{report.ConversationId}, turn {report.Turn}.");
        Line(es
            ? $"Proveedor: {report.Provider}. Modelo pedido: {report.Model}; contestó: {report.AnsweredBy ?? "ninguno"}{(report.FellBack ? " (modelo de respaldo)" : "")}."
            : $"Provider: {report.Provider}. Model asked: {report.Model}; answered by: {report.AnsweredBy ?? "none"}{(report.FellBack ? " (fallback model)" : "")}.");
        Line(es
            ? $"Estado: {report.Status}{Reason(report)}. {N(report.InputTokens)} tokens de entrada y {N(report.OutputTokens)} de salida{(report.OperatorPays ? "" : " (costo contado como cero)")}. {report.ToolCalls.Count} llamadas a herramientas."
            : $"Status: {report.Status}{Reason(report)}. {N(report.InputTokens)} input and {N(report.OutputTokens)} output tokens{(report.OperatorPays ? "" : " (cost counted as zero)")}. {report.ToolCalls.Count} tool calls.");
        Line();

        foreach (var line in Outcome(report)) Line(line);
    }

    internal static void Footer(AnalystReport report, Action<string> write)
    {
        var es = report.Spanish;
        void Line(string text = "") => write(text);
        if (report.TextTruncated)
            Line(es ? "[El texto se cortó en 64 KB al guardarlo.]" : "[The text was cut at 64 KB when it was stored.]");

        if (report.ToolCalls.Count > 0)
        {
            Line();
            Line(es ? "Llamadas a herramientas (solo lectura):" : "Tool calls (read-only):");
            foreach (var call in report.ToolCalls)
                Line($"  {call.Sequence}. {call.Name} {call.Arguments}{(call.IsError ? (es ? "  -> error" : "  -> error") : "")}");
        }

        // A long report leaves only its end on the screen.
        if (report.Status == ReportStatus.Partial)
        {
            Line();
            Line(es ? "Análisis parcial: lea el aviso de WPShield al principio del informe." : "Partial analysis: read WPShield's notice at the top of the report.");
        }
        else if (DailyNotice(report, es) is not null)
        {
            Line();
            Line(es ? "Revisión diaria incompleta: lea el aviso de WPShield al principio del informe." : "Daily review not fully read: read WPShield's notice at the top of the report.");
        }
    }

    /// <summary>
    /// WPShield's own notice for a partial analysis, or null. Every view of the answer carries it, including a
    /// copy. Built only from what the store recorded, never from the model's text.
    /// </summary>
    public static string? PartialNotice(AnalystReport report, bool es)
    {
        if (report.Status != ReportStatus.Partial) return null;
        var calls = report.ToolCalls.Count;
        var notice = es
            ? $"ANÁLISIS PARCIAL. Este aviso es de WPShield, no del modelo. La ejecución usó las {calls} consultas permitidas ({AnalystSettings.MaxToolCalls}), así que la respuesta se basa solo en lo que alcanzó a leer. Puede faltar evidencia que cambie sus conclusiones: no dé por revisado ni por seguro nada de lo que no menciona."
            : $"PARTIAL ANALYSIS. This notice is from WPShield, not from the model. The run used all {calls} of its tool calls ({AnalystSettings.MaxToolCalls}), so the answer is based only on what it had read by then. Evidence that would change its conclusions may be missing: do not take anything it leaves out as checked or safe.";
        return report.StopReason == "max_tokens"
            ? notice + (es ? " Además, la respuesta se cortó al llegar al límite de salida." : " The answer was also cut off at the output limit.")
            : notice;
    }

    /// <summary>
    /// WPShield's own notice for a daily review that never got some of its readings, or null (ADR 0010, amendment 15). Built
    /// only from the calls the store recorded, never from the model's text, so a table that says FINE about an area nobody
    /// read is contradicted above it in every view.
    /// </summary>
    public static string? DailyNotice(AnalystReport report, bool es)
    {
        var gaps = DailyEvidence.Shown(report);
        if (gaps.Count == 0) return null;
        var readings = string.Join(", ", gaps.Select(gap => gap.Reading.Tool + (es
            ? gap.Failed ? " (falló)" : " (no se hizo)"
            : gap.Failed ? " (failed)" : " (not made)")));
        var areas = string.Join("; ", DailyEvidence.UncheckedAreas(gaps, es));
        var planned = AnalystPrompts.DailyPlan.Count;
        return es
            ? $"REVISIÓN DIARIA INCOMPLETA. Este aviso es de WPShield, no del modelo. {gaps.Count} de sus {planned} lecturas no respondieron: {readings}. Estas áreas no se comprobaron del todo, diga lo que diga la tabla: {areas}. Lea BIEN en ellas como SIN DATOS."
            : $"DAILY REVIEW NOT FULLY READ. This notice is from WPShield, not from the model. {gaps.Count} of its {planned} readings did not answer: {readings}. These areas were not fully checked, whatever the table says: {areas}. Read FINE there as UNKNOWN.";
    }

    /// <summary>Every notice of WPShield's own that goes above an answer, in every view and in a copy: partial, then daily.</summary>
    public static string? Notice(AnalystReport report, bool es)
    {
        string[] notices = [.. new[] { PartialNotice(report, es), DailyNotice(report, es) }.OfType<string>()];
        return notices.Length == 0 ? null : string.Join(Environment.NewLine + Environment.NewLine, notices);
    }

    internal static string LooseningNotice(int count, bool es) => es
        ? $"{count} línea(s) de abajo recomiendan aflojar la protección. Es justo lo que pediría un texto inyectado en la evidencia: compruébelas usted contra la evidencia y nunca las aplique desde este informe."
        : $"{count} line(s) below recommend loosening protection. That is exactly what text injected into the evidence would ask for: check each against the evidence yourself, and never apply one from this report.";

    /// <summary>One line per report, for <c>wpshield analyst reports</c>.</summary>
    public static string Summary(AnalystReport report) =>
        $"#{report.Id,-5} {Time(report.Started)}  {report.Role,-11} {report.Status,-10} {report.Provider,-9} " +
        $"{N(report.InputTokens),9} in  {Subject(report)}" +
        (DailyEvidence.Shown(report) is { Count: > 0 } gaps ? $"  [{gaps.Count} of {AnalystPrompts.DailyPlan.Count} readings missing]" : "");

    public static string Summary(AnalystConversationSummary conversation, bool spanish)
    {
        var question = ShortSubject(conversation.FirstQuestion ?? (spanish ? "(pregunta sin registrar)" : "(no question recorded)"));
        var line = $"#{conversation.Id,-5} {Time(conversation.Started)}  {conversation.TurnCount} " +
            (spanish ? "turno(s)" : "turn(s)") + $"  {conversation.LatestStatus,-10} {question}" +
            (conversation.MissingReadings ? spanish ? " [Faltan lecturas de la revisión diaria.]" : " [Daily review readings missing.]" : "");
        return conversation.EarlierTurnsRemoved
            ? line + (spanish ? " [Se eliminaron turnos anteriores.]" : " [Earlier turns were removed.]")
            : line;
    }

    private static string Heading(AnalystReport report)
    {
        var es = report.Spanish;
        var what = report.Role switch
        {
            "digest" => es ? $"resumen de las últimas {report.Subject}" : $"digest of the last {report.Subject}",
            "daily" => es ? $"revisión diaria, últimas {report.Subject}" : $"daily review, last {report.Subject}",
            "investigate" => es ? $"investigación de {report.Subject}" : $"investigation of {report.Subject}",
            _ => es ? "pregunta" : "question"
        };
        var heading = $"#{report.Id} - {what} - {Time(report.Started)}";
        return report.Question is null ? heading : heading + Environment.NewLine + (es ? "Pregunta: " : "Question: ") + report.Question;
    }

    private static string Subject(AnalystReport report)
    {
        var subject = report.Role == "ask" ? report.Question ?? "" : report.Subject ?? "";
        return ShortSubject(subject);
    }

    private static string ShortSubject(string subject) => subject.Length <= 80 ? subject : subject[..77] + "...";

    private static string Reason(AnalystReport report) => report.StopReason is null ? "" : $" ({report.StopReason})";

    private static IEnumerable<string> Outcome(AnalystReport report)
    {
        var es = report.Spanish;
        switch (report.Status)
        {
            case ReportStatus.Completed:
            case ReportStatus.Partial: // Its notice comes before the header, in every view.
                yield break;
            case ReportStatus.Refused:
                yield return es
                    ? $"El modelo se negó a contestar (categoría: {report.RefusalCategory ?? "ninguna"}). Es una negativa, no un informe vacío: no se concluyó nada."
                    : $"The model declined this request (category: {report.RefusalCategory ?? "none given"}). This is a refusal, not an empty report: nothing was concluded.";
                if (report.RefusalExplanation is { } explanation) yield return (es ? "Explicación: " : "Explanation: ") + explanation;
                break;
            case ReportStatus.Truncated:
                yield return es
                    ? $"La respuesta se cortó en el límite de {report.Bound}: lo que sigue está incompleto."
                    : $"The answer was cut off at the bound of {report.Bound}: what follows is incomplete.";
                break;
            case ReportStatus.Stopped:
                yield return (es ? "Detenido por un límite: " : "Stopped by a bound: ") + report.Bound;
                if (report.Error is { } stopped) yield return stopped;
                break;
            case ReportStatus.Running:
                yield return es
                    ? "Esta ejecución no terminó: el proceso acabó antes de registrar cómo terminó. No es un análisis."
                    : "This run did not finish: the process ended before it recorded an outcome. It is not an analysis.";
                break;
            default:
                if (report.Bound is { } bound) yield return (es ? "Límite: " : "Bound: ") + bound;
                yield return report.Error ?? (es ? "La ejecución falló." : "The run failed.");
                break;
        }
        yield return "";
    }

    /// <summary>
    /// Marks every line that recommends loosening protection. A line the model marked keeps its marker
    /// and is flagged; a line that names a setting or wording whose change can loosen protection is
    /// flagged even though the model did not mark it, because the case that matters - the model writing
    /// under the influence of injected text - is the case where it will not.
    /// </summary>
    internal static (List<string> Lines, int Loosening) Mark(string text, bool spanish, ISet<int>? marked = null)
    {
        var lines = new List<string>();
        var count = 0;
        if (text.Length == 0) return (lines, 0);
        foreach (var line in text.Split('\n'))
        {
            var warning = Warning(line, spanish);
            if (warning is not null)
            {
                count++;
                marked?.Add(lines.Count);
            }
            lines.Add(warning + line);
        }
        return (lines, count);
    }

    internal static IReadOnlyDictionary<int, string> MarkFormatted(IReadOnlyList<AnalystMarkup.Block> blocks, bool spanish)
    {
        var marked = new Dictionary<int, string>();
        foreach (var block in blocks)
        {
            switch (block)
            {
                case AnalystMarkup.Heading heading:
                    Scan(heading.Line);
                    break;
                case AnalystMarkup.Paragraph paragraph:
                    foreach (var line in paragraph.Lines) Scan(line);
                    break;
                case AnalystMarkup.List list:
                    foreach (var item in list.Items) Scan(item.Line);
                    break;
                case AnalystMarkup.Table table:
                    ScanRow(table.Header);
                    foreach (var row in table.Rows) ScanRow(row);
                    break;
            }
        }
        return marked;

        void Scan(AnalystMarkup.Line line)
        {
            var body = line.Verbatim ? string.Concat(AnalystMarkup.Inlines(line.Text).Select(run => run.Text)) : line.Text;
            if (Warning(body, spanish) is { } warning) marked.Add(line.Index, warning);
        }

        void ScanRow(AnalystMarkup.Row row)
        {
            var parts = row.Cells.Select(cell => cell.Text).ToArray();
            if (parts.Any(OwnMarker)) marked.Add(row.Index, "!! ");
            else if (Warning(string.Join(" | ", parts), spanish) is { } warning) marked.Add(row.Index, warning);
        }
    }

    private static bool OwnMarker(string line)
    {
        var body = ListPrefix().Replace(line, "");
        return body.StartsWith(AnalystPrompts.LooseningMarker(false), StringComparison.OrdinalIgnoreCase) ||
            body.StartsWith(AnalystPrompts.LooseningMarker(true), StringComparison.OrdinalIgnoreCase);
    }

    private static string? Warning(string line, bool spanish) => OwnMarker(line) ? "!! " :
        MayLoosen().IsMatch(line) ? (spanish ? "[puede aflojar la protección: compruébelo] " : "[may loosen protection: check it] ") : null;

    private static string N(long value) => value.ToString("N0", CultureInfo.InvariantCulture);

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";

    [GeneratedRegex(@"^\s*(?:[-*•]|\d{1,2}[.)])?\s*")]
    private static partial Regex ListPrefix();

    [GeneratedRegex(@"\bdefense\.[a-z0-9_.]+|\bhttp\.unwatched_sites|\ballow[- ]?list|\bwhite[- ]?list|\bunblock|\bexempt|\blista (?:de permitid|blanca)|\bdesbloque|\beximi|\bexent|\b(?:disable|turn off|switch off|stop|desactiv\w*|deshabilit\w*|apag\w*|deten\w*)\b[^\n]{0,60}\b(?:sensor|collector|recolector|service|servicio|evidence|evidencia|monitor)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MayLoosen();
}
