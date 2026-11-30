using Spectre.Console;
using WPShield.Analyst;

namespace WPShield.Cli.Analyst;

internal sealed class AnalystConsoleReport(TextWriter output, IAnsiConsole? console, Func<string, string> redact)
{
    internal void Progress(string line)
    {
        if (console is null) output.WriteLine(line);
        else WriteLine(redact(line));
    }

    internal void Render(AnalystReport report)
    {
        if (console is null)
        {
            ReportRenderer.Render(report, output);
            return;
        }

        var spanish = report.Spanish;
        var blocks = AnalystMarkup.Parse(redact(report.Text));
        var warnings = ReportRenderer.MarkFormatted(blocks, spanish);

        console.Write(new Panel(new Text(ReportRenderer.Label(spanish), new Style(decoration: Decoration.Bold))));
        ReportRenderer.Header(report, line => WriteLine(redact(line)));
        if (warnings.Count > 0)
        {
            WriteLine(ReportRenderer.LooseningNotice(warnings.Count, spanish));
            WriteLine("");
        }

        foreach (var block in blocks)
        {
            switch (block)
            {
                case AnalystMarkup.Heading heading:
                    Write(heading.Line, rootStyle: "bold underline");
                    break;
                case AnalystMarkup.Paragraph paragraph:
                    foreach (var line in paragraph.Lines) Write(line);
                    break;
                case AnalystMarkup.List list:
                    foreach (var item in list.Items)
                        Write(item.Line, item.Number is { } number ? $"{number}. " : "• ");
                    break;
                case AnalystMarkup.Table table:
                    var rendered = new Table().Border(TableBorder.Square);
                    foreach (var cell in Row(table.Header, "bold")) rendered.AddColumn(new TableColumn(cell));
                    foreach (var row in table.Rows) rendered.AddRow(Row(row, null));
                    console.Write(rendered);
                    break;
            }
        }

        ReportRenderer.Footer(report, line => WriteLine(redact(line)));

        void Write(AnalystMarkup.Line line, string prefix = "", string? rootStyle = null)
        {
            var warning = warnings.GetValueOrDefault(line.Index);
            console.Write(new Markup(Styled(Markup.Escape(prefix) + Format(line, warning), RowStyle(rootStyle, warning)) + "\n"));
        }

        Markup[] Row(AnalystMarkup.Row row, string? rootStyle)
        {
            var warning = warnings.GetValueOrDefault(row.Index);
            return row.Cells.Select((cell, index) => new Markup(
                Styled(Format(cell, index == 0 ? warning : null), RowStyle(rootStyle, warning)))).ToArray();
        }
    }

    private void WriteLine(string source)
    {
        foreach (var line in source.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            console!.Write(new Text(Clean(line) + "\n"));
    }

    private static string Format(AnalystMarkup.Line line, string? warning) =>
        Markup.Escape(warning ?? "") + string.Concat(line.Runs.Select(run => Styled(Markup.Escape(Clean(run.Text)), run.Style switch
        {
            AnalystInlineStyle.Bold => "bold",
            AnalystInlineStyle.Italic => "italic",
            AnalystInlineStyle.Code => "underline",
            _ => null
        })));

    private static string? RowStyle(string? rootStyle, string? warning) =>
        warning is null ? rootStyle : rootStyle is null ? "black on yellow" : rootStyle + " black on yellow";

    private static string Styled(string escaped, string? style) => style is null ? escaped : $"[{style}]{escaped}[/]";

    private static string Clean(string text) => text == "-" ? text : ReportText.Line(text, text.Length);
}
