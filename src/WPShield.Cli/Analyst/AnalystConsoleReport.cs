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

        console.Write(new Panel(new Text(ReportRenderer.Label(spanish), new Style(Color.Gold3, decoration: Decoration.Bold)))
            .Border(BoxBorder.Rounded).BorderColor(Color.Gold3));
        if (ReportRenderer.PartialNotice(report, spanish) is { } partial)
            console.Write(new Panel(new Text(partial, new Style(Color.Gold3, decoration: Decoration.Bold)))
                .Border(BoxBorder.Heavy).BorderColor(Color.Gold3).Expand());
        ReportRenderer.Header(report, line => WriteLine(redact(line), Grey));
        if (warnings.Count > 0) WriteLine(ReportRenderer.LooseningNotice(warnings.Count, spanish), new Style(Color.Gold3));
        WriteLine("");

        for (var index = 0; index < blocks.Count; index++)
        {
            // The short answer reads first and alone: its heading becomes the title of a rounded panel around it.
            if (blocks[index] is AnalystMarkup.Heading summary && Named(summary, AnalystPrompts.ShortAnswer))
            {
                var inside = new List<Spectre.Console.Rendering.IRenderable>();
                while (index + 1 < blocks.Count && blocks[index + 1] is not AnalystMarkup.Heading)
                    if (blocks[++index] is not AnalystMarkup.Paragraph blank || !Blank(blank)) inside.AddRange(Draw(blocks[index], newline: false));
                console.Write(new Panel(new Rows(inside))
                    .Header(" " + Styled(Format(summary.Line, warnings.GetValueOrDefault(summary.Line.Index)), "bold teal") + " ")
                    .Border(BoxBorder.Rounded).BorderColor(Color.Teal).Expand());
                WriteLine("");
                continue;
            }
            foreach (var renderable in Draw(blocks[index])) console.Write(renderable);
        }

        WriteLine("");
        ReportRenderer.Footer(report, line => WriteLine(redact(line), Grey));

        IEnumerable<Spectre.Console.Rendering.IRenderable> Draw(AnalystMarkup.Block block, bool newline = true)
        {
            switch (block)
            {
                case AnalystMarkup.Heading heading:
                    yield return new Rule(Styled(Format(heading.Line, warnings.GetValueOrDefault(heading.Line.Index)), "bold teal"))
                        .LeftJustified().RuleStyle("grey");
                    break;
                case AnalystMarkup.Paragraph paragraph:
                    foreach (var line in paragraph.Lines) yield return Line(line, newline: newline);
                    break;
                case AnalystMarkup.List list:
                    foreach (var item in list.Items)
                        yield return Line(item.Line, item.Number is { } number ? $"{number}. " : "• ", newline);
                    break;
                case AnalystMarkup.Table table:
                    var rendered = new Table().Border(TableBorder.Rounded).BorderColor(Color.Grey);
                    var header = Row(table.Header, "bold");
                    for (var column = 0; column < header.Length; column++)
                        rendered.AddColumn(Aligned(new TableColumn(header[column]), table.Alignments[column]));
                    foreach (var row in table.Rows) rendered.AddRow(Row(row, null));
                    yield return rendered;
                    break;
            }
        }

        // Written straight to the console a line needs its newline; inside a panel's Rows it would add an empty row.
        Markup Line(AnalystMarkup.Line line, string prefix = "", bool newline = true)
        {
            var warning = warnings.GetValueOrDefault(line.Index);
            return new Markup(Styled(Markup.Escape(prefix) + Format(line, warning), RowStyle(null, warning)) + (newline ? "\n" : ""));
        }

        Markup[] Row(AnalystMarkup.Row row, string? rootStyle)
        {
            var warning = warnings.GetValueOrDefault(row.Index);
            return row.Cells.Select((cell, index) => new Markup(
                Styled(Format(cell, index == 0 ? warning : null), RowStyle(rootStyle, warning)))).ToArray();
        }
    }

    private static readonly Style Grey = new(Color.Grey);

    private void WriteLine(string source, Style? style = null)
    {
        foreach (var line in source.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            console!.Write(new Text(Clean(line) + "\n", style));
    }

    private static bool Blank(AnalystMarkup.Paragraph paragraph) => paragraph.Lines.All(line => string.IsNullOrWhiteSpace(line.Text));

    private static bool Named(AnalystMarkup.Heading heading, Func<bool, string> name) =>
        heading.Line.Text.Trim().Equals(name(false), StringComparison.OrdinalIgnoreCase) ||
        heading.Line.Text.Trim().Equals(name(true), StringComparison.OrdinalIgnoreCase);

    private static TableColumn Aligned(TableColumn column, AnalystColumnAlign alignment) => alignment switch
    {
        AnalystColumnAlign.Right => column.RightAligned(),
        AnalystColumnAlign.Center => column.Centered(),
        _ => column.LeftAligned()
    };

    private static string Format(AnalystMarkup.Line line, string? warning) =>
        Markup.Escape(warning ?? "") + string.Concat(line.Runs.Select(run => Styled(Markup.Escape(Clean(run.Text)), run.Style switch
        {
            AnalystInlineStyle.Bold => "bold",
            AnalystInlineStyle.Italic => "italic",
            AnalystInlineStyle.Code => "aqua",
            _ => null
        })));

    private static string? RowStyle(string? rootStyle, string? warning) =>
        warning is null ? rootStyle : rootStyle is null ? "black on yellow" : rootStyle + " black on yellow";

    private static string Styled(string escaped, string? style) => style is null ? escaped : $"[{style}]{escaped}[/]";

    private static string Clean(string text) => text == "-" ? text : ReportText.Line(text, text.Length);
}
