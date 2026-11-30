namespace WPShield.Analyst.Tests;

public sealed class AnalystMarkupTests
{
    [Fact]
    public void TheClosedFormatParsesEachBlockAndInlineWithItsSourceLine()
    {
        const string source = """
            # One
            ## Two
            ### Three
            Plain **bold** *italic* _again_ `code`.
            - first
              * second
            • third
            1. fourth
               2) fifth
            | Source | Count |
            |---|:---:|
            | 203.0.113.7 | **42** |
            """;

        Assert.Collection(AnalystMarkup.Parse(source),
            block => Heading(block, 1, 0, "One"),
            block => Heading(block, 2, 1, "Two"),
            block => Heading(block, 3, 2, "Three"),
            block =>
            {
                var line = Assert.Single(Assert.IsType<AnalystMarkup.Paragraph>(block).Lines);
                Assert.Equal(3, line.Index);
                Assert.Equal("Plain bold italic again code.", line.Text);
                Assert.Equal(
                    [("bold", AnalystInlineStyle.Bold), ("italic", AnalystInlineStyle.Italic),
                        ("again", AnalystInlineStyle.Italic), ("code", AnalystInlineStyle.Code)],
                    line.Runs.Where(run => run.Style != AnalystInlineStyle.Text).Select(run => (run.Text, run.Style)));
            },
            block => Items(block, false, [4, 5, 6], ["first", "second", "third"], [null, null, null]),
            block => Items(block, true, [7, 8], ["fourth", "fifth"], [1, 2]),
            block =>
            {
                var table = Assert.IsType<AnalystMarkup.Table>(block);
                Assert.Equal(9, table.Header.Index);
                Assert.Equal(10, table.SeparatorIndex);
                Assert.Equal(["Source", "Count"], table.Header.Cells.Select(cell => cell.Text));
                var row = Assert.Single(table.Rows);
                Assert.Equal(11, row.Index);
                Assert.Equal(["203.0.113.7", "42"], row.Cells.Select(cell => cell.Text));
                Assert.Equal(AnalystInlineStyle.Bold, Assert.Single(row.Cells[1].Runs).Style);
            });
    }

    [Theory]
    [InlineData("Open **bold, *italic, _another and `code")]
    [InlineData("[**literal**](https://link.example/path(test)) ![_literal_](https://image.example)")]
    [InlineData("<span title=\"**literal**\"></span>")]
    [InlineData("Visit https://link.example/some_path_name/a*bold* and keep the URL.")]
    [InlineData("> **literal quote**\n---\n* * *")]
    [InlineData("```text\n# literal\n- **literal**\n| A | B |\n|---|---|\n```")]
    public void UnsupportedSyntaxAndUnclosedMarkersStayLiteral(string source)
    {
        var lines = Assert.Single(AnalystMarkup.Parse(source).Cast<AnalystMarkup.Paragraph>()).Lines;
        Assert.Equal(source.Split('\n'), lines.Select(line => line.Text));
        Assert.All(lines.SelectMany(line => line.Runs), run => Assert.Equal(AnalystInlineStyle.Text, run.Style));
    }

    [Theory]
    [InlineData(9, 1, 1)]
    [InlineData(2, 41, 1)]
    [InlineData(2, 1, 201)]
    public void ATableBeyondAnyBoundFallsBackWithEverySourceLineIntact(int columns, int rows, int cellLength)
    {
        var source = new[] { Row("Heading"), Row("---") }.Concat(Enumerable.Repeat(Row(new string('x', cellLength)), rows)).ToArray();

        AssertFallback(source);

        string Row(string cell) => "|" + string.Join('|', Enumerable.Repeat(cell, columns)) + "|";
    }

    [Fact]
    public void ANameContainingAPipeCannotShiftAValueUnderTheWrongHeading()
    {
        AssertFallback(["| Source | Count |", "|---|---|", "| ordinary | 2 |", "| account|alias | 42 |", "| another | 51 |"]);
    }

    [Fact]
    public void AColumnTakesTheAlignmentItsSeparatorStatesAndOtherwiseNumbersGoRight()
    {
        const string source = """
            | Source | Count | Share | Note | Centre |
            |---|---|---:|:---|:---:|
            | 203.0.113.21 | 1.284 | 14,5 % | 42 | x |
            | 192.0.2.63 | 69 | 12.5 % | a | y |
            """;

        var table = Assert.IsType<AnalystMarkup.Table>(Assert.Single(AnalystMarkup.Parse(source)));

        Assert.Equal([AnalystColumnAlign.Left, AnalystColumnAlign.Right, AnalystColumnAlign.Right, AnalystColumnAlign.Left,
            AnalystColumnAlign.Center], table.Alignments);
    }

    [Theory]
    [InlineData("80", true)]
    [InlineData("1,284", true)]
    [InlineData("1.284", true)]
    [InlineData("1 284", true)]
    [InlineData("14,5 %", true)]
    [InlineData("12.5%", true)]
    [InlineData("-3", true)]
    [InlineData("203.0.113.21", false)]
    [InlineData("192.0.2.0/24", false)]
    [InlineData("2026-11-27", false)]
    [InlineData("10:53", false)]
    [InlineData("4624 events", false)]
    [InlineData("", false)]
    public void OnlyACountAnAmountOrAPercentageLooksNumericNeverAnAddress(string value, bool numeric) =>
        Assert.Equal(numeric, AnalystMarkup.LooksNumeric(value));
    [Fact]
    public void EverySourceLineBelongsToJustOneBlockIncludingBlankLinesAndTheSeparator()
    {
        const string source = "# A\r\n\r\nParagraph\r\n- item\r\n\r\n| Head |\r\n|---|\r\n| body |\r\n";
        var blocks = AnalystMarkup.Parse(source);

        Assert.Equal(Enumerable.Range(0, 9), blocks.SelectMany(Indices));

        static IEnumerable<int> Indices(AnalystMarkup.Block block) => block switch
        {
            AnalystMarkup.Heading heading => [heading.Line.Index],
            AnalystMarkup.Paragraph paragraph => paragraph.Lines.Select(line => line.Index),
            AnalystMarkup.List list => list.Items.Select(item => item.Line.Index),
            AnalystMarkup.Table table => new[] { table.Header.Index, table.SeparatorIndex }.Concat(table.Rows.Select(row => row.Index)),
            _ => throw new InvalidOperationException()
        };
    }

    private static void AssertFallback(string[] source)
    {
        var paragraph = Assert.IsType<AnalystMarkup.Paragraph>(Assert.Single(AnalystMarkup.Parse(string.Join('\n', source))));
        Assert.Equal(source, paragraph.Lines.Select(line => line.Text));
        Assert.Equal(Enumerable.Range(0, source.Length), paragraph.Lines.Select(line => line.Index));
        Assert.All(paragraph.Lines.SelectMany(line => line.Runs), run => Assert.Equal(AnalystInlineStyle.Text, run.Style));
    }

    private static void Heading(AnalystMarkup.Block block, int level, int index, string title)
    {
        var heading = Assert.IsType<AnalystMarkup.Heading>(block);
        Assert.Equal((level, index, title), (heading.Level, heading.Line.Index, heading.Line.Text));
    }

    private static void Items(AnalystMarkup.Block block, bool ordered, int[] indices, string[] texts, int?[] numbers)
    {
        var list = Assert.IsType<AnalystMarkup.List>(block);
        Assert.Equal(ordered, list.Ordered);
        Assert.Equal(indices, list.Items.Select(item => item.Line.Index));
        Assert.Equal(texts, list.Items.Select(item => item.Line.Text));
        Assert.Equal(numbers, list.Items.Select(item => item.Number));
    }
}
