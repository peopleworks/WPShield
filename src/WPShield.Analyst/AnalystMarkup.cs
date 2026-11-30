using System.Globalization;
using System.Text.RegularExpressions;

namespace WPShield.Analyst;

internal enum AnalystInlineStyle { Text, Bold, Italic, Code }

/// <summary>A table column's alignment: what the separator row's colons state, or inferred from the cells.</summary>
internal enum AnalystColumnAlign { Left, Center, Right }

internal static partial class AnalystMarkup
{
    internal sealed record Inline(string Text, AnalystInlineStyle Style = AnalystInlineStyle.Text);

    internal sealed record Line(int Index, IReadOnlyList<Inline> Runs, bool Verbatim = false)
    {
        internal string Text => string.Concat(Runs.Select(run => run.Text));
    }

    internal abstract record Block
    {
        private protected Block() { }
    }

    internal sealed record Heading(int Level, Line Line) : Block;
    internal sealed record Paragraph(IReadOnlyList<Line> Lines) : Block;
    internal sealed record Item(int? Number, Line Line);
    internal sealed record List(bool Ordered, IReadOnlyList<Item> Items) : Block;
    internal sealed record Row(int Index, IReadOnlyList<Line> Cells);
    internal sealed record Table(Row Header, int SeparatorIndex, IReadOnlyList<Row> Rows, IReadOnlyList<AnalystColumnAlign> Alignments) : Block;

    private const int MaxColumns = 8;
    private const int MaxRows = 40;
    private const int MaxCellChars = 200;
    private enum DelimiterKind { Bold, Star, Underscore, Code }

    // Both renderers take their source from the bounded report text. This parser never cleans or redacts it.
    internal static IReadOnlyList<Block> Parse(string source)
    {
        if (source.Length == 0) return [];
        var lines = source.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').Split('\n');
        var blocks = new List<Block>();
        var paragraph = new List<Line>();
        var paragraphIsBlank = false;
        List<Item>? items = null;
        var fence = (Marker: '\0', Length: 0);

        for (var index = 0; index < lines.Length;)
        {
            var raw = lines[index];
            var trimmed = raw.AsSpan().TrimStart();
            if (fence.Length > 0)
            {
                var length = Leading(trimmed, fence.Marker);
                if (length >= fence.Length && trimmed[length..].Trim().IsEmpty) fence = default;
                AddLine(new(index++, [new(raw)], Verbatim: true));
            }
            else if (!trimmed.IsEmpty && trimmed[0] is '`' or '~' && Leading(trimmed, trimmed[0]) is >= 3 and var length)
            {
                fence = (trimmed[0], length);
                AddLine(new(index++, [new(raw)], Verbatim: true));
            }
            else if (!trimmed.IsEmpty && (trimmed[0] == '>' || IsRule(trimmed)))
            {
                AddLine(new(index++, [new(raw)], Verbatim: true));
            }
            else if (index + 1 < lines.Length && raw.Contains('|') && lines[index + 1].Contains('|') &&
                     Cells(lines[index + 1]).All(SeparatorCell))
            {
                Flush();
                var start = index;
                index += 2;
                while (index < lines.Length && lines[index].Contains('|')) index++;
                var table = ParseTable(lines, start, index);
                if (table is not null) blocks.Add(table);
                else blocks.Add(new Paragraph(Enumerable.Range(start, index - start)
                    .Select(i => new Line(i, [new(lines[i])], Verbatim: true)).ToArray()));
            }
            else if (Leading(trimmed, '#') is >= 1 and <= 3 and var level && trimmed.Length > level && trimmed[level] == ' ')
            {
                Flush();
                blocks.Add(new Heading(level, new(index++, Inlines(trimmed[(level + 1)..].ToString()))));
            }
            else if (ListPrefix(trimmed, out var number) is > 0 and var prefix)
            {
                if (items is null || (items[0].Number is not null) != (number is not null))
                {
                    Flush();
                    items = [];
                }
                items.Add(new(number, new(index++, Inlines(trimmed[prefix..].ToString()))));
            }
            else
            {
                AddLine(new(index++, Inlines(raw)));
            }
        }

        Flush();
        return blocks;

        void AddLine(Line line)
        {
            var blank = line.Runs.All(run => string.IsNullOrWhiteSpace(run.Text));
            if (items is not null || (paragraph.Count > 0 && paragraphIsBlank != blank)) Flush();
            paragraphIsBlank = blank;
            paragraph.Add(line);
        }

        void Flush()
        {
            if (items is not null)
            {
                blocks.Add(new List(items[0].Number is not null, items.ToArray()));
                items = null;
            }
            if (paragraph.Count == 0) return;
            blocks.Add(new Paragraph(paragraph.ToArray()));
            paragraph.Clear();
        }
    }

    internal static IReadOnlyList<Inline> Inlines(string text)
    {
        var tokens = InlineTokens().Matches(text);
        if (tokens.Count == 0) return [new(text)];
        var next = new int[tokens.Count];
        var closer = new int[4];
        Array.Fill(closer, -1);
        for (var i = tokens.Count - 1; i >= 0; i--)
        {
            var token = tokens[i];
            if (Delimiter(token) is not { } kind) continue;
            next[i] = closer[(int)kind];
            var before = token.Index - 1;
            var after = token.Index + token.Length;
            if (before >= 0 && !char.IsWhiteSpace(text[before]) &&
                (kind != DelimiterKind.Underscore || after == text.Length || !char.IsLetterOrDigit(text[after])))
                closer[(int)kind] = i;
        }

        var runs = new List<Inline>();
        var start = 0;
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (Delimiter(token) is not { } kind || next[i] < 0) continue;
            var content = token.Index + token.Length;
            var end = tokens[next[i]];
            if (content == end.Index || char.IsWhiteSpace(text[content]) ||
                (kind == DelimiterKind.Underscore && token.Index > 0 && char.IsLetterOrDigit(text[token.Index - 1]))) continue;
            if (token.Index > start) runs.Add(new(text[start..token.Index]));
            runs.Add(new(text[content..end.Index], kind switch
            {
                DelimiterKind.Bold => AnalystInlineStyle.Bold,
                DelimiterKind.Code => AnalystInlineStyle.Code,
                _ => AnalystInlineStyle.Italic
            }));
            start = end.Index + end.Length;
            i = next[i];
        }
        if (start < text.Length) runs.Add(new(text[start..]));
        return runs;
    }

    private static DelimiterKind? Delimiter(Match token) => token.ValueSpan switch
    {
        "**" => DelimiterKind.Bold,
        "*" => DelimiterKind.Star,
        "_" => DelimiterKind.Underscore,
        "`" => DelimiterKind.Code,
        _ => null
    };

    private static Table? ParseTable(string[] lines, int start, int end)
    {
        if (end - start - 2 > MaxRows) return null;
        var header = Cells(lines[start]);
        if (header.Length is < 1 or > MaxColumns || Cells(lines[start + 1]).Length != header.Length)
            return null;

        var rows = new List<Row>();
        for (var index = start; index < end; index++)
        {
            var cells = index == start ? header : Cells(lines[index]);
            if (cells.Length != header.Length || cells.Any(cell => cell.Length > MaxCellChars)) return null;
            if (index != start + 1) rows.Add(new(index, cells.Select(cell => new Line(index, Inlines(cell))).ToArray()));
        }
        var body = rows.Skip(1).ToArray();
        var alignments = Cells(lines[start + 1]).Select((cell, column) => Alignment(cell) ?? Inferred(body, column)).ToArray();
        return new(rows[0], start + 1, body, alignments);
    }

    /// <summary>The alignment a separator cell states (<c>:---</c>, <c>---:</c>, <c>:---:</c>), or null when it states none.</summary>
    private static AnalystColumnAlign? Alignment(string cell) => (cell.StartsWith(':'), cell.Length > 1 && cell.EndsWith(':')) switch
    {
        (true, true) => AnalystColumnAlign.Center,
        (false, true) => AnalystColumnAlign.Right,
        (true, false) => AnalystColumnAlign.Left,
        _ => null
    };

    /// <summary>A column with no stated alignment is right-aligned when every non-empty cell is a number.</summary>
    private static AnalystColumnAlign Inferred(IReadOnlyList<Row> body, int column)
    {
        var values = body.Select(row => row.Cells[column].Text.Trim()).Where(value => value.Length > 0).ToArray();
        return values.Length > 0 && values.All(LooksNumeric) ? AnalystColumnAlign.Right : AnalystColumnAlign.Left;
    }

    /// <summary>
    /// A count, an amount or a percentage, in English or Spanish notation, and nothing else. Deliberately strict:
    /// <c>203.0.113.21</c> is an address, not the 203,011,321 a Spanish number parser reads in it.
    /// </summary>
    internal static bool LooksNumeric(string value) => NumericCell().IsMatch(value);

    [GeneratedRegex(@"^[+-]?(?:\d{1,3}([.,   ])\d{3}(?:\1\d{3})*|\d+)(?:[.,]\d+)?\s?%?$", RegexOptions.CultureInvariant)]
    private static partial Regex NumericCell();

    private static string[] Cells(string line)
    {
        var text = line.AsSpan().Trim();
        if (text.StartsWith("|")) text = text[1..];
        if (text.EndsWith("|")) text = text[..^1];
        return text.ToString().Split('|').Select(cell => cell.Trim()).ToArray();
    }

    private static bool SeparatorCell(string cell)
    {
        var value = cell.AsSpan();
        if (value.StartsWith(":")) value = value[1..];
        if (value.EndsWith(":")) value = value[..^1];
        return value.Length >= 3 && Leading(value, '-') == value.Length;
    }

    private static int Leading(ReadOnlySpan<char> value, char marker)
    {
        var length = 0;
        while (length < value.Length && value[length] == marker) length++;
        return length;
    }

    private static int ListPrefix(ReadOnlySpan<char> line, out int? number)
    {
        number = null;
        if (line.Length > 2 && line[0] is '-' or '*' or '•' && line[1] == ' ') return 2;
        var digits = 0;
        while (digits < line.Length && char.IsAsciiDigit(line[digits])) digits++;
        if (digits > 0 && digits + 2 < line.Length && line[digits] is '.' or ')' && line[digits + 1] == ' ' &&
            int.TryParse(line[..digits], NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) && parsed > 0)
        {
            number = parsed;
            return digits + 2;
        }
        return 0;
    }

    private static bool IsRule(ReadOnlySpan<char> line)
    {
        var marker = line[0];
        if (marker is not ('*' or '-' or '_')) return false;
        var count = 0;
        foreach (var character in line)
        {
            if (character == marker) count++;
            else if (!char.IsWhiteSpace(character)) return false;
        }
        return count >= 3;
    }

    [GeneratedRegex(@"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\((?:[^()]|\([^()]*\))*\)|<(?:[!?/]|[A-Za-z])[^<>]*>|https?://[^\s<>`]+|\*+|_+|`+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InlineTokens();
}
