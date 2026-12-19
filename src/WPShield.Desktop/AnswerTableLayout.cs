using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;

namespace WPShield.Desktop;

/// <summary>
/// The column widths of an analyst answer's tables, laid out the way a browser lays out a table: each column first
/// gets what its longest word needs, so an address, a time or a number never breaks in the middle, and the rest of
/// the width goes to the columns whose text is longer than that. When even that does not fit, a header's words break
/// in two, never one letter per line, before the data's do.
/// </summary>
/// <remarks>
/// <para>
/// WPF reads a star-sized <see cref="TableColumn"/> width as a share of 100, not of the sum of the stars. Weights
/// that summed to less than 100 left the last column only the remainder: on a real answer with eight columns it got
/// 4% of the table, and its text broke at every letter. The stars drawn before the first layout now sum to 100.
/// </para>
/// <para>
/// The widths are set again whenever the reader's width changes, which a column's width never does: the table
/// grows taller, not wider, so setting them cannot set them off again.
/// </para>
/// </remarks>
internal static class AnswerTableLayout
{
    /// <summary>Cell padding (8 + 8) and a pixel of rounding.</summary>
    internal const double CellChrome = 17;

    /// <summary>
    /// What a column needs: the width of its longest word, the width of its longest cell on one line, and the narrowest
    /// it can be with its data whole and its header's longest word broken in two.
    /// </summary>
    internal readonly record struct Need(double Minimum, double Preferred, double BodyMinimum);

    /// <summary>One run of a cell's text, styled as it is drawn.</summary>
    internal sealed record Piece(string Text, FontWeight Weight, FontStyle Style, bool Code);

    /// <summary>
    /// A table's cells by column, the header first, kept on the table so it can be measured once its reader has a font
    /// and a width.
    /// </summary>
    internal sealed class Source(IReadOnlyList<IReadOnlyList<IReadOnlyList<Piece>>> columns)
    {
        private (double Size, double Dip, Need[] Needs)? measured;

        internal IReadOnlyList<IReadOnlyList<IReadOnlyList<Piece>>> Columns { get; } = columns;

        internal Need[] Measure(FontFamily family, double size, double dip)
        {
            if (measured is { } known && known.Size == size && known.Dip == dip) return known.Needs;
            var needs = Columns.Select(cells => Column(cells, family, size, dip)).ToArray();
            measured = (size, dip, needs);
            return needs;
        }

        private static Need Column(IReadOnlyList<IReadOnlyList<Piece>> cells, FontFamily family, double size, double dip)
        {
            double minimum = 0, body = 0, header = 0, preferred = 0;
            for (var index = 0; index < cells.Count; index++)
            {
                double line = 0;
                foreach (var piece in cells[index])
                {
                    var face = new Typeface(piece.Code ? AnalystChatText.Palette.Code : family, piece.Style, piece.Weight, FontStretches.Normal);
                    line += Width(piece.Text, face, size, dip);
                    foreach (var word in piece.Text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                    {
                        var width = Width(word, face, size, dip);
                        minimum = Math.Max(minimum, width);
                        if (index > 0) body = Math.Max(body, width);
                        else header = Math.Max(header, width);
                    }
                }
                preferred = Math.Max(preferred, line);
            }
            return new(minimum + CellChrome, Math.Max(minimum, preferred) + CellChrome, Math.Max(body, header / 2) + CellChrome);
        }

        private static double Width(string text, Typeface face, double size, double dip) =>
            text.Length == 0 ? 0 : new FormattedText(text, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, face, size,
                Brushes.Black, dip).WidthIncludingTrailingWhitespace;
    }

    /// <summary>
    /// The widths for <paramref name="available"/> pixels. A table that fits is drawn at its natural width; one that
    /// does not gives every column its longest word first and shares the rest by how much more each needs. Without
    /// room for every word, a header's longest word may break in two first; without room even for that, every column
    /// scales down from there.
    /// </summary>
    internal static double[] Widths(IReadOnlyList<Need> columns, double available)
    {
        if (columns.Sum(column => column.Preferred) <= available) return columns.Select(column => column.Preferred).ToArray();
        if (Share(columns.Select(column => column.Minimum).ToArray()) is { } whole) return whole;
        if (Share(columns.Select(column => Math.Min(column.BodyMinimum, column.Minimum)).ToArray()) is { } body) return body;
        var smallest = columns.Sum(column => column.BodyMinimum);
        return columns.Select(column => smallest > 0 ? column.BodyMinimum * Math.Max(available, 0) / smallest : 0).ToArray();

        double[]? Share(double[] floor)
        {
            var minimum = floor.Sum();
            if (minimum > available) return null;
            var wanted = columns.Select((column, i) => column.Preferred - floor[i]).ToArray();
            var total = wanted.Sum();
            return total <= 0 ? floor : floor.Select((width, i) => width + (available - minimum) * wanted[i] / total).ToArray();
        }
    }

    /// <summary>Lays out the reader's tables now and whenever its width changes.</summary>
    internal static void Attach(RichTextBox reader)
    {
        reader.SizeChanged += (_, e) =>
        {
            if (e.WidthChanged) Fit(reader);
        };
        reader.Loaded += (_, _) => Fit(reader);
    }

    internal static void Fit(RichTextBox reader)
    {
        var document = reader.Document;
        // Not ViewportWidth: while the reader shrinks, it still reports the old, wider viewport.
        var width = reader.ActualWidth - reader.Padding.Left - reader.Padding.Right - reader.BorderThickness.Left - reader.BorderThickness.Right;
        if (width <= 0) return;
        var dip = VisualTreeHelper.GetDpi(reader).PixelsPerDip;
        foreach (var table in Tables(document.Blocks))
        {
            if (table.Tag is not Source source || source.Columns.Count != table.Columns.Count) continue;
            // The document's padding, the table's own border and margin, and a few pixels the reader keeps for its caret.
            var available = width - document.PagePadding.Left - document.PagePadding.Right - table.BorderThickness.Left -
                table.BorderThickness.Right - table.Margin.Left - table.Margin.Right - 6;
            var widths = Widths(source.Measure(document.FontFamily, document.FontSize, dip), available);
            for (var i = 0; i < widths.Length; i++) table.Columns[i].Width = new GridLength(Math.Max(1, Math.Floor(widths[i])));
        }
    }

    private static IEnumerable<Table> Tables(BlockCollection blocks)
    {
        foreach (var block in blocks)
        {
            if (block is Table table) yield return table;
            else if (block is Section section)
                foreach (var nested in Tables(section.Blocks))
                    yield return nested;
        }
    }
}
