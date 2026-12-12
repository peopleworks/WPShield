using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>
/// The colors of the site attack map. Each step is ten times the one before, so one site with thousands of signals
/// does not wash out the rest, and a color means the same count in every range and after every refresh.
/// </summary>
/// <remarks>
/// One hue from light to dark, checked as an ordinal ramp on white (monotone lightness, 2:1 at the light end). Blue on
/// purpose: in this window red is a rule finding or an alert, amber an observation and gray a gap.
/// </remarks>
internal static class HeatScale
{
    internal const int Steps = 5;
    private static readonly Brush[] Fills = [Solid("#84B9F3"), Solid("#519CED"), Solid("#2370CD"), Solid("#1757AC"), Solid("#0E3D7E")];
    internal static readonly Brush Zero = Solid("#E9EFF2");
    internal static readonly Brush Ink = Solid("#152C3D");
    internal static readonly Brush QuietInk = Solid("#476170");
    internal static readonly Brush Gap = Hatch();
    internal static readonly Pen Part = PartPen(Solid("#486475"));
    private static readonly Pen PartOnDark = PartPen(Brushes.White);

    /// <summary>0 for none, then 1 for 1-9, 2 for 10-99, and so on up to <see cref="Steps"/>.</summary>
    internal static int Step(long signals)
    {
        var step = 0;
        for (var left = signals; left > 0 && step < Steps; left /= 10) step++;
        return step;
    }

    internal static Brush Fill(long signals) => Step(signals) is var step and > 0 ? Fills[step - 1] : Zero;

    /// <summary>The ink that reads on a step: dark on the two light ones, white on the rest.</summary>
    internal static Brush InkOn(long signals) => Step(signals) switch { 0 => QuietInk, 1 or 2 => Ink, _ => Brushes.White };

    /// <summary>The dashes that say "read in part", in the ink that shows on the fill.</summary>
    internal static Pen PartOn(long signals) => Step(signals) >= 3 ? PartOnDark : Part;

    /// <summary>What each step covers, for the legend.</summary>
    internal static string Label(int step, CultureInfo culture)
    {
        var low = (long)Math.Pow(10, step - 1);
        return step >= Steps ? low.ToString("N0", culture) + "+" : $"{low.ToString("N0", culture)}–{(low * 10 - 1).ToString("N0", culture)}";
    }

    /// <summary>A count short enough for a cell: 1.2k for 1,234. The tooltip has the exact one.</summary>
    internal static string Compact(long value, CultureInfo culture) => value switch
    {
        < 1_000 => value.ToString(culture),
        < 10_000 => (Math.Floor(value / 100d) / 10).ToString("0.#", culture) + "k",
        < 1_000_000 => (value / 1_000).ToString(culture) + "k",
        _ => (Math.Floor(value / 100_000d) / 10).ToString("0.#", culture) + "M"
    };

    private static SolidColorBrush Solid(string color)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));
        brush.Freeze();
        return brush;
    }

    private static DrawingBrush Hatch()
    {
        var drawing = new GeometryDrawing(null, new Pen(Solid("#A9B8C0"), 1), Geometry.Parse("M -1,5 L 5,-1 M 2,8 L 8,2"));
        var brush = new DrawingBrush(drawing)
        {
            TileMode = TileMode.Tile,
            Viewport = new Rect(0, 0, 6, 6),
            ViewportUnits = BrushMappingMode.Absolute,
            Viewbox = new Rect(0, 0, 6, 6),
            ViewboxUnits = BrushMappingMode.Absolute
        };
        brush.Freeze();
        return brush;
    }

    private static Pen PartPen(Brush ink)
    {
        var pen = new Pen(ink, 1) { DashStyle = new DashStyle([2, 2], 0) };
        pen.Freeze();
        return pen;
    }
}

/// <summary>One cell of the strip, ready to draw and to describe.</summary>
internal sealed record HeatCell(long Signals, WebCellCoverage Coverage, string Description);

/// <summary>One site's cells. Drawn rather than built from elements: sixty sites of thirty cells stay cheap to refresh.</summary>
internal sealed class HeatStrip : FrameworkElement
{
    internal static readonly DependencyProperty CellsProperty = DependencyProperty.Register(nameof(Cells), typeof(IReadOnlyList<HeatCell>),
        typeof(HeatStrip), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    /// <summary>Cells narrower than this carry color only; their numbers are in the tooltip.</summary>
    private const double NumberWidth = 34;
    private readonly ToolTip tip = new() { Placement = PlacementMode.Relative };
    private int hovered = -1;

    internal HeatStrip()
    {
        ToolTipService.SetInitialShowDelay(this, 120);
        ToolTipService.SetShowDuration(this, 60_000);
        tip.PlacementTarget = this;
        ToolTip = tip;
    }

    internal IReadOnlyList<HeatCell>? Cells
    {
        get => (IReadOnlyList<HeatCell>?)GetValue(CellsProperty);
        set => SetValue(CellsProperty, value);
    }

    internal CultureInfo Culture { get; init; } = CultureInfo.InvariantCulture;

    internal string TipText => tip.Content as string ?? "";

    /// <summary>Where cell <paramref name="index"/> of <paramref name="count"/> goes. The axis uses the same geometry.</summary>
    internal static Rect CellAt(int index, int count, Size size)
    {
        var width = size.Width / Math.Max(1, count);
        var gap = width > 10 ? 2 : 1;
        return new(index * width, 0, Math.Max(1, width - gap), Math.Max(1, size.Height));
    }

    protected override void OnRender(DrawingContext drawingContext)
    {
        // White under the cells, whatever the row's own color is: the ramp was checked on white. It also makes the
        // gaps between cells answer the mouse.
        drawingContext.DrawRectangle(Brushes.White, null, new Rect(RenderSize));
        if (Cells is not { Count: > 0 } cells) return;
        var numbers = RenderSize.Width / cells.Count >= NumberWidth;
        for (var i = 0; i < cells.Count; i++)
        {
            var cell = cells[i];
            var place = CellAt(i, cells.Count, RenderSize);
            if (cell.Coverage == WebCellCoverage.None)
            {
                drawingContext.DrawRectangle(HeatScale.Gap, null, place);
                continue;
            }
            var part = cell.Coverage == WebCellCoverage.Partial;
            drawingContext.DrawRoundedRectangle(HeatScale.Fill(cell.Signals), null, place, 2, 2);
            if (part && place is { Width: > 4, Height: > 4 })
                drawingContext.DrawRoundedRectangle(null, HeatScale.PartOn(cell.Signals),
                    new Rect(place.X + 1.5, place.Y + 1.5, place.Width - 3, place.Height - 3), 1, 1);
            if (!numbers) continue;
            var text = new FormattedText(HeatScale.Compact(cell.Signals, Culture), Culture, FlowDirection.LeftToRight,
                new Typeface("Segoe UI"), 11.5, HeatScale.InkOn(cell.Signals), VisualTreeHelper.GetDpi(this).PixelsPerDip);
            if (text.Width <= place.Width - 4)
                drawingContext.DrawText(text, new Point(place.X + (place.Width - text.Width) / 2, (place.Height - text.Height) / 2));
        }
    }

    /// <summary>The cell under a point, or -1.</summary>
    internal int IndexAt(double x) => Cells is { Count: > 0 } cells && ActualWidth > 0 && x >= 0
        ? Math.Min(cells.Count - 1, (int)(x / (ActualWidth / cells.Count))) : -1;

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        Hover(IndexAt(e.GetPosition(this).X));
    }

    internal void Hover(int index)
    {
        if (index < 0 || Cells is not { } cells || index >= cells.Count) return;
        hovered = index;
        tip.Content = cells[index].Description;
        tip.HorizontalOffset = CellAt(index, cells.Count, RenderSize).X;
        tip.VerticalOffset = ActualHeight + 4;
    }

    protected override void OnPropertyChanged(DependencyPropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        // A live refresh under a still pointer must not leave the old count in the tooltip.
        if (e.Property == CellsProperty && hovered >= 0) Hover(hovered);
    }

    protected override AutomationPeer OnCreateAutomationPeer() => new StripPeer(this);

    private sealed class StripPeer(HeatStrip owner) : FrameworkElementAutomationPeer(owner)
    {
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Image;
        protected override string GetClassNameCore() => nameof(HeatStrip);
    }
}

/// <summary>The hours or days above the strips, drawn with the same geometry as the cells below.</summary>
internal sealed class HeatAxis : FrameworkElement
{
    private IReadOnlyList<WebSitePeriod> periods = [];
    private bool daily;

    /// <summary>The column's full name, for the export, the column chooser and a screen reader.</summary>
    internal string Title { get; private set; } = "";

    internal CultureInfo Culture { get; init; } = CultureInfo.InvariantCulture;

    internal void Show(string title, bool byDay, IReadOnlyList<WebSitePeriod> shown)
    {
        (Title, daily, periods) = (title, byDay, shown);
        AutomationProperties.SetName(this, title);
        InvalidateVisual();
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 0 : availableSize.Width, 18);

    protected override void OnRender(DrawingContext drawingContext)
    {
        if (periods.Count == 0 || ActualWidth <= 0) return;
        var labels = periods.Select(period => Text(period.Start)).ToArray();
        // Labels never touch: every one when they fit, or every second, third...
        var step = Math.Max(1, (int)Math.Ceiling((labels.Max(label => label.Width) + 5) / (ActualWidth / periods.Count)));
        for (var i = 0; i < periods.Count; i += step)
        {
            var place = HeatStrip.CellAt(i, periods.Count, RenderSize);
            var x = Math.Min(place.X + (place.Width - labels[i].Width) / 2, ActualWidth - labels[i].Width);
            drawingContext.DrawText(labels[i], new Point(Math.Max(0, x), (ActualHeight - labels[i].Height) / 2));
        }
    }

    private FormattedText Text(DateTimeOffset start) => new(
        start.ToString(!daily ? "HH" : Culture.TwoLetterISOLanguageName == "es" ? "d/M" : "M/d", CultureInfo.InvariantCulture),
        Culture, FlowDirection.LeftToRight, new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal),
        11, HeatScale.QuietInk, VisualTreeHelper.GetDpi(this).PixelsPerDip);
}

/// <summary>The grid column that holds the strips. Its clipboard binding is the same row as text, for the export.</summary>
internal sealed class HeatGridColumn(string cells, string name, CultureInfo culture) : DataGridColumn
{
    protected override FrameworkElement GenerateElement(DataGridCell cell, object dataItem)
    {
        var strip = new HeatStrip { Culture = culture, Margin = new Thickness(6, 4, 6, 4) };
        strip.SetBinding(HeatStrip.CellsProperty, new Binding(cells));
        strip.SetBinding(AutomationProperties.NameProperty, new Binding(name));
        return strip;
    }

    protected override FrameworkElement GenerateEditingElement(DataGridCell cell, object dataItem) => GenerateElement(cell, dataItem);
}
