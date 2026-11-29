using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace WPShield.Desktop;

public partial class AttacksWindow
{
    private const int ChartNetworkLimit = 20;
    private static readonly Brush NetworkBarFill = Frozen("#19746F");
    private static readonly Brush OtherNetworkBarFill = Frozen("#5A777F");
    private static readonly Brush CumulativeLine = Frozen("#51439A");
    private static readonly Brush ThresholdLine = Frozen("#966519");
    private static readonly Brush ChartGrid = Frozen("#CEDCE2");
    private static readonly Brush ChartText = Frozen("#476170");

    internal sealed record NetworkBar(string Name, long Attempts, double CumulativeShare, bool Other);

    internal IReadOnlyList<NetworkBar> NetworkBars { get; private set; } = [];

    private void OnNetworkPlotResized(object sender, SizeChangedEventArgs e) => DrawNetworkChart();

    private void RenderNetworkChart()
    {
        NetworkBars = [];
        if (networkSnapshot is { Evidence: { Rows.Count: > 0 } evidence })
        {
            var rows = evidence.Rows.Take(ChartNetworkLimit).ToArray();
            var bars = rows.Select(row => new NetworkBar(row.Network, row.Attempts, row.CumulativeShare, false)).ToList();
            if (evidence.NetworkCount > rows.Length)
                bars.Add(new(L("Other networks", "Otras redes"), evidence.RankedAttempts - rows.Sum(row => row.Attempts),
                    (double)evidence.RankedAttempts / evidence.Attempts, true));
            NetworkBars = bars;
        }
        DrawNetworkChart();
    }

    private void DrawNetworkChart()
    {
        NetworkPlot.Children.Clear();
        const double left = 90, top = 20;
        var right = NetworkPlot.ActualWidth - 81;
        var bottom = NetworkPlot.ActualHeight - 22;
        if (NetworkBars.Count == 0 || right <= left || bottom <= top) return;

        var maximum = NetworkBars.Max(bar => bar.Attempts);
        var plotHeight = bottom - top;
        var slot = (right - left) / NetworkBars.Count;
        var barWidth = Math.Min(slot * 0.65, 68);
        var threshold = bottom - 0.8 * plotHeight;
        ChartLabel(L("Attempts", "Intentos"), 0, 0, ChartText);
        ChartLabel(L("Cumulative %", "% acumulado"), right + 5, 0, CumulativeLine);
        ChartLabel($"{maximum:N0}", 0, top - 7, ChartText);
        ChartLabel("0", 0, bottom - 7, ChartText);
        ChartLabel("100%", right + 5, top - 7, CumulativeLine);
        ChartLabel("80%", right + 5, threshold - 7, ThresholdLine);
        ChartLabel("0%", right + 5, bottom - 7, CumulativeLine);
        ChartLine(left, right, top, ChartGrid);
        ChartLine(left, right, bottom, ChartGrid);

        var cumulative = new Polyline { Stroke = CumulativeLine, StrokeThickness = 2, IsHitTestVisible = false };
        cumulative.Points.Add(new Point(left, bottom));
        var markers = new List<Ellipse>(NetworkBars.Count);
        for (var i = 0; i < NetworkBars.Count; i++)
        {
            var bar = NetworkBars[i];
            var x = left + (i + 0.5) * slot;
            var h = Math.Max(1, bar.Attempts / (double)maximum * plotHeight);
            var tip = L($"{bar.Name} · {bar.Attempts:N0} attempts · {bar.CumulativeShare:P1} cumulative",
                $"{bar.Name} · {bar.Attempts:N0} intentos · {bar.CumulativeShare:P1} acumulado");
            var shape = new Rectangle { Width = barWidth, Height = h, Fill = bar.Other ? OtherNetworkBarFill : NetworkBarFill, ToolTip = tip };
            AutomationProperties.SetName(shape, tip);
            Canvas.SetLeft(shape, x - barWidth / 2);
            Canvas.SetTop(shape, bottom - h);
            NetworkPlot.Children.Add(shape);

            var y = bottom - bar.CumulativeShare * plotHeight;
            cumulative.Points.Add(new Point(x, y));
            var marker = new Ellipse { Width = 6, Height = 6, Fill = CumulativeLine, ToolTip = tip };
            Canvas.SetLeft(marker, x - 3);
            Canvas.SetTop(marker, y - 3);
            markers.Add(marker);

            var rank = i + 1;
            if (bar.Other) ChartLabel(bar.Name, x - 24, bottom + 3, ChartText);
            else if (rank == 1 || rank % 5 == 0 || NetworkBars.Count <= 10)
                ChartLabel($"{rank:N0}", x - 4, bottom + 3, ChartText);
        }
        ChartLine(left, right, threshold, ThresholdLine, new DoubleCollection { 4, 4 });
        NetworkPlot.Children.Add(cumulative);
        foreach (var marker in markers) NetworkPlot.Children.Add(marker);
    }

    private void ChartLine(double left, double right, double y, Brush brush, DoubleCollection? dash = null) =>
        NetworkPlot.Children.Add(new Line
        {
            X1 = left,
            X2 = right,
            Y1 = y,
            Y2 = y,
            Stroke = brush,
            StrokeDashArray = dash,
            IsHitTestVisible = false
        });

    private void ChartLabel(string text, double x, double y, Brush color)
    {
        var label = new TextBlock { Text = text, FontSize = 11, Foreground = color, IsHitTestVisible = false };
        Canvas.SetLeft(label, x);
        Canvas.SetTop(label, y);
        NetworkPlot.Children.Add(label);
    }
}
