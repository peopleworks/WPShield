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

    internal sealed record NetworkBar(string Name, double Value, double CumulativeShare, bool Other = false);

    internal IReadOnlyList<NetworkBar> NetworkBars { get; private set; } = [];

    private void OnNetworkPlotResized(object sender, SizeChangedEventArgs e) => DrawNetworkChart();

    private void RenderNetworkChart()
    {
        NetworkBars = [];
        if (networkListed is { } listed)
        {
            // "Pending only": the chart draws what is still listed, and its cumulative line is a share of that list.
            var both = networkMode == NetworkMode.Both;
            var running = 0.0;
            var bars = listed.Take(ChartNetworkLimit).Select(row => both
                ? new NetworkBar(row.Network, row.CombinedShare ?? 0, running += row.CombinedShare ?? 0)
                : new NetworkBar(row.Network, ListedValue(row, networkMode), row.CumulativeShare ?? 0)).ToList();
            if (listed.Length > bars.Count)
                bars.Add(both
                    ? new(L("Other networks", "Otras redes"), listed.Skip(bars.Count).Sum(row => row.CombinedShare ?? 0),
                        listed.Sum(row => row.CombinedShare ?? 0), true)
                    : new(L("Other networks", "Otras redes"), listed.Skip(bars.Count).Sum(row => ListedValue(row, networkMode)), 1, true));
            NetworkBars = bars;
        }
        else if (networkSnapshot is { Channels: var channels })
        {
            var logons = channels.Logons;
            var web = channels.Web;
            var cumulative = 0.0;
            var (ranked, count, total, share) = networkMode switch
            {
                NetworkMode.Web => (web.Rows.Select(row => new NetworkBar(row.Network, row.Signals, row.CumulativeShare)),
                    web.NetworkCount, (double)web.RankedSignals, web.Signals == 0 ? 0 : (double)web.RankedSignals / web.Signals),
                NetworkMode.Both => (channels.Matches.Select(match => new NetworkBar(match.Network, match.CombinedShare, cumulative += match.CombinedShare)),
                    channels.MatchCount, channels.MatchedShare, channels.MatchedShare),
                _ => (logons.Rows.Select(row => new NetworkBar(row.Network, row.Attempts, row.CumulativeShare)),
                    logons.NetworkCount, (double)logons.RankedAttempts, logons.Attempts == 0 ? 0 : (double)logons.RankedAttempts / logons.Attempts)
            };
            var bars = ranked.Take(ChartNetworkLimit).ToList();
            if (count > bars.Count)
                bars.Add(new(L("Other networks", "Otras redes"), total - bars.Sum(bar => bar.Value), share, true));
            NetworkBars = bars;
        }
        DrawNetworkChart();
    }

    private void DrawNetworkChart()
    {
        NetworkPlot.Children.Clear();
        const double left = 118, top = 20;
        var right = NetworkPlot.ActualWidth - 115;
        var bottom = NetworkPlot.ActualHeight - 22;
        if (NetworkBars.Count == 0 || right <= left || bottom <= top) return;

        var maximum = NetworkBars.Max(bar => bar.Value);
        var plotHeight = bottom - top;
        var slot = (right - left) / NetworkBars.Count;
        var barWidth = Math.Min(slot * 0.65, 68);
        var both = networkMode == NetworkMode.Both;
        var cumulativeMax = both ? 2.0 : 1.0;
        var threshold = bottom - 0.8 * plotHeight;
        var measure = networkMode switch
        {
            NetworkMode.Web => L("Web attack signals", "Señales web"),
            NetworkMode.Both => L("Sum of two shares", "Suma de dos proporciones"),
            _ => L("Attempts", "Intentos")
        };
        ChartLabel(measure, 0, 0, ChartText);
        ChartLabel(both ? L("Cumulative sum", "Suma acumulada") : L("Cumulative %", "% acumulado"), right + 5, 0, CumulativeLine);
        ChartLabel(both ? $"{maximum:P1}" : $"{maximum:N0}", 0, top - 7, ChartText);
        ChartLabel("0", 0, bottom - 7, ChartText);
        ChartLabel(both ? "200%" : "100%", right + 5, top - 7, CumulativeLine);
        if (!both) ChartLabel("80%", right + 5, threshold - 7, ThresholdLine);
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
            var h = Math.Max(1, bar.Value / maximum * plotHeight);
            var value = both ? $"{bar.Value:P1}" : $"{bar.Value:N0}";
            var tip = $"{bar.Name} · {measure} · {value} · {L("Cumulative", "Acumulado")} · {bar.CumulativeShare:P1}";
            var shape = new Rectangle { Width = barWidth, Height = h, Fill = bar.Other ? OtherNetworkBarFill : NetworkBarFill, ToolTip = tip };
            AutomationProperties.SetName(shape, tip);
            Canvas.SetLeft(shape, x - barWidth / 2);
            Canvas.SetTop(shape, bottom - h);
            NetworkPlot.Children.Add(shape);

            var y = bottom - Math.Min(cumulativeMax, bar.CumulativeShare) / cumulativeMax * plotHeight;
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
        if (!both) ChartLine(left, right, threshold, ThresholdLine, new DoubleCollection { 4, 4 });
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
