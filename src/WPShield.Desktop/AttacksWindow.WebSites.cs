using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>
/// The Web tab's "Attacks by site" mode: which IIS sites are attacked, how, and when. One row per site, the most attacked
/// first, with its counts by kind and one cell per hour or UTC day. A double click opens that site's addresses.
/// </summary>
public partial class AttacksWindow
{
    private enum WebMode { Addresses, Sites, Routes }

    private WebMode webMode;
    private HeatAxis? siteAxis;

    /// <summary>What the Web tab shows now. The map reads every site; the site chosen for the other modes waits.</summary>
    private (AttackRange Range, long? Site, WebMode Mode) WebSelection => (webRange, webMode == WebMode.Sites ? null : webSiteId, webMode);

    /// <param name="Rank">
    /// The query's order: signals, then WEB-OBS-001 answers. A site nobody attacked by the counts, where a stray PHP file
    /// answered, comes before the quiet ones.
    /// </param>
    /// <param name="Cells">The strip, one cell per period of the map.</param>
    /// <param name="Pattern">The same cells as text, for a screen reader and the export.</param>
    internal sealed record WebSiteRow(WebSiteAttacks Site, int Rank, string Name, double? Share, string Note, IReadOnlyList<HeatCell> Cells, string Pattern)
    {
        /// <summary>Nobody read this site's log in the range: its counts are unknown, not zero.</summary>
        private bool Unknown => Site.Coverage == WebCellCoverage.None;
        public long Id => Site.SiteId;
        public long? Signals => Unknown ? null : Site.Signals;
        public long? Findings => Unknown ? null : Site.Findings;
        public long? LoginPosts => Unknown ? null : Site.LoginPosts;
        public long? XmlrpcPosts => Unknown ? null : Site.XmlrpcPosts;
        public long? Observations => Unknown ? null : Site.Observations;
        public long? Addresses => Unknown ? null : Site.Addresses;
    }

    private void InitializeWebSites()
    {
        var culture = CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US");
        WebAddressesMode.Content = L("Addresses", "Direcciones");
        WebSitesMode.Content = L("Attacks by site", "Ataques por sitio");
        WebAddressesMode.IsChecked = true;

        AddSiteColumn(L("Site", "Sitio"), L("Site", "Sitio"), nameof(WebSiteRow.Name), new(1.05, DataGridLengthUnitType.Star), 130, GridColumnKind.Text);
        AddSiteColumn(L("IIS site ID, as the AI analyst and the W3SVC log folder name it", "ID del sitio de IIS, como lo nombran el asistente de IA y la carpeta de logs W3SVC"),
            "ID", nameof(WebSiteRow.Id), new(44), 36, GridColumnKind.Number);
        AddSiteColumn(L("Attack signals (findings + login + XML-RPC)", "Señales de ataque (hallazgos + acceso + XML-RPC)"),
            L("Signals", "Señales"), nameof(WebSiteRow.Signals), new(90), 44, GridColumnKind.Number);
        AddSiteColumn(L("Share of every site's signals", "Proporción de las señales de todos los sitios"), "%", nameof(WebSiteRow.Share), new(60), 44,
            GridColumnKind.Percent);
        AddSiteColumn(L("Rule findings", "Hallazgos de reglas"), L("Finds", "Hall."), nameof(WebSiteRow.Findings), new(60), 44, GridColumnKind.Number);
        AddSiteColumn(L("wp-login POSTs", "POST a wp-login"), L("Login", "Acceso"), nameof(WebSiteRow.LoginPosts), new(62), 44, GridColumnKind.Number);
        AddSiteColumn(L("XML-RPC POSTs", "POST a XML-RPC"), "XML-RPC", nameof(WebSiteRow.XmlrpcPosts), new(80), 44, GridColumnKind.Number);
        AddSiteColumn(L("WEB-OBS-001: PHP outside WordPress entry points that answered 2xx. Not counted as an attack signal: possible web shell",
                "WEB-OBS-001: PHP fuera de los puntos de entrada de WordPress que respondió 2xx. No cuenta como señal de ataque: posible web shell"),
            "PHP 2xx", nameof(WebSiteRow.Observations), new(72), 44, GridColumnKind.Number);
        AddSiteColumn(L("Addresses that sent a signal", "Direcciones que enviaron alguna señal"), L("IPs", "IP"), nameof(WebSiteRow.Addresses), new(50), 40,
            GridColumnKind.Number);
        siteAxis = new HeatAxis { Culture = culture };
        SiteRows.Columns.Add(new HeatGridColumn(nameof(WebSiteRow.Cells), nameof(WebSiteRow.Pattern), culture)
        {
            Header = siteAxis,
            Width = new(2.6, DataGridLengthUnitType.Star),
            MinWidth = 220,
            CanUserSort = false,
            SortMemberPath = nameof(WebSiteRow.Pattern),
            ClipboardContentBinding = new Binding(nameof(WebSiteRow.Pattern))
        });
        AddSiteColumn(L("Note", "Nota"), L("Note", "Nota"), nameof(WebSiteRow.Note), new(1.15, DataGridLengthUnitType.Star), 90, GridColumnKind.Text);
        GridRefresh.SetDefaultSort(SiteRows, new SortDescription(nameof(WebSiteRow.Signals), ListSortDirection.Descending),
            new SortDescription(nameof(WebSiteRow.Rank), ListSortDirection.Ascending));
        GridTable.Attach(SiteRows, "web-sites", spanish);
        SiteRows.SelectionMode = DataGridSelectionMode.Single;
        var open = new MenuItem { Header = L("See this site's addresses", "Ver las direcciones de este sitio") };
        open.Click += (_, _) => OpenSelectedSite();
        SiteRows.ContextMenu!.Items.Insert(0, open);
        var analyze = new MenuItem { Header = L("Analyze this site with AI…", "Analizar este sitio con IA…") };
        analyze.Click += (_, _) =>
        {
            if (SiteRows.SelectedItem is WebSiteRow row)
                AnalystWindow.Open(Owner ?? this, spanish, guide: "site-attacks", site: (row.Site.SiteId, StoredAttackBoard.Name(webRange)));
        };
        SiteRows.ContextMenu.Items.Add(analyze);
        SiteRows.ContextMenuOpening += (_, _) => open.IsEnabled = analyze.IsEnabled = SiteRows.SelectedItem is WebSiteRow;

        Swatch(HeatScale.Zero, "0");
        for (var step = 1; step <= HeatScale.Steps; step++) Swatch(HeatScale.Fill((long)Math.Pow(10, step - 1)), HeatScale.Label(step, culture));
        Swatch(HeatScale.Gap, L("no data", "sin datos"));
        Swatch(HeatScale.Zero, L("read in part", "leído en parte"), partial: true);
    }

    private void AddSiteColumn(string title, string shortTitle, string property, DataGridLength width, double minimum, GridColumnKind kind)
    {
        var header = new TextBlock { Text = shortTitle, ToolTip = title, TextTrimming = TextTrimming.CharacterEllipsis };
        AutomationProperties.SetName(header, title);
        DataGridTextColumn column = kind == GridColumnKind.Percent ? new ShareGridColumn() : new DataGridTextColumn();
        GridColumns.SetKind(column, kind);
        column.Header = header;
        column.Binding = new Binding(property) { TargetNullValue = "—", FallbackValue = "—" };
        column.SortMemberPath = property;
        column.Width = width;
        column.MinWidth = minimum;
        column.ElementStyle = (Style)FindResource("CellText");
        SiteRows.Columns.Add(column);
    }

    private void Swatch(Brush fill, string label, bool partial = false)
    {
        WebSitesLegend.Children.Add(new System.Windows.Shapes.Rectangle
        {
            Width = 13,
            Height = 13,
            RadiusX = 2,
            RadiusY = 2,
            Fill = fill,
            Stroke = partial ? HeatScale.Part.Brush : null,
            StrokeDashArray = partial ? [2, 2] : null,
            Margin = new Thickness(0, 0, 4, 0),
            VerticalAlignment = VerticalAlignment.Center
        });
        WebSitesLegend.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 12,
            Foreground = HeatScale.QuietInk,
            Margin = new Thickness(0, 0, 11, 0),
            VerticalAlignment = VerticalAlignment.Center
        });
    }

    private void OnWebMode(object sender, RoutedEventArgs e)
    {
        var mode = ReferenceEquals(sender, WebSitesMode) ? WebMode.Sites : ReferenceEquals(sender, WebRoutesMode) ? WebMode.Routes : WebMode.Addresses;
        if (mode == webMode) return;
        webMode = mode;
        WebFilters.Visibility = Only(mode != WebMode.Sites);
        WebChartCard.Visibility = WebRowsCard.Visibility = WebPendingOnly.Visibility = Only(mode == WebMode.Addresses);
        WebSitesCard.Visibility = Only(mode == WebMode.Sites);
        WebRoutesCard.Visibility = Only(mode == WebMode.Routes);
        if (showingWeb) ResetWebFilter();
    }

    private static Visibility Only(bool shown) => shown ? Visibility.Visible : Visibility.Collapsed;

    private void OnSiteDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left && e.OriginalSource is DependencyObject origin &&
            ItemsControl.ContainerFromElement(SiteRows, origin) is DataGridRow) OpenSelectedSite();
    }

    private void OnSiteKey(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || SiteRows.SelectedItem is not WebSiteRow) return;
        e.Handled = true;
        OpenSelectedSite();
    }

    /// <summary>From "which site" to "who": the address list, filtered to the chosen site.</summary>
    internal void OpenSelectedSite()
    {
        // A site with counts and no name left in the store has no entry in the list to filter by.
        if (SiteRows.SelectedItem is not WebSiteRow row ||
            WebSite.Items.OfType<WebSiteChoice>().FirstOrDefault(choice => choice.Id == row.Site.SiteId) is not { } site) return;
        webSiteId = site.Id;
        bindingWeb = true;
        WebSite.SelectedItem = site;
        bindingWeb = false;
        WebAddressesMode.IsChecked = true;
    }

    private void RenderWebSites(WebSiteMap? map)
    {
        if (map is null)
        {
            WebSitesTitle.Text = WebSitesEmpty.Text = "";
            WebSitesEmpty.Visibility = Visibility.Visible;
            siteAxis?.Show("", false, []);
            GridRefresh.Replace(SiteRows, null);
            return;
        }

        var unit = map.Daily ? L("UTC day", "día UTC") : L("hour (UTC)", "hora (UTC)");
        WebSitesTitle.Text = L($"Attack signals by site and {unit}", $"Señales de ataque por sitio y {unit}");
        siteAxis?.Show(L($"Signals per {unit}, {Minute(map.HoursFrom)} to {Minute(map.HoursTo)} (– no data, * read in part)",
            $"Señales por {unit}, de {Minute(map.HoursFrom)} a {Minute(map.HoursTo)} (– sin datos, * leído en parte)"), map.Daily, map.Periods);
        var rows = map.Sites.Select((site, rank) => new WebSiteRow(site, rank, SiteName(site),
            site.Coverage == WebCellCoverage.None || map.Signals == 0 ? null : (double)site.Signals / map.Signals, SiteNote(site),
            site.Cells.Select((cell, i) => new HeatCell(cell.Signals, cell.Coverage, CellText(map.Periods[i], cell))).ToArray(),
            string.Join(' ', site.Cells.Select(cell => cell.Coverage switch
            {
                WebCellCoverage.None => "–",
                WebCellCoverage.Partial => cell.Signals.ToString(CultureInfo.InvariantCulture) + "*",
                _ => cell.Signals.ToString(CultureInfo.InvariantCulture)
            })))).ToArray();
        GridRefresh.Replace(SiteRows, rows, static item => (item as WebSiteRow)?.Site.SiteId, map.SiteCount);
        WebSitesEmpty.Text = L("The sensor has recorded no site.", "El sensor aún no ha registrado ningún sitio.");
        WebSitesEmpty.Visibility = rows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static string SiteName(WebSiteAttacks site)
    {
        var name = DisplayText.Clean(site.Name ?? "", 100);
        return name.Length > 0 ? name : "ID " + site.SiteId.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>What an operator must know before reading the row: the log is not read, or the numbers mean something else.</summary>
    private string SiteNote(WebSiteAttacks site)
    {
        var notes = new List<string>();
        if (site.Status is { } status && status != "collected")
            notes.Add((status == "ignored" ? L("ignored", "omitido") : L("not read", "sin lectura")) + ": " + WebReason(site.Reason));
        else if (site.Coverage == WebCellCoverage.None) notes.Add(L("no data in this range", "sin datos en este periodo"));
        if (site.Proxied) notes.Add(L("behind a proxy: the sources are not known", "detrás de un proxy: no se conocen los orígenes"));
        if (site.ProtectedSignals is > 0 and var own)
            notes.Add(L($"{own:N0} from protected addresses", $"{own:N0} de direcciones protegidas"));
        return string.Join(" · ", notes);
    }

    private string CellText(WebSitePeriod period, WebSiteCell cell)
    {
        var at = BucketTime(period.Start, period.End);
        if (cell.Coverage == WebCellCoverage.None) return at + Environment.NewLine + L("no data", "sin datos");
        var lines = new List<string>
        {
            at,
            L($"{cell.Signals:N0} signals: {cell.Findings:N0} rule findings, {cell.LoginPosts:N0} login POSTs, {cell.XmlrpcPosts:N0} XML-RPC POSTs",
                $"{cell.Signals:N0} señales: {cell.Findings:N0} hallazgos de reglas, {cell.LoginPosts:N0} POST de acceso, {cell.XmlrpcPosts:N0} POST a XML-RPC")
        };
        if (cell.Observations > 0)
            lines.Add(L($"{cell.Observations:N0} PHP answers outside WordPress entry points ({WebObservationIds.PhpOutsideEntryPoints})",
                $"{cell.Observations:N0} respuestas PHP fuera de los puntos de entrada de WordPress ({WebObservationIds.PhpOutsideEntryPoints})"));
        if (cell.Coverage == WebCellCoverage.Partial)
            lines.Add(L("Read in part: the counts are a minimum.", "Leído en parte: los recuentos son un mínimo."));
        return string.Join(Environment.NewLine, lines);
    }

    private string SitesFooter(WebSiteMap map)
    {
        var attacked = map.Sites.Count(site => site.Signals > 0);
        return L($"{attacked:N0} of {map.SiteCount:N0} sites received attack signals. Whole-hour totals from {Minute(map.HoursFrom)} to {Minute(map.HoursTo)} UTC, protected addresses included. Double-click a site to see its addresses.",
                $"{attacked:N0} de {map.SiteCount:N0} sitios recibieron señales de ataque. Totales por horas completas de {Minute(map.HoursFrom)} a {Minute(map.HoursTo)} UTC, incluidas las direcciones protegidas. Doble clic en un sitio para ver sus direcciones.") +
            (map.Truncated ? L($" Only the first {map.Sites.Count:N0} are listed.", $" Solo se muestran los primeros {map.Sites.Count:N0}.") : "") +
            "  ·  " + EvidenceOnly;
    }
}
