using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>
/// The Web tab's "Failing routes" mode: which routes answered with an error, with the IIS status and substatus, server errors
/// first (ADR 0011, amendment 3). It follows the site chosen in the filter.
/// </summary>
public partial class AttacksWindow
{
    private const int CodesShown = 8;

    /// <summary>One row of the table.</summary>
    /// <param name="Meaning">What IIS documents about the code; empty when nothing is documented here.</param>
    internal sealed record WebRouteRow(WebRoute Route, string Site, string Path, string Meaning)
    {
        public long Requests => Route.Requests;
        public string Code => Route.Code;
        public DateTimeOffset Last => Route.Last;
        public bool ServerError => Route.Status >= 500;

        /// <summary>The code as a number, so 404.2 comes before 404.13.</summary>
        public int CodeSortKey => Route.Status * 10_000 + (Route.SubStatus ?? -1);
    }

    private void InitializeWebRoutes()
    {
        WebRoutesMode.Content = L("Failing routes", "Rutas que fallan");
        AddRouteColumn(L("Requests", "Peticiones"), L("At least", "Al menos"), nameof(WebRouteRow.Requests), new(88), 60, GridColumnKind.Number,
            hint: L("A minimum: each hour keeps only its busiest failing routes.", "Es un mínimo: cada hora guarda solo las rutas que más fallan."));
        AddRouteColumn(L("IIS status and substatus", "Estado y subestado de IIS"), L("Code", "Código"), nameof(WebRouteRow.Code), new(80), 60,
            GridColumnKind.Text, nameof(WebRouteRow.CodeSortKey));
        AddRouteColumn(L("Route", "Ruta"), L("Route", "Ruta"), nameof(WebRouteRow.Path), new(2, DataGridLengthUnitType.Star), 180, GridColumnKind.Text,
            hint: L("{n} stands for a number and {id} for another identifier. Untrusted text.", "{n} reemplaza un número e {id} otro identificador. Texto no confiable."));
        AddRouteColumn(L("What the code means", "Qué significa el código"), L("Meaning", "Significado"), nameof(WebRouteRow.Meaning),
            new(1.6, DataGridLengthUnitType.Star), 140, GridColumnKind.Text);
        AddRouteColumn(L("Site", "Sitio"), L("Site", "Sitio"), nameof(WebRouteRow.Site), new(1, DataGridLengthUnitType.Star), 110, GridColumnKind.Text);
        AddRouteColumn(L("Last (UTC)", "Último (UTC)"), L("Last", "Último"), nameof(WebRouteRow.Last), new(138), 120, GridColumnKind.Time);
        GridRefresh.SetDefaultSort(RouteRows, new SortDescription(nameof(WebRouteRow.ServerError), ListSortDirection.Descending),
            new SortDescription(nameof(WebRouteRow.Requests), ListSortDirection.Descending),
            new SortDescription(nameof(WebRouteRow.Path), ListSortDirection.Ascending));
        GridTable.Attach(RouteRows, "web-routes", spanish);
        var analyze = new MenuItem { Header = L("Analyze what is failing with AI…", "Analizar qué está fallando con IA…") };
        analyze.Click += (_, _) => AnalystWindow.Open(Owner ?? this, spanish, guide: "failing-routes");
        RouteRows.ContextMenu!.Items.Add(analyze);
    }

    private void AddRouteColumn(string title, string shortTitle, string property, DataGridLength width, double minimum, GridColumnKind kind,
        string? sort = null, string? hint = null)
    {
        // A hint is an object and not text, because the sort line and the export take a text tooltip as the column's name.
        var header = new TextBlock { Text = shortTitle, ToolTip = hint is null ? title : new TextBlock { Text = title + ": " + hint }, TextTrimming = TextTrimming.CharacterEllipsis };
        AutomationProperties.SetName(header, title);
        var column = new DataGridTextColumn
        {
            Header = header,
            Binding = new Binding(property) { StringFormat = kind == GridColumnKind.Time ? "yyyy-MM-dd HH:mm" : null },
            SortMemberPath = sort ?? property,
            Width = width,
            MinWidth = minimum,
            ElementStyle = (Style)FindResource("CellText")
        };
        GridColumns.SetKind(column, kind);
        RouteRows.Columns.Add(column);
    }

    private void RenderWebRoutes(StoredWebEvidence? data)
    {
        if (data?.Routes is not { } routes || data.Statuses is not { } statuses)
        {
            WebRoutesTitle.Text = WebRoutesCodes.Text = WebRoutesEmpty.Text = "";
            WebRoutesEmpty.Visibility = Visibility.Visible;
            GridRefresh.Replace(RouteRows, null);
            return;
        }

        WebRoutesTitle.Text = L(
            $"2xx: {statuses.Success:N0}  ·  3xx: {statuses.Redirects:N0}  ·  4xx: {data.Summary.ClientErrors:N0}  ·  5xx: {data.Summary.ServerErrors:N0}",
            $"2xx: {statuses.Success:N0}  ·  3xx: {statuses.Redirects:N0}  ·  4xx: {data.Summary.ClientErrors:N0}  ·  5xx: {data.Summary.ServerErrors:N0}") +
            (statuses.NotBrokenDown == 0 ? "" : L($"  ·  {statuses.NotBrokenDown:N0} recorded without status codes by an earlier version",
                $"  ·  {statuses.NotBrokenDown:N0} registradas sin códigos de estado por una versión anterior"));
        WebRoutesCodes.Text = statuses.Errors.Count == 0 ? "" : L("By IIS code: ", "Por código de IIS: ") +
            string.Join("  ·  ", statuses.Errors.Take(CodesShown).Select(e => $"{e.Code} × {e.Requests:N0}")) +
            (statuses.Errors.Count > CodesShown ? "  ·  …" : "");

        var names = data.Sites.ToDictionary(site => site.SiteId, WebSiteName);
        var rows = routes.ServerErrors.Concat(routes.ClientErrors).Select(route => new WebRouteRow(route,
            names.GetValueOrDefault(route.SiteId) ?? "ID " + route.SiteId.ToString(CultureInfo.InvariantCulture),
            DisplayText.Clean(route.Path, DisplayedPathLength), IisStatus.Meaning(route.Status, route.SubStatus, spanish) ?? "")).ToArray();
        GridRefresh.Replace(RouteRows, rows, static item => item is WebRouteRow row ? (row.Route.SiteId, row.Route.Path, row.Route.Code) : null);
        WebRoutesEmpty.Text = !data.HasData
            ? L("No data for this range and site selection.", "Sin datos para este periodo y esta selección de sitios.")
            : data.Summary.ServerErrors + data.Summary.ClientErrors > 0
                ? L("There were errors, and no route was kept for them: they were recorded by an earlier version, or their routes were pruned.",
                    "Hubo errores y no se guardó su ruta: los registró una versión anterior o sus rutas ya se eliminaron.")
                : L("No failing route in the recorded part of this selection.", "Ninguna ruta falló en la parte registrada de esta selección.");
        WebRoutesEmpty.Visibility = rows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private string RoutesFooter(StoredWebEvidence data, WebFailingRoutes routes) =>
        L($"In routes not listed: {routes.OtherServerErrors:N0} server errors and {routes.OtherClientErrors:N0} client errors. Whole-hour totals from {Minute(data.Summary.HoursFrom)} to {Minute(data.Summary.HoursTo)} UTC.",
            $"En rutas no listadas: {routes.OtherServerErrors:N0} errores del servidor y {routes.OtherClientErrors:N0} de cliente. Totales por horas completas de {Minute(data.Summary.HoursFrom)} a {Minute(data.Summary.HoursTo)} UTC.") +
        (routes.RoutesFrom is { } from ? L($" Routes before {Minute(from)} UTC were pruned.", $" Las rutas anteriores al {Minute(from)} UTC se eliminaron.") : "") +
        "  ·  " + L("An error that HTTP.sys answers itself, such as some 503s, is not in the IIS log and is not here.",
            "Un error que responde el propio HTTP.sys, como algunos 503, no está en el log de IIS y no aparece aquí.");
}
