using System.ComponentModel;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using WPShield.Cli;
using WPShield.Evidence;

namespace WPShield.Desktop;

public partial class AttacksWindow
{
    private AttackRange networkRange = AttackRange.Day;
    private StoredNetworks? networkSnapshot;
    private bool networkReload;
    private bool bindingNetworks;
    private Task? networkRead;
    private string? networkDetail;
    private bool networkDetailReload;
    private Task? networkDetailRead;

    internal sealed record NetworkRow(EvidenceNetwork Evidence, int Rank, string Label, string Decision)
    {
        public string NetworkSortKey => AddressOrder.Key(Evidence.Network);
        public double UnknownShare => (double)Evidence.UnknownAccount / Evidence.Attempts;
    }

    internal sealed record NetworkAddressRow(string Address, long Attempts)
    {
        public string AddressSortKey => AddressOrder.Key(Address);
    }

    private void InitializeNetworks()
    {
        NetworksTab.Header = L("Networks", "Redes");
        NetworksFooter.Text = L("Evidence only: nothing is decided or blocked from this view.",
            "Solo evidencia: desde esta vista no se decide ni se bloquea nada.");

        AddNetworkColumn(NetworkRows, L("Network", "Red"), L("Network", "Red"), "Evidence.Network", 154,
            sort: nameof(NetworkRow.NetworkSortKey), flexible: true);
        AddNetworkColumn(NetworkRows, L("Label", "Etiqueta"), L("Label", "Etiqueta"), nameof(NetworkRow.Label), 92, flexible: true);
        AddNetworkColumn(NetworkRows, L("Attempts", "Intentos"), L("Attempts", "Intentos"), "Evidence.Attempts", 85, "N0");
        AddNetworkColumn(NetworkRows, L("Share of all attempts", "Proporción de todos los intentos"), "%", "Evidence.Share", 60, "P1");
        AddNetworkColumn(NetworkRows, L("Cumulative share", "Proporción acumulada"), L("Cum. %", "% acum."), "Evidence.CumulativeShare", 80, "P1");
        AddNetworkColumn(NetworkRows, L("Distinct addresses", "Direcciones distintas"), L("IPs", "IP"), "Evidence.Addresses", 54, "N0");
        AddNetworkColumn(NetworkRows, L("Attempts with nonexistent accounts (%)", "Intentos con cuentas inexistentes (%)"),
            L("Unknown %", "% inexist."), nameof(NetworkRow.UnknownShare), 96, "P1");
        AddNetworkColumn(NetworkRows, L("Days with attempts (UTC)", "Días con intentos (UTC)"), L("Days", "Días"), "Evidence.DaysSeen", 60, "N0");
        AddNetworkColumn(NetworkRows, L("First seen (UTC)", "Primera vez (UTC)"), L("First (UTC)", "Primero (UTC)"), "Evidence.First", 138, "yyyy-MM-dd HH:mm");
        AddNetworkColumn(NetworkRows, L("Last seen (UTC)", "Última vez (UTC)"), L("Last (UTC)", "Último (UTC)"), "Evidence.Last", 138, "yyyy-MM-dd HH:mm");
        AddNetworkColumn(NetworkRows, L("Decision in force", "Decisión vigente"), L("Decision", "Decisión"), nameof(NetworkRow.Decision), 124);
        GridRefresh.SetDefaultSort(NetworkRows, new SortDescription("Evidence.Attempts", ListSortDirection.Descending),
            new SortDescription(nameof(NetworkRow.Rank), ListSortDirection.Ascending));
        GridExport.Attach(NetworkRows, "networks", spanish);

        AddNetworkColumn(NetworkDetailRows, L("Address", "Dirección"), L("Address", "Dirección"), nameof(NetworkAddressRow.Address),
            220, sort: nameof(NetworkAddressRow.AddressSortKey), flexible: true);
        AddNetworkColumn(NetworkDetailRows, L("Attempts", "Intentos"), L("Attempts", "Intentos"), nameof(NetworkAddressRow.Attempts), 108, "N0");
        GridRefresh.SetDefaultSort(NetworkDetailRows, new SortDescription(nameof(NetworkAddressRow.Attempts), ListSortDirection.Descending),
            new SortDescription(nameof(NetworkAddressRow.AddressSortKey), ListSortDirection.Ascending));
        GridExport.Attach(NetworkDetailRows, "network-addresses", spanish);
        RenderNetworksUnread(L("Reading the evidence store…", "Leyendo el almacén de evidencia…"));
    }

    private void AddNetworkColumn(DataGrid grid, string title, string shortTitle, string property, double width,
        string? format = null, string? sort = null, bool flexible = false)
    {
        var header = new TextBlock { Text = shortTitle, ToolTip = title, TextTrimming = TextTrimming.CharacterEllipsis };
        AutomationProperties.SetName(header, title);
        grid.Columns.Add(new DataGridTextColumn
        {
            Header = header,
            Binding = new Binding(property) { StringFormat = format },
            SortMemberPath = sort ?? property,
            Width = flexible ? new DataGridLength(1, DataGridLengthUnitType.Star) : new DataGridLength(width),
            MinWidth = width,
            ElementStyle = (Style)FindResource("CellText")
        });
    }

    private void ResetNetworkRange()
    {
        RenderNetworksUnread(L("Reading the selected range…", "Leyendo el periodo seleccionado…"));
        networkReload = true;
        _ = LoadNetworksAsync();
    }

    internal Task LoadNetworksAsync()
    {
        if (!showingNetworks || closed) return Task.CompletedTask;
        if (networkRead is { IsCompleted: false }) return networkRead;
        networkReload = true;
        return networkRead = ReadNetworksAsync();
    }

    private async Task ReadNetworksAsync()
    {
        while (networkReload && showingNetworks && !closed)
        {
            networkReload = false;
            if (store is null)
            {
                RenderNetworksUnread(StoreMessage(EvidenceProblem.Missing));
                return;
            }

            var wanted = networkRange;
            try
            {
                var data = await Task.Run(() => store.Networks(wanted, clock.GetUtcNow()));
                if (!closed && showingNetworks && wanted == networkRange && !networkReload) RenderNetworks(data);
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                if (!closed && showingNetworks && wanted == networkRange && !networkReload)
                    RenderNetworksUnread(StoreMessage(error is EvidenceAccessException access ? access.Problem : EvidenceProblem.Unreadable));
            }
        }
    }

    private void RenderNetworks(StoredNetworks data)
    {
        networkSnapshot = data;
        var evidence = data.Evidence;
        var coverage = data.Coverage;
        var from = data.Window.From;
        var to = data.Window.To;
        NetworksHeadline.Text = NetworkHeadline(evidence, coverage.State);
        NetworksChartCaption.Text = $"{Minute(from)} – {Minute(to)} UTC · {NetworkCoverage(coverage.State)} · " +
            (evidence.Detailed ? L("Detailed records", "Registros detallados") : L("Hourly aggregates", "Agregados por hora"));
        NetworksChartCaption.ToolTip = coverage.Gaps.Count == 0 ? null
            : string.Join("\n", coverage.Gaps.Select(gap => $"{Minute(gap.From)} – {Minute(gap.To)} UTC"))
                + (coverage.Omitted > 0 ? L($"\n{coverage.Omitted:N0} more gaps", $"\n{coverage.Omitted:N0} huecos más") : "");

        var now = clock.GetUtcNow();
        var rows = evidence.Rows.Select((row, index) => new NetworkRow(row, index + 1,
            DisplayText.Clean(data.Labels.ForNetwork(row.Network), 64),
            data.Decisions.For(row.Network) is { } decision && decision.ExpiresAt > now
                ? AttackDecisions.Action(decision.Action, spanish)
                : data.Decisions.Truncated ? "—" : L("None in force", "Ninguna vigente"))).ToArray();
        BindNetworkRows(rows);
        NetworksEmpty.Text = rows.Length > 0 ? "" : coverage.State == CoverageReport.None
            ? L("No recorded coverage for this range.", "Sin cobertura registrada para este periodo.")
            : evidence.Attempts > 0 ? L("Recorded attempts have no source address.", "Los intentos registrados carecen de dirección de origen.")
            : L("No failed logons were recorded.", "No se registraron inicios de sesión fallidos.");
        var notes = new List<string>();
        if (evidence.WithoutAddress > 0)
            notes.Add(L($"Attempts without an address included in the range total · {evidence.WithoutAddress:N0}",
                $"Intentos sin dirección incluidos en el total del periodo · {evidence.WithoutAddress:N0}"));
        if (evidence.ScanTruncated)
            notes.Add(L("Address scan limit reached. Counts and ranks by network may be incomplete.",
                "Se alcanzó el límite de lectura de direcciones. Los recuentos y posiciones por red pueden estar incompletos."));
        if (evidence.NetworkCount > rows.Length)
            notes.Add(L($"Table shows {rows.Length:N0} of {evidence.NetworkCount:N0} ranked networks.",
                $"La tabla muestra {rows.Length:N0} de {evidence.NetworkCount:N0} redes clasificadas."));
        if (data.Decisions.Truncated)
            notes.Add(L("Decision scan limit reached. — indicates an unknown decision.", "Se alcanzó el límite de lectura de decisiones. — indica una decisión desconocida."));
        NetworksNote.Text = string.Join("  ", notes);
        RenderNetworkChart();
        if (networkDetail is { } network && rows.FirstOrDefault(row => row.Evidence.Network == network) is { } selectedRow)
            _ = OpenNetworkDetailAsync(selectedRow);
        else if (networkDetail is not null)
            HideDetail();
    }

    private string NetworkHeadline(EvidenceNetworks evidence, string coverage)
    {
        var text = evidence switch
        {
            { Attempts: 0 } when coverage == CoverageReport.None => L("No data for this range", "Sin datos para este periodo"),
            { Attempts: 0 } => L("No failed logons recorded in this range", "No se registraron inicios de sesión fallidos en este periodo"),
            { ScanTruncated: true } => L("Network concentration is unknown for this range", "Se desconoce la concentración por red en este periodo"),
            { NetworksFor80Percent: 1 } => L("1 network makes 80% or more of the attempts in this range",
                "1 red concentra el 80 % o más de los intentos del periodo"),
            { NetworksFor80Percent: { } count } => L($"{count:N0} networks make 80% or more of the attempts in this range",
                $"{count:N0} redes concentran el 80 % o más de los intentos del periodo"),
            _ => L("Recorded networks account for less than 80% of the attempts in this range",
                "Las redes registradas concentran menos del 80 % de los intentos del periodo")
        };
        if (evidence.Attempts > 0 && !evidence.ScanTruncated)
        {
            var topTen = (double)evidence.TopTenAttempts / evidence.Attempts;
            text += L($" · the top 10 make {topTen:P1}", $" · las 10 primeras concentran el {topTen:P1}");
        }
        return coverage == CoverageReport.Full ? text : $"{text} · {NetworkCoverage(coverage)}";
    }

    private string NetworkCoverage(string state) => state switch
    {
        CoverageReport.Full => L("Full coverage", "Cobertura completa"),
        CoverageReport.Partial => L("Partial coverage", "Cobertura parcial"),
        _ => L("No coverage recorded", "Sin cobertura registrada")
    };

    private void RenderNetworksUnread(string message)
    {
        if (networkDetail is not null) HideDetail();
        networkSnapshot = null;
        NetworksHeadline.Text = message;
        NetworksChartCaption.Text = "";
        NetworksChartCaption.ToolTip = null;
        NetworksEmpty.Text = "";
        NetworksNote.Text = "";
        RenderNetworkChart();
        BindNetworkRows([]);
    }

    private void BindNetworkRows(NetworkRow[] rows)
    {
        bindingNetworks = true;
        GridRefresh.Replace(NetworkRows, rows, row => ((NetworkRow)row).Evidence.Network);
        bindingNetworks = false;
        RenderNetworkSelection();
    }

    private void OnNetworkSelection(object sender, SelectionChangedEventArgs e)
    {
        if (!bindingNetworks) RenderNetworkSelection();
    }

    private void RenderNetworkSelection()
    {
        NetworksSelection.Text = "";
        if (networkSnapshot is not { Evidence.Attempts: > 0 } snapshot || NetworkRows.SelectedItems.Count == 0) return;
        var attempts = NetworkRows.SelectedItems.OfType<NetworkRow>().Sum(row => row.Evidence.Attempts);
        var share = (double)attempts / snapshot.Evidence.Attempts;
        NetworksSelection.Text = L($"The selected networks made {attempts:N0} attempts, {share:P1} of this range.",
            $"Las redes seleccionadas realizaron {attempts:N0} intentos, el {share:P1} de este periodo.");
    }

    private async void OnNetworkDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left || e.OriginalSource is not DependencyObject source ||
            ItemsControl.ContainerFromElement(NetworkRows, source) is not DataGridRow { Item: NetworkRow row }) return;
        e.Handled = true;
        await OpenNetworkDetailAsync(row);
    }

    private async void OnNetworkKey(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || NetworkRows.CurrentItem is not NetworkRow row) return;
        e.Handled = true;
        await OpenNetworkDetailAsync(row);
    }

    internal Task OpenNetworkDetailAsync(NetworkRow row)
    {
        if (!showingNetworks || closed || networkSnapshot is null) return Task.CompletedTask;
        if (networkDetail != row.Evidence.Network) GridRefresh.Replace(NetworkDetailRows, null);
        networkDetail = row.Evidence.Network;
        DetailAddress.Text = networkDetail;
        DetailLabel.Text = row.Label;
        DetailLabel.Visibility = row.Label.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        Slide(DetailWidth);
        networkDetailReload = true;
        return networkDetailRead is { IsCompleted: false } ? networkDetailRead : networkDetailRead = ReadNetworkDetailAsync();
    }

    private async Task ReadNetworkDetailAsync()
    {
        while (networkDetailReload && showingNetworks && !closed && networkSnapshot is { } snapshot &&
               networkDetail is { } network && store is not null)
        {
            networkDetailReload = false;
            NetworkDetailStatus.Text = L("Reading source addresses…", "Leyendo las direcciones de origen…");
            try
            {
                var sources = await Task.Run(() => store.NetworkSources(snapshot.Window, network));
                if (closed || !showingNetworks || network != networkDetail || snapshot != networkSnapshot) continue;
                GridRefresh.Replace(NetworkDetailRows, sources.Select(source => new NetworkAddressRow(source.Address, source.Attempts)).ToArray());
                NetworkDetailStatus.Text = sources.FirstOrDefault() is { } source && source.Neighbors + 1 > sources.Count
                    ? L($"Showing {sources.Count:N0} of {source.Neighbors + 1:N0} addresses.", $"Se muestran {sources.Count:N0} de {source.Neighbors + 1:N0} direcciones.")
                    : L($"Source addresses · {sources.Count:N0}", $"Direcciones de origen · {sources.Count:N0}");
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                if (closed || !showingNetworks || network != networkDetail || snapshot != networkSnapshot) continue;
                GridRefresh.Replace(NetworkDetailRows, null);
                NetworkDetailStatus.Text = L("No data. Could not read the source addresses.", "Sin datos. No se pudieron leer las direcciones de origen.");
            }
        }
    }
}
