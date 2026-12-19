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
    private NetworkMode networkMode;
    private StoredNetworks? networkSnapshot;
    private bool networkReload;
    private bool bindingNetworks;
    private Task? networkRead;
    private string? networkDetail;
    private bool networkDetailReload;
    private Task? networkDetailRead;
    private readonly List<(DataGridColumn Column, NetworkMode[] Modes)> networkColumns = [];
    private readonly Dictionary<NetworkMode, SortDescription[]> networkSorts = [];
    private readonly HashSet<string> networkSelection = new(StringComparer.Ordinal);

    internal enum NetworkMode { Logons, Web, Both }

    /// <param name="Firewall">What the operator's own firewall rules do about the network; empty when nothing.</param>
    /// <param name="Blocked">Blocked whole, on every port, by a complete reading: muted, and set aside by "Pending only".</param>
    /// <param name="ListedShare">
    /// With "Pending only", the share of what is still listed rather than of the channel total, and likewise
    /// <paramref name="ListedCumulative"/>: the 80/20 of what is left to do. <see langword="null"/> otherwise.
    /// </param>
    internal sealed record NetworkRow(string Network, int Rank, string Label, string Decision, string Channel, bool InBoth,
        EvidenceNetwork? Logon, WebEvidenceNetwork? Web, NetworkChannelMatch? Match, string Firewall = "", bool Blocked = false,
        double? ListedShare = null, double? ListedCumulative = null)
    {
        public string NetworkSortKey => AddressOrder.Key(Network);
        public long? LogonAttempts => Logon?.Attempts ?? Match?.LogonAttempts;
        public long? WebSignals => Web?.Signals ?? Match?.WebSignals;
        public double? LogonShare => Logon?.Share ?? Match?.LogonShare;
        public double? WebShare => Web?.Share ?? Match?.WebShare;
        public double? CombinedShare => Match?.CombinedShare;
        public double? Share => ListedShare ?? Logon?.Share ?? Web?.Share;
        public double? CumulativeShare => ListedCumulative ?? Logon?.CumulativeShare ?? Web?.CumulativeShare;
        public long? Addresses => Logon?.Addresses ?? Web?.Addresses;
        public DateTimeOffset? First => Logon?.First ?? Web?.First;
        public DateTimeOffset? Last => Logon?.Last ?? Web?.Last;
        public double? UnknownShare => Logon is { } logon ? (double)logon.UnknownAccount / logon.Attempts : null;
    }

    internal sealed record NetworkAddressRow(string Address, long? LogonAttempts, long? WebSignals, string Firewall = "", bool Blocked = false)
    {
        public string AddressSortKey => AddressOrder.Key(Address);
    }

    private void InitializeNetworks()
    {
        NetworksTab.Header = L("Networks", "Redes");
        NetworkLogonsMode.Content = L("Logons", "Accesos");
        NetworkWebMode.Content = "Web";
        NetworkBothMode.Content = L("Both", "Ambos");
        NetworksFooter.Text = NetworksFooterText();

        AddNetworkColumn(NetworkRows, L("Network", "Red"), L("Network", "Red"), nameof(NetworkRow.Network), 121,
            sort: nameof(NetworkRow.NetworkSortKey), address: true);
        AddNetworkColumn(NetworkRows, L("Label", "Etiqueta"), L("Label", "Etiqueta"), nameof(NetworkRow.Label), 64, flexible: true);
        AddNetworkColumn(NetworkRows, L("Attempts", "Intentos"), L("Attempts", "Intentos"), nameof(NetworkRow.LogonAttempts), 80, "N0",
            modes: [NetworkMode.Logons, NetworkMode.Both]);
        AddNetworkColumn(NetworkRows, L("Web attack signals", "Señales de ataque web"), L("Signals", "Señales"), nameof(NetworkRow.WebSignals), 65, "N0",
            modes: [NetworkMode.Web, NetworkMode.Both]);
        AddNetworkColumn(NetworkRows, L("Requests", "Peticiones"), L("Req.", "Pet."), "Web.Requests", 54, "N0", modes: [NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("Client errors (4xx)", "Errores de cliente (4xx)"), "4xx", "Web.ClientErrors", 49, "N0", modes: [NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("Rule findings", "Hallazgos de reglas"), L("Finds", "Hall."), "Web.Findings", 53, "N0", modes: [NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("wp-login POSTs", "POST a wp-login"), L("Login", "Acceso"), "Web.LoginPosts", 60, "N0", modes: [NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("XML-RPC POSTs", "POST a XML-RPC"), "XML-RPC", "Web.XmlrpcPosts", 69, "N0", modes: [NetworkMode.Web]);
        shareColumn = AddNetworkColumn(NetworkRows, L("Share of channel total", "Proporción del total del canal"), "%", nameof(NetworkRow.Share), 55, "P1",
            modes: [NetworkMode.Logons, NetworkMode.Web]);
        cumulativeColumn = AddNetworkColumn(NetworkRows, L("Cumulative share", "Proporción acumulada"), L("Cum. %", "% acum."),
            nameof(NetworkRow.CumulativeShare), 64, "P1", modes: [NetworkMode.Logons, NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("Share of logon failures", "Proporción de accesos fallidos"), L("Logons %", "% accesos"), nameof(NetworkRow.LogonShare),
            99, "P1", modes: [NetworkMode.Both]);
        AddNetworkColumn(NetworkRows, L("Share of web signals", "Proporción de señales web"), L("Web %", "% web"), nameof(NetworkRow.WebShare),
            99, "P1", modes: [NetworkMode.Both]);
        AddNetworkColumn(NetworkRows, L("Sum of logon and web shares", "Suma de proporciones de accesos y web"),
            L("Sum of shares", "Suma de proporciones"), nameof(NetworkRow.CombinedShare), 152, "P1", modes: [NetworkMode.Both]);
        AddNetworkColumn(NetworkRows, L("Distinct addresses", "Direcciones distintas"), L("IPs", "IP"), nameof(NetworkRow.Addresses), 48, "N0",
            modes: [NetworkMode.Logons, NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("Distinct sites touched", "Sitios distintos visitados"), L("Sites", "Sitios"), "Web.Sites", 52, "N0",
            modes: [NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("Attempts with nonexistent accounts (%)", "Intentos con cuentas inexistentes (%)"),
            L("Unknown %", "% inexist."), nameof(NetworkRow.UnknownShare), 94, "P1", modes: [NetworkMode.Logons]);
        AddNetworkColumn(NetworkRows, L("Days with attempts (UTC)", "Días con intentos (UTC)"), L("Days", "Días"), "Logon.DaysSeen", 59, "N0",
            modes: [NetworkMode.Logons]);
        AddNetworkColumn(NetworkRows, L("First seen (UTC)", "Primera vez (UTC)"), L("First (UTC)", "Primero (UTC)"), nameof(NetworkRow.First),
            114, "MM-dd HH:mm", modes: [NetworkMode.Logons, NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("Last seen (UTC)", "Última vez (UTC)"), L("Last (UTC)", "Último (UTC)"), nameof(NetworkRow.Last),
            114, "MM-dd HH:mm", modes: [NetworkMode.Logons, NetworkMode.Web]);
        AddNetworkColumn(NetworkRows, L("Your firewall rules", "Tus reglas del firewall"), "Firewall", nameof(NetworkRow.Firewall), 190);
        AddNetworkColumn(NetworkRows, L("Decision in force", "Decisión vigente"), L("Decision", "Decisión"), nameof(NetworkRow.Decision), 100);
        AddNetworkColumn(NetworkRows, L("Channel", "Canal"), L("Channel", "Canal"), nameof(NetworkRow.Channel), 145)
            .ElementStyle = (Style)FindResource("NetworkChannelText");
        UpdateNetworkColumns();
        GridRefresh.SetDefaultSort(NetworkRows, DefaultNetworkSort(networkMode));
        FirewallMarks.MuteBlockedRows(NetworkRows);
        GridTable.Attach(NetworkRows, "networks", spanish);
        AttachAnalystAction<NetworkRow>(NetworkRows, row => row.Network);
        AttachBlockActions<NetworkRow>(NetworkRows, Request, network: null);
        NetworkLogonsMode.IsChecked = true;

        AddNetworkColumn(NetworkDetailRows, L("Address", "Dirección"), L("Address", "Dirección"), nameof(NetworkAddressRow.Address),
            160, sort: nameof(NetworkAddressRow.AddressSortKey), address: true);
        AddNetworkColumn(NetworkDetailRows, L("Failed logons", "Accesos fallidos"), L("Logons", "Accesos"), nameof(NetworkAddressRow.LogonAttempts), 91, "N0");
        AddNetworkColumn(NetworkDetailRows, L("Web attack signals", "Señales de ataque web"), L("Web signals", "Señales web"), nameof(NetworkAddressRow.WebSignals),
            108, "N0");
        AddNetworkColumn(NetworkDetailRows, L("Your firewall rules", "Tus reglas del firewall"), "Firewall", nameof(NetworkAddressRow.Firewall), 150,
            flexible: true);
        GridRefresh.SetDefaultSort(NetworkDetailRows, new SortDescription(nameof(NetworkAddressRow.LogonAttempts), ListSortDirection.Descending),
            new SortDescription(nameof(NetworkAddressRow.AddressSortKey), ListSortDirection.Ascending));
        FirewallMarks.MuteBlockedRows(NetworkDetailRows);
        GridTable.Attach(NetworkDetailRows, "network-addresses", spanish);
        AttachAnalystAction<NetworkAddressRow>(NetworkDetailRows, row => row.Address);
        AttachBlockActions<NetworkAddressRow>(NetworkDetailRows, Request, network: null);
        RenderNetworksUnread(L("Reading the evidence store…", "Leyendo el almacén de evidencia…"));
    }

    private DataGridTextColumn AddNetworkColumn(DataGrid grid, string title, string shortTitle, string property, double width,
        string? format = null, string? sort = null, bool flexible = false, NetworkMode[]? modes = null, bool address = false)
    {
        var header = new TextBlock { Text = shortTitle, ToolTip = title, TextTrimming = TextTrimming.CharacterEllipsis };
        AutomationProperties.SetName(header, title);
        DataGridTextColumn column = property is nameof(NetworkRow.Share) or nameof(NetworkRow.CumulativeShare)
            or nameof(NetworkRow.LogonShare) or nameof(NetworkRow.WebShare) ? new ShareGridColumn() : new DataGridTextColumn();
        GridColumns.SetKind(column, address ? GridColumnKind.Address : format switch
        {
            "N0" => GridColumnKind.Number,
            "P1" => GridColumnKind.Percent,
            null => GridColumnKind.Text,
            _ => GridColumnKind.Time
        });
        column.Header = header;
        column.Binding = new Binding(property) { StringFormat = format, TargetNullValue = "—", FallbackValue = "—" };
        column.SortMemberPath = sort ?? property;
        column.Width = flexible ? new DataGridLength(1, DataGridLengthUnitType.Star) : new DataGridLength(width);
        column.MinWidth = flexible || address ? width : Math.Min(width, 44);
        column.ElementStyle = (Style)FindResource("CellText");
        grid.Columns.Add(column);
        if (modes is not null) networkColumns.Add((column, modes));
        return column;
    }

    private void OnNetworkMode(object sender, RoutedEventArgs e)
    {
        var mode = sender == NetworkWebMode ? NetworkMode.Web : sender == NetworkBothMode ? NetworkMode.Both : NetworkMode.Logons;
        if (mode == networkMode) return;
        var sorts = NetworkRows.Items.SortDescriptions.ToArray();
        var wasDefault = sorts.SequenceEqual(DefaultNetworkSort(networkMode));
        networkSorts[networkMode] = sorts;
        networkMode = mode;
        bindingNetworks = true;
        UpdateNetworkColumns();
        if (wasDefault || sorts.Length == 0 || !NetworkRows.Columns.Any(column =>
            column.Visibility == Visibility.Visible && column.SortMemberPath == sorts[0].PropertyName))
            GridRefresh.SetDefaultSort(NetworkRows, networkSorts.GetValueOrDefault(mode) ?? DefaultNetworkSort(mode));
        GridTable.For(NetworkRows).ChangeSortScope(mode == NetworkMode.Logons ? "" : mode.ToString(), DefaultNetworkSort(mode));
        bindingNetworks = false;
        if (networkSnapshot is { } snapshot) RenderNetworks(snapshot);
    }

    private void UpdateNetworkColumns()
    {
        foreach (var (column, modes) in networkColumns)
        {
            var available = modes.Contains(networkMode);
            if (GridTable.TryGet(NetworkRows) is { } table) table.SetAvailable(column, available);
            else column.Visibility = available ? Visibility.Visible : Visibility.Collapsed;
            if (column is DataGridTextColumn date && column.SortMemberPath is nameof(NetworkRow.First) or nameof(NetworkRow.Last))
            {
                var web = networkMode == NetworkMode.Web;
                date.Binding = new Binding(column.SortMemberPath)
                {
                    StringFormat = web ? "MM-dd HH:mm" : "yyyy-MM-dd HH:mm",
                    TargetNullValue = "—",
                    FallbackValue = "—"
                };
            }
        }
    }

    private static SortDescription[] DefaultNetworkSort(NetworkMode mode) =>
    [
        new(mode switch
        {
            NetworkMode.Logons => nameof(NetworkRow.LogonAttempts),
            NetworkMode.Web => nameof(NetworkRow.WebSignals),
            _ => nameof(NetworkRow.CombinedShare)
        }, ListSortDirection.Descending),
        new(nameof(NetworkRow.Rank), ListSortDirection.Ascending)
    ];

    private void ResetNetworkRange()
    {
        networkSelection.Clear();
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
                var data = await ReadInBackground(() => store.Networks(wanted, clock.GetUtcNow()));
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
        TakeBlocks(data.Blocks);
        NetworksHeadline.Text = NetworkHeadline(data);
        RenderNetworkCoverage(data);
        var now = clock.GetUtcNow();
        NetworkRow Row(string network, int index, EvidenceNetwork? logon = null, WebEvidenceNetwork? web = null, NetworkChannelMatch? match = null)
        {
            var both = match is not null || data.Channels.InBoth.Contains(network);
            var decisionText = data.Decisions.For(network) is { } decision && decision.ExpiresAt > now
                ? AttackDecisions.Action(decision.Action, spanish)
                : data.Decisions.Truncated ? "—" : L("None in force", "Ninguna vigente");
            var mark = blocks.For(network);
            return new(network, index + 1, DisplayText.Clean(data.Labels.ForNetwork(network), 64), decisionText,
                NetworkChannel(data, both), both, logon, web, match, FirewallMarks.Text(mark, spanish), FirewallMarks.Hides(blocks, mark));
        }
        var rows = networkMode switch
        {
            NetworkMode.Web => data.Channels.Web.Rows.Select((web, index) => Row(web.Network, index, web: web)).ToArray(),
            NetworkMode.Both => data.Channels.Matches.Select((match, index) => Row(match.Network, index, match: match)).ToArray(),
            _ => data.Channels.Logons.Rows.Select((logon, index) => Row(logon.Network, index, logon: logon)).ToArray()
        };
        var hidden = Hiding ? rows.Count(row => row.Blocked) : 0;
        if (Hiding) rows = Pending(rows, networkMode);
        networkListed = Hiding ? rows : null;
        RetitleShares(Hiding && networkMode != NetworkMode.Both);
        if (Hiding && networkMode != NetworkMode.Both && rows.Length > 0)
            NetworksHeadline.Text += PendingHeadline(Array.FindIndex(rows, row => row.ListedCumulative >= 0.8 - 1e-9) + 1);
        BindNetworkRows(rows);
        NetworksEmpty.Text = rows.Length > 0 ? "" : hidden > 0
            ? L("Every listed network is already blocked by your firewall rules.", "Todas las redes listadas ya están bloqueadas por tus reglas del firewall.")
            : EmptyNetworksMessage(data);
        NetworksNote.Text = NetworkNotes(data, rows.Length + hidden);
        if (pendingOnly)
            NetworksNote.Text = (NetworksNote.Text + "  " + PendingNote(hidden) + (Hiding && networkMode != NetworkMode.Both
                ? L(" · % and cumulative % are shares of the networks still listed, not of the channel total",
                    " · % y % acumulado son proporciones de las redes que siguen listadas, no del total del canal")
                : "")).Trim();
        NetworksFooter.Text = NetworksFooterText();
        RenderNetworkChart();
        if (networkDetail is { } network && rows.FirstOrDefault(row => row.Network == network) is { } selectedRow)
            _ = OpenNetworkDetailAsync(selectedRow);
        else if (networkDetail is not null)
            HideDetail();
    }

    private string NetworkChannel(StoredNetworks data, bool both)
    {
        if (both) return L("Both", "Ambos");
        if (networkMode == NetworkMode.Web)
        {
            if (data.LogonCoverage.State != CoverageReport.Full) return L("Web · logons not read", "Web · accesos sin leer");
            return data.Channels.Logons.ScanTruncated ? L("Web · logon scan incomplete", "Web · lectura de accesos parcial") : "Web";
        }
        if (data.WebCoverage != CoverageReport.Full) return L("Logons · web not read", "Accesos · web sin leer");
        return data.Channels.Web.ScanTruncated ? L("Logons · web scan incomplete", "Accesos · lectura web parcial") : L("Logons", "Accesos");
    }

    private string EmptyNetworksMessage(StoredNetworks data)
    {
        if (networkMode == NetworkMode.Both) return NetworkHeadline(data);
        var coverage = networkMode == NetworkMode.Web ? data.WebCoverage : data.LogonCoverage.State;
        if (coverage == CoverageReport.None)
            return L("No recorded coverage for this range.", "Sin cobertura registrada para este periodo.");
        if (networkMode == NetworkMode.Web)
            return L("No web attack signals were recorded.", "No se registraron señales de ataque web.");
        return data.Channels.Logons.Attempts > 0
            ? L("Recorded attempts have no source address.", "Los intentos registrados carecen de dirección de origen.")
            : L("No failed logons were recorded.", "No se registraron inicios de sesión fallidos.");
    }

    private string NetworkNotes(StoredNetworks data, int shown)
    {
        var (logons, web) = (data.Channels.Logons, data.Channels.Web);
        var notes = new List<string>();
        if (networkMode != NetworkMode.Web && logons.WithoutAddress > 0)
            notes.Add(L($"Attempts without an address included in the range total · {logons.WithoutAddress:N0}",
                $"Intentos sin dirección incluidos en el total del periodo · {logons.WithoutAddress:N0}"));
        if (networkMode != NetworkMode.Logons && web.ProtectedSources > 0)
            notes.Add(L($"Excluded protected web addresses · {web.ProtectedSources:N0} · Their signals · {web.ProtectedSignals:N0}",
                $"Direcciones web protegidas excluidas · {web.ProtectedSources:N0} · Sus señales · {web.ProtectedSignals:N0}"));
        if (logons.ScanTruncated)
            notes.Add(L("Logon address scan limit reached.", "Se alcanzó el límite de lectura de direcciones de accesos."));
        if (web.ScanTruncated)
            notes.Add(L("Web address scan limit reached.", "Se alcanzó el límite de lectura de direcciones web."));
        var total = networkMode switch
        {
            NetworkMode.Web => web.NetworkCount,
            NetworkMode.Both => data.Channels.MatchCount,
            _ => logons.NetworkCount
        };
        if (total > shown)
            notes.Add(L($"Table shows {shown:N0} of {total:N0} ranked networks.", $"La tabla muestra {shown:N0} de {total:N0} redes clasificadas."));
        if (data.Decisions.Truncated)
            notes.Add(L("Decision scan limit reached. — indicates an unknown decision.", "Se alcanzó el límite de lectura de decisiones. — indica una decisión desconocida."));
        return string.Join("  ", notes);
    }

    private string NetworkHeadline(StoredNetworks data)
    {
        var (logons, web) = (data.Channels.Logons, data.Channels.Web);
        var coverage = data.LogonCoverage.State;
        if (networkMode == NetworkMode.Both)
        {
            var count = data.Channels.MatchCount;
            var text = count switch
            {
                0 when coverage == CoverageReport.None || data.WebCoverage == CoverageReport.None =>
                    L("No cross-channel data for this range", "Sin datos de ambos canales en este periodo"),
                0 => L("No networks observed in both channels", "No se observaron redes en ambos canales"),
                1 => L("1 network attacks through both logons and the web", "1 red ataca mediante accesos y la web"),
                _ => L($"{count:N0} networks attack through both logons and the web", $"{count:N0} redes atacan mediante accesos y la web")
            };
            if (logons.ScanTruncated || web.ScanTruncated) return $"{text} · {L("Scan incomplete", "Lectura parcial")}";
            return count > 0 && (coverage != CoverageReport.Full || data.WebCoverage != CoverageReport.Full)
                ? $"{text} · {L("Coverage incomplete", "Cobertura incompleta")}" : text;
        }
        if (networkMode == NetworkMode.Web)
        {
            var text = web switch
            {
                { Signals: 0 } when data.WebCoverage == CoverageReport.None => L("No data for this range", "Sin datos para este periodo"),
                { Signals: 0 } => L("No web attack signals recorded in this range", "No se registraron señales de ataque web en este periodo"),
                { NetworksFor80Percent: 1 } => L("1 network makes 80% or more of the web attack signals",
                    "1 red concentra el 80 % o más de las señales de ataque web"),
                { NetworksFor80Percent: { } count } => L($"{count:N0} networks make 80% or more of the web attack signals",
                    $"{count:N0} redes concentran el 80 % o más de las señales de ataque web"),
                _ => L("Web signal concentration is unknown for this range", "Se desconoce la concentración de señales web en este periodo")
            };
            return data.WebCoverage == CoverageReport.Full ? text : $"{text} · {NetworkCoverage(data.WebCoverage)}";
        }
        return LogonNetworkHeadline(logons, coverage);
    }

    private string LogonNetworkHeadline(EvidenceNetworks evidence, string coverage)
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

    private void RenderNetworkCoverage(StoredNetworks data)
    {
        var lines = new List<string>();
        var logonCoverage = data.LogonCoverage;
        var web = data.Channels.Web;
        var webCoverage = $"Web · {NetworkCoverage(data.WebCoverage)}";
        if (networkMode != NetworkMode.Logons)
            webCoverage += $" · {L("Whole hours", "Horas completas")} {Minute(web.HoursFrom)} – {Minute(web.HoursTo)} UTC";
        var logonDetail = data.Channels.Logons.Detailed ? L("Detailed records", "Registros detallados") : L("Hourly aggregates", "Agregados por hora");
        NetworksChartCaption.Text = $"{Minute(data.Window.From)} – {Minute(data.Window.To)} UTC · " +
            $"{L("Logons", "Accesos")} · {NetworkCoverage(logonCoverage.State)} · {logonDetail}  |  {webCoverage}";
        if (logonCoverage.Gaps.Count > 0)
        {
            lines.Add(L("Logons", "Accesos"));
            AppendCoverageGaps(lines, logonCoverage);
        }
        if (data.WebCoverage != CoverageReport.Full)
        {
            lines.Add("Web");
            var sensor = WebEvidenceWriter.SensorSource;
            var (from, to) = (data.Window.From, data.Window.To);
            AppendCoverageGaps(lines, CoverageReport.Analyse(web.Coverage, from, to, sensor));
            var intervals = web.Coverage.ToLookup(row => row.Source, StringComparer.Ordinal);
            var sites = web.Sites.Select(site =>
            {
                var source = WebEvidenceWriter.SiteSource(site.SiteId);
                return (Site: site, Coverage: CoverageReport.Analyse(intervals[source].ToArray(), from, to, source));
            }).Where(entry => entry.Coverage.State != CoverageReport.Full).Take(CoverageReport.MaxGaps);
            foreach (var (site, coverage) in sites)
            {
                lines.Add($"{WebSiteName(site)} · {NetworkCoverage(coverage.State)} · {WebReason(site.Reason)}");
                var remedy = DisplayText.Clean(site.Remedy, 500);
                if (remedy.Length > 0) lines.Add(remedy);
                AppendCoverageGaps(lines, coverage);
            }
        }
        NetworksChartCaption.ToolTip = lines.Count == 0 ? null : string.Join(Environment.NewLine, lines);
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
        GridRefresh.Replace(NetworkRows, rows, row => ((NetworkRow)row).Network);
        foreach (var row in rows)
            if (networkSelection.Contains(row.Network) && NetworkRows.Items.Contains(row) && !NetworkRows.SelectedItems.Contains(row))
                NetworkRows.SelectedItems.Add(row);
        bindingNetworks = false;
        RenderNetworkSelection();
    }

    private void OnNetworkSelection(object sender, SelectionChangedEventArgs e)
    {
        if (bindingNetworks) return;
        networkSelection.Clear();
        networkSelection.UnionWith(NetworkRows.SelectedItems.OfType<NetworkRow>().Select(row => row.Network));
        RenderNetworkSelection();
    }

    private void RenderNetworkSelection()
    {
        NetworksSelection.Text = "";
        if (networkSnapshot is null || NetworkRows.SelectedItems.Count == 0) return;
        var selectedRows = NetworkRows.SelectedItems.OfType<NetworkRow>().ToArray();
        var attempts = selectedRows.Sum(row => row.LogonAttempts ?? 0);
        var signals = selectedRows.Sum(row => row.WebSignals ?? 0);
        var logonShare = selectedRows.Sum(row => row.LogonShare ?? 0);
        var webShare = selectedRows.Sum(row => row.WebShare ?? 0);
        NetworksSelection.Text = networkMode switch
        {
            NetworkMode.Web => L($"The selected networks accounted for {signals:N0} web attack signals, {webShare:P1} of this range.",
                $"Las redes seleccionadas acumularon {signals:N0} señales de ataque web, el {webShare:P1} de este periodo."),
            NetworkMode.Both => L($"The selected networks made {attempts:N0} failed logons ({logonShare:P1}) and {signals:N0} web attack signals ({webShare:P1}) in this range.",
                $"Las redes seleccionadas acumularon {attempts:N0} accesos fallidos ({logonShare:P1}) y {signals:N0} señales de ataque web ({webShare:P1}) en este periodo."),
            _ => L($"The selected networks made {attempts:N0} attempts, {logonShare:P1} of this range.",
                $"Las redes seleccionadas realizaron {attempts:N0} intentos, el {logonShare:P1} de este periodo.")
        };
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
        if (networkDetail != row.Network) GridRefresh.Replace(NetworkDetailRows, null);
        networkDetail = row.Network;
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
                var sources = await ReadInBackground(() => store.NetworkSources(snapshot.Window, network));
                if (closed || !showingNetworks || network != networkDetail || snapshot != networkSnapshot) continue;
                RenderNetworkDetail(snapshot, sources);
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                if (closed || !showingNetworks || network != networkDetail || snapshot != networkSnapshot) continue;
                GridRefresh.Replace(NetworkDetailRows, null);
                NetworkDetailStatus.Text = L("No data. Could not read the source addresses.", "Sin datos. No se pudieron leer las direcciones de origen.");
            }
        }
    }

    private void RenderNetworkDetail(StoredNetworks snapshot, StoredNetworkAddresses data)
    {
        var logons = data.Logons.ToDictionary(row => row.Address, row => row.Attempts, StringComparer.Ordinal);
        var web = data.Web.Rows.ToDictionary(row => row.Address, row => row.Signals, StringComparer.Ordinal);
        var logonsTruncated = data.Logons.FirstOrDefault() is { } source && source.Neighbors + 1 > logons.Count;
        var webTruncated = data.Web.AddressCount > web.Count;
        var logonDefault = logonsTruncated || snapshot.LogonCoverage.State != CoverageReport.Full ? (long?)null : 0;
        var webDefault = webTruncated || snapshot.WebCoverage != CoverageReport.Full ? (long?)null : 0;
        var rows = logons.Keys.Union(web.Keys, StringComparer.Ordinal)
            .Select(address =>
            {
                var mark = blocks.For(address);
                return new NetworkAddressRow(address, logons.TryGetValue(address, out var attempts) ? attempts : logonDefault,
                    web.TryGetValue(address, out var signals) ? signals : webDefault, FirewallMarks.Text(mark, spanish), FirewallMarks.Hides(blocks, mark));
            }).ToArray();
        GridRefresh.Replace(NetworkDetailRows, rows);
        NetworkDetailStatus.Text = L($"Source addresses · {rows.Length:N0}", $"Direcciones de origen · {rows.Length:N0}") +
            (logonsTruncated || webTruncated ? L(" · Address limit reached", " · Se alcanzó el límite de direcciones") : "");
    }
}
