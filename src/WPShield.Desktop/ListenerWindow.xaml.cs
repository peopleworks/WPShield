using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using WPShield.Analyst;
using WPShield.Cli;

namespace WPShield.Desktop;

public partial class ListenerWindow : Window
{
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(5) };
    private readonly bool spanish;
    private ListenerRow[] inventory = [];
    private bool reading;
    private bool initialized;
    private bool closed;
    private AdapterTrafficWindow? trafficWindow;
    private PortTrafficWindow? portTrafficWindow;
    private AuditReferenceWindow? auditWindow;
    private AttacksWindow? attacksWindow;
    private SettingsWindow? settingsWindow;
    private ProtectionWindow? protectionWindow;
    private IReadOnlyList<LocalListenerInventory.Table> latest = [];

    internal CommandCenterView Home { get; }

    public ListenerWindow() : this(App.Spanish(), new CommandCenterView())
    {
    }

    internal ListenerWindow(bool spanish, CommandCenterView home)
    {
        this.spanish = spanish;
        Home = home;
        InitializeComponent();
        HomeSlot.Content = Home;
        HomeButton.Content = L("Command center", "Centro de mando");
        ListenersButton.Content = L("Local ports", "Puertos locales");
        Home.OpenTile = OpenCommandTile;
        Home.OpenDaily = () => AnalystWindow.Open(this, spanish, guide: AnalystQuestions.DailyId);
        Home.OpenWeb = () => ShowAttacks(web: true);
        Home.OpenWebBlock = () => ShowAttacks(web: true, webBlock: true);
        Home.WebRefresh = static () => (Application.Current as App)?.Refresher?.Last;
        Title = "WPShield | " + HomeButton.Content;
        Heading.Text = L("Local ports", "Puertos locales");
        SourceLabel.Text = L("Network monitor  /  Windows", "Monitor de red  /  Windows");
        NavLabel.Text = L("Inventory", "Inventario");
        TrafficButton.Content = L("Adapter traffic", "Tráfico por adaptador");
        PortTrafficButton.Content = L("Port traffic", "Tráfico por puertos");
        AuditButton.Content = L("Audit references", "Referencias de auditoría");
        AttacksButton.Content = L("Attacks", "Ataques");
        AnalystButton.Content = L("Analyst", "Analista");
        SettingsButton.Content = L("Settings", "Ajustes");
        ProtectionButton.Content = L("Protection", "Protección");
        AllProtocols.Content = L("All protocols", "Todos los protocolos");
        PreviewLabel.Text = L("Research preview", "Vista previa de investigación");
        RefreshButton.Content = L("Refresh", "Actualizar");
        TcpLabel.Text = L("TCP listeners", "Escuchas TCP");
        UdpLabel.Text = L("Bound UDP sockets", "Sockets UDP vinculados");
        SearchLabel.Content = L("_Search", "_Buscar");
        Search.ToolTip = L("Address, port, PID, process or port name", "Dirección, puerto, PID, proceso o nombre de puerto");
        AutoRefresh.Content = L("Every 5 s", "Cada 5 s");
        string[] headers = [L("Protocol", "Protocolo"), L("Local address", "Dirección local"), L("Port", "Puerto"),
            L("Family", "Familia"), L("Port name", "Nombre de puerto"), L("Process · PID", "Proceso · PID")];
        for (int i = 0; i < headers.Length; i++) Rows.Columns[i].Header = headers[i];
        GridTable.Attach(Rows, "listeners", spanish, Search);
        AnalystMenu.AttachGuide(Rows, L("Analyze exposure with AI…", "Analizar la exposición con IA…"),
            () => AnalystWindow.Open(this, spanish, guide: "host-health"));
        timer.Tick += OnRefresh;
        initialized = true;
    }

    private string L(string english, string es) => spanish ? es : english;

    /// <summary>The library reports stable English codes; the operator reads them in the chosen language.</summary>
    internal static string Reason(string? code, bool spanish) => code switch
    {
        null => "—",
        "access-denied" => spanish ? "acceso denegado" : "access denied",
        "query-failed" => spanish ? "la consulta falló" : "query failed",
        "invalid-table" => spanish ? "tabla no válida" : "invalid table",
        "table-limit" => spanish ? "tabla demasiado grande" : "table too large",
        "not-observed" => spanish ? "no aparece en la tabla de propietarios" : "not in the owner table",
        "ambiguous" => spanish ? "propietario ambiguo" : "ambiguous owner",
        "pid-unavailable" => spanish ? "PID no disponible" : "PID unavailable",
        "name-lookup-limit" => spanish ? "límite de consultas de nombres" : "name lookup limit reached",
        "name-unavailable" => spanish ? "terminó o no se pudo leer" : "ended or unreadable",
        "start-not-before-sample" => spanish ? "inicio no anterior a la lectura del PID" : "start time at or after PID observation",
        _ => DisplayText.Clean(code, 40)
    };

    private string Reason(string? code) => Reason(code, spanish);

    private void OpenTraffic(object sender, RoutedEventArgs e)
    {
        if (trafficWindow is null)
        {
            trafficWindow = new AdapterTrafficWindow(spanish) { Owner = this };
            trafficWindow.Closed += (_, _) => trafficWindow = null;
            trafficWindow.Show();
        }
        else
        {
            if (trafficWindow.WindowState == WindowState.Minimized) trafficWindow.WindowState = WindowState.Normal;
            trafficWindow.Activate();
        }
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        // "Reopen as administrator" in the attacks, settings and protection views relaunches with
        // --attacks, --web, --web-block, --settings or --protection to land there again.
        var args = Environment.GetCommandLineArgs();
        if (args.Contains("--protection")) OpenProtection(this, e);
        if (args.Contains("--web-block")) ShowAttacks(web: true, webBlock: true);
        else if (args.Contains("--web")) ShowAttacks(web: true);
        else if (args.Contains("--attacks")) OpenAttacks(this, e);
        if (args.Contains("--settings")) OpenSettings(this, e);
    }

    private void OpenHome(object sender, RoutedEventArgs e)
    {
        Title = "WPShield | " + HomeButton.Content;
        Listeners.Visibility = Protocols.Visibility = Visibility.Collapsed;
        Home.Visibility = Visibility.Visible;
        timer.Stop();
    }

    private async void OpenListeners(object sender, RoutedEventArgs e)
    {
        Title = "WPShield | " + ListenersButton.Content;
        Home.Visibility = Visibility.Collapsed;
        Listeners.Visibility = Protocols.Visibility = Visibility.Visible;
        timer.IsEnabled = AutoRefresh.IsChecked == true;
        await RefreshAsync();
    }

    private void OpenCommandTile(CommandTile tile)
    {
        switch (tile.Section)
        {
            case CommandSection.Protection: OpenProtection(this, new RoutedEventArgs()); break;
            case CommandSection.Attacks: ShowAttacks(web: false); break;
            case CommandSection.Web: ShowAttacks(web: true); break;
            case CommandSection.Analyst: AnalystWindow.Open(this, spanish); break;
            case CommandSection.Exposure: Home.ShowDetails(tile, () => OpenListeners(this, new RoutedEventArgs())); break;
            default: Home.ShowDetails(tile); break;
        }
    }

    private void OpenProtection(object sender, RoutedEventArgs e)
    {
        if (protectionWindow is null)
        {
            // Its links open this window's own Attacks and Settings, never a second copy of either.
            protectionWindow = new ProtectionWindow(spanish, () => OpenAttacks(this, new RoutedEventArgs()),
                () => OpenSettings(WPShield.Evidence.Decisions.DefenseSettings.Allow));
            protectionWindow.Owner = this;
            protectionWindow.Closed += (_, _) => protectionWindow = null;
            protectionWindow.Show();
        }
        else
        {
            if (protectionWindow.WindowState == WindowState.Minimized) protectionWindow.WindowState = WindowState.Normal;
            protectionWindow.Activate();
        }
    }

    private void OpenAttacks(object sender, RoutedEventArgs e) => ShowAttacks(web: false);

    private void OpenAnalyst(object sender, RoutedEventArgs e) => AnalystWindow.Open(this, spanish);

    private void ShowAttacks(bool web, bool webBlock = false)
    {
        if (attacksWindow is null)
        {
            attacksWindow = new AttacksWindow(spanish) { Owner = this };
            attacksWindow.Closed += (_, _) => attacksWindow = null;
            attacksWindow.Show();
        }
        else
        {
            if (attacksWindow.WindowState == WindowState.Minimized) attacksWindow.WindowState = WindowState.Normal;
            attacksWindow.Activate();
        }
        if (webBlock) attacksWindow.OpenWebBlockView();
        else if (web) attacksWindow.OpenWebView();
        else attacksWindow.OpenAttacksView();
    }

    private void OpenSettings(object sender, RoutedEventArgs e) => OpenSettings(null);

    /// <summary>Opens Settings, or brings it forward, with <paramref name="key"/> selected when one is named.</summary>
    private void OpenSettings(string? key)
    {
        if (settingsWindow is null)
        {
            settingsWindow = new SettingsWindow(spanish, key) { Owner = this };
            settingsWindow.Closed += (_, _) => settingsWindow = null;
            settingsWindow.Show();
        }
        else
        {
            if (settingsWindow.WindowState == WindowState.Minimized) settingsWindow.WindowState = WindowState.Normal;
            settingsWindow.Activate();
            if (key is not null) _ = settingsWindow.Select(key);
        }
    }

    private async void OpenPortTraffic(object sender, RoutedEventArgs e)
    {
        if (latest.Count == 0) await RefreshAsync();
        if (closed) return;
        if (portTrafficWindow is null)
        {
            portTrafficWindow = new PortTrafficWindow(spanish, () => inventory.Select(row => row.Port)) { Owner = this };
            portTrafficWindow.Closed += (_, _) => portTrafficWindow = null;
            portTrafficWindow.Show();
        }
        else
        {
            if (portTrafficWindow.WindowState == WindowState.Minimized) portTrafficWindow.WindowState = WindowState.Normal;
            portTrafficWindow.Activate();
        }
    }

    private void OpenAudit(object sender, RoutedEventArgs e)
    {
        if (auditWindow is null)
        {
            auditWindow = new AuditReferenceWindow(spanish) { Owner = this };
            auditWindow.Closed += (_, _) => auditWindow = null;
            auditWindow.Show();
        }
        else
        {
            if (auditWindow.WindowState == WindowState.Minimized) auditWindow.WindowState = WindowState.Normal;
            auditWindow.Activate();
        }
    }

    private async void OnRefresh(object? sender, EventArgs e) => await RefreshAsync();

    private async Task RefreshAsync()
    {
        if (reading || closed) return;
        reading = true;
        RefreshButton.IsEnabled = false;
        Footer.Text = L("Reading Windows socket tables…", "Leyendo las tablas de sockets de Windows…");
        try
        {
            var (tables, names) = await Task.Run(() =>
            {
                var read = LocalListenerInventory.ReadTables(LocalListenerInventory.ReadTcp,
                    LocalListenerInventory.ReadUdp, null, new HashSet<int>(), null, ListenerOwners.Read, true);
                var ids = read.SelectMany(t => t.Endpoints).Select(e => e.Owner?.ProcessId).OfType<uint>();
                return (read, ProcessNames.Resolve(ids, ProcessNames.Read));
            });
            if (closed) return;
            foreach (var table in tables)
            {
                var tcp = table.Protocol == "TCP";
                var ipv4 = table.Endpoints.Count(e => e.Family == "IPv4");
                var ipv6 = table.Endpoints.Count - ipv4;
                var meter = tcp ? TcpMeter : UdpMeter;
                meter.ColumnDefinitions[0].Width = new GridLength(ipv4, GridUnitType.Star);
                meter.ColumnDefinitions[1].Width = new GridLength(ipv6, GridUnitType.Star);
                meter.Visibility = table.Endpoints.Count > 0 ? Visibility.Visible : Visibility.Hidden;
                (tcp ? TcpFamilies : UdpFamilies).Text = table.Status == "unavailable" ? "—" : $"IPv4  {ipv4}     ·     IPv6  {ipv6}";
                (tcp ? TcpCount : UdpCount).Text = table.Status == "unavailable" ? "—" : table.Endpoints.Count.ToString(CultureInfo.CurrentCulture);
                var state = table.Status switch
                {
                    "unavailable" => L("Unavailable", "Sin acceso") + $" ({Reason(table.Reason)})",
                    "limited" => L("Row limit reached", "Límite de filas alcanzado"),
                    _ => L("Table read", "Tabla leída")
                };
                if (table.OwnerReadFailed) state += L(" · Partial PID data", " · Lectura parcial de PID");
                (tcp ? TcpState : UdpState).Text = $"{table.ObservedAtUtc:HH:mm:ss} UTC  ·  {state}";
            }
            latest = tables;
            inventory = tables.SelectMany(table => table.Endpoints.Select(e =>
            {
                var owner = e.Owner;
                var pid = owner?.ProcessId?.ToString(CultureInfo.InvariantCulture);
                var (name, reason) = owner?.ProcessId is uint id
                    ? ProcessNames.ForOwner(names, id, owner.ObservedAtUtc)
                    : ("", owner?.Reason);
                var shown = (pid, name.Length) switch
                {
                    (null, _) => owner is null ? "—" : L("Unknown", "Desconocido") + $" ({Reason(reason)})",
                    (_, 0) => pid + "  ·  " + Reason(reason),
                    _ => name + "  ·  " + pid
                };
                var detail = owner is null ? "—" : $"{owner.ObservedAtUtc:u}  ·  {shown}";
                return new ListenerRow(table.Protocol, e.Address, e.Port, e.Family,
                    e.PortHints is { Count: > 0 } hints ? string.Join(", ", hints) : "—", owner?.ProcessId, shown, detail, name);
            })).ToArray();
            ShowRows();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // The two tables report their own access problems; this is for what nobody anticipated.
            if (closed) return;
            Footer.Text = L("The socket tables could not be read: ", "No se pudieron leer las tablas de sockets: ") +
                DisplayText.Clean(ex.GetType().Name + ": " + ex.Message, 200);
        }
        finally
        {
            reading = false;
            RefreshButton.IsEnabled = true;
        }
    }

    private void OnFilterChanged(object sender, RoutedEventArgs e)
    {
        if (initialized) ShowRows();
    }

    private void ShowRows()
    {
        string? protocol = Protocols.SelectedIndex switch { 1 => "TCP", 2 => "UDP", _ => null };
        var observed = inventory.Where(row => row.Matches(protocol, "")).ToArray();
        GridRefresh.Replace(Rows, observed, static item => (item as ListenerRow)?.Key);
        var hasReadableTable = latest.Any(t => (protocol is null || t.Protocol == protocol) && t.Status != "unavailable");
        Empty.Text = hasReadableTable ? L("No matches in the observed rows", "Sin coincidencias en las filas observadas") :
            L("Socket table unavailable", "Tabla de sockets no disponible");
        Empty.Visibility = observed.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        Footer.Text = L($"{observed.Length} of {inventory.Length} observed sockets", $"{observed.Length} de {inventory.Length} sockets observados");
    }

    private void OnAutoChanged(object sender, RoutedEventArgs e) => timer.IsEnabled = AutoRefresh.IsChecked == true;

    private void OnClosed(object? sender, EventArgs e)
    {
        closed = true;
        timer.Stop();
    }
}
