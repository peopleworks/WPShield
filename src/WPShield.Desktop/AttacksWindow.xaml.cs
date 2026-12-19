using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.SecurityMonitor;

namespace WPShield.Desktop;

/// <summary>
/// Failed Windows logons over the last day, then live: who is trying, how often, which accounts. With
/// the WPShield service's evidence store, also the last 7 and 30 days.
/// </summary>
/// <remarks>
/// <para>
/// Reads the Security log, which needs administrator rights. Without them the window says so and
/// offers to reopen elevated; it never shows an empty board as if nobody were trying. Live records are
/// queued from the event-log thread and applied once a second, so a burst of thousands of failures
/// cannot flood the interface.
/// </para>
/// <para>
/// 1 h, 6 h and 24 h come from the Security log exactly as before. 7 d and 30 d come from the evidence
/// store through <see cref="IAttackStore"/>, read off the interface thread and kept until the next
/// refresh; when the store cannot be opened those chips are disabled and say why. Labels from the
/// store's <c>labels.addresses</c> setting are shown in every range when the store can be read.
/// </para>
/// <para>
/// The decision engine's records (ADR 0009) are shown the same way: a column marks each source with the
/// decision in force about it or its network - "—" when the store could not be read, empty when nothing
/// is in force - and a source's detail lists its decisions. Monitor only: the words say "would block".
/// </para>
/// <para>
/// A source's detail can <b>label</b> the address or <b>allow</b> it (<see cref="AddressActions"/>). Both
/// write a setting through the Settings window's door (<see cref="ISettingsStore"/>): elevated only, one
/// change per open, read-modify-write against the stamp read when the editor opened, validated by the
/// catalog and recorded with who and why. Without elevation or a readable store both are disabled and the
/// panel says why. Allow writes the exact address, never its network, and says first what it gives up.
/// </para>
/// </remarks>
public partial class AttacksWindow : Window
{
    private const int MaxLiveBatch = 5000;
    private const double DetailWidth = 430;
    private static readonly Brush Other = Frozen("#B33A3A");
    private static readonly Brush Unknown = Frozen("#E0A23A");
    private static readonly Brush Gap = Frozen("#C9D3D8");

    private readonly bool spanish;
    private readonly TimeProvider clock;
    private readonly Func<DateTimeOffset, AuthFailureSnapshot> read;
    private readonly Func<Action<AuthFailure>, Action<string, string>, IDisposable> watch;
    private readonly IAttackStore? store;
    private readonly ISettingsStore? settings;
    private readonly AttackBoard board = new();
    private readonly ConcurrentQueue<AuthFailure> pending = new();
    private readonly DispatcherTimer flush = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Dictionary<AttackRange, StoredAttacks> stored = [];
    private readonly Dictionary<AttackRange, Task> storedReads = [];
    private readonly HashSet<Task> pendingReads = [];
    private IDisposable? subscription;
    private AttackRange range = AttackRange.Day;
    private AttackView? view;
    private string? selected;
    private Task? loading;
    private AddressLabels labels = AddressLabels.None;
    private OperatorBlockIndex blocksRead = OperatorBlockIndex.None;
    private bool pendingOnly;
    private EvidenceProblem? storeProblem;

    /// <summary>What the last live read could not see, kept because the store's answer about SQL Server arrives on its own.</summary>
    private IReadOnlyList<string> coverageMessages = [];
    private SqlAuditState sqlAudit = SqlAuditState.Unread;
    private bool defaultApplied;
    private string? storedError;
    private StoredDetail? storedDetail;
    private Task? storedDetailRead;
    private ActiveDecisions? decisions;
    private DecisionDetail? decisionDetail;
    private Task? decisionDetailRead;
    private bool probing;
    private SettingsSnapshot? settingsRead;
    private AttackSource? detailSource;
    private AddressAction? editing;
    private string? editingAddress;
    private SettingValue? editingValue;
    private string? statusAddress;
    private bool actionBusy;
    private Task? actionRead;
    private bool securityReadable;
    private bool reading;
    private bool closed;
    private int ticks;

    /// <summary>The detail of one source in a stored range: read, being read, or failed.</summary>
    private sealed record StoredDetail(AttackRange Range, string Address, AttackDetail? Detail, bool Loading, string? Error);

    /// <summary>One source's decisions from the store: read, being read, or failed.</summary>
    private sealed record DecisionDetail(string Address, IReadOnlyList<DecisionRecord>? Rows, bool Loading, string? Error);

    public AttacksWindow(bool spanish) : this(spanish, end => LogonFeeds.ReadRecent(end, TimeSpan.FromHours(24)),
        LogonFeeds.Watch, new EvidenceAttackStore(EvidenceStore.DefaultPath, EvidenceAccess.IsElevated),
        new EvidenceSettingsStore(EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, EvidenceAccess.CurrentUser),
        new EvidenceWebStore(EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, () => DateTimeOffset.UtcNow,
            ProposalsCommand.ReadFirewallRules, WPShield.SecurityMonitor.HostProbes.Protection), blocker: FirewallBlocker.ForThisHost(),
        automatic: WebAutomaticSwitch.ForThisHost(), refreshTask: WebRefreshTask.ReadThisHost)
    {
    }

    internal AttacksWindow(bool spanish, Func<DateTimeOffset, AuthFailureSnapshot> read,
        Func<Action<AuthFailure>, Action<string, string>, IDisposable> watch) : this(spanish, read, watch, null, null)
    {
    }

    internal AttacksWindow(bool spanish, Func<DateTimeOffset, AuthFailureSnapshot> read,
        Func<Action<AuthFailure>, Action<string, string>, IDisposable> watch, IAttackStore? store) : this(spanish, read, watch, store, null)
    {
    }

    internal AttacksWindow(bool spanish, Func<DateTimeOffset, AuthFailureSnapshot> read,
        Func<Action<AuthFailure>, Action<string, string>, IDisposable> watch, IAttackStore? store, ISettingsStore? settings,
        EvidenceWebStore? webStore = null, TimeProvider? clock = null, FirewallBlocker? blocker = null, WebAutomaticSwitch? automatic = null,
        Func<WebRefreshTaskReading>? refreshTask = null)
    {
        this.spanish = spanish;
        this.read = read;
        this.watch = watch;
        this.store = store;
        this.settings = settings;
        this.webStore = webStore;
        this.clock = clock ?? TimeProvider.System;
        this.blocker = blocker;
        this.automatic = automatic;
        this.refreshTask = refreshTask;
        InitializeComponent();
        SetViewHeading();
        Live.Content = L("Live", "En vivo");
        Live.IsChecked = true;
        RefreshButton.Content = L("Refresh", "Actualizar");
        ElevateButton.Content = L("Reopen as administrator", "Abrir como administrador");
        AttemptsLabel.Text = L("Failed attempts", "Intentos fallidos");
        SourcesLabel.Text = L("Source addresses", "Direcciones de origen");
        UnknownLabel.Text = L("Accounts that do not exist", "Cuentas que no existen");
        HourLabel.Text = L("Last hour", "Última hora");
        LegendOther.Text = L("wrong password or other", "contraseña incorrecta u otro");
        LegendUnknown.Text = L("account does not exist", "cuenta inexistente");
        LegendGap.Text = L("no data", "sin datos");
        SearchLabel.Content = L("_Search", "_Buscar");
        Search.ToolTip = L("Address, network, label or account", "Dirección, red, etiqueta o cuenta");
        CopyAddress.Content = L("Copy address", "Copiar dirección");
        LabelButton.Content = L("Label…", "Etiquetar…");
        AllowButton.Content = L("Allow…", "Permitir…");
        LabelCaption.Content = L("_Label (1 to 64 characters)", "_Etiqueta (de 1 a 64 caracteres)");
        ActionReasonCaption.Content = L("_Reason (required, recorded in the history)", "_Motivo (obligatorio, queda en el historial)");
        ActionCancel.Content = L("Cancel", "Cancelar");
        DetailCaption.Text = L("Source", "Origen");
        DetailTimelineLabel.Text = L("Attempts over time", "Intentos en el tiempo");
        DetailAccountsLabel.Text = L("Accounts tried", "Cuentas probadas");
        DetailNeighborsLabel.Text = L("Other addresses in the same network", "Otras direcciones de la misma red");
        DetailRecentLabel.Text = L("Latest attempts", "Últimos intentos");
        string[] headers = [L("Address", "Dirección"), L("Label", "Etiqueta"), L("Attempts", "Intentos"), L("Accounts", "Cuentas"),
            L("Most tried", "Más probadas"), L("Nonexistent", "Inexistentes"), L("Type", "Tipo"), L("Network", "Red"),
            L("Neighbors", "Vecinas"), L("Firewall", "Firewall"), L("Decision", "Decisión"), L("Last (UTC)", "Último (UTC)")];
        DetailDecisionsLabel.Text = L("Decisions, last 30 days (Monitor: nothing is blocked)", "Decisiones, últimos 30 días (Monitor: no se bloquea nada)");
        for (var i = 0; i < headers.Length; i++) Rows.Columns[i].Header = headers[i];
        FirewallMarks.MuteBlockedRows(Rows);
        GridTable.Attach(Rows, "attacks", spanish, Search, refilter: Render);
        AttachAnalystAction<AttackSource>(Rows, row => row.Address);
        AttachBlockActions<AttackSource>(Rows, Request, RequestNetwork);
        RangeWeek.ToolTip = RangeMonth.ToolTip = L("Checking the WPShield evidence store…", "Comprobando el almacén de evidencia de WPShield…");
        RangeDay.IsChecked = true;
        flush.Tick += OnFlush;
        InitializeWeb();
        InitializeWebBlock();
        InitializeNetworks();
        UpdatePendingToggles();
    }

    private string L(string english, string es) => spanish ? es : english;

    private void AttachAnalystAction<T>(DataGrid grid, Func<T, string?> target) =>
        AnalystMenu.AttachTarget(grid, spanish, target, chosen => AnalystWindow.Open(Owner ?? this, spanish, chosen));

    internal AttackBoard Board => board;

    /// <summary>Completes when current reads have released their handles, including reads superseded by a new selection.</summary>
    internal async Task WaitForPendingReadsAsync() =>
        await Task.WhenAll(pendingReads).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

    private async Task<T> ReadInBackground<T>(Func<T> readWorker)
    {
        var task = Task.Run(readWorker);
        pendingReads.Add(task);
        try { return await task; }
        finally { pendingReads.Remove(task); }
    }

    /// <summary>Every caller waits for the same read; a second click never starts a parallel one.</summary>
    internal Task LoadAsync() => loading is { IsCompleted: false } ? loading : loading = LoadCoreAsync();

    private async Task LoadCoreAsync()
    {
        if (reading || closed) return;
        reading = true;
        if (showingAttacks) RefreshButton.IsEnabled = false;
        Footer.Text = L("Reading the last 24 hours of the Security log…", "Leyendo las últimas 24 horas del registro de seguridad…");
        // The store is asked at the same time; it decides the 7 d / 30 d chips and the labels.
        var probe = ProbeStoreAsync();
        try
        {
            var now = clock.GetUtcNow();
            var snapshot = await ReadInBackground(() => read(now));
            if (closed) return;
            board.Reset(snapshot.Failures, CoveredFrom(snapshot));
            securityReadable = snapshot.Coverage.Any(c => c.Channel == AuthFailureFeed.SecurityChannel && c.Status != "unavailable");
            ShowCoverage(snapshot);
            // Following a log this process cannot read would only fail again; the banner already says why.
            if (showingAttacks && Live.IsChecked == true && securityReadable) StartLive();
            Render();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (closed) return;
            Footer.Text = L("The Security log could not be read: ", "No se pudo leer el registro de seguridad: ") +
                DisplayText.Clean(ex.GetType().Name + ": " + ex.Message, 200);
        }
        finally
        {
            reading = false;
            RefreshButton.IsEnabled = true;
        }
        await probe;
    }

    /// <summary>
    /// Opens the store once per load to learn whether it can be read, its labels and the range to open
    /// with. A refresh forgets what was read from it, so the next 7 d or 30 d view asks again.
    /// </summary>
    private async Task ProbeStoreAsync()
    {
        stored.Clear();
        storedDetail = null;
        decisionDetail = null;
        if (store is null)
        {
            ShowStore(EvidenceProblem.Missing);
            return;
        }
        probing = true;
        var access = ReadSettingsAsync();
        try
        {
            var status = await ReadInBackground(() => store.Probe(clock.GetUtcNow()));
            if (closed) return;
            labels = status.Labels;
            decisions = status.Decisions;
            TakeBlocks(status.Blocks);
            sqlAudit = status.SqlAudit ?? SqlAuditState.Unread;
            RenderBanner();
            ShowStore(null);
            if (!defaultApplied)
            {
                defaultApplied = true;
                SelectRange(StoredAttackBoard.Parse(status.DefaultRange));
            }
        }
        catch (EvidenceAccessException ex)
        {
            if (closed) return;
            ShowStore(ex.Problem);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (closed) return;
            ShowStore(EvidenceProblem.Unreadable);
        }
        finally
        {
            probing = false;
        }
        await access;
        if (closed || !IsLoaded) return;
        if (StoredAttackBoard.IsStored(range)) await LoadStoredAsync();
        // Only redraw a board that was drawn: after a failed live read the footer holds the reason.
        else if (!reading && view is not null) Render();
    }

    /// <summary>Enables the 7 d and 30 d chips, or disables them with the reason in their tooltip.</summary>
    private void ShowStore(EvidenceProblem? problem)
    {
        storeProblem = problem;
        if (problem is not null) decisions = null;
        if (showingAttacks) UpdateAttackRangeChips();
        if (problem is not null && StoredAttackBoard.IsStored(range)) SelectRange(AttackRange.Day);
    }

    private void UpdateAttackRangeChips()
    {
        var problem = storeProblem;
        var available = problem is null;
        RangeWeek.IsEnabled = RangeMonth.IsEnabled = available;
        RangeWeek.ToolTip = RangeMonth.ToolTip = problem switch
        {
            null => L("From the WPShield evidence store: hourly and daily history kept by the service.",
                "Del almacén de evidencia de WPShield: el historial por horas y días que guarda el servicio."),
            EvidenceProblem.NotElevated or EvidenceProblem.AccessDenied =>
                L("Needs the WPShield service's evidence store; run as administrator.",
                    "Necesita el almacén de evidencia del servicio WPShield; ejecute como administrador."),
            EvidenceProblem.Missing => L("Needs the WPShield service's evidence store, which is not on this server yet: install the service with 'wpshield install'.",
                "Necesita el almacén de evidencia del servicio WPShield, que aún no está en este servidor: instale el servicio con 'wpshield install'."),
            EvidenceProblem.Schema => L("The evidence store was written by another version of WPShield; use the desktop that came with the installed service.",
                "Otra versión de WPShield escribió el almacén de evidencia; use el monitor que vino con el servicio instalado."),
            _ => L("The WPShield evidence store could not be read.", "No se pudo leer el almacén de evidencia de WPShield.")
        };
    }

    private void SelectRange(AttackRange wanted)
    {
        if (!showingAttacks) range = wanted;
        else CheckRangeChip(wanted);
    }

    private void CheckRangeChip(AttackRange wanted)
    {
        var chip = wanted switch
        {
            AttackRange.Hour => RangeHour,
            AttackRange.SixHours => RangeSix,
            AttackRange.Week => RangeWeek,
            AttackRange.Month => RangeMonth,
            _ => RangeDay
        };
        if (chip.IsEnabled) chip.IsChecked = true;
    }

    /// <summary>Reads the evidence store for the selected 7 d or 30 d range, unless that read is already running.</summary>
    internal Task LoadStoredAsync()
    {
        var wanted = range;
        if (!StoredAttackBoard.IsStored(wanted) || store is null || storeProblem is not null) return Task.CompletedTask;
        if (storedReads.TryGetValue(wanted, out var running) && !running.IsCompleted) return running;
        if (stored.ContainsKey(wanted)) return Task.CompletedTask;
        return storedReads[wanted] = ReadStoredAsync(wanted);
    }

    private async Task ReadStoredAsync(AttackRange wanted)
    {
        storedError = null;
        if (range == wanted) Render();
        try
        {
            var now = clock.GetUtcNow();
            var data = await ReadInBackground(() => store!.Read(wanted, now));
            if (closed) return;
            stored[wanted] = data;
            labels = data.Labels;
            TakeBlocks(data.Blocks);
            storedDetail = null;
        }
        catch (EvidenceAccessException ex)
        {
            if (closed) return;
            storedError = DisplayText.Clean(ex.Message, 300);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (closed) return;
            storedError = DisplayText.Clean(ex.GetType().Name + ": " + ex.Message, 300);
        }
        if (!closed && range == wanted) Render();
    }

    /// <summary>
    /// The earliest moment this board can speak for. Before it the log was unreadable, had already
    /// rolled over, or a bound stopped the read.
    /// </summary>
    internal static DateTimeOffset CoveredFrom(AuthFailureSnapshot snapshot)
    {
        var security = snapshot.Coverage.FirstOrDefault(c => c.Channel == AuthFailureFeed.SecurityChannel);
        if (security is null || security.Status == "unavailable") return snapshot.WindowEnd;
        var from = snapshot.WindowStart;
        if (security.LogStartsAt > from) from = security.LogStartsAt.Value;
        if (security.Status == "limited" && security.OldestRead > from) from = security.OldestRead.Value;
        return from;
    }

    private void ShowCoverage(AuthFailureSnapshot snapshot)
    {
        var security = snapshot.Coverage.FirstOrDefault(c => c.Channel == AuthFailureFeed.SecurityChannel);
        var rdp = snapshot.Coverage.FirstOrDefault(c => c.Channel == AuthFailureFeed.RdpCoreChannel);
        var messages = new List<string>();
        var elevate = false;
        if (security?.Status == "unavailable")
        {
            elevate = security.Reason == "access-denied";
            messages.Add(elevate
                ? L("Reading the Security log needs administrator rights. Nothing below means nobody tried; it means this window could not look.",
                    "Leer el registro de seguridad requiere permisos de administrador. Que no aparezca nada no significa que nadie lo intentara: esta ventana no pudo mirar.")
                : L("The Security log could not be read", "No se pudo leer el registro de seguridad") + $" ({Reason(security.Reason)}).");
        }
        else if (security is not null)
        {
            var covered = CoveredFrom(snapshot);
            if (covered > snapshot.WindowStart)
                messages.Add(L($"Data starts at {covered:yyyy-MM-dd HH:mm} UTC", $"Los datos empiezan el {covered:yyyy-MM-dd HH:mm} UTC") +
                    (security.Status == "limited"
                        ? L($": the {security.Count:N0} newest failures were read and the reading stopped there.",
                            $": se leyeron los {security.Count:N0} fallos más recientes y la lectura se detuvo ahí.")
                        : L(": the Security log does not reach back further. Under brute force it fills quickly; enlarging it is a manual server setting.",
                            ": el registro de seguridad no llega más atrás. Con ataques de fuerza bruta se llena rápido; ampliarlo es un ajuste manual del servidor.")));
        }
        if (rdp?.Status == "unavailable" && rdp.Reason != "access-denied")
            messages.Add(L("Remote Desktop's own log was not available", "El registro propio de Escritorio remoto no estaba disponible") +
                $" ({Reason(rdp.Reason)}). " + L("Attempts recorded without an address stay unattributed.",
                    "Los intentos registrados sin dirección quedan sin atribuir."));
        if (SqlServerCoverage(snapshot, spanish) is { } sqlServer) messages.Add(sqlServer);
        coverageMessages = messages;
        ElevateButton.Visibility = elevate ? Visibility.Visible : Visibility.Collapsed;
        RenderBanner();
    }

    /// <summary>
    /// What this view cannot see: the logs it could not read, and SQL Server instances set not to write failed logins,
    /// whose attempts no log holds. Only a known silence is said here; an unknown one is the Protection window's to explain.
    /// </summary>
    private void RenderBanner()
    {
        var text = string.Join("  ", coverageMessages);
        // On its own line: it is about SQL Server's setting, not about the logs above it.
        if (sqlAudit.State == SqlAuditState.NotWritten)
            text += (text.Length > 0 ? "\n" : "") + ProtectionStatus.SqlSilent(sqlAudit, spanish) + " " + ProtectionStatus.SqlAuditRemedy(spanish);
        BannerText.Text = text;
        Banner.Visibility = BannerText.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>
    /// What the live view could not see of SQL Server's failed logins, in words; <see langword="null"/> when it saw all of
    /// the window. A host without SQL Server reads an Application log with no 18456 in it, which is all of the window.
    /// </summary>
    internal static string? SqlServerCoverage(AuthFailureSnapshot snapshot, bool spanish)
    {
        static string L(bool spanish, string english, string es) => spanish ? es : english;
        var sql = snapshot.Coverage.FirstOrDefault(c => c.Channel == SqlLogonFeed.Channel);
        if (sql is null) return null;
        if (sql.Status == "unavailable")
            return L(spanish, "SQL Server's failed logins could not be read from the Application log", "No se pudieron leer del registro de aplicación los inicios de sesión fallidos de SQL Server") +
                $" ({Reason(sql.Reason, spanish)}). " + L(spanish, "The table counts Windows logons only.", "La tabla solo cuenta inicios de sesión de Windows.");
        var from = snapshot.WindowStart;
        if (sql.LogStartsAt > from) from = sql.LogStartsAt.Value;
        if (sql.Status == "limited" && sql.OldestRead > from) from = sql.OldestRead.Value;
        if (from <= snapshot.WindowStart) return null;
        return L(spanish, $"SQL Server's failed logins start at {from:yyyy-MM-dd HH:mm} UTC: ", $"Los inicios de sesión fallidos de SQL Server empiezan el {from:yyyy-MM-dd HH:mm} UTC: ") +
            (sql.Status == "limited"
                ? L(spanish, $"the {sql.Count:N0} newest were read and the reading stopped there.", $"se leyeron los {sql.Count:N0} más recientes y la lectura se detuvo ahí.")
                : L(spanish, "the Application log does not reach back further.", "el registro de aplicación no llega más atrás."));
    }

    private void StartLive()
    {
        if (subscription is not null || closed) return;
        subscription = watch(failure => pending.Enqueue(failure),
            (channel, reason) => Dispatcher.BeginInvoke(() =>
            {
                if (closed) return;
                Footer.Text = (channel == AuthFailureFeed.SecurityChannel
                        ? L("Live updates stopped for the Security log", "Se detuvo la actualización en vivo del registro de seguridad")
                        : channel == SqlLogonFeed.Channel
                            ? L("Live updates stopped for SQL Server's failed logins", "Se detuvo la actualización en vivo de los inicios de sesión fallidos de SQL Server")
                            : L("Live updates stopped for Remote Desktop's log", "Se detuvo la actualización en vivo del registro de Escritorio remoto")) +
                    $" ({Reason(reason)}).";
            }));
        flush.Start();
    }

    private void StopLive()
    {
        flush.Stop();
        subscription?.Dispose();
        subscription = null;
    }

    private void OnFlush(object? sender, EventArgs e)
    {
        var added = 0;
        while (added < MaxLiveBatch && pending.TryDequeue(out var failure))
        {
            board.Add(failure);
            added++;
        }
        // The window moves with the clock even when nobody is trying, so redraw every ten seconds anyway.
        if (added > 0 || ++ticks % 10 == 0) Render();
    }

    private void Render()
    {
        if (!showingAttacks) return;
        const int rowLimit = 500;
        var isStored = StoredAttackBoard.IsStored(range);
        var data = isStored && stored.TryGetValue(range, out var cached) ? cached : null;
        // Across 7 or 30 days "last" needs its date. Rebinding only when the format changes keeps the grid's cells.
        var lastFormat = isStored ? "yyyy-MM-dd HH:mm" : "HH:mm:ss";
        if (Rows.Columns[^1] is DataGridTextColumn { Binding: Binding { StringFormat: var current } } last && current != lastFormat)
            last.Binding = new Binding(nameof(AttackSource.Last)) { StringFormat = lastFormat };
        var filter = GridTable.For(Rows).Filter();
        UpdatePendingToggles();
        // A filter or "Pending only" reads every row first, so what is left is never cut before it is counted.
        var maxRows = filter is null && !Hiding ? rowLimit : int.MaxValue;
        var now = clock.GetUtcNow();
        view = isStored
            ? data is null ? null : StoredAttackBoard.View(data, "", maxRows)
            : board.View(now, range, "", maxRows, labels);
        if (view is null)
        {
            // Nothing read yet, or the store failed: the cards say nothing was read, never zero.
            RenderUnread(storedError is null
                ? L("Reading the evidence store…", "Leyendo el almacén de evidencia…")
                : L("No data: the evidence store could not be read. ", "Sin datos: no se pudo leer el almacén de evidencia. ") + storedError);
            return;
        }
        // Search the bounded evidence snapshot before taking the display limit, including the displayed decision.
        var active = storeProblem is null ? decisions : null;
        var marked = view.Rows.Select(row =>
        {
            var mark = blocks.For(row.Address);
            return row with
            {
                Type = TypeText(row.LogonTypes, spanish),
                Decision = AttackDecisions.Mark(active, row.Address, spanish, now),
                Firewall = FirewallMarks.Text(mark, spanish),
                Blocked = FirewallMarks.Hides(blocks, mark)
            };
        }).ToArray();
        // "Pending only" sets aside what the operator's rules already block whole; the cards keep counting everything.
        var hidden = Hiding ? marked.Count(row => row.Blocked) : 0;
        var pending = Hiding ? marked.Where(row => !row.Blocked) : marked;
        var visible = (filter is null ? pending : pending.Where(row => filter(row))).Take(rowLimit).ToArray();
        RenderCards(view);
        RenderChart(view.Buckets);
        GridRefresh.Replace(Rows, visible, static item => (item as AttackSource)?.Address, view.MatchingRows - hidden);
        Empty.Text = isStored
            ? view.NoData
                ? L("No data: the WPShield service recorded nothing for this period. That is not the same as no attacks.",
                    "Sin datos: el servicio WPShield no registró nada en este periodo. No es lo mismo que no haber ataques.")
                : L("No failed logons with a source address were recorded in this period.",
                    "No se registraron inicios de sesión fallidos con dirección de origen en este periodo.")
            : !securityReadable
                ? L("No data: the Security log could not be read.", "Sin datos: no se pudo leer el registro de seguridad.")
                : L("No failed logons with a source address in this period.", "Sin inicios de sesión fallidos con dirección de origen en este periodo.");
        Empty.Visibility = view.Rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        Footer.Text = isStored
            ? L("From the WPShield evidence store", "Del almacén de evidencia de WPShield") +
                (view.Detailed ? "" : L(" · hourly aggregates: account names are no longer kept for this period",
                    " · agregados por hora: los nombres de cuenta ya no se guardan para este periodo"))
            : L($"{board.Count:N0} records in memory", $"{board.Count:N0} registros en memoria");
        Footer.Text += " · " + (probing && store is not null
            ? L("decisions: reading…", "decisiones: leyendo…")
            : AttackDecisions.Status(storeProblem is null && store is not null ? decisions : null, spanish, clock.GetUtcNow()));
        Footer.Text += " · " + BlocksFooter(hidden);
        if (selected is not null) RenderDetail(selected);
    }

    private void RenderUnread(string message)
    {
        foreach (var value in new[] { AttemptsValue, SourcesValue, UnknownValue, HourValue }) value.Text = "—";
        foreach (var note in new[] { AttemptsNote, SourcesNote, UnknownNote, HourNote }) note.Text = L("Not read", "Sin lectura");
        ChartTitle.Text = ChartStart.Text = ChartEnd.Text = "";
        Plot.Children.Clear();
        GridRefresh.Replace(Rows, Array.Empty<AttackSource>());
        Empty.Text = message;
        Empty.Visibility = Visibility.Visible;
        Footer.Text = message;
    }

    private void RenderCards(AttackView view)
    {
        var isStored = StoredAttackBoard.IsStored(range);
        if (isStored ? view.NoData : !securityReadable)
        {
            // Zero would say "nobody tried". The truth is "nobody could look", or nothing was recorded.
            foreach (var value in new[] { AttemptsValue, SourcesValue, UnknownValue, HourValue }) value.Text = "—";
            foreach (var note in new[] { AttemptsNote, SourcesNote, UnknownNote, HourNote })
                note.Text = isStored ? L("Nothing recorded", "Nada registrado") : L("Not read", "Sin lectura");
            return;
        }
        AttemptsValue.Text = view.Attempts.ToString("N0", CultureInfo.CurrentCulture);
        AttemptsNote.Text = view.WithoutAddress > 0
            ? L($"{view.WithoutAddress:N0} without a source address", $"{view.WithoutAddress:N0} sin dirección de origen")
            : RangeText();
        SourcesValue.Text = view.Sources.ToString("N0", CultureInfo.CurrentCulture);
        SourcesNote.Text = view.TopAccount.Length > 0
            ? L("Most tried account: ", "Cuenta más probada: ") + DisplayText.Clean(view.TopAccount, 40)
            : !view.Detailed ? L("Account names are not kept for this period", "Los nombres de cuenta no se guardan para este periodo")
            : RangeText();
        UnknownValue.Text = view.Attempts == 0 ? "—" : view.UnknownShare.ToString("P0", CultureInfo.CurrentCulture);
        UnknownNote.Text = L("Guessing names, not a known user mistyping", "Adivinan nombres; no es un usuario conocido equivocándose");
        HourValue.Text = view.LastHourKnown ? view.LastHour.ToString("N0", CultureInfo.CurrentCulture) : "—";
        HourNote.Text = !view.LastHourKnown ? L("Nothing recorded in the last hour", "Nada registrado en la última hora")
            : isStored ? L("From the evidence store", "Del almacén de evidencia")
            : subscription is not null ? L("Updating live", "Actualizando en vivo") : L("Not live", "Sin actualización en vivo");
    }

    private string RangeText() => range switch
    {
        AttackRange.Hour => L("Last hour", "Última hora"),
        AttackRange.SixHours => L("Last 6 hours", "Últimas 6 horas"),
        AttackRange.Week => L("Last 7 days", "Últimos 7 días"),
        AttackRange.Month => L("Last 30 days", "Últimos 30 días"),
        _ => L("Last 24 hours", "Últimas 24 horas")
    };

    private void RenderChart(IReadOnlyList<AttackBucket> buckets)
    {
        var size = buckets.Count > 0 ? buckets[0].End - buckets[0].Start : AttackBoard.Layout(range).Size;
        var unit = size.TotalMinutes switch
        {
            1 => L("minute", "minuto"),
            5 => L("5 minutes", "5 minutos"),
            15 => L("15 minutes", "15 minutos"),
            60 => L("hour", "hora"),
            _ => L("day", "día")
        };
        var peak = buckets.Select(b => b.Total).DefaultIfEmpty().Max();
        ChartTitle.Text = L($"Attempts per {unit}", $"Intentos por {unit}") + (peak > 0 ? $"   ·   {L("Peak", "Máximo")} {peak:N0}" : "");
        // Across a day or more both ends share a clock time, so the date tells them apart.
        var format = range == AttackRange.Month ? "yyyy-MM-dd" : range is AttackRange.Hour or AttackRange.SixHours ? "HH:mm" : "yyyy-MM-dd HH:mm";
        ChartStart.Text = buckets.Count > 0 ? buckets[0].Start.ToString(format, CultureInfo.InvariantCulture) + " UTC" : "";
        ChartEnd.Text = buckets.Count > 0 ? buckets[^1].End.ToString(format, CultureInfo.InvariantCulture) + " UTC" : "";
        Fill(Plot, buckets, peak, Plot.ActualHeight);
    }

    /// <summary>A bucket's time as its tooltip and screen reader name say it: the date appears once a bucket spans hours.</summary>
    internal static string BucketTime(AttackBucket bucket) => BucketTime(bucket.Start, bucket.End);

    private static string BucketTime(DateTimeOffset from, DateTimeOffset to)
    {
        var size = to - from;
        if (size >= TimeSpan.FromDays(1)) return from.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " UTC";
        var start = from.ToString(size >= TimeSpan.FromHours(1) ? "yyyy-MM-dd HH:mm" : "HH:mm", CultureInfo.InvariantCulture);
        return $"{start}–{to.ToString("HH:mm", CultureInfo.InvariantCulture)} UTC";
    }

    private void Fill(UniformGrid plot, IReadOnlyList<AttackBucket> buckets, int peak, double height) =>
        FillPlot(plot, buckets, peak, height, bucket => (bucket.Other, bucket.UnknownAccount, bucket.Covered), bucket =>
            !bucket.Covered
                ? $"{BucketTime(bucket)}  ·  {L("no data", "sin datos")}" +
                    (bucket.Total > 0 ? $" ({bucket.Total:N0} {L("attempts recorded in part of it", "intentos registrados en parte")})" : "")
                : $"{BucketTime(bucket)}  ·  {bucket.Total:N0} " + L("attempts", "intentos") +
                    (bucket.UnknownAccount > 0 ? $" ({bucket.UnknownAccount:N0} {L("nonexistent accounts", "cuentas inexistentes")})" : ""));

    private static void FillPlot<T>(UniformGrid plot, IReadOnlyList<T> buckets, double peak, double height,
        Func<T, (long Primary, long Secondary, bool Covered)> values, Func<T, string> describe)
    {
        plot.Columns = Math.Max(1, buckets.Count);
        plot.Children.Clear();
        foreach (var bucket in buckets)
        {
            var stack = new StackPanel { VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(buckets.Count > 100 ? 0 : 1, 0, buckets.Count > 100 ? 0 : 1, 0) };
            var (primary, secondary, covered) = values(bucket);
            if (!covered)
            {
                stack.Children.Add(new Border { Background = Gap, Height = 6 });
            }
            else
            {
                if (peak > 0 && secondary > 0)
                    stack.Children.Add(new Border { Background = Unknown, Height = secondary / peak * height });
                if (peak > 0 && primary > 0)
                    stack.Children.Add(new Border { Background = Other, Height = primary / peak * height });
            }
            var label = describe(bucket);
            var cell = new Grid { Background = Brushes.Transparent, ToolTip = label };
            cell.Children.Add(stack);
            AutomationProperties.SetName(cell, label);
            plot.Children.Add(cell);
        }
    }

    private void OnPlotResized(object sender, SizeChangedEventArgs e)
    {
        if (view is not null) RenderChart(view.Buckets);
    }

    private void OnRowSelected(object sender, SelectionChangedEventArgs e)
    {
        if (!showingAttacks || Rows.SelectedItem is not AttackSource source || source.Address == selected) return;
        selected = source.Address;
        RenderDetail(source.Address);
        Slide(DetailWidth);
    }

    private void RenderDetail(string address)
    {
        RenderActions(address);
        var isStored = StoredAttackBoard.IsStored(range);
        AttackDetail? detail;
        if (isStored)
        {
            if (storedDetail is not { } state || state.Range != range || state.Address != address)
            {
                _ = LoadStoredDetailAsync(address);
                return;
            }
            if (state.Loading || state.Error is not null)
            {
                ClearDetail(address, state.Error ?? L("Reading the evidence store…", "Leyendo el almacén de evidencia…"));
                return;
            }
            detail = state.Detail;
        }
        else detail = board.Detail(address, clock.GetUtcNow(), range, labels);

        if (detail is null)
        {
            ClearDetail(address, L("No attempts from this address in the selected period.", "Sin intentos desde esta dirección en el periodo elegido."));
            return;
        }
        var s = detail.Source;
        detailSource = s;
        DetailAddress.Text = s.Address;
        DetailLabel.Text = s.Label;
        DetailLabel.Visibility = s.Label.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        DetailNote.Text = L("From hourly aggregates: the counts are exact, but account names and single attempts are no longer kept for this period.",
            "De agregados por hora: los recuentos son exactos, pero los nombres de cuenta y los intentos individuales ya no se guardan para este periodo.");
        DetailNoteBox.Visibility = detail.Detailed ? Visibility.Collapsed : Visibility.Visible;
        var last = isStored ? "yyyy-MM-dd HH:mm" : "HH:mm:ss";
        var first = isStored ? "yyyy-MM-dd HH:mm" : "yyyy-MM-dd HH:mm:ss";
        DetailSummary.Text = L($"{s.Attempts:N0} attempts, first {s.First.ToString(first, CultureInfo.InvariantCulture)} and last {s.Last.ToString(last, CultureInfo.InvariantCulture)} UTC. ",
                $"{s.Attempts:N0} intentos, el primero {s.First.ToString(first, CultureInfo.InvariantCulture)} y el último {s.Last.ToString(last, CultureInfo.InvariantCulture)} UTC. ") +
            (s.Accounts is int accounts
                ? L($"{accounts:N0} different accounts, {s.UnknownShare:P0} of them attempts on names that do not exist. ",
                    $"{accounts:N0} cuentas distintas; el {s.UnknownShare:P0} de los intentos fue a nombres que no existen. ")
                : L($"{s.UnknownShare:P0} of the attempts were on names that do not exist. ",
                    $"El {s.UnknownShare:P0} de los intentos fue a nombres que no existen. ")) +
            (s.LogonTypes == StoredAttackBoard.NotAsked ? "" : L("Logon types: ", "Tipos de inicio: ") + LogonTypes(s.LogonTypes) + ". ") +
            Neighbors(s) +
            (detail.FirstSeen is { } seen
                ? " " + L($"First seen by WPShield {seen:yyyy-MM-dd HH:mm} UTC, on {detail.DaysSeen:N0} different days.",
                    $"WPShield lo vio por primera vez el {seen:yyyy-MM-dd HH:mm} UTC, en {detail.DaysSeen:N0} días distintos.")
                : "");
        var peak = detail.Timeline.Select(b => b.Total).DefaultIfEmpty().Max();
        Fill(DetailPlot, detail.Timeline, peak, 66);
        DetailAccounts.ItemsSource = !detail.Detailed
            ? new[] { L("Not kept for this period.", "No se guardan para este periodo.") }
            : detail.Accounts.Count == 0
                ? new[] { L("The records name no account.", "Los registros no indican cuenta.") }
                : detail.Accounts.Select(a => $"{DisplayText.Clean(a.Account, 48)}   ·   {a.Count:N0}").ToArray();
        DetailNeighbors.ItemsSource = detail.Neighbors.Count == 0
            ? new[] { L("None in this period.", "Ninguna en este periodo.") }
            : detail.Neighbors.Select(n =>
            {
                var label = AttackBoard.LabelFor(labels, n.Address);
                return $"{n.Address}{(label.Length > 0 ? $"  ({label})" : "")}   ·   {n.Attempts:N0}";
            }).ToArray();
        var time = isStored ? "yyyy-MM-dd HH:mm:ss" : "HH:mm:ss";
        DetailRecent.ItemsSource = !detail.Detailed
            ? new[] { L("Single attempts are not kept for this period.", "Los intentos individuales no se guardan para este periodo.") }
            : detail.Recent.Select(f =>
                $"{f.Timestamp.ToString(time, CultureInfo.InvariantCulture)}   {(f.Account.Length > 0 ? DisplayText.Clean(f.Account, 32) : "—")}   ·   {AuthReason(f.Reason)}" +
                (AttackBoard.Type(f) is { } type ? $"   ·   {LogonTypes(type)}" : "")).ToArray();
        RenderDecisions(address);
    }

    /// <summary>The selected source's decisions, read from the store off the interface thread.</summary>
    private void RenderDecisions(string address)
    {
        if (store is null || storeProblem is not null)
        {
            DetailDecisions.ItemsSource = new[] { L("Not read: the evidence store is not available, so nobody could look.",
                "Sin lectura: el almacén de evidencia no está disponible, así que nadie pudo mirar.") };
            return;
        }
        if (decisionDetail is not { } state || state.Address != address)
        {
            _ = LoadDecisionDetailAsync(address);
            return;
        }
        DetailDecisions.ItemsSource = state.Loading
            ? new[] { L("Reading the evidence store…", "Leyendo el almacén de evidencia…") }
            : state.Error is not null
                ? new[] { state.Error }
                : state.Rows!.Count == 0
                    ? new[] { L("No decision about this address or its network.", "Ninguna decisión sobre esta dirección o su red.") }
                    : state.Rows.Select(d => AttackDecisions.Line(d, spanish)).ToArray();
    }

    /// <summary>Asks the store for one source's decisions, unless that read is already running.</summary>
    internal Task LoadDecisionDetailAsync(string address)
    {
        if (decisionDetail is { Loading: true } running && running.Address == address && decisionDetailRead is not null)
            return decisionDetailRead;
        return decisionDetailRead = ReadDecisionDetailAsync(address);
    }

    private async Task ReadDecisionDetailAsync(string address)
    {
        if (store is null || storeProblem is not null) return;
        decisionDetail = new DecisionDetail(address, null, true, null);
        DetailDecisions.ItemsSource = new[] { L("Reading the evidence store…", "Leyendo el almacén de evidencia…") };
        try
        {
            var now = clock.GetUtcNow();
            var rows = await ReadInBackground(() => store.Decisions(address, now - AttackDecisions.DetailSpan, now.AddMinutes(1)));
            if (closed) return;
            decisionDetail = new DecisionDetail(address, rows, false, null);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (closed) return;
            decisionDetail = new DecisionDetail(address, null, false,
                L("The evidence store could not be read: ", "No se pudo leer el almacén de evidencia: ") + DisplayText.Clean(ex.Message, 200));
        }
        if (selected == address) RenderDecisions(address);
    }

    private void ClearDetail(string address, string message)
    {
        detailSource = null;
        DetailAddress.Text = address;
        DetailLabel.Visibility = Visibility.Collapsed;
        DetailNoteBox.Visibility = Visibility.Collapsed;
        DetailSummary.Text = message;
        DetailAccounts.ItemsSource = DetailNeighbors.ItemsSource = DetailRecent.ItemsSource = DetailDecisions.ItemsSource = null;
        DetailPlot.Children.Clear();
    }

    /// <summary>Asks the store for one source's history in the selected range, unless that read is already running.</summary>
    internal Task LoadStoredDetailAsync(string address)
    {
        if (storedDetail is { Loading: true } running && running.Range == range && running.Address == address && storedDetailRead is not null)
            return storedDetailRead;
        return storedDetailRead = ReadStoredDetailAsync(address);
    }

    private async Task ReadStoredDetailAsync(string address)
    {
        var wanted = range;
        if (store is null || !stored.TryGetValue(wanted, out var data)) return;
        storedDetail = new StoredDetail(wanted, address, null, true, null);
        ClearDetail(address, L("Reading the evidence store…", "Leyendo el almacén de evidencia…"));
        try
        {
            var history = await ReadInBackground(() => store.History(address, data.Window));
            if (closed) return;
            storedDetail = new StoredDetail(wanted, address, StoredAttackBoard.Detail(data, history), false, null);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (closed) return;
            storedDetail = new StoredDetail(wanted, address, null, false,
                L("The evidence store could not be read: ", "No se pudo leer el almacén de evidencia: ") + DisplayText.Clean(ex.Message, 200));
        }
        if (selected == address && range == wanted) RenderDetail(address);
    }

    /// <summary>Reads what the Settings window's door allows now: whether Label and Allow can write, and the allow-list.</summary>
    private async Task ReadSettingsAsync()
    {
        if (settings is null) return;
        try
        {
            var read = await ReadInBackground(settings.Read);
            if (!closed) settingsRead = read;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!closed) settingsRead = new SettingsSnapshot(SettingsAccess.Unreadable, [], DisplayText.Clean(ex.Message, 200));
        }
    }

    /// <summary>Why Label and Allow cannot be used for this address, or <see langword="null"/> when they can.</summary>
    private string? ActionsUnavailable(string? canonical) =>
        settings is null || (showingWeb ? webStore is null : store is null) ? AddressActions.NoStore(spanish)
        : canonical is null ? L("Only a single address can be labelled or allowed from here.", "Desde aquí solo se puede etiquetar o permitir una dirección.")
        : AddressActions.Unavailable(settingsRead, spanish);

    private static JsonNode? StoredValue(SettingsSnapshot? snapshot, string key) => snapshot?.Values.FirstOrDefault(v => v.Key == key)?.Value;

    private string AlreadyAllowed(string entry, string address) => entry == address
        ? L("This address is already on the allow-list.", "Esta dirección ya está en la lista de permitidas.")
        : L($"This address is already allowed by the entry {DisplayText.Clean(entry, 64)}.",
            $"Esta dirección ya está permitida por la entrada {DisplayText.Clean(entry, 64)}.");

    /// <summary>Enables Label and Allow only when they can write, and says why not, in the panel and in their tooltips.</summary>
    private void RenderActions(string address)
    {
        var canonical = AddressActions.Canonical(address);
        var why = ActionsUnavailable(canonical);
        var allowedBy = why is null ? AddressActions.AllowedBy(StoredValue(settingsRead, DefenseSettings.Allow), canonical!) : null;
        var allowed = allowedBy is null ? null : AlreadyAllowed(allowedBy, canonical!);
        LabelButton.IsEnabled = why is null && !actionBusy;
        AllowButton.IsEnabled = why is null && allowed is null && !actionBusy;
        LabelButton.ToolTip = why ?? L("Sets or replaces this address's own label in labels.addresses. Needs a reason, recorded with who made the change.",
            "Asigna o reemplaza la etiqueta propia de esta dirección en labels.addresses. Necesita un motivo, que queda registrado con quién hizo el cambio.");
        AllowButton.ToolTip = why ?? allowed ?? L("Adds this exact address, never its network, to defense.allow, after a confirmation.",
            "Añade esta dirección exacta, nunca su red, a defense.allow, tras una confirmación.");
        RenderBlockButton(address);
        ActionNote.Text = why ?? allowed ?? "";
        ActionNote.Visibility = ActionNote.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (editingAddress is not null && editingAddress != canonical) CloseEditor();
        if (statusAddress is not null && statusAddress != canonical)
        {
            statusAddress = null;
            ActionStatus.Visibility = Visibility.Collapsed;
        }
    }

    private async void OnLabel(object sender, RoutedEventArgs e) => await OpenEditorAsync(AddressAction.Label);

    private async void OnAllow(object sender, RoutedEventArgs e) => await OpenEditorAsync(AddressAction.Allow);

    private void OnActionCancel(object sender, RoutedEventArgs e) => CloseEditor();

    private async void OnActionSave(object sender, RoutedEventArgs e) => await SaveActionAsync();

    private void OnActionText(object sender, TextChangedEventArgs e) => UpdateActionState();

    /// <summary>
    /// Opens the inline editor for the selected address and reads the setting again, so the save is checked
    /// against the value as it is now, not as it was when the window loaded.
    /// </summary>
    internal Task OpenEditorAsync(AddressAction kind)
    {
        var address = AddressActions.Canonical(SelectedAddress);
        if (address is null || ActionsUnavailable(address) is not null) return Task.CompletedTask;
        editing = kind;
        editingAddress = address;
        editingValue = null;
        ActionStatus.Visibility = Visibility.Collapsed;
        statusAddress = null;
        ActionEditor.Visibility = Visibility.Visible;
        LabelFields.Visibility = kind == AddressAction.Label ? Visibility.Visible : Visibility.Collapsed;
        ActionWarning.Visibility = Visibility.Collapsed;
        ActionTitle.Text = kind == AddressAction.Label ? L($"Label {address}", $"Etiquetar {address}") : L($"Allow {address}?", $"¿Permitir {address}?");
        ActionSave.Content = kind == AddressAction.Label ? L("Save label", "Guardar etiqueta") : L("Allow this address", "Permitir esta dirección");
        ActionText.Text = L("Reading the current value…", "Leyendo el valor actual…");
        LabelBox.Text = "";
        ActionReason.Text = "";
        UpdateActionState();
        return actionRead = ReadEditingValueAsync(kind, address, prefill: true);
    }

    /// <summary>Reads the setting being changed, keeps its stamp for the save, and fills the editor from it.</summary>
    private async Task ReadEditingValueAsync(AddressAction kind, string address, bool prefill)
    {
        await ReadSettingsAsync();
        if (closed || editing != kind || editingAddress != address) return;
        editingValue = settingsRead?.Values.FirstOrDefault(v => v.Key == AddressActions.Key(kind));
        if (kind == AddressAction.Label)
        {
            var own = AddressActions.OwnLabel(editingValue?.Value, address);
            var currentLabels = showingWeb ? webSnapshot?.Labels ?? AddressLabels.None : labels;
            ActionText.Text = AddressActions.LabelIntro(address, own, own is null ? AttackBoard.LabelFor(currentLabels, address) : "", spanish);
            if (prefill && own is not null) LabelBox.Text = DisplayText.Clean(own, AddressActions.MaxLabel);
        }
        else
        {
            ActionText.Text = AddressActions.AllowConfirmation(address, spanish);
            // The detail's source, or the selected row while the detail is still being read: both carry the count.
            var source = showingWeb ? null : detailSource?.Address == address ? detailSource
                : Rows.SelectedItem is AttackSource row && row.Address == address ? row : null;
            var warning = AddressActions.AllowWarning(source, AddressActions.WouldBlockInForce(storeProblem is null ? decisions : null, address,
                clock.GetUtcNow()), showingWeb ? L("the Windows logon history", "el historial de inicios de sesión de Windows") : Period(), spanish);
            ActionWarningText.Text = warning ?? "";
            ActionWarning.Visibility = warning is null ? Visibility.Collapsed : Visibility.Visible;
        }
        if (SelectedAddress is { } current) RenderActions(current);
        UpdateActionState();
    }

    /// <summary>The value the editor would store, or why it would not.</summary>
    private (JsonNode? Value, string? Problem) ProposedAction()
    {
        if (editing is not { } kind || editingAddress is not { } address) return (null, null);
        if (editingValue is null) return (null, L("Reading the current value…", "Leyendo el valor actual…"));
        if (kind == AddressAction.Label)
        {
            var label = LabelBox.Text.Trim();
            if (label.Length is 0 or > AddressActions.MaxLabel)
                return (null, L("Type a label of 1 to 64 characters.", "Escriba una etiqueta de 1 a 64 caracteres."));
            if (AddressActions.OwnLabel(editingValue.Value, address) == label)
                return (null, L("That is already its label.", "Esa ya es su etiqueta."));
            var map = AddressActions.WithLabel(editingValue.Value, address, label);
            if (map is null)
                return (null, L("The stored labels are not a table this window can change one entry of; edit them in Settings.",
                    "Las etiquetas guardadas no son una tabla de la que esta ventana pueda cambiar una entrada; edítelas en Ajustes."));
            return AddressActions.Check(kind, map) is { } refused ? (null, refused) : (map, null);
        }
        if (AddressActions.AllowedBy(editingValue.Value, address) is { } entry) return (null, AlreadyAllowed(entry, address));
        var list = AddressActions.WithAllowed(editingValue.Value, address);
        if (list is null)
            return (null, L("The stored allow-list is not a list this window can add to; edit it in Settings.",
                "La lista de permitidas guardada no es una lista a la que esta ventana pueda añadir; edítela en Ajustes."));
        return AddressActions.Check(kind, list) is { } problem ? (null, problem) : (list, null);
    }

    /// <summary>Redraws what Save may do. The catalog's verdict appears under the fields, as in the Settings window.</summary>
    internal void UpdateActionState()
    {
        if (editing is null) return;
        var why = ActionsUnavailable(editingAddress);
        var (value, problem) = ProposedAction();
        var hasReason = ActionReason.Text.Trim().Length > 0;
        ActionValidation.Text = editingValue is null ? "" : problem ?? "";
        ActionValidation.Visibility = ActionValidation.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        LabelBox.IsEnabled = ActionReason.IsEnabled = why is null && !actionBusy;
        ActionSave.IsEnabled = why is null && !actionBusy && value is not null && hasReason;
        ActionSave.ToolTip = actionBusy ? L("Saving…", "Guardando…")
            : why ?? problem ?? (!hasReason
                ? L("Give a reason: every change is recorded with who made it and why.", "Indique un motivo: cada cambio queda registrado con quién lo hizo y por qué.")
                : L("Saves the change in the evidence store and records it.", "Guarda el cambio en el almacén de evidencia y lo registra."));
    }

    /// <summary>
    /// Stores the change against the stamp read when the editor opened. A change made elsewhere since then
    /// is refused, said, and read again; the typed text stays. A save that worked refreshes labels and decisions.
    /// </summary>
    internal async Task SaveActionAsync()
    {
        if (settings is null || editing is not { } kind || editingAddress is not { } address || editingValue is not { } loaded) return;
        var (value, problem) = ProposedAction();
        var reason = ActionReason.Text.Trim();
        if (value is null || problem is not null || reason.Length == 0 || actionBusy || ActionsUnavailable(address) is not null) return;
        var key = AddressActions.Key(kind);
        var json = value.ToJsonString();
        var stamp = SettingStamp.Of(loaded);
        var label = kind == AddressAction.Label ? LabelBox.Text.Trim() : null;
        actionBusy = true;
        UpdateActionState();
        ShowActionStatus(address, L("Saving…", "Guardando…"));
        string message;
        Exception? failure = null;
        try
        {
            var change = await Task.Run(() => settings.Save(key, json, reason, stamp));
            message = AddressActions.Saved(kind, address, label, change, spanish);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            failure = ex;
            message = AddressActions.Failure(ex, key, spanish);
        }
        finally
        {
            actionBusy = false;
        }
        if (closed) return;
        if (failure is null)
        {
            CloseEditor();
            ShowActionStatus(address, message);
            await RefreshAfterChangeAsync();
            return;
        }
        // Refused because the value moved: read it again, so the panel shows that change and the next save is checked against it.
        if (failure is SettingConflictException) await ReadEditingValueAsync(kind, address, prefill: false);
        ShowActionStatus(address, message);
        UpdateActionState();
    }

    private void ShowActionStatus(string address, string message)
    {
        statusAddress = address;
        ActionStatus.Text = message;
        ActionStatus.Visibility = Visibility.Visible;
    }

    private void CloseEditor()
    {
        editing = null;
        editingAddress = null;
        editingValue = null;
        ActionEditor.Visibility = Visibility.Collapsed;
    }

    /// <summary>After a change: the labels and the decisions in force again, from the store, and the allow-list for the buttons.</summary>
    private async Task RefreshAfterChangeAsync()
    {
        var access = ReadSettingsAsync();
        if (store is not null)
        {
            try
            {
                var status = await ReadInBackground(() => store.Probe(clock.GetUtcNow()));
                if (closed) return;
                labels = status.Labels;
                decisions = status.Decisions;
                TakeBlocks(status.Blocks);
                foreach (var key in stored.Keys.ToArray()) stored[key] = stored[key] with { Labels = labels };
                if (storedDetail is { Detail: { } detail } state)
                    storedDetail = state with { Detail = detail with { Source = detail.Source with { Label = AttackBoard.LabelFor(labels, detail.Source.Address) } } };
                decisionDetail = null;
            }
            catch (EvidenceAccessException ex)
            {
                if (closed) return;
                ShowStore(ex.Problem);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (closed) return;
                ShowStore(EvidenceProblem.Unreadable);
            }
        }
        await access;
        if (closed) return;
        if (showingWeb) await LoadWebAsync();
        else if (view is not null) Render();
    }

    /// <summary>The selected range in a sentence: "the last 24 hours".</summary>
    private string Period() => range switch
    {
        AttackRange.Hour => L("the last hour", "la última hora"),
        AttackRange.SixHours => L("the last 6 hours", "las últimas 6 horas"),
        AttackRange.Week => L("the last 7 days", "los últimos 7 días"),
        AttackRange.Month => L("the last 30 days", "los últimos 30 días"),
        _ => L("the last 24 hours", "las últimas 24 horas")
    };


    private string Neighbors(AttackSource s) => s.Neighbors switch
    {
        0 => L($"No other address of {s.Network} is attacking.", $"Ninguna otra dirección de {s.Network} está atacando."),
        1 => L($"One more address of {s.Network} is attacking.", $"Otra dirección de {s.Network} también está atacando."),
        _ => L($"{s.Neighbors:N0} more addresses of {s.Network} are attacking.", $"Otras {s.Neighbors:N0} direcciones de {s.Network} también están atacando.")
    };

    private string LogonTypes(string types) => string.Join(", ", types.Split(", ", StringSplitOptions.RemoveEmptyEntries).Select(t => t switch
    {
        "2" => L("local", "local"),
        "3" => L("network (Remote Desktop with NLA, or SMB)", "red (Escritorio remoto con NLA, o SMB)"),
        "8" => L("network, clear text (IIS basic)", "red en texto claro (IIS básica)"),
        AttackBoard.RemoteDesktopType => L("Remote Desktop", "Escritorio remoto"),
        AttackBoard.SqlServerType => "SQL Server",
        _ => L("type ", "tipo ") + t
    })) is { Length: > 0 } text ? text : "—";

    /// <summary>
    /// The Type column: the same tokens, short. Windows' number 3 is only ever "RDP or SMB" - a wrong password over Remote
    /// Desktop with Network Level Authentication and one over SMB read alike - unless Remote Desktop's own log confirms it.
    /// </summary>
    internal static string TypeText(string types, bool spanish)
    {
        if (types == StoredAttackBoard.NotAsked) return types;
        var tokens = types.Split(", ", StringSplitOptions.RemoveEmptyEntries);
        // Beside a confirmed RDP, "RDP or SMB" would read as a contradiction: the rest is some other or unconfirmed network logon.
        var confirmed = tokens.Contains(AttackBoard.RemoteDesktopType);
        return string.Join(", ", tokens.Select(t => t switch
        {
            "2" => "Local",
            "3" => confirmed ? spanish ? "red" : "network" : spanish ? "RDP o SMB" : "RDP or SMB",
            "8" => spanish ? "IIS básica" : "IIS basic",
            AttackBoard.RemoteDesktopType or AttackBoard.SqlServerType => t,
            _ => (spanish ? "Tipo " : "Type ") + t
        }));
    }

    internal static string AuthReason(string code, bool spanish) => code switch
    {
        "unknown-account" => spanish ? "cuenta inexistente" : "account does not exist",
        "bad-password" => spanish ? "contraseña incorrecta" : "wrong password",
        "bad-credentials" => spanish ? "usuario o contraseña incorrectos" : "wrong user name or password",
        "locked-out" => spanish ? "cuenta bloqueada" : "account locked out",
        "disabled" => spanish ? "cuenta deshabilitada" : "account disabled",
        "account-expired" => spanish ? "cuenta caducada" : "account expired",
        "password-expired" => spanish ? "contraseña caducada" : "password expired",
        "password-must-change" => spanish ? "debe cambiar la contraseña" : "password must change",
        "outside-hours" => spanish ? "fuera del horario permitido" : "outside allowed hours",
        "workstation-restricted" => spanish ? "equipo no permitido" : "workstation not allowed",
        "logon-type-denied" => spanish ? "tipo de inicio no permitido" : "logon type not granted",
        "clock-skew" => spanish ? "reloj desfasado" : "clock skew",
        "sql-auth-off" => spanish ? "SQL Server solo admite inicios de Windows" : "SQL Server accepts Windows logins only",
        _ => spanish ? "otro motivo" : "other reason"
    };

    private string AuthReason(string code) => AuthReason(code, spanish);

    private string Reason(string? code) => Reason(code, spanish);

    private static string Reason(string? code, bool spanish) => code switch
    {
        "access-denied" => spanish ? "acceso denegado" : "access denied",
        "channel-missing" => spanish ? "registro no presente en este sistema" : "log not present on this system",
        "query-failed" => spanish ? "la consulta falló" : "query failed",
        null => "—",
        _ => DisplayText.Clean(code, 40)
    };

    private void Slide(double to)
    {
        var animation = new DoubleAnimation(to, TimeSpan.FromMilliseconds(180)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };
        Detail.BeginAnimation(WidthProperty, animation);
    }

    private void OnCloseDetail(object sender, RoutedEventArgs e) => HideDetail();

    private void HideDetail()
    {
        CloseEditor();
        if (showingWeb)
        {
            webSelected = null;
            WebRows.SelectedItem = null;
        }
        else if (showingNetworks)
        {
            networkDetail = null;
        }
        else
        {
            selected = null;
            Rows.SelectedItem = null;
        }
        Slide(0);
    }

    private void OnKey(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && (SelectedAddress is not null || networkDetail is not null))
        {
            HideDetail();
            e.Handled = true;
        }
    }

    private void OnCopyAddress(object sender, RoutedEventArgs e)
    {
        if (SelectedAddress is not { } address) return;
        try
        {
            Clipboard.SetText(address);
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            // Another program holds the clipboard; the address is still on screen.
        }
    }

    private void OnRange(object sender, RoutedEventArgs e)
    {
        if (restoringRange) return;
        var wanted = sender == RangeHour ? AttackRange.Hour
            : sender == RangeSix ? AttackRange.SixHours
            : sender == RangeWeek ? AttackRange.Week
            : sender == RangeMonth ? AttackRange.Month
            : AttackRange.Day;
        if (showingWeb)
        {
            webRange = wanted;
            ResetWebFilter();
            return;
        }
        if (showingNetworks)
        {
            networkRange = wanted;
            ResetNetworkRange();
            return;
        }
        range = wanted;
        if (!IsLoaded) return;
        if (StoredAttackBoard.IsStored(range) && !stored.ContainsKey(range)) _ = LoadStoredAsync();
        else Render();
    }

    private void OnLive(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        if (!showingAttacks)
        {
            UpdateEvidenceLive();
            return;
        }
        if (Live.IsChecked == true && securityReadable) StartLive(); else StopLive();
        Render();
    }

    private async void OnLoaded(object sender, RoutedEventArgs e) => await LoadAsync();

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        if (showingWeb) await LoadWebAsync();
        else if (showingNetworks) await LoadNetworksAsync();
        else if (showingWebBlock) await LoadWebBlockAsync();
        else await RefreshAttacksAsync();
    }

    private Task RefreshAttacksAsync()
    {
        StopLive();
        while (pending.TryDequeue(out _)) { }
        return LoadAsync();
    }

    private void OnElevate(object sender, RoutedEventArgs e)
    {
        try
        {
            var path = Environment.ProcessPath ?? throw new InvalidOperationException("no process path");
            Process.Start(new ProcessStartInfo(path)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = (spanish ? "--es" : "--en") + (showingWeb ? " --web" : showingWebBlock ? " --web-block" : " --attacks")
            });
            Application.Current.Shutdown();
        }
        catch (Win32Exception)
        {
            // The operator declined the elevation prompt; keep this window as it is.
            (showingWeb ? WebFooter : Footer).Text = L("Elevation was cancelled.", "Se canceló la elevación.");
        }
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        closed = true;
        StopLive();
        evidenceLive.Stop();
    }

    private static Brush Frozen(string color)
    {
        var brush = (Brush)new BrushConverter().ConvertFromString(color)!;
        brush.Freeze();
        return brush;
    }
}
