using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using WPShield.Analyst;
using WPShield.Cli;
using WPShield.Cli.Analyst;
using WPShield.Evidence;

namespace WPShield.Desktop;

public partial class AnalystWindow : Window
{
    private const int ConversationLimit = 50;
    private const string ConversationsPanelKey = "analyst-conversations-panel";
    private const string ChangedHistory = "The retained conversation changed after the preview.";
    private static readonly AnalystQuestionTemplate FreeQuestion = AnalystQuestions.Catalog.Single(template => template.Id == "free");
    private static AnalystWindow? active;
    private static readonly Brush AccentBrush = Frozen(Color.FromRgb(0x14, 0x58, 0x56));
    private readonly AnalystService service;
    private readonly AnalystChatText text;
    private readonly bool spanish;
    private readonly GridPreferences? preferences;
    private readonly (GridLength Width, double MinWidth, GridLength Gap) conversationsLayout;
    private readonly Action<string> copyAnswer;
    private readonly Func<Window>? createKeySettings;
    private readonly Dictionary<long, ConsentScope> savedConsent = [];
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Stopwatch elapsed = new();
    private ObservableCollection<AnalystChatTurn> turns = [];
    private AnalystQuestionTemplate template = FreeQuestion;
    private AnalystStatus? status;
    private ConsentScope? newConsent;
    private PreparedAnalystQuestion? draft;
    private CancellationTokenSource? operation;
    private Window? settings;
    private Task? loading;
    private long? conversationId;
    private long draftVersion;
    private int nextTurn = 1;
    private bool ready;
    private bool refreshing;
    private bool updatingComposer;
    private bool updatingConsent;
    private bool selectingConversation;
    private bool running;
    private bool closed;

    internal AnalystWindow(bool spanish, AnalystService service, Action<string>? copyAnswer = null,
        Func<Window>? createKeySettings = null, GridPreferences? gridPreferences = null)
    {
        this.spanish = spanish;
        this.service = service;
        this.copyAnswer = copyAnswer ?? Clipboard.SetText;
        this.createKeySettings = createKeySettings;
        text = new(service, spanish);
        InitializeComponent();
        preferences = gridPreferences ?? GridPreferences.ForDesktop();
        conversationsLayout = (ConversationsColumn.Width, ConversationsColumn.MinWidth, ConversationsGap.Width);
        Title = "WPShield | " + L("AI analyst", "Analista de IA");
        Heading.Text = L("AI analyst", "Analista de IA");
        StatusText.Text = L("Reading analyst status…", "Leyendo el estado del analista…");
        ConversationsLabel.Text = L("Conversations", "Conversaciones");
        ConversationsGrid.Columns[0].Header = ConversationsLabel.Text;
        NewButton.Content = CompactNewButton.Content = L("New conversation", "Nueva conversación");
        RefreshButton.Content = L("Refresh", "Actualizar");
        TestButton.Content = L("Test connection", "Probar conexión");
        KeySettingsButton.Content = L("Open Settings: Analyst key", "Abrir Ajustes: Clave del analista");
        ReviewConsentButton.Content = L("Review and confirm", "Revisar y confirmar");
        SendButton.Content = L("Send", "Enviar");
        StopButton.Content = L("Stop", "Detener");
        ConsentText.Text = L("I confirm that this data can be sent to this provider.", "Confirmo que estos datos pueden enviarse a este proveedor.");
        RangeLabel.Content = L("_Range", "_Periodo");
        TargetLabel.Content = L("_IP address or /24 or /64 network", "_Dirección IP o red /24 o /64");
        SiteLabel.Content = L("Numeric IIS _site ID", "_ID numérico del sitio de IIS");
        DisclosurePanel.Header = L("What leaves the host", "Qué sale del servidor");
        PreviewPanel.Header = L("What will be sent", "Qué se enviará");
        AutomationProperties.SetName(ConversationFilter, L("Filter conversations", "Filtrar conversaciones"));
        AutomationProperties.SetName(FreeBox, L("Your question (no secrets)", "Tu pregunta (sin secretos)"));
        AutomationProperties.SetName(DisclosureBox, DisclosurePanel.Header.ToString()!);
        AutomationProperties.SetName(QuestionPreview, PreviewPanel.Header.ToString()!);
        AutomationProperties.SetName(BlockerBox, L("Why the analyst cannot run", "Por qué no puede ejecutarse el analista"));
        AutomationProperties.SetName(ConsentBox, ConsentText.Text);

        GridTable.Attach(ConversationsGrid, "analyst-conversations", spanish, ConversationFilter, preferences);
        ShowConversations(preferences?.Read(ConversationsPanelKey) is not { Collapsed: true });
        Ranges.ItemsSource = AnalystQuestions.Ranges;
        Ranges.SelectedItem = "24h";
        FreeBox.MaxLength = AnalystLimits.MaxQuestionChars;
        Transcript.ItemsSource = turns;
        foreach (var guide in AnalystQuestions.Catalog.Where(guide => guide != FreeQuestion))
        {
            var chip = new ToggleButton
            {
                Content = L(guide.TitleEn, guide.TitleEs),
                Tag = guide.Id,
                Style = (Style)FindResource("Chip")
            };
            chip.Click += (_, _) => SelectTemplate(guide);
            TemplateChips.Children.Add(chip);
        }
        timer.Tick += (_, _) => RenderThinking();
        ready = true;
        RenderConversation();
        UpdateButtons();
        UpdateCounter();
    }

    /// <summary>
    /// Opens the analyst, or brings it forward, with the guided analysis <paramref name="guide"/> chosen, or with
    /// "Investigate a source" and <paramref name="target"/> filled in. <paramref name="site"/> fills the IIS site and
    /// the range of a guide that asks about one site. Nothing is sent until the operator presses Send.
    /// </summary>
    internal static void Open(Window owner, bool spanish, string? target = null, string? guide = null, (long Id, string Range)? site = null) =>
        Open(owner, target, guide, () =>
        {
            var host = AnalystHost.System;
            return new AnalystWindow(spanish, new AnalystService(host, host.DefaultStore),
                createKeySettings: () => new SettingsWindow(spanish, AnalystSettings.Provider));
        }, site);

    internal static void Open(Window owner, string? target, Func<AnalystWindow> create) => Open(owner, target, null, create);

    internal static void Open(Window owner, string? target, string? guide, Func<AnalystWindow> create, (long Id, string Range)? site = null)
    {
        if (active is { closed: true }) return;
        if (active is null)
        {
            active = create();
            active.Owner = owner;
            active.Select(target, guide, site);
            active.Show();
            return;
        }
        if (active.operation is null) active.Select(target, guide, site);
        if (active.WindowState == WindowState.Minimized) active.WindowState = WindowState.Normal;
        active.Activate();
    }

    private void Select(string? target, string? guide, (long Id, string Range)? site)
    {
        if (site is { } chosenSite)
        {
            SiteBox.Text = chosenSite.Id.ToString(CultureInfo.InvariantCulture);
            Ranges.SelectedItem = chosenSite.Range;
        }
        if (target is not null) SelectTarget(target);
        else if (guide is not null && AnalystQuestions.Catalog.FirstOrDefault(item => item.Id == guide) is { } chosen) SelectTemplate(chosen);
    }

    private void SelectTarget(string target)
    {
        TargetBox.Text = AnalystQuestions.TryTarget(target, out var canonical, guided: true) ? canonical : "";
        SelectTemplate(AnalystQuestions.Catalog.Single(guide => guide.Id == "investigate-target"));
    }

    private void ShowKeySettings()
    {
        if (settings is not null)
        {
            settings.Activate();
            return;
        }
        if (createKeySettings is null) return;
        settings = createKeySettings();
        settings.Owner = this;
        settings.Closed += (_, _) => settings = null;
        settings.Show();
    }

    private string L(string english, string es) => spanish ? es : english;

    private async void OnLoaded(object sender, RoutedEventArgs e) => await LoadAsync();

    private async void OnActivated(object? sender, EventArgs e)
    {
        if (IsLoaded) await LoadAsync();
    }

    private async void OnRefresh(object sender, RoutedEventArgs e) => await LoadAsync();

    private async void OnSend(object sender, RoutedEventArgs e) => await SendAsync();

    private async void OnTest(object sender, RoutedEventArgs e) => await TestConnectionAsync();

    private void OnNew(object sender, RoutedEventArgs e) => StartNew();

    private void OnStop(object sender, RoutedEventArgs e) => Stop();

    private void OnKeySettings(object sender, RoutedEventArgs e) => ShowKeySettings();

    private async void OnKey(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.N)
        {
            e.Handled = true;
            StartNew();
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.F)
        {
            e.Handled = true;
            FocusFilter();
        }
        else if (Keyboard.Modifiers == ModifierKeys.None && e.Key == Key.Enter && FreeBox.IsKeyboardFocusWithin)
        {
            e.Handled = true;
            var preview = PreviewReady;
            await preview;
            if (ReferenceEquals(preview, PreviewReady)) await SendAsync();
        }
        else if (e.Key == Key.Escape && running)
        {
            e.Handled = true;
            Stop();
        }
    }

    private void OnToggleConversations(object sender, RoutedEventArgs e)
    {
        var show = ConversationsPanel.Visibility != Visibility.Visible;
        ShowConversations(show);
        preferences?.Save(ConversationsPanelKey, new([], [], Collapsed: !show));
    }

    /// <summary>Hiding the list gives its whole width to the chat, where a new conversation can still be started.</summary>
    private void ShowConversations(bool show)
    {
        ConversationsPanel.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        ConversationsColumn.MinWidth = show ? conversationsLayout.MinWidth : 0;
        ConversationsColumn.Width = show ? conversationsLayout.Width : new GridLength(0);
        ConversationsGap.Width = show ? conversationsLayout.Gap : new GridLength(0);
        CompactNewButton.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        var action = show ? L("Hide conversations", "Ocultar conversaciones") : L("Show conversations", "Mostrar conversaciones");
        ConversationsToggle.Content = (show ? "‹ " : "› ") + action;
        AutomationProperties.SetName(ConversationsToggle, action);
    }

    /// <summary>Ctrl+F. Shows a hidden list first; only the button changes what is remembered.</summary>
    internal void FocusFilter()
    {
        ShowConversations(true);
        ConversationFilter.Focus();
    }

    private void Stop()
    {
        if (!running) return;
        operation?.Cancel();
        UpdateButtons();
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        closed = true;
        timer.Stop();
        if (operation is { } pending) pending.Cancel();
        else ReleaseWindow();
    }

    private void ReleaseWindow()
    {
        if (ReferenceEquals(active, this)) active = null;
    }

    internal Task LoadAsync() => closed || operation is not null ? Task.CompletedTask :
        loading is { IsCompleted: false } ? loading : loading = RefreshAsync();

    private async Task RefreshAsync(bool scrollLatest = false)
    {
        refreshing = true;
        UpdateButtons();
        try
        {
            var selected = conversationId;
            var view = await Task.Run(() => ReadView(selected));
            if (closed) return;
            RenderStatus(view.Status);
            selectingConversation = true;
            try
            {
                GridRefresh.Replace(ConversationsGrid, view.Conversations);
                ConversationsGrid.SelectedItem = ConversationsGrid.Items.OfType<ConversationRow>().FirstOrDefault(row => row.Id == selected);
            }
            finally { selectingConversation = false; }
            nextTurn = view.NextTurn;
            SetTranscript(view.Turns, scrollLatest);
            var notice = selected is not null && turns.Count == 0 ? Unavailable
                : view.EarlierTurnsRemoved ? L("Earlier turns were removed by retention.", "La retención eliminó turnos anteriores.") : "";
            RenderConversation(notice);
        }
        catch (EvidenceAccessException error)
        {
            if (closed) return;
            ClearStatus();
            ShowBlocker(AccessProblem(error));
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            if (closed) return;
            ClearStatus();
            ShowBlocker(Failure(error));
        }
        finally
        {
            if (!closed) await QueuePreview();
            refreshing = false;
            if (!closed) UpdateButtons();
        }
    }

    private ChatView ReadView(long? selected)
    {
        var snapshot = service.Status();
        var reports = selected is { } id ? service.Turns(id) : [];
        var rows = service.Conversations(ConversationLimit).Recent.Select(summary =>
        {
            var title = summary.FirstQuestion is { Length: > 0 } question ? text.Line(question, 80)
                : text.Role((summary.Id == selected ? reports : service.Turns(summary.Id)).FirstOrDefault()?.Role);
            var utc = summary.Started.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
            var outcome = text.Status(summary.LatestStatus) + (summary.MissingReadings ? L(", readings missing", ", faltan lecturas") : "");
            var detail = L($"{utc} · {summary.TurnCount} turn(s) · {outcome}", $"{utc} · {summary.TurnCount} turno(s) · {outcome}");
            if (summary.EarlierTurnsRemoved) detail += L(" · earlier turns removed", " · turnos anteriores eliminados");
            return new ConversationRow(summary.Id, title, detail, summary.EarlierTurnsRemoved);
        }).ToArray();
        var earlierRemoved = reports.FirstOrDefault() is { Turn: > 1 } || rows.Any(row => row.Id == selected && row.EarlierTurnsRemoved);
        return new(snapshot, rows, reports.Select(text.Stored).ToArray(), (reports.LastOrDefault()?.Turn ?? 0) + 1, earlierRemoved);
    }

    private void RenderStatus(AnalystStatus snapshot)
    {
        if (status is { } previous && Scope(previous) != Scope(snapshot)) ResetConsent();
        status = snapshot;
        var config = snapshot.Configuration;
        var provider = config.Provider.Length == 0 ? L("none chosen", "sin elegir") : text.Line(config.Provider, 30);
        var model = text.Line(config.Model, 100);
        var usage = snapshot.Usage;
        // The questions use the interface language; the answers use analyst.language, so say which one that is.
        StatusText.Text = L($"Provider: {provider} · Model: {model} · Answers in {(config.Spanish ? "Spanish" : "English")}\n{text.N(usage.Runs)} of {text.N(config.DailyRuns)} runs today (UTC) · {text.N(usage.InputTokens)} of {text.N(config.DailyInputTokens)} paid input tokens",
            $"Proveedor: {provider} · Modelo: {model} · Respuestas en {(config.Spanish ? "español" : "inglés")}\n{text.N(usage.Runs)} de {text.N(config.DailyRuns)} ejecuciones hoy (UTC) · {text.N(usage.InputTokens)} de {text.N(config.DailyInputTokens)} tokens de entrada de pago");
        // The day's runs as a bar: the budget that refuses a run should be visible before it does.
        BudgetBar.Maximum = Math.Max(1, config.DailyRuns);
        BudgetBar.Value = Math.Min(usage.Runs, config.DailyRuns);
        BudgetBar.Foreground = usage.Runs >= config.DailyRuns ? Brushes.Firebrick
            : usage.Runs * 5 >= config.DailyRuns * 4 ? Brushes.DarkGoldenrod : AccentBrush;
        BudgetBar.Visibility = Visibility.Visible;
        AutomationProperties.SetName(BudgetBar, L($"{text.N(usage.Runs)} of {text.N(config.DailyRuns)} runs used today",
            $"{text.N(usage.Runs)} de {text.N(config.DailyRuns)} ejecuciones usadas hoy"));
        if (snapshot.MachineScoped)
            StatusText.Text += "\n" + L("The key is also set for the whole machine; keep it in user scope only.",
                "La clave también está definida para todo el equipo; usa solo el ámbito de usuario.");
        if (snapshot is { KeyPresent: true, KeyVariableProblem: { } ignored, KeyVariable: { } unused })
            StatusText.Text += "\n" + L($"{unused} is set, but {text.Line(ignored, 160)}: it is ignored and the saved key is used.",
                $"{unused} está definida, pero no es una clave válida: se ignora y se usa la clave guardada.");
        DisclosureBox.Text = text.Lines(string.Join('\n', snapshot.Disclosure.Lines(spanish)));
        var missingKey = config.Enabled && snapshot.KeyVariable is not null && !snapshot.KeyPresent;
        ShowBlocker(Blocker(snapshot), missingKey);
        RenderConsent();
    }

    private void ClearStatus()
    {
        status = null;
        ResetConsent();
        RenderConsent();
        StatusText.Text = L("Analyst status unavailable.", "No se pudo leer el estado del analista.");
        DisclosureBox.Clear();
    }

    private static SolidColorBrush Frozen(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    private string? Blocker(AnalystStatus snapshot)
    {
        if (snapshot.RunBlocker is null) return null;
        var config = snapshot.Configuration;
        if (!config.Enabled)
            return L("The analyst is off (analyst.enabled is false). Review what will be sent, then turn it on in Settings.",
                "El analista está desactivado (analyst.enabled es false). Revisa qué se enviará y actívalo en Ajustes.");
        if (snapshot.KeyVariable is null)
            return L("No provider is chosen. Choose anthropic or relay in analyst.provider in Settings.",
                "No se ha elegido un proveedor. Elige anthropic o relay en analyst.provider en Ajustes.");
        if (config.Provider == "relay" && config.RelayUrl is null)
            return L("analyst.relay_url is not set. Enter your HTTPS Relay URL in Settings.",
                "analyst.relay_url no está definido. Escribe la URL HTTPS de tu Relay en Ajustes.");
        if (snapshot is { KeyPresent: false, KeyVariableProblem: { } unusable, KeyVariable: { } variable })
        {
            var removal = AnalystKeys.VariableRemoval(variable, snapshot.KeyVariableMachineWide);
            var unread = snapshot.KeyProblem is { } error ? text.Line(error, 240) : null;
            return L($"{variable} in this program's environment is not a usable key: {text.Line(unusable, 160)}. It is ignored, and " +
                    (unread is null ? "no key is saved for this Windows account. " : $"no saved key could be read: {unread} ") +
                    "Save the key in Settings, Analyst key: the saved key is used instead, without reopening the desktop. " +
                    $"To remove the variable: {removal.English}, then close and reopen the desktop.",
                $"{variable} en el entorno de este programa no es una clave válida: tiene un espacio, un salto de línea u otro carácter " +
                    "invisible, o un largo imposible. Se ignora, y " +
                    (unread is null ? "no hay una clave guardada para esta cuenta de Windows. " : $"no se pudo leer la clave guardada: {unread} ") +
                    "Guarda la clave en Ajustes, Clave del analista: se usará la guardada, sin volver a abrir el escritorio. " +
                    $"Para quitar la variable: {removal.Spanish}, y después cierra y vuelve a abrir el escritorio.");
        }
        if (!snapshot.KeyPresent)
        {
            var problem = snapshot.KeyProblem is { } error
                ? "\n" + L("Windows Credential Manager could not be read: ", "No se pudo leer el Administrador de credenciales de Windows: ") + text.Line(error, 240) : "";
            return L($"No key for {config.Provider}. Save it in Settings or use the following command:",
                $"No hay clave para {config.Provider}. Guárdala en Ajustes o usa este comando:") +
                $"\nwpshield analyst key set {config.Provider}" + problem;
        }
        var reset = snapshot.Usage.DayStart.AddDays(1).ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var reason = snapshot.Usage.Runs >= config.DailyRuns
            ? L($"Daily run limit reached (analyst.daily_runs: {text.N(config.DailyRuns)}).",
                $"Se alcanzó el límite diario de ejecuciones (analyst.daily_runs: {text.N(config.DailyRuns)}).")
            : L($"Daily paid input-token limit reached (analyst.daily_input_tokens: {text.N(config.DailyInputTokens)}).",
                $"Se alcanzó el límite diario de tokens de entrada de pago (analyst.daily_input_tokens: {text.N(config.DailyInputTokens)}).");
        return reason + " " + L($"The budget resets at {reset}.", $"El presupuesto se reinicia el {reset}.");
    }

    private string AccessProblem(EvidenceAccessException error) => error.Problem switch
    {
        EvidenceProblem.NotElevated => L("The analyst requires elevation. Open the desktop again as administrator.",
            "El analista requiere elevación. Vuelve a abrir el escritorio como administrador."),
        EvidenceProblem.Missing => L("There is no evidence store. Check that evidence collection is running.",
            "No hay un almacén de evidencia. Comprueba que se esté recolectando evidencia."),
        _ => L("The evidence or reports could not be read. Check the directory permissions and the collector version.",
            "No se pudo leer la evidencia o los informes. Comprueba los permisos del directorio y la versión del recolector.") +
            "\n" + text.Lines(error.Message)
    };

    private void ShowBlocker(string? message, bool missingKey = false)
    {
        BlockerPanel.Visibility = message is null ? Visibility.Collapsed : Visibility.Visible;
        BlockerBox.Text = message ?? "";
        KeySettingsButton.Visibility = missingKey ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void OnConversationSelected(object sender, SelectionChangedEventArgs e)
    {
        if (!selectingConversation && ConversationsGrid.SelectedItem is ConversationRow row)
            await SelectConversationAsync(row.Id);
    }

    internal Task SelectConversationAsync(long id)
    {
        if (closed || refreshing || operation is not null || conversationId == id) return Task.CompletedTask;
        conversationId = id;
        ResetComposer();
        SetTranscript([]);
        RenderConversation();
        return LoadAsync();
    }

    private void StartNew()
    {
        if (!NewButton.IsEnabled) return;
        conversationId = null;
        newConsent = null;
        nextTurn = 1;
        ConversationsGrid.SelectedItem = null;
        ResetComposer();
        SetTranscript([]);
        RenderConversation();
        _ = QueuePreview();
        FreeBox.Focus();
    }

    private void ResetComposer()
    {
        updatingComposer = true;
        template = FreeQuestion;
        Ranges.SelectedItem = "24h";
        TargetBox.Clear();
        SiteBox.Clear();
        FreeBox.Clear();
        updatingComposer = false;
        PreviewPanel.IsExpanded = conversationId is null;
        draft = null;
        QuestionPreview.Clear();
        OperationText.Text = "";
    }

    private void RenderConversation(string notice = "")
    {
        ConversationTitle.Text = conversationId is { } id ? L($"Conversation #{id}", $"Conversación #{id}") : L("New conversation", "Nueva conversación");
        RetentionNotice.Text = notice;
        RetentionNotice.Visibility = notice.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        RenderConsent();
    }

    private void SetTranscript(IEnumerable<AnalystChatTurn> items, bool scrollLatest = false)
    {
        turns = new(items);
        Transcript.ItemsSource = turns;
        if (scrollLatest && turns.LastOrDefault() is { } latest) Transcript.ScrollIntoView(latest);
    }

    private void SelectTemplate(AnalystQuestionTemplate guide)
    {
        template = guide;
        _ = QueuePreview();
    }

    private async void OnGuideFieldChanged(object sender, RoutedEventArgs e)
    {
        if (!ready || updatingComposer) return;
        if (sender is TextBox box) CleanEditor(box, text.Line(box.Text, box.MaxLength));
        await QueuePreview(debounce: true);
    }

    private async void OnComposerChanged(object sender, TextChangedEventArgs e)
    {
        if (!ready || updatingComposer) return;
        template = FreeQuestion;
        var safe = text.Lines(FreeBox.Text, AnalystLimits.MaxQuestionChars);
        safe = DisplayTextLength(safe, AnalystLimits.MaxQuestionChars);
        if (safe != FreeBox.Text.ReplaceLineEndings("\n")) CleanEditor(FreeBox, safe);
        await QueuePreview(debounce: true);
    }

    private void CleanEditor(TextBox box, string safe)
    {
        if (safe == box.Text) return;
        updatingComposer = true;
        box.Text = safe;
        box.CaretIndex = safe.Length;
        updatingComposer = false;
    }

    internal Task PreviewReady { get; private set; } = Task.CompletedTask;

    private Task QueuePreview(bool debounce = false) => PreviewReady = RefreshPreviewAsync(debounce);

    private async Task RefreshPreviewAsync(bool debounce = false)
    {
        var version = ++draftVersion;
        draft = null;
        foreach (var chip in TemplateChips.Children.OfType<ToggleButton>())
            chip.IsChecked = Equals(chip.Tag, template.Id);
        var parameters = template.Parameters;
        RangeField.Visibility = Show(QuestionParameter.Range);
        TargetField.Visibility = Show(QuestionParameter.Target);
        SiteField.Visibility = Show(QuestionParameter.SiteId);
        var input = new AnalystQuestionInput(Ranges.SelectedItem as string, text.Line(TargetBox.Text, 64),
            text.Line(SiteBox.Text, 10), FreeBox.Text.ReplaceLineEndings(" "));
        var question = template.Compose(input, spanish);
        if (template != FreeQuestion)
        {
            updatingComposer = true;
            FreeBox.Text = question is null ? "" : text.Lines(question.Text);
            updatingComposer = false;
        }
        UpdateCounter();
        QuestionPreview.Clear();
        InputHint.Text = question is not null ? "" : parameters switch
        {
            QuestionParameter.Target => L("Enter an IP address or a /24 or /64 network without host bits.",
                "Escribe una dirección IP o una red /24 o /64 sin bits de host."),
            _ when parameters.HasFlag(QuestionParameter.SiteId) => L("Enter the numeric IIS site ID.",
                "Escribe el ID numérico del sitio de IIS."),
            _ => ""
        };
        UpdateButtons();
        if (closed || status is null || question is null) return;
        var id = conversationId;
        var scope = Scope(status);
        if (debounce && id is not null) await Task.Delay(TimeSpan.FromMilliseconds(150));
        if (closed || version != draftVersion) return;
        try
        {
            var prepared = id is null ? service.Prepare(question, scope.Disclosure) :
                await Task.Run(() => service.Prepare(question, scope.Disclosure, id));
            if (closed || version != draftVersion) return;
            draft = prepared;
            QuestionPreview.Text = prepared.Message;
        }
        catch (AnalystConversationUnavailableException)
        {
            if (closed || version != draftVersion) return;
            RenderConversation(Unavailable);
            InputHint.Text = Unavailable;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            if (closed || version != draftVersion) return;
            InputHint.Text = error is EvidenceAccessException access ? AccessProblem(access) : Failure(error);
        }
        UpdateButtons();

        Visibility Show(QuestionParameter parameter) => parameters.HasFlag(parameter) ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateCounter() => Counter.Text = $"{text.N(FreeBox.Text.Length)} / {text.N(AnalystLimits.MaxQuestionChars)}";

    private void OnConsent(object sender, RoutedEventArgs e)
    {
        if (updatingConsent || status is null) return;
        var value = ConsentBox.IsChecked == true ? Scope(status) : null;
        if (conversationId is not { } id) newConsent = value;
        else if (value is null) savedConsent.Remove(id);
        else savedConsent[id] = value;
        UpdateButtons();
    }

    private ConsentScope? Accepted => conversationId is { } id ? savedConsent.GetValueOrDefault(id) : newConsent;

    private static ConsentScope Scope(AnalystStatus snapshot) => new(snapshot.Disclosure, snapshot.Configuration.Model);

    private void ResetConsent()
    {
        newConsent = null;
        savedConsent.Clear();
    }

    private void RenderConsent()
    {
        var accepted = status is not null && Scope(status) == Accepted;
        updatingConsent = true;
        ConsentBox.IsChecked = accepted;
        updatingConsent = false;
        DisclosurePanel.IsExpanded = !accepted && status is not null;
    }

    /// <summary>Shows the disclosure and goes to the checkbox. Only a person checks it.</summary>
    private void OnReviewConsent(object sender, RoutedEventArgs e)
    {
        DisclosurePanel.IsExpanded = true;
        ConsentBox.BringIntoView();
        ConsentBox.Focus();
    }

    /// <summary>Why Send is off when nothing else says so: a blocker and an invalid field already have their own message.</summary>
    private void RenderSendHint(bool ready, bool accepted)
    {
        var confirm = ready && !accepted;
        SendHint.Text = confirm
            ? L("To turn on Send, read what leaves the host and check the confirmation at the top of this conversation.",
                "Para activar Enviar, lee qué sale del servidor y marca la confirmación al inicio de esta conversación.")
            : ready && string.IsNullOrWhiteSpace(FreeBox.Text) && InputHint.Text.Length == 0
                ? L("To turn on Send, write a question or choose an analysis.", "Para activar Enviar, escribe una pregunta o elige un análisis.")
                : "";
        ReviewConsentButton.Visibility = confirm ? Visibility.Visible : Visibility.Collapsed;
        SendHintPanel.Visibility = SendHint.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UpdateButtons()
    {
        var idle = !closed && !refreshing && operation is null;
        var canContinue = conversationId is null || turns.Count > 0;
        var canSend = status is { RunBlocker: null } && canContinue;
        var accepted = status is not null && Scope(status) == Accepted;
        SendButton.IsEnabled = idle && canSend && draft is not null && accepted;
        RenderSendHint(idle && canSend, accepted);
        TestButton.IsEnabled = idle && status is { ConnectionBlocker: null };
        StopButton.IsEnabled = running && operation is { IsCancellationRequested: false };
        RefreshButton.IsEnabled = idle;
        NewButton.IsEnabled = idle;
        ConversationsGrid.IsEnabled = idle;
        KeySettingsButton.IsEnabled = idle && createKeySettings is not null;
        ConsentBox.IsEnabled = idle && canSend;
        Composer.IsEnabled = idle;
    }

    internal Task SendAsync()
    {
        if (!SendButton.IsEnabled || draft is not { } prepared || Accepted is not { } consent) return Task.CompletedTask;
        return WorkAsync(turn: true, async token =>
        {
            var fresh = await Task.Run(service.Status, token);
            if (closed) return false;
            RenderStatus(fresh);
            if (Scope(fresh) != consent) throw new AnalystDisclosureChangedException();
            if (Blocker(fresh) is { } blocker)
            {
                OperationText.Text = blocker;
                return false;
            }

            var pending = text.Pending(prepared.Question.Text, nextTurn);
            turns.Add(pending);
            Transcript.ScrollIntoView(pending);
            try
            {
                var report = await Task.Run(() => service.RunAsync(prepared, token,
                    (_, model) =>
                    {
                        // The service rechecks disclosure; also fence a model change since Status, before it sends.
                        if (!StringComparer.Ordinal.Equals(consent.Model, model)) throw new AnalystDisclosureChangedException();
                    },
                    (name, arguments) =>
                    {
                        var chip = text.Tool(name, arguments);
                        _ = Dispatcher.InvokeAsync(() =>
                        {
                            if (closed || !turns.Contains(pending) || pending.Tools.Count >= AnalystSettings.ToolCallCeiling) return;
                            pending.Tools.Add(chip);
                            RenderThinking(pending.Tools.Count);
                            Transcript.ScrollIntoView(pending);
                        });
                    }), token);
                if (closed) return false;
                conversationId = report.ConversationId;
                savedConsent[report.ConversationId] = consent;
                newConsent = null;
                ResetComposer();
                return true;
            }
            finally { turns.Remove(pending); }
        });
    }

    internal Task TestConnectionAsync()
    {
        if (!TestButton.IsEnabled) return Task.CompletedTask;
        return WorkAsync(turn: false, async token =>
        {
            var result = await Task.Run(() => service.TestAsync(token), token);
            if (closed) return false;
            var heading = result.Ok ? L("Connection answered", "La conexión respondió") : L("Connection failed", "Falló la conexión");
            var lines = new List<string> { $"{heading} ({result.Provider}): {result.Summary}" };
            lines.AddRange(result.Details.Select(detail => $"{detail.Key}: {detail.Value}"));
            if (result.Ok && result.Provider == "relay")
                lines.Add(L("Verify that this is the intended project.", "Comprueba que sea el proyecto correcto."));
            OperationText.Text = text.Lines(string.Join('\n', lines));
            return false;
        });
    }

    private async Task WorkAsync(bool turn, Func<CancellationToken, Task<bool>> work)
    {
        using var cancel = new CancellationTokenSource();
        operation = cancel;
        running = turn;
        OperationText.Text = turn ? "" : L("Testing the connection…", "Probando la conexión…");
        var scrollLatest = false;
        if (turn)
        {
            elapsed.Restart();
            ThinkingText.Visibility = Visibility.Visible;
            RenderThinking(0);
            timer.Start();
        }
        UpdateButtons();
        try { scrollLatest = await work(cancel.Token); }
        catch (AnalystDisclosureChangedException)
        {
            ResetConsent();
            if (!closed) OperationText.Text = L("The analyst configuration changed. Review and confirm the disclosure again; nothing was sent.",
                "La configuración del analista cambió. Revisa y confirma de nuevo qué se envía; no se envió nada.");
        }
        catch (AnalystConversationUnavailableException)
        {
            if (!closed) OperationText.Text = Unavailable;
        }
        catch (AnalystBlockedException error) when (error.Message.StartsWith(ChangedHistory, StringComparison.Ordinal))
        {
            if (!closed)
            {
                OperationText.Text = L("The conversation changed since the preview. Review what will be sent and press Send again.",
                    "La conversación cambió desde la vista previa. Revisa qué se enviará y vuelve a pulsar Enviar.");
                PreviewPanel.IsExpanded = true;
            }
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            if (!closed) OperationText.Text = L("Cancelled.", "Cancelado.");
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            if (!closed) OperationText.Text = error switch
            {
                EvidenceAccessException access => AccessProblem(access),
                AnalystBlockedException or AnalystBudgetException => text.Lines(error.Message),
                _ => Failure(error)
            };
        }
        finally
        {
            timer.Stop();
            elapsed.Stop();
            running = false;
            if (!closed)
            {
                ThinkingText.Visibility = Visibility.Collapsed;
                await RefreshAsync(scrollLatest);
            }
            operation = null;
            if (closed) ReleaseWindow();
            else
            {
                UpdateButtons();
                if (turn) FreeBox.Focus();
            }
        }
    }

    private void RenderThinking(int? toolCount = null)
    {
        var count = toolCount ?? turns.LastOrDefault()?.Tools.Count ?? 0;
        var time = elapsed.Elapsed.ToString(@"mm\:ss", CultureInfo.InvariantCulture);
        ThinkingText.Text = L($"Thinking… {time} · {count} tool calls", $"Analizando… {time} · {count} llamadas");
        if (AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged) &&
            UIElementAutomationPeer.CreatePeerForElement(ThinkingText) is { } peer)
            peer.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    private void OnAnswerChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (sender is ContentControl { IsLoaded: true } host) DrawAnswer(host, e.NewValue);
    }

    private void OnAnswerLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is ContentControl host) DrawAnswer(host, host.DataContext);
    }

    private void DrawAnswer(ContentControl host, object? data)
    {
        host.Content = data is AnalystChatTurn { HasAnswer: true } turn
            ? text.Answer(turn.Answer, turn.AnswerName, CreateAnswerReader) : null;
    }

    private RichTextBox CreateAnswerReader(FlowDocument document, string name)
    {
        var box = new RichTextBox(document)
        {
            IsReadOnly = true,
            IsUndoEnabled = false,
            IsDocumentEnabled = false,
            IsTabStop = false,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(0),
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        AutomationProperties.SetName(box, name);
        box.CommandBindings.Add(new CommandBinding(ApplicationCommands.Copy, OnCopyAnswerCommand));
        return box;
    }

    private void OnCopyAnswer(object sender, RoutedEventArgs e) => CopyAnswer((sender as FrameworkElement)?.DataContext);

    private void OnCopyAnswerCommand(object sender, ExecutedRoutedEventArgs e)
    {
        e.Handled = true;
        CopyAnswer((sender as FrameworkElement)?.DataContext);
    }

    private void CopyAnswer(object? data)
    {
        if (data is not AnalystChatTurn { HasAnswer: true } turn) return;
        try { copyAnswer(turn.OpinionLabel + Environment.NewLine + (turn.IsPartial ? turn.Partial + Environment.NewLine : "") + text.AnswerSource(turn.Answer)); }
        catch (COMException)
        {
            OperationText.Text = L("The clipboard was busy. Try copying again.", "El portapapeles estaba ocupado. Vuelve a intentar copiar.");
        }
    }

    private string Unavailable => L("This conversation can no longer be continued: retention removed its turns. Start a new conversation.",
        "Esta conversación ya no se puede continuar: la retención eliminó sus turnos. Empieza una conversación nueva.");

    private string Failure(Exception error) => L("The analyst could not complete this operation", "El analista no pudo completar la operación") +
        $" ({DisplayText.Clean(error.GetType().Name)}).";

    private static string DisplayTextLength(string value, int limit) =>
        value.Length <= limit ? value : value[..(char.IsHighSurrogate(value[limit - 1]) ? limit - 1 : limit)];

    private sealed record ConsentScope(AnalystDisclosure Disclosure, string Model);

    private sealed record ConversationRow(long Id, string Title, string Detail, bool EarlierTurnsRemoved)
    {
        public string SearchText => $"{Title} · {Detail}";
    }

    private sealed record ChatView(AnalystStatus Status, ConversationRow[] Conversations, AnalystChatTurn[] Turns, int NextTurn, bool EarlierTurnsRemoved);
}
