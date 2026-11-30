using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;
using WPShield.Analyst;
using WPShield.Cli;

namespace WPShield.Desktop;

public partial class AnalystWindow : Window
{
    private const int ReportLimit = 20;
    private const int DisplayedLines = 2048;
    private const int DisplayedLineLength = 1024;
    private static AnalystWindow? active;
    private readonly AnalystService service;
    private readonly bool spanish;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private readonly Stopwatch elapsed = new();
    private AnalystStatus? status;
    private AnalystDisclosure? accepted;
    private PreparedAnalystQuestion? draft;
    private CancellationTokenSource? operation;
    private Task? loading;
    private bool initialized;
    private bool refreshing;
    private bool replacingReports;
    private bool closed;
    private long selectionVersion;

    internal AnalystWindow(bool spanish, string path, Func<bool> elevated, Func<string, string?> environment, TimeProvider clock,
        Func<AnalystConfiguration, string, IAnalystProvider> providers)
        : this(spanish, new AnalystService(new AnalystHost(path, elevated, environment, _ => false, clock, providers), path))
    {
    }

    private AnalystWindow(bool spanish, AnalystService service)
    {
        this.spanish = spanish;
        this.service = service;
        InitializeComponent();
        Title = "WPShield | " + L("AI analyst", "Analista de IA");
        Heading.Text = L("AI analyst", "Analista de IA");
        StatusText.Text = L("Reading analyst status…", "Leyendo el estado del analista…");
        RefreshButton.Content = L("Refresh", "Actualizar");
        RunButton.Content = L("Run", "Ejecutar");
        CancelButton.Content = L("Cancel", "Cancelar");
        TestButton.Content = L("Test connection", "Probar conexión");
        ConsentText.Text = L("I confirm that this data can be sent to this provider.", "Confirmo que estos datos pueden enviarse a este proveedor.");
        TemplateLabel.Content = L("_Analysis", "_Análisis");
        RangeLabel.Content = L("_Range", "_Periodo");
        TargetLabel.Content = L("_IP address or /24 or /64 network", "_Dirección IP o red /24 o /64");
        SiteLabel.Content = L("Numeric IIS _site ID", "_ID numérico del sitio de IIS");
        FreeLabel.Content = L("Your _question (no secrets)", "Tu _pregunta (sin secretos)");
        PreviewLabel.Text = L("Exact opening message to the provider", "Mensaje inicial exacto al proveedor");
        ReportsLabel.Text = L("Recent reports", "Informes recientes");
        OpinionBanner.Text = ReportRenderer.Label(spanish);
        AutomationProperties.SetName(DisclosureBox, L("What leaves the host", "Qué sale del servidor"));
        AutomationProperties.SetName(BlockerBox, L("Why the analyst cannot run", "Por qué no puede ejecutarse el analista"));
        AutomationProperties.SetName(QuestionPreview, PreviewLabel.Text);
        AutomationProperties.SetName(ReportBox, OpinionBanner.Text);
        AutomationProperties.SetName(ConsentBox, ConsentText.Text);
        AutomationProperties.SetName(OperationText, L("Operation result", "Resultado de la operación"));

        string[] columns = ["#", L("Started (UTC)", "Inicio (UTC)"), L("Role", "Rol"), L("Status", "Estado"),
            L("Provider", "Proveedor"), L("Input tokens", "Tokens de entrada"), L("Subject", "Asunto")];
        for (var i = 0; i < columns.Length; i++) ReportsGrid.Columns[i].Header = columns[i];
        GridRefresh.SetDefaultSort(ReportsGrid, new SortDescription(nameof(ReportRow.Started), ListSortDirection.Descending),
            new SortDescription(nameof(ReportRow.Id), ListSortDirection.Descending));
        GridTable.Attach(ReportsGrid, "analyst-reports", spanish);
        Ranges.ItemsSource = AnalystQuestions.Ranges;
        Ranges.SelectedItem = "24h";
        Templates.ItemsSource = AnalystQuestions.Catalog.Select(template => new TemplateItem(template, spanish ? template.TitleEs : template.TitleEn)).ToArray();
        Templates.SelectedIndex = 0;
        FreeBox.MaxLength = AnalystLimits.MaxQuestionChars;
        timer.Tick += (_, _) => RenderElapsed();
        initialized = true;
        UpdateQuestion();
    }

    internal static void Open(Window owner, bool spanish, string? target = null)
    {
        if (active is { closed: true }) return; // Closing cancels the previous run; do not overlap its shutdown.
        if (active is null)
        {
            var host = AnalystHost.System;
            active = new AnalystWindow(spanish, new AnalystService(host, host.DefaultStore)) { Owner = owner };
            if (target is not null) active.SelectTarget(target);
            active.Show();
            return;
        }
        if (target is not null && active.operation is null) active.SelectTarget(target);
        if (active.WindowState == WindowState.Minimized) active.WindowState = WindowState.Normal;
        active.Activate();
    }

    private void SelectTarget(string target)
    {
        Templates.SelectedItem = Templates.Items.OfType<TemplateItem>().Single(item => item.Template.Id == "investigate-target");
        TargetBox.Text = AnalystQuestions.TryTarget(target, out var canonical, guided: true) ? canonical : "";
    }

    private string L(string english, string es) => spanish ? es : english;

    private async void OnLoaded(object sender, RoutedEventArgs e) => await LoadAsync();

    private async void OnRefresh(object sender, RoutedEventArgs e) => await LoadAsync();

    private async void OnRun(object sender, RoutedEventArgs e) => await RunAnalysisAsync();

    private async void OnTest(object sender, RoutedEventArgs e) => await TestConnectionAsync();

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        operation?.Cancel();
        UpdateButtons();
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        closed = true;
        timer.Stop();
        if (operation is { } running) running.Cancel();
        else ReleaseWindow();
    }

    private void ReleaseWindow()
    {
        if (ReferenceEquals(active, this)) active = null;
    }

    internal Task LoadAsync() => closed || operation is not null ? Task.CompletedTask :
        loading is { IsCompleted: false } ? loading : loading = RefreshAsync();

    private async Task RefreshAsync(AnalystReport? completed = null)
    {
        refreshing = true;
        UpdateButtons();
        try
        {
            var (snapshot, reports) = await Task.Run(() => (service.Status(), service.Reports(ReportLimit).Recent));
            if (closed) return;
            RenderStatus(snapshot);
            replacingReports = true;
            try
            {
                GridRefresh.Replace(ReportsGrid, reports.Select(Row).ToArray(), static item => (item as ReportRow)?.Id);
                if (completed is not null)
                    ReportsGrid.SelectedItem = ReportsGrid.Items.OfType<ReportRow>().FirstOrDefault(row => row.Id == completed.Id);
            }
            finally { replacingReports = false; }
            if (completed is not null)
            {
                selectionVersion++;
                RenderReport(completed);
            }
            else if (ReportsGrid.SelectedItem is null)
            {
                selectionVersion++;
                ClearReport();
            }
        }
        catch (EvidenceAccessException ex)
        {
            if (closed) return;
            status = null;
            accepted = null;
            ConsentBox.IsChecked = false;
            StatusText.Text = L("Analyst status unavailable.", "No se pudo leer el estado del analista.");
            DisclosureBox.Clear();
            ShowBlocker(ex.Message, ex.Problem switch
            {
                EvidenceProblem.Missing => L("Check that evidence collection is running.", "Comprueba que se esté recolectando evidencia."),
                EvidenceProblem.NotElevated => L("Open the desktop again as administrator.", "Vuelve a abrir el escritorio como administrador."),
                _ => L("Check the evidence directory and use the same release as the collector.", "Comprueba el directorio de evidencia y usa la misma versión que el recolector.")
            });
        }
        catch (Exception ex)
        {
            if (closed) return;
            status = null;
            ShowBlocker(Failure(ex));
        }
        finally
        {
            refreshing = false;
            if (!closed) UpdateQuestion();
        }
    }

    private void RenderStatus(AnalystStatus snapshot)
    {
        status = snapshot;
        if (accepted != snapshot.Disclosure)
        {
            accepted = null;
            ConsentBox.IsChecked = false;
        }
        var config = snapshot.Configuration;
        var usage = snapshot.Usage;
        var provider = config.Provider.Length == 0 ? L("none chosen", "sin elegir") : config.Provider;
        var key = snapshot.KeyVariable ?? L("Key", "Clave");
        var last = snapshot.LastReport?.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) ?? "—";
        StatusText.Text = SafeLines(
            L($"Enabled: {Yes(config.Enabled)}  •  Provider: {provider}  •  Model: {config.Model}  •  {key} present: {Yes(snapshot.KeyPresent)}",
              $"Activado: {Yes(config.Enabled)}  •  Proveedor: {provider}  •  Modelo: {config.Model}  •  {key} presente: {Yes(snapshot.KeyPresent)}"),
            L($"Today (UTC): {usage.Runs:N0}/{config.DailyRuns:N0} runs; {usage.InputTokens:N0}/{config.DailyInputTokens:N0} paid input tokens. Last report: {last}.",
              $"Hoy (UTC): {usage.Runs:N0}/{config.DailyRuns:N0} ejecuciones; {usage.InputTokens:N0}/{config.DailyInputTokens:N0} tokens de entrada de pago. Último informe: {last}."),
            snapshot.MachineScoped ? L("Warning: the key is also set for the whole machine; keep it in user scope only.",
                "Aviso: la clave también está definida para todo el equipo; usa solo el ámbito de usuario.") : "");
        DisclosureBox.Text = SafeLines(snapshot.Disclosure.Lines(spanish).ToArray());
        ShowBlocker(snapshot.RunBlocker, Remedy(snapshot));
    }

    private string Yes(bool value) => value ? L("yes", "sí") : "no";

    private string Remedy(AnalystStatus snapshot)
    {
        if (snapshot.RunBlocker is null) return "";
        var config = snapshot.Configuration;
        if (!config.Enabled)
            return L("From an elevated PowerShell, after reviewing the disclosure:", "En PowerShell con elevación, después de revisar qué se envía:") +
                "\nwpshield settings set analyst.enabled true --reason \"first analysis\"";
        if (snapshot.KeyVariable is null)
            return L("Choose a provider from elevated PowerShell:", "Elige un proveedor en PowerShell con elevación:") +
                "\nwpshield settings set analyst.provider anthropic --reason \"first analysis\"";
        if (config.Provider == "relay" && config.RelayUrl is null)
            return L("Set your Relay URL (HTTPS) from elevated PowerShell:", "Define la URL de tu Relay (HTTPS) en PowerShell con elevación:") +
                "\nwpshield settings set analyst.relay_url https://relay.example --reason \"our Relay\"";
        if (!snapshot.KeyPresent)
        {
            var variable = snapshot.KeyVariable;
            var prompt = config.Provider == "relay" ? L("Relay token", "Token del Relay") : L("Anthropic API key", "Clave de la API de Anthropic");
            return $"""
                {L("Save it in this account's Windows Credential Manager - it asks without showing the key:", "Guárdala en el Administrador de credenciales de Windows de esta cuenta; la pide sin mostrarla:")}

                wpshield analyst key set {config.Provider}

                {L("Or set the environment variable from elevated PowerShell under the same account, then open the desktop again.", "O define la variable de entorno en PowerShell con elevación con la misma cuenta y luego vuelve a abrir el escritorio.")}

                $secure = Read-Host -AsSecureString -Prompt '{prompt}'
                $plain = [System.Net.NetworkCredential]::new('', $secure).Password
                [Environment]::SetEnvironmentVariable('{variable}', $plain, 'User')
                Remove-Variable plain, secure
                """;
        }
        return L("Wait for the next UTC day or review the budget from elevated PowerShell with wpshield settings.",
            "Espera al siguiente día UTC o revisa el presupuesto con wpshield settings en PowerShell con elevación.");
    }

    private void ShowBlocker(string? message, string remedy = "")
    {
        BlockerBox.Visibility = message is null ? Visibility.Collapsed : Visibility.Visible;
        BlockerBox.Text = message is null ? "" : SafeLines(message, "", remedy);
    }

    private void OnQuestionChanged(object sender, RoutedEventArgs e)
    {
        if (!initialized) return;
        if (sender is TextBox box && service.Redact(box.Text) is var safe && safe != box.Text)
        {
            box.Text = safe;
            box.CaretIndex = safe.Length;
            return;
        }
        UpdateQuestion();
    }

    private void UpdateQuestion()
    {
        var template = (Templates.SelectedItem as TemplateItem)?.Template;
        var parameters = template?.Parameters ?? QuestionParameter.None;
        RangeField.Visibility = Show(QuestionParameter.Range);
        TargetField.Visibility = Show(QuestionParameter.Target);
        SiteField.Visibility = Show(QuestionParameter.SiteId);
        FreeField.Visibility = Show(QuestionParameter.FreeText);
        var input = new AnalystQuestionInput(Ranges.SelectedItem as string, TargetBox.Text, SiteBox.Text, FreeBox.Text);
        draft = status is not null && template?.Compose(input, status.Configuration.Spanish) is { } question
            ? service.Prepare(question, status.Disclosure) : null;
        QuestionPreview.Text = draft?.Message ?? "";
        InputHint.Text = draft is not null || status is null ? "" : parameters switch
        {
            QuestionParameter.Target => L("Enter an IP address or a /24 or /64 network without host bits.",
                "Escribe una dirección IP o una red /24 o /64 sin bits de host."),
            QuestionParameter.FreeText => L("Enter a question, without keys or other secrets.", "Escribe una pregunta, sin claves ni otros secretos."),
            _ => L("Choose a range and enter the numeric IIS site ID when requested.",
                "Elige un periodo y escribe el ID numérico del sitio de IIS cuando se pida.")
        };
        UpdateButtons();

        Visibility Show(QuestionParameter parameter) => parameters.HasFlag(parameter) ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnConsent(object sender, RoutedEventArgs e)
    {
        if (!initialized) return;
        accepted = ConsentBox.IsChecked == true ? status?.Disclosure : null;
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        var idle = !refreshing && operation is null;
        var ready = status is { RunBlocker: null };
        RunButton.IsEnabled = idle && ready && draft is not null && ConsentBox.IsChecked == true && accepted == draft.Disclosure;
        TestButton.IsEnabled = idle && status is { ConnectionBlocker: null };
        CancelButton.IsEnabled = operation is { IsCancellationRequested: false };
        RefreshButton.IsEnabled = idle;
        ConsentBox.IsEnabled = idle && ready;
        QuestionFields.IsEnabled = operation is null;
    }

    internal Task RunAnalysisAsync()
    {
        if (!RunButton.IsEnabled || draft is not { } prepared) return Task.CompletedTask;
        return WorkAsync(L("Running analysis…", "Ejecutando análisis…"), async token =>
        {
            var report = await Task.Run(() => service.RunAsync(prepared, token));
            if (!closed)
                OperationText.Text = report.Status == ReportStatus.Cancelled
                    ? L("Analysis cancelled.", "Análisis cancelado.") : L("Report saved.", "Informe guardado.");
            return report;
        });
    }

    internal Task TestConnectionAsync()
    {
        if (!TestButton.IsEnabled) return Task.CompletedTask;
        return WorkAsync(L("Testing the connection…", "Probando la conexión…"), async token =>
        {
            var result = await Task.Run(() => service.TestAsync(token));
            if (closed) return null;
            var lines = new List<string> { $"{L(result.Ok ? "Connection answered" : "Connection failed", result.Ok ? "La conexión respondió" : "Falló la conexión")} ({result.Provider}): {result.Summary}" };
            lines.AddRange(result.Details.Select(detail => $"{detail.Key}: {detail.Value}"));
            if (result.Ok && result.Provider == "relay")
                lines.Add(L("Verify that this is the intended project.", "Comprueba que sea el proyecto correcto."));
            OperationText.Text = SafeLines([.. lines]);
            return null;
        });
    }

    private async Task WorkAsync(string progress, Func<CancellationToken, Task<AnalystReport?>> work)
    {
        using var cancel = new CancellationTokenSource();
        operation = cancel;
        OperationText.Text = progress;
        elapsed.Restart();
        RenderElapsed();
        timer.Start();
        UpdateButtons();
        AnalystReport? report = null;
        try { report = await work(cancel.Token); }
        catch (AnalystDisclosureChangedException)
        {
            if (!closed)
            {
                ConsentBox.IsChecked = false;
                OperationText.Text = L("The analyst configuration changed. Review and confirm the disclosure again; nothing was sent.",
                    "La configuración del analista cambió. Revisa y confirma de nuevo qué se envía; no se envió nada.");
            }
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            if (!closed) OperationText.Text = L("Cancelled.", "Cancelado.");
        }
        catch (Exception ex)
        {
            if (!closed)
                OperationText.Text = ex is AnalystBudgetException or AnalystBlockedException or EvidenceAccessException
                    ? SafeLines(ex.Message) : Failure(ex);
        }
        finally
        {
            timer.Stop();
            elapsed.Stop();
            if (!closed)
            {
                RenderElapsed();
                await RefreshAsync(report);
            }
            operation = null;
            if (closed) ReleaseWindow();
            else UpdateButtons();
        }
    }

    private void RenderElapsed() => ElapsedText.Text =
        L("Elapsed: ", "Transcurrido: ") + elapsed.Elapsed.ToString(@"mm\:ss", CultureInfo.InvariantCulture);

    private async void OnReportSelected(object sender, SelectionChangedEventArgs e)
    {
        if (replacingReports || closed) return;
        var version = ++selectionVersion;
        if (ReportsGrid.SelectedItem is not ReportRow row)
        {
            ClearReport();
            return;
        }
        ClearReport();
        try
        {
            var report = await Task.Run(() => service.Report(row.Id));
            if (closed || version != selectionVersion) return;
            if (report is not null) RenderReport(report);
            else OperationText.Text = L("This report is no longer stored.", "Este informe ya no está guardado.");
        }
        catch (Exception ex)
        {
            if (!closed && version == selectionVersion)
                OperationText.Text = ex is EvidenceAccessException ? SafeLines(ex.Message) : Failure(ex);
        }
    }

    private void RenderReport(AnalystReport report)
    {
        ClearReport();
        var paragraph = new Paragraph { Margin = new Thickness(0) };
        ReportBox.Document.Blocks.Add(paragraph);
        var count = 0;
        ReportRenderer.Render(report, (raw, highlight) =>
        {
            foreach (var line in service.Redact(raw).Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            {
                if (count++ >= DisplayedLines) return;
                var run = new Run(DisplayText.Clean(line, DisplayedLineLength));
                if (highlight)
                {
                    run.Background = Brushes.Moccasin;
                    run.FontWeight = FontWeights.SemiBold;
                }
                paragraph.Inlines.Add(run);
                paragraph.Inlines.Add(new LineBreak());
            }
        });
        if (count > DisplayedLines)
            paragraph.Inlines.Add(new Run(L("[Display shortened.]", "[Vista abreviada.]")));
        ReportBox.ScrollToHome();
    }

    private void ClearReport() => ReportBox.Document.Blocks.Clear();

    private string SafeLines(params string[] lines) => string.Join(Environment.NewLine, lines
        .SelectMany(line => service.Redact(line).Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        .Select(line => DisplayText.Clean(line, DisplayedLineLength)));

    private string Failure(Exception error) => L("The analyst could not complete this operation", "El analista no pudo completar la operación") +
        $" ({DisplayText.Clean(error.GetType().Name)}).";

    private ReportRow Row(AnalystReport report) => new(report.Id, report.Started.UtcDateTime,
        SafeLines(report.Role), SafeLines(report.Status), SafeLines(report.Provider), report.InputTokens,
        DisplayText.Clean(service.Redact(report.Role == "ask" ? report.Question ?? "" : report.Subject ?? ""), 80));

    private sealed record TemplateItem(AnalystQuestionTemplate Template, string Title);

    private sealed record ReportRow(long Id, DateTime Started, string Role, string Status, string Provider, long Tokens, string Subject);
}
