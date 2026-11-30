using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using WPShield.Analyst;
using WPShield.Cli;
using WPShield.Cli.Analyst;
using WPShield.Evidence;

namespace WPShield.Desktop;

public partial class AnalystKeyPanel : UserControl
{
    private AnalystHost? host;
    private AnalystService? service;
    private bool spanish;
    private string account = "";
    private string? configuredProvider;
    private CancellationTokenSource? testing;
    private bool closed;

    public AnalystKeyPanel() => InitializeComponent();

    internal IAnalystKeyStore? KeyStore => host?.Keys;

    internal void Initialize(bool spanish, AnalystHost host, string path, string account)
    {
        this.spanish = spanish;
        this.host = host;
        this.account = DisplayText.Clean(account, 160);
        service = new AnalystService(host, path);
        KeyHeading.Text = L("Analyst key", "Clave del analista");
        StorageText.Text = L("Stored in Windows Credential Manager, not in settings.",
            "Se guarda en el Administrador de credenciales de Windows, no en los ajustes.");
        AccountText.Text = L($"Windows account: {this.account}", $"Cuenta de Windows: {this.account}");
        ProviderLabel.Content = L("_Provider", "_Proveedor");
        PasswordLabel.Content = L("_New key (masked)", "_Nueva clave (oculta)");
        KeyPassword.MaxLength = AnalystKeys.MaxKeyChars;
        DataObject.AddPastingHandler(KeyPassword, OnPasting);
        SaveKeyButton.Content = L("Save key", "Guardar clave");
        RemoveKeyButton.Content = L("Remove key", "Quitar clave");
        TestKeyButton.Content = L("Test connection", "Probar conexión");
        TestKeyButton.ToolTip = L("Tests the saved provider settings, not the text in the key box.",
            "Prueba los ajustes guardados del proveedor, no el texto escrito en el campo.");
        ConfirmRemoveButton.Content = L("Yes, remove", "Sí, quitar");
        CancelRemoveButton.Content = L("No, keep", "No, conservar");
        var presentation = new SettingPresentation(spanish);
        var options = SettingCatalog.All[AnalystSettings.Provider].Editor!.Options!;
        KeyProvider.ItemsSource = AnalystSettings.Providers.Select(provider =>
        {
            var option = options.FirstOrDefault(o => o.Value == provider);
            return new SettingChoiceRow(provider, option is null ? provider : presentation.Option(option));
        }).ToArray();
        UpdateButtons();
    }

    internal void UseConfiguredProvider(string? provider)
    {
        if (configuredProvider != provider)
        {
            configuredProvider = provider;
            KeyProvider.SelectedValue = provider;
        }
        if (Visibility == Visibility.Visible) RefreshSource();
    }

    internal void SetShown(bool shown)
    {
        var wasShown = Visibility == Visibility.Visible;
        Visibility = shown ? Visibility.Visible : Visibility.Collapsed;
        if (shown && !wasShown) RefreshSource();
        if (!shown && wasShown)
        {
            ClearDraft();
            UpdateButtons();
        }
    }

    internal void Close()
    {
        closed = true;
        testing?.Cancel();
        ClearDraft();
    }

    private void OnProviderChanged(object sender, SelectionChangedEventArgs e)
    {
        if (host is null) return;
        ClearDraft();
        Message("");
        if (Visibility == Visibility.Visible) RefreshSource();
        UpdateButtons();
    }

    private void RefreshSource()
    {
        var source = KeyProvider.SelectedValue is string provider ? host?.KeyStatus(provider) : null;
        var variable = source?.Variable;
        var saved = source?.SavedAt?.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        SourceText.Text = source?.Source switch
        {
            AnalystKeyLookup.Environment => L($"From the environment ({variable}).", $"Del entorno ({variable})."),
            AnalystKeyLookup.CredentialManager => saved is null
                ? L($"From Windows Credential Manager for {account}.", $"Del Administrador de credenciales de Windows de {account}.")
                : L($"From Windows Credential Manager, saved on {saved} UTC for {account}.",
                    $"Del Administrador de credenciales de Windows, guardada el {saved} UTC para {account}."),
            _ when source is null => L("Choose a provider to manage its key.", "Elige un proveedor para gestionar su clave."),
            _ when variable is null => L("Ollama needs no key.", "Ollama no requiere clave."),
            _ when source.VariableProblem is not null => L(
                $"Not usable: {variable} is set, but it is not a usable key. Paste the key below and press Save key: the saved key is used instead.",
                $"No utilizable: {variable} está definida, pero no es una clave válida. Pega la clave y pulsa Guardar clave: se usará la guardada."),
            _ when source.Problem is not null => L("The key source could not be determined.", "No se pudo determinar el origen de la clave."),
            _ => L("None: paste the key below and press Save key.", "Ninguna: pega la clave y pulsa Guardar clave.")
        };
        var note = source?.Both == true
            ? L($"The variable {variable} is also set and is read first, so the saved key is not used while it exists.",
                $"La variable {variable} también está definida y se lee primero. Mientras exista, no se usa la clave guardada.")
            : "";
        if (source?.VariableProblem is { } unusable && variable is not null)
        {
            var removal = AnalystKeys.VariableRemoval(variable, source.VariableMachineWide);
            var used = source.Source == AnalystKeyLookup.CredentialManager;
            note += (note.Length > 0 ? " " : "") + L(
                $"{variable} is set, but {DisplayText.Clean(unusable, 160)}. It is ignored{(used ? " and the saved key is used" : "")}. " +
                $"To remove it: {removal.English}, then open the desktop again.",
                $"{variable} está definida, pero tiene un espacio, un salto de línea, otro carácter invisible o un largo imposible. Se ignora" +
                $"{(used ? " y se usa la clave guardada" : "")}. Para quitarla: {removal.Spanish}, y vuelve a abrir el escritorio.");
        }
        if (source?.Problem is { } problem)
            note += (note.Length > 0 ? " " : "") + L("Windows Credential Manager could not be read: ",
                "No se pudo leer el Administrador de credenciales de Windows: ") + DisplayText.Clean(problem, 240);
        SourceNote.Text = note;
        SourceNote.Visibility = note.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnSaveKey(object sender, RoutedEventArgs e)
    {
        if (!SaveKeyButton.IsEnabled || host is null || KeyProvider.SelectedValue is not string provider) return;
        string? key;
        try { key = AnalystKeys.Normalize(KeyPassword.Password); }
        finally { KeyPassword.Clear(); }
        if (AnalystKeys.Problem(key) is { } problem)
        {
            InvalidKey(problem);
            return;
        }
        try
        {
            host.Keys.Save(provider, key!);
            Message(L("Key saved for this Windows account.", "Clave guardada para esta cuenta de Windows."));
        }
        catch (InvalidOperationException)
        {
            Message(L("The key could not be saved in Windows Credential Manager. Check access for this account, then paste it again.",
                "No se pudo guardar la clave en el Administrador de credenciales de Windows. Comprueba el acceso de esta cuenta y vuelve a pegarla."));
        }
        RefreshSource();
    }

    private void OnPasting(object sender, DataObjectPastingEventArgs e)
    {
        if (!e.SourceDataObject.GetDataPresent(DataFormats.UnicodeText) ||
            e.SourceDataObject.GetData(DataFormats.UnicodeText) is not string text) return;
        var normalized = AnalystKeys.Normalize(text);
        if (AnalystKeys.Problem(normalized) is { } problem)
        {
            // A single-line password box can otherwise truncate a paste before validation.
            e.CancelCommand();
            KeyPassword.Clear();
            InvalidKey(problem);
        }
        else if (normalized != text)
        {
            e.DataObject = new DataObject(DataFormats.UnicodeText, normalized!);
        }
    }

    private void InvalidKey((string English, string Spanish) problem) =>
        Message(L(problem.English + " Nothing was saved.", problem.Spanish + " No se guardó nada."));

    private void NoCopy(object sender, CanExecuteRoutedEventArgs e)
    {
        e.CanExecute = false;
        e.Handled = true;
    }

    private void OnAskToRemove(object sender, RoutedEventArgs e)
    {
        if (!RemoveKeyButton.IsEnabled || KeyProvider.SelectedValue is not string provider) return;
        ClearDraft();
        Message("");
        RemovePrompt.Text = L($"Remove the saved {provider} key for {account}?",
            $"¿Quitar la clave guardada de {provider} para {account}?");
        RemoveConfirmation.Visibility = Visibility.Visible;
        UpdateButtons();
        CancelRemoveButton.Focus();
    }

    private void OnCancelRemove(object sender, RoutedEventArgs e)
    {
        ClearDraft();
        UpdateButtons();
        RemoveKeyButton.Focus();
    }

    private void OnConfirmRemove(object sender, RoutedEventArgs e)
    {
        if (RemoveConfirmation.Visibility != Visibility.Visible || host is null || KeyProvider.SelectedValue is not string provider) return;
        ClearDraft();
        UpdateButtons();
        try
        {
            Message(host.Keys.Remove(provider)
                ? L($"Removed the saved {provider} key. Environment variables were not changed.",
                    $"Se quitó la clave guardada de {provider}. No se cambiaron las variables de entorno.")
                : L($"There was no saved {provider} key.", $"No había una clave guardada de {provider}."));
        }
        catch (InvalidOperationException)
        {
            Message(L("The saved key could not be removed. Check access to Windows Credential Manager for this account.",
                "No se pudo quitar la clave. Comprueba el acceso de esta cuenta al Administrador de credenciales de Windows."));
        }
        RefreshSource();
        RemoveKeyButton.Focus();
    }

    private async void OnTestKey(object sender, RoutedEventArgs e) => await TestConnectionAsync();

    internal async Task TestConnectionAsync()
    {
        if (!TestKeyButton.IsEnabled || service is null || KeyProvider.SelectedValue is not string provider) return;
        using var cancel = new CancellationTokenSource();
        testing = cancel;
        Message(L("Testing the connection…", "Probando la conexión…"));
        UpdateButtons();
        try
        {
            var result = await Task.Run(() => service.TestAsync(cancel.Token, provider), cancel.Token);
            var source = result.KeySource switch
            {
                AnalystKeyLookup.Environment => L("Tested the key from the environment.", "Se probó la clave del entorno."),
                AnalystKeyLookup.CredentialManager => L("Tested the key from Windows Credential Manager.", "Se probó la clave del Administrador de credenciales de Windows."),
                _ => L("Ollama needs no key.", "Ollama no requiere clave.")
            };
            var outcome = result.Ok ? L("Connection succeeded.", "La conexión funcionó.")
                : L("The connection check failed.", "Falló la prueba de conexión.");
            var project = result.Ok && result.Provider == "relay"
                ? L(" Verify that the reported project is the one you intended.", " Comprueba que el proyecto indicado sea el correcto.") : "";
            Message($"{outcome} ({provider}) {source} {DisplayText.Clean(result.Summary, 400)}{project}");
        }
        catch (AnalystProviderChangedException)
        {
            Message(L("To test this provider, save it in analyst.provider first, then try again.",
                "Para probar este proveedor, guárdalo primero en analyst.provider y vuelve a intentarlo."));
        }
        catch (Exception ex) when (ex is AnalystBlockedException or EvidenceAccessException)
        {
            Message(L("The connection could not be tested: ", "No se pudo probar la conexión: ") + DisplayText.Clean(ex.Message, 400));
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Message(L("The connection check did not finish. Check the provider settings and try again.",
                "La prueba de conexión no terminó. Revisa los ajustes del proveedor y vuelve a intentarlo."));
        }
        finally
        {
            testing = null;
            if (!closed && Visibility == Visibility.Visible) RefreshSource();
            UpdateButtons();
        }
    }

    private void ClearDraft()
    {
        KeyPassword.Clear();
        RemoveConfirmation.Visibility = Visibility.Collapsed;
    }

    private void UpdateButtons()
    {
        var idle = !closed && testing is null && RemoveConfirmation.Visibility != Visibility.Visible;
        var selected = idle && KeyProvider.SelectedValue is string;
        KeyProvider.IsEnabled = idle;
        var needsKey = selected && KeyProvider.SelectedValue is string provider && ProviderDisclosure.KeyVariable(provider) is not null;
        KeyPassword.IsEnabled = needsKey;
        SaveKeyButton.IsEnabled = needsKey;
        RemoveKeyButton.IsEnabled = needsKey;
        TestKeyButton.IsEnabled = selected;
    }

    private void Message(string text)
    {
        if (closed) return;
        KeyMessage.Text = text;
        KeyMessage.Visibility = text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private string L(string english, string es) => spanish ? es : english;
}
