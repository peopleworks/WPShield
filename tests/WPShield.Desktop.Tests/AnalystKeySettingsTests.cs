using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using WPShield.Analyst;
using WPShield.Cli;
using WPShield.Cli.Analyst;
using WPShield.Evidence;
using Xunit;

namespace WPShield.Desktop.Tests;

public sealed class AnalystKeySettingsTests
{
    private const string Account = @"WPSHIELD-LAB\operator";
    private const string Key = "test-key-not-real-0123456789";
    private const string EnvKey = "test-key-not-real-from-environment";
    private static readonly OwnConnection ConsoleSession = OwnConnection.None(OwnConnection.NotRemote);

    [Fact]
    public Task KeyIsMaskedAndSavedForTheCurrentAccountWithoutElevationOrEvidenceWrites() =>
        Verify((window, keys, path) =>
        {
            var panel = window.AnalystKey;
            Assert.Same(keys, panel.KeyStore);
            Assert.IsNotType<WindowsCredentialStore>(panel.KeyStore);
            Assert.Equal(SettingsAccess.ReadOnly, window.Snapshot!.Access);
            Assert.Equal(Visibility.Visible, panel.Visibility);
            Assert.True(panel.SaveKeyButton.IsEnabled);
            Assert.Equal(AnalystKeys.MaxKeyChars, panel.KeyPassword.MaxLength);
            Assert.Equal('•', panel.KeyPassword.PasswordChar);
            Assert.Contains(Account, panel.AccountText.Text, StringComparison.Ordinal);
            Assert.Contains("not in settings", panel.StorageText.Text, StringComparison.Ordinal);
            Assert.Equal("relay", panel.KeyProvider.SelectedValue);
            Assert.Equal(AnalystSettings.Providers, panel.KeyProvider.Items.Cast<SettingChoiceRow>().Select(o => o.Value));
            Assert.Contains("Send through the PeopleWorks Relay", ((SettingChoiceRow)panel.KeyProvider.SelectedItem).Display, StringComparison.Ordinal);
            Assert.Contains("None", panel.SourceText.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(window.Keys.Items.OfType<SettingRow>(), r => r.Key == "analyst.key");

            panel.KeyPassword.Password = "  " + Key + " \t";
            using (var masked = panel.KeyPassword.SecurePassword)
                Assert.True(masked.Length > 0);
            Assert.False(ApplicationCommands.Copy.CanExecute(null, panel.KeyPassword));
            Assert.False(ApplicationCommands.Cut.CanExecute(null, panel.KeyPassword));
            ApplicationCommands.Copy.Execute(null, panel.KeyPassword);
            Click(panel.SaveKeyButton);

            Assert.True(keys.Read("relay") == Key, "The fake store must receive the trimmed input.");
            AssertCleared(panel);
            Assert.Contains("saved on 2026-11-30 14:05 UTC for " + Account, panel.SourceText.Text, StringComparison.Ordinal);
            Assert.Contains("Key saved", panel.KeyMessage.Text, StringComparison.Ordinal);
            AssertNoVisibleKey(window, Key);
            AssertNotOnClipboard();
            using var evidence = EvidenceStore.OpenReadOnly(path);
            Assert.Equal(3, new EvidenceSettings(evidence).History().Count);
            Assert.Equal("", window.ReasonBox.Text);
            Assert.Equal(Visibility.Collapsed, window.ChangePreview.Visibility);
            return Task.CompletedTask;
        }, elevated: false);

    [Theory]
    [InlineData(false, "  ", "The key is empty.")]
    [InlineData(true, "  ", "La clave está vacía.")]
    [InlineData(false, " tiny ", "shorter than 8 characters")]
    [InlineData(true, " tiny ", "menos de 8 caracteres")]
    [InlineData(false, "test-key not-real-01", "contains a space")]
    [InlineData(true, "test-key not-real-01", "tiene un espacio")]
    [InlineData(false, "test-key-not-real\nnext-line", "contains a space")]
    [InlineData(true, "test-key-not-real\nnext-line", "tiene un espacio")]
    public Task BadKeysAreClearedAndRefusedInline(bool spanish, string text, string expected) =>
        Verify((window, keys, _) =>
        {
            var panel = window.AnalystKey;
            panel.KeyPassword.Password = text;
            Click(panel.SaveKeyButton);
            AssertCleared(panel);
            Assert.Equal(Visibility.Visible, panel.KeyMessage.Visibility);
            Assert.Contains(expected, panel.KeyMessage.Text, StringComparison.Ordinal);
            Assert.Empty(keys.Providers);
            return Task.CompletedTask;
        }, spanish: spanish);

    [Fact]
    public Task ALineBreakInPastedTextIsRejectedBeforeWpfCanTruncateIt() =>
        Verify((window, keys, _) =>
        {
            var panel = window.AnalystKey;
            var data = new DataObject(DataFormats.UnicodeText, Key + "\nsecond-line");
            var paste = new DataObjectPastingEventArgs(data, isDragDrop: false, DataFormats.UnicodeText);
            panel.KeyPassword.RaiseEvent(paste);
            Assert.True(paste.CommandCancelled);
            Assert.Contains("line break", panel.KeyMessage.Text, StringComparison.Ordinal);
            AssertCleared(panel);
            Assert.Empty(keys.Providers);
            return Task.CompletedTask;
        });

    [Fact]
    public Task RemovingNeedsInlineConfirmationAndDoesNotTouchTheEnvironmentOrOtherProviders() =>
        Verify((window, keys, _) =>
        {
            var panel = window.AnalystKey;
            Assert.Contains("Del entorno (RELAY_API_KEY)", panel.SourceText.Text, StringComparison.Ordinal);
            Assert.Contains("se lee primero", panel.SourceNote.Text, StringComparison.Ordinal);
            Click(panel.RemoveKeyButton);
            Assert.Equal(Visibility.Visible, panel.RemoveConfirmation.Visibility);
            Assert.Contains("relay", panel.RemovePrompt.Text, StringComparison.Ordinal);
            Assert.Contains(Account, panel.RemovePrompt.Text, StringComparison.Ordinal);
            Click(panel.CancelRemoveButton);
            Assert.Contains("relay", keys.Providers);
            Assert.Equal(Visibility.Collapsed, panel.RemoveConfirmation.Visibility);

            Click(panel.RemoveKeyButton);
            Click(panel.ConfirmRemoveButton);
            Assert.Equal(["anthropic"], keys.Providers);
            Assert.Contains("Se quitó la clave", panel.KeyMessage.Text, StringComparison.Ordinal);
            Assert.Contains("Del entorno (RELAY_API_KEY)", panel.SourceText.Text, StringComparison.Ordinal);
            Assert.Equal(Visibility.Collapsed, panel.SourceNote.Visibility);

            Click(panel.RemoveKeyButton);
            Click(panel.ConfirmRemoveButton);
            Assert.Contains("No había una clave guardada", panel.KeyMessage.Text, StringComparison.Ordinal);
            AssertNoVisibleKey(window, Key);
            AssertNoVisibleKey(window, EnvKey);
            return Task.CompletedTask;
        }, spanish: true, environment: name => name == "RELAY_API_KEY" ? EnvKey : null,
            seed: keys => { keys.Save("relay", Key); keys.Save("anthropic", Key); });

    [Fact]
    public Task AnUnusableVariableIsNamedAndASavedKeyIsUsedInItsPlace() =>
        Verify((window, _, _) =>
        {
            var panel = window.AnalystKey;
            Assert.Contains("Not usable: RELAY_API_KEY is set", panel.SourceText.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("the saved key is used", panel.SourceNote.Text, StringComparison.Ordinal);

            panel.KeyPassword.Password = Key;
            Click(panel.SaveKeyButton);

            Assert.Contains("From Windows Credential Manager", panel.SourceText.Text, StringComparison.Ordinal);
            Assert.Contains("It is ignored and the saved key is used", panel.SourceNote.Text, StringComparison.Ordinal);
            Assert.Contains("invisible character", panel.SourceNote.Text, StringComparison.Ordinal);
            Assert.Contains("SetEnvironmentVariable('RELAY_API_KEY', $null, 'User')", panel.SourceNote.Text, StringComparison.Ordinal);
            AssertNoVisibleKey(window, "test-key-not-real");
            return Task.CompletedTask;
        }, environment: name => name == "RELAY_API_KEY" ? "test-key-\u0016not-real-pasted" : null);
    [Fact]
    public Task StoreFailuresAreInlineAndThePastedKeyIsCleared() =>
        Verify((window, keys, _) =>
        {
            var panel = window.AnalystKey;
            Assert.Contains("Windows Credential Manager could not be read", panel.SourceNote.Text, StringComparison.Ordinal);
            Assert.Contains("Fixture access denied", panel.SourceNote.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("None:", panel.SourceText.Text, StringComparison.Ordinal);
            panel.KeyPassword.Password = Key;
            Click(panel.SaveKeyButton);
            AssertCleared(panel);
            Assert.Contains("could not be saved", panel.KeyMessage.Text, StringComparison.Ordinal);
            AssertNoVisibleKey(window, Key);
            Click(panel.RemoveKeyButton);
            Click(panel.ConfirmRemoveButton);
            Assert.Contains("could not be removed", panel.KeyMessage.Text, StringComparison.Ordinal);
            Assert.Empty(keys.Providers);
            return Task.CompletedTask;
        }, seed: keys => { keys.Unreadable = true; keys.Unwritable = true; });

    [Theory]
    [InlineData(false, "Tested the key from Windows Credential Manager.")]
    [InlineData(true, "Tested the key from the environment.")]
    public Task ConnectionChecksUseTheResolvedKeyAndSayWhichSourceWasTested(bool environment, string source)
    {
        var calls = 0;
        return Verify(async (window, _, _) =>
        {
            var panel = window.AnalystKey;
            panel.KeyPassword.Password = "test-key-not-real-unsaved";
            panel.KeyProvider.SelectedValue = "anthropic";
            AssertCleared(panel);
            await panel.TestConnectionAsync();
            Assert.Contains("save it in analyst.provider first", panel.KeyMessage.Text, StringComparison.Ordinal);
            Assert.Equal(0, calls);
            panel.KeyProvider.SelectedValue = "relay";
            await panel.TestConnectionAsync();
            Assert.Equal(1, calls);
            Assert.Contains("Connection succeeded", panel.KeyMessage.Text, StringComparison.Ordinal);
            Assert.Contains(source, panel.KeyMessage.Text, StringComparison.Ordinal);
            Assert.Contains("fixture project", panel.KeyMessage.Text, StringComparison.Ordinal);
            AssertNoVisibleKey(window, Key);
            AssertNoVisibleKey(window, EnvKey);
        }, environment: name => environment && name == "RELAY_API_KEY" ? EnvKey : null, seed: keys => keys.Save("relay", Key),
            provider: (configuration, key) =>
            {
                calls++;
                Assert.Equal("relay", configuration.Provider);
                Assert.True(key == (environment ? EnvKey : Key), "The fake provider must receive the resolved credential.");
                return new CheckingProvider(key);
            });
    }

    [Theory]
    [InlineData(false, "Ollama needs no key.")]
    [InlineData(true, "Ollama no requiere clave.")]
    public Task OllamaDisablesTheKeyControlsAndKeepsTheConnectionCheck(bool spanish, string message) =>
        Verify((window, keys, _) =>
        {
            var panel = window.AnalystKey;
            panel.KeyProvider.SelectedValue = "ollama";

            Assert.Equal(message, panel.SourceText.Text);
            Assert.False(panel.KeyPassword.IsEnabled);
            Assert.False(panel.SaveKeyButton.IsEnabled);
            Assert.False(panel.RemoveKeyButton.IsEnabled);
            Assert.True(panel.TestKeyButton.IsEnabled);
            Assert.Empty(keys.Providers);
            return Task.CompletedTask;
        }, spanish: spanish);

    [Fact]
    public Task AnAnalystBlockerAppearsAtTheKeyBoxWithoutOpeningAProvider() =>
        Verify(async (window, _, _) =>
        {
            await window.AnalystKey.TestConnectionAsync();
            Assert.Contains("analyst.enabled is false", window.AnalystKey.KeyMessage.Text, StringComparison.Ordinal);
        }, enabled: false);

    [Fact]
    public Task ClosingSettingsCancelsTheConnectionCheck()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        return Verify(async (window, _, _) =>
        {
            var checking = window.AnalystKey.TestConnectionAsync();
            await started.Task.WaitAsync(DesktopDispatcher.HangGuard);
            Assert.False(window.AnalystKey.SaveKeyButton.IsEnabled);
            window.Close();
            await checking;
            Assert.True(cancelled.Task.IsCompletedSuccessfully);
        }, seed: keys => keys.Save("relay", Key), provider: (_, _) => new CheckingProvider(async token =>
        {
            using var registration = token.Register(() => cancelled.TrySetResult());
            started.SetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new UnreachableException();
        }));
    }

    private static Task Verify(Func<SettingsWindow, MemoryAnalystKeys, string, Task> verify, bool spanish = false, bool elevated = true,
        bool enabled = true, Func<string, string?>? environment = null, Action<MemoryAnalystKeys>? seed = null,
        Func<AnalystConfiguration, string, IAnalystProvider>? provider = null) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = Directory.CreateTempSubdirectory("wpshield-analyst-key-tests");
            var path = Path.Combine(directory.FullName, EvidenceStore.FileName);
            var keys = new MemoryAnalystKeys();
            seed?.Invoke(keys);
            using (var evidence = EvidenceStore.OpenForWriting(path))
            {
                var settings = new EvidenceSettings(evidence);
                settings.Set(AnalystSettings.Provider, "\"relay\"", Account, "fixture");
                settings.Set(AnalystSettings.RelayUrl, "\"https://relay.example\"", Account, "fixture");
                settings.Set(AnalystSettings.Enabled, enabled ? "true" : "false", Account, "fixture");
            }
            var host = new AnalystHost(path, () => elevated, environment ?? (_ => null), _ => false, TimeProvider.System,
                provider ?? ((_, _) => throw new InvalidOperationException("The test did not configure a provider.")));
            var window = new SettingsWindow(spanish, new EvidenceSettingsStore(path, () => elevated, () => Account),
                () => ConsoleSession, keys, AnalystSettings.Provider, analystHost: host, account: Account);
            try
            {
                window.Show();
                await window.LoadAsync();
                await verify(window, keys, path);
            }
            finally
            {
                window.Close();
                DesktopDispatcher.DeleteFixture(directory);
            }
        });

    private static void Click(Button button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    private static void AssertCleared(AnalystKeyPanel panel)
    {
        using var buffer = panel.KeyPassword.SecurePassword;
        Assert.Equal(0, buffer.Length);
    }

    private static void AssertNoVisibleKey(SettingsWindow window, string sentinel)
    {
        window.UpdateLayout();
        foreach (var element in Descendants(window))
        {
            var visible = element switch
            {
                TextBlock text => text.Text,
                TextBox text => text.Text,
                ContentControl content => content.Content as string,
                _ => null
            };
            foreach (var text in new[] { visible, element.ToolTip as string, AutomationProperties.GetName(element),
                         AutomationProperties.GetHelpText(element), UIElementAutomationPeer.CreatePeerForElement(element)?.GetName() })
                Assert.False(text?.Contains(sentinel, StringComparison.Ordinal) == true, "A visual or automation element exposed the test secret.");
        }
    }

    private static IEnumerable<FrameworkElement> Descendants(DependencyObject node)
    {
        if (node is FrameworkElement element) yield return element;
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(node); i++)
            foreach (var child in Descendants(VisualTreeHelper.GetChild(node, i))) yield return child;
    }

    private static void AssertNotOnClipboard()
    {
        try { Assert.False(Clipboard.GetText().Contains(Key, StringComparison.Ordinal), "The test secret reached the clipboard."); }
        catch (COMException)
        {
            // A non-interactive runner can deny access. The routed copy and cut commands are also checked.
        }
    }

    private sealed class CheckingProvider(Func<CancellationToken, Task<ProviderCheck>> check) : IAnalystProvider
    {
        internal CheckingProvider(string key) : this(_ => Task.FromResult(new ProviderCheck(true, "fixture project: " + key, [])))
        {
        }

        public string Name => "relay";

        public bool OperatorPays => false;

        public Task<ProviderCheck> TestAsync(CancellationToken cancellationToken) => check(cancellationToken);

        public IAnalystConversation Begin(AnalystConversationSpec spec) => throw new NotSupportedException();
    }
}

internal sealed class MemoryAnalystKeys : IAnalystKeyStore
{
    private static readonly DateTimeOffset Saved = new(2026, 11, 30, 14, 5, 0, TimeSpan.Zero);
    private readonly Dictionary<string, string> keys = new(StringComparer.Ordinal);

    internal IEnumerable<string> Providers => keys.Keys;

    internal bool Unreadable { get; set; }

    internal bool Unwritable { get; set; }

    public string? Read(string provider) =>
        Unreadable ? throw new InvalidOperationException("Fixture access denied.") : keys.GetValueOrDefault(provider);

    public DateTimeOffset? SavedAt(string provider) => keys.ContainsKey(provider) ? Saved : null;

    public void Save(string provider, string key)
    {
        if (Unwritable) throw new InvalidOperationException("Fixture could not save.");
        keys[provider] = key;
    }

    public bool Remove(string provider) =>
        Unwritable ? throw new InvalidOperationException("Fixture could not remove.") : keys.Remove(provider);
}
