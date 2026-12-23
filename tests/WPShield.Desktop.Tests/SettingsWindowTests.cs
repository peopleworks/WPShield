using System.Globalization;
using System.IO;
using System.Net;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Media;
using Microsoft.Data.Sqlite;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// The settings window against a real evidence store in a temporary directory, and against a fake
/// one for a catalog key this build has never heard of. Synthetic RFC 5737 addresses only.
/// </summary>
public sealed class SettingsWindowTests
{
    private const string Operator = @"WPSHIELD-LAB\operator";
    private static readonly OwnConnection Console = OwnConnection.None(OwnConnection.NotRemote);

    /// <summary>What the resolver offers when this session's own record names an address that is connected now.</summary>
    private static OwnConnection Seen(string address, string? client = null) => ConnectionResolver.Resolve(true,
        new SessionRecord(21, 3, address, DateTimeOffset.UtcNow), null, RemoteDesktopSnapshot.Of([IPAddress.Parse(address)]), client,
        DateTimeOffset.UtcNow);

    private static string TempStore(Action<EvidenceStore>? fill = null, bool create = true)
    {
        var directory = Path.Combine(Path.GetTempPath(), "wpshield-desktop-settings-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, EvidenceStore.FileName);
        if (create)
        {
            using var store = EvidenceStore.OpenForWriting(path);
            fill?.Invoke(store);
        }
        return path;
    }

    private static void Remove(string path)
    {
        try { Directory.Delete(Path.GetDirectoryName(path)!, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static SettingsWindow Window(string path, bool elevated = true, bool spanish = false, OwnConnection? remote = null) =>
        new(spanish, new EvidenceSettingsStore(path, () => elevated, () => Operator), () => remote ?? Console,
            new MemoryAnalystKeys(), account: Operator);

    private static JsonNode Stored(string path, string key)
    {
        using var store = EvidenceStore.OpenReadOnly(path);
        return new EvidenceSettings(store).Get(key);
    }

    [Fact]
    public Task EverySettingIsListedWithItsValueDefaultAndWhenItTakesEffect() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(store => new EvidenceSettings(store).Set("retention.raw_days", "30", "LAB\\earlier", "a month of detail"));
            var window = Window(path);
            try
            {
                window.Show();
                await window.LoadAsync();
                Assert.Equal(Visibility.Collapsed, window.Banner.Visibility);
                var rows = window.Keys.Items.OfType<SettingRow>().ToArray();
                Assert.Equal(SettingCatalog.All.Keys.Order(StringComparer.Ordinal), rows.Select(r => r.Key).Order(StringComparer.Ordinal));

                await window.Select("retention.raw_days");
                Assert.Equal("Detailed records kept (days)", window.DetailName.Text);
                Assert.Equal("30", window.CurrentValue.Text);
                Assert.Equal("14", window.DefaultValue.Text);
                Assert.Contains("LAB\\earlier", window.ChangedValue.Text, StringComparison.Ordinal);
                Assert.StartsWith("Next use", window.EffectValue.Text, StringComparison.Ordinal);
                Assert.Equal(Visibility.Visible, window.ValueEditor.Visibility);
                var change = Assert.IsType<SettingHistoryRow>(Assert.Single(window.HistoryRows.Items.Cast<object>()));
                Assert.Equal("a month of detail", change.Reason);
                Assert.Equal("default", change.Old);
                Assert.Equal("30", change.New);

                await window.Select("mcp.detailed_records");
                Assert.Equal(Visibility.Visible, window.ToggleEditor.Visibility);
                // Honest about a start-time setting: saving restarts nothing.
                Assert.Contains("restarts nothing", window.EffectValue.Text, StringComparison.Ordinal);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheListIsGroupedAndEachGroupIsInTheOrderOfTheTitlesItShows(bool spanish) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path, spanish: spanish);
            try
            {
                window.Show();
                await window.LoadAsync();
                var groups = window.Keys.Items.Groups!.Cast<CollectionViewGroup>().ToArray();
                var culture = CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US").CompareInfo;
                void Sorted(IEnumerable<string> shown)
                {
                    var titles = shown.ToArray();
                    for (var i = 1; i < titles.Length; i++)
                        Assert.True(culture.Compare(titles[i - 1], titles[i], CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace) < 0,
                            titles[i - 1] + " / " + titles[i]);
                }
                Sorted(groups.Select(g => (string)g.Name));
                foreach (var group in groups) Sorted(group.Items.Cast<SettingRow>().Select(r => r.Name));
                Assert.Equal(SettingCatalog.All.Count, groups.Sum(g => g.ItemCount));

                // The web list's settings sit with the web, not with the proposals their key starts with.
                var web = groups.Single(g => g.Items.Cast<SettingRow>().Any(r => r.Key == "proposals.web_auto"));
                Assert.Contains(web.Items.Cast<SettingRow>(), r => r.Key == WebSettings.ProxiedSites);
                Assert.DoesNotContain(web.Items.Cast<SettingRow>(), r => r.Key == "proposals.observe_days");
                Assert.Equal(spanish ? "47 ajustes" : "47 settings", window.SearchStatus.Text.Replace(
                    SettingCatalog.All.Count.ToString(CultureInfo.InvariantCulture), "47", StringComparison.Ordinal));
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Theory]
    [InlineData("DIRECCION permitida", DefenseSettings.Allow)]
    [InlineData("web_auto", "proposals.web_auto")]
    [InlineData("web  auto", "proposals.web_auto")]
    [InlineData("HOST-AUTH-002 cuentas probadas", "defense.unknown_accounts.count")]
    [InlineData("almacén detalle", "retention.raw_days")]
    [InlineData("cambiado", "retention.event_days")]
    public Task TheSearchFindsASettingByWhatTheScreenSays(string query, string key) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(store => new EvidenceSettings(store).Set("retention.event_days", "30", "LAB\\earlier", "a month"));
            var window = Window(path, spanish: true);
            try
            {
                window.Show();
                await window.LoadAsync();
                window.SearchBox.Text = query;
                var found = window.Keys.Items.OfType<SettingRow>().ToArray();
                Assert.Contains(found, r => r.Key == key);
                Assert.True(found.Length <= 6, $"{found.Length} rows for '{query}'");
                Assert.StartsWith($"{found.Length} de {SettingCatalog.All.Count}", window.SearchStatus.Text, StringComparison.Ordinal);

                window.SearchBox.Text = "nada-de-esto";
                Assert.Empty(window.Keys.Items);
                Assert.StartsWith("Ningún ajuste coincide", window.SearchStatus.Text, StringComparison.Ordinal);
                Assert.True(window.ClearSearchButton.IsEnabled);

                window.ClearSearchButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal(SettingCatalog.All.Count, window.Keys.Items.Count);
                Assert.False(window.ClearSearchButton.IsEnabled);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task SearchingForSomethingElseKeepsTheUnsavedChangeAndItsReason() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select("retention.raw_days");
                window.ValueEditor.Text = "21";
                window.ReasonBox.Text = "three weeks";
                var edit = window.Edit;

                window.SearchBox.Text = "analyst";
                Assert.DoesNotContain(window.Keys.Items.OfType<SettingRow>(), r => r.Key == "retention.raw_days");
                Assert.Same(edit, window.Edit);
                Assert.Equal(Visibility.Visible, window.DetailPanel.Visibility);
                Assert.True(window.SaveButton.IsEnabled);

                window.SearchBox.Clear();
                Assert.Same(edit, window.Edit);
                Assert.Equal("retention.raw_days", Assert.IsType<SettingRow>(window.Keys.SelectedItem).Key);
                Assert.Equal(("21", "three weeks"), (window.ValueEditor.Text, window.ReasonBox.Text));

                // Saved while the search hides it: the detail shows what the store holds now, and the search stays.
                window.SearchBox.Text = "analyst";
                await window.SaveAsync();
                Assert.Equal("21", Stored(path, "retention.raw_days").ToJsonString());
                Assert.Equal("retention.raw_days", window.DetailKey.Text);
                Assert.Equal("21", window.CurrentValue.Text);
                Assert.StartsWith("Saved", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Equal("analyst", window.SearchBox.Text);
                Assert.DoesNotContain(window.Keys.Items.OfType<SettingRow>(), r => r.Key == "retention.raw_days");

                // Choosing a row still opens it.
                window.Keys.SelectedItem = window.Keys.Items.OfType<SettingRow>().Single(r => r.Key == AnalystSettings.DailyRuns);
                Assert.Equal(AnalystSettings.DailyRuns, window.DetailKey.Text);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task TheHistorySortSurvivesReadingAnotherSettingAndComingBack() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(store =>
            {
                var settings = new EvidenceSettings(store);
                settings.Set("retention.raw_days", "30", "LAB\\bravo", "second opinion");
                settings.Set("retention.raw_days", "45", "LAB\\alpha", "first opinion");
                settings.Set("retention.raw_days", "60", "LAB\\charlie", "third opinion");
            });
            var window = Window(path);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select("retention.raw_days");
                Assert.Equal(3, window.HistoryRows.Items.Count);

                await GridRefreshTests.ClickHeader(window.HistoryRows, 1);
                await window.Select("mcp.detailed_records");
                await window.Select("retention.raw_days");

                Assert.Equal(["LAB\\alpha", "LAB\\bravo", "LAB\\charlie"], window.HistoryRows.Items.Cast<SettingHistoryRow>().Select(r => r.Who));
                Assert.Equal(System.ComponentModel.ListSortDirection.Ascending, window.HistoryRows.Columns[1].SortDirection);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task OpenedFromProtectionItSelectsTheDefenseSettings() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = new SettingsWindow(false, new EvidenceSettingsStore(path, () => true, () => Operator), () => Console,
                new MemoryAnalystKeys(), DefenseSettings.Allow, account: Operator);
            try
            {
                window.Show();
                await window.LoadAsync();
                Assert.Equal(DefenseSettings.Allow, Assert.IsType<SettingRow>(window.Keys.SelectedItem).Key);

                // The list opens where the setting is, not at its top.
                window.UpdateLayout();
                var row = Assert.IsType<ListBoxItem>(window.Keys.ItemContainerGenerator.ContainerFromItem(window.Keys.SelectedItem));
                var top = row.TranslatePoint(new Point(), window.Keys).Y;
                Assert.InRange(top, 0, window.Keys.ActualHeight - row.ActualHeight + 1);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task SaveStaysDisabledWithoutAReasonAndRecordsWhoAndWhy() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select("attacks.default_range");
                Assert.False(window.SaveButton.IsEnabled);
                window.ChoiceEditor.SelectedValue = "7d";
                Assert.False(window.SaveButton.IsEnabled);
                Assert.Contains("reason", (string)window.SaveButton.ToolTip, StringComparison.Ordinal);
                Assert.True(ToolTipService.GetShowOnDisabled(window.SaveButton));
                Assert.Equal(200, window.ReasonBox.MaxLength);
                window.ReasonBox.Text = "a week by default";
                Assert.True(window.SaveButton.IsEnabled);

                await window.SaveAsync();

                Assert.Equal("7d", Stored(path, "attacks.default_range").GetValue<string>());
                Assert.Contains("Saved", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Contains(Operator, window.StatusText.Text, StringComparison.Ordinal);
                Assert.Contains("next use", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Equal("\"7d\"", window.CurrentValue.Text);
                var change = Assert.IsType<SettingHistoryRow>(Assert.Single(window.HistoryRows.Items.Cast<object>()));
                Assert.Equal(Operator, change.Who);
                Assert.Equal("a week by default", change.Reason);
                Assert.Equal("", window.ReasonBox.Text);
                Assert.False(window.SaveButton.IsEnabled);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task TheCatalogsVerdictIsShownInlineAndBlocksSaving() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path, spanish: true);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select("retention.raw_days");
                window.ValueEditor.Text = "500";
                window.ReasonBox.Text = "más días";
                Assert.Equal(Visibility.Visible, window.ValidationText.Visibility);
                Assert.Equal("Usa un número entero de 1 a 90, por ejemplo 14.", window.ValidationText.Text);
                Assert.False(window.SaveButton.IsEnabled);
                window.ValueEditor.Text = "60";
                Assert.Equal(Visibility.Collapsed, window.ValidationText.Visibility);
                Assert.True(window.SaveButton.IsEnabled);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Theory]
    [InlineData(false, "1 to 30 days", "Use a whole number from 1 to 30, for example 7.", "takes effect at its next use")]
    [InlineData(true, "1 a 30 días", "Usa un número entero de 1 a 30, por ejemplo 7.", "surte efecto en su próximo uso")]
    public Task NumberControlsClampAndPreviewTheExactChange(bool spanish, string range, string correction, string when) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            const string Key = "proposals.lookback_days";
            var path = TempStore();
            var window = Window(path, spanish: spanish);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select(Key);
                Assert.Equal(Visibility.Visible, window.NumberActions.Visibility);
                Assert.Equal(range, window.NumberRange.Text);
                window.ReasonBox.Text = "fixture";
                window.ValueEditor.Text = "31";
                Assert.Equal(correction, window.ValidationText.Text);
                Assert.Equal(Visibility.Collapsed, window.ChangePreview.Visibility);
                Assert.False(window.SaveButton.IsEnabled);

                window.NumberUp.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal("30", window.ValueEditor.Text);
                window.NumberUp.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal("30", window.ValueEditor.Text);
                window.NumberDown.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal("29", window.ValueEditor.Text);
                window.NumberUp.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal(Visibility.Visible, window.ChangePreview.Visibility);
                Assert.Equal($"{Key}: 7 → 30 · {when}", window.ChangePreview.Text);
                Assert.True(window.SaveButton.IsEnabled);
                await window.SaveAsync();
                Assert.Equal("30", Stored(path, Key).ToJsonString());
                Assert.Equal(Visibility.Collapsed, window.ChangePreview.Visibility);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task TogglesAndChoicesPreventInvalidValuesButAdvancedStillValidatesThem() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            const string Toggle = "mcp.host_details";
            var path = TempStore();
            var window = Window(path, spanish: true);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select(DefenseSettings.Mode);
                Assert.Equal(Visibility.Visible, window.ChoiceEditor.Visibility);
                Assert.False(window.ChoiceEditor.IsEditable);
                var monitor = Assert.IsType<SettingChoiceRow>(Assert.Single(window.ChoiceEditor.Items.Cast<object>()));
                Assert.Equal("monitor", monitor.Value);
                Assert.Contains("sin bloquear", monitor.Display, StringComparison.Ordinal);
                window.JsonSwitch.IsChecked = true;
                window.ValueEditor.Text = "\"block\"";
                window.ReasonBox.Text = "fixture";
                Assert.Contains("Elige un valor de la lista, por ejemplo monitor.", window.ValidationText.Text, StringComparison.Ordinal);
                Assert.False(window.SaveButton.IsEnabled);
                window.JsonSwitch.IsChecked = false;
                Assert.True(window.JsonSwitch.IsChecked);
                Assert.Equal("\"block\"", window.ValueEditor.Text);

                await window.Select(Toggle);
                Assert.Equal(Visibility.Visible, window.ToggleEditor.Visibility);
                Assert.Equal("Desactivado (false)", window.ToggleEditor.Content);
                window.JsonSwitch.IsChecked = true;
                window.ValueEditor.Text = "\"true\"";
                window.ReasonBox.Text = "fixture";
                Assert.Equal("Usa true o false, por ejemplo true.", window.ValidationText.Text);
                Assert.False(window.SaveButton.IsEnabled);
                window.ValueEditor.Text = "false";
                window.JsonSwitch.IsChecked = false;
                window.ToggleEditor.IsChecked = true;
                Assert.Equal("Activado (true)", window.ToggleEditor.Content);
                Assert.Equal($"{Toggle}: false → true · surte efecto al próximo arranque", window.ChangePreview.Text);
                Assert.True(window.SaveButton.IsEnabled);
                await window.SaveAsync();
                Assert.Equal("true", Stored(path, Toggle).ToJsonString());
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Theory]
    [InlineData(false, "starting with https://", "Remove the user name", "Use a model name")]
    [InlineData(true, "empiece con https://", "Quita el nombre de usuario", "Usa un nombre de modelo")]
    public Task RelayAndModelTextExplainHowToFixInvalidInput(bool spanish, string scheme, string credentials, string model) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path, spanish: spanish);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select(AnalystSettings.RelayUrl);
                Assert.Equal(Visibility.Visible, window.ValueEditor.Visibility);
                window.ReasonBox.Text = "fixture";
                window.ValueEditor.Text = "http://relay.example";
                Assert.Contains(scheme, window.ValidationText.Text, StringComparison.Ordinal);
                Assert.Contains("https://relay.example.", window.ValidationText.Text, StringComparison.Ordinal);
                Assert.False(window.SaveButton.IsEnabled);
                window.ValueEditor.Text = "https://fixture@relay.example";
                Assert.Contains(credentials, window.ValidationText.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("fixture@", window.ValidationText.Text, StringComparison.Ordinal);
                Assert.Equal(Visibility.Collapsed, window.ChangePreview.Visibility);
                Assert.False(window.SaveButton.IsEnabled);
                window.ValueEditor.Text = "https://relay.example";
                Assert.True(window.SaveButton.IsEnabled);
                await window.SaveAsync();
                Assert.Equal("\"https://relay.example\"", Stored(path, AnalystSettings.RelayUrl).ToJsonString());

                await window.Select(AnalystSettings.Model);
                Assert.Equal(Visibility.Visible, window.ValueEditor.Visibility);
                window.ReasonBox.Text = "fixture";
                window.ValueEditor.Text = "invalid model";
                Assert.Contains(model, window.ValidationText.Text, StringComparison.Ordinal);
                Assert.False(window.SaveButton.IsEnabled);
                window.ValueEditor.Text = "fixture:small-1";
                Assert.True(window.SaveButton.IsEnabled);
                await window.SaveAsync();
                Assert.Equal("\"fixture:small-1\"", Stored(path, AnalystSettings.Model).ToJsonString());
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Theory]
    [InlineData(false, "203.0.113.0/8 is wider than /16", "for example 203.0.113.0/24.")]
    [InlineData(true, "203.0.113.0/8 es más ancha que /16", "por ejemplo 203.0.113.0/24.")]
    public Task AllowRowsExplainAnOverwideNetworkWithoutAcceptingIt(bool spanish, string width, string example) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path, spanish: spanish);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select(DefenseSettings.Allow);
                Assert.Equal(Visibility.Visible, window.ListEditor.Visibility);
                Assert.Contains("/16 (IPv4)", window.EditorHelp.Text, StringComparison.Ordinal);
                Assert.Contains("/48 (IPv6)", window.EditorHelp.Text, StringComparison.Ordinal);
                window.AddRowButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                window.ReasonBox.Text = "fixture";
                Assert.Equal(Visibility.Visible, window.ValidationText.Visibility);
                Assert.False(window.SaveButton.IsEnabled);
                var row = Assert.Single(window.Edit!.Items);
                row.Value = "203.0.113.0/8";
                Assert.StartsWith(width, window.ValidationText.Text, StringComparison.Ordinal);
                Assert.EndsWith(example, window.ValidationText.Text, StringComparison.Ordinal);
                Assert.False(window.SaveButton.IsEnabled);
                row.Value = "203.0.113.0/24";
                Assert.True(window.SaveButton.IsEnabled);
                await window.SaveAsync();
                Assert.Equal("""["203.0.113.0/24"]""", Stored(path, DefenseSettings.Allow).ToJsonString());
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Theory]
    [InlineData(false, "without control characters")]
    [InlineData(true, "sin caracteres de control")]
    public Task SiteRowsSuggestOnlyTheLatestRecordedNamesAndAllowFreeEntry(bool spanish, string correction) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(store =>
            {
                var writer = new HostFactsWriter(store);
                var now = DateTimeOffset.UtcNow;
                static HostSite Site(long id, string name) => new(id, name, "Started", [], "fixture", "ApplicationPoolIdentity", false);
                writer.Write(HostFactReading.Of(HostFacts.Sites, null, now.AddMinutes(-15), new HostSites([Site(1, "old.example")])));
                writer.Write(HostFactReading.Of(HostFacts.Sites, null, now, new HostSites(
                    [Site(2, "shop.example"), Site(3, "SHOP.EXAMPLE"), Site(4, "hidden\u202e.example")])));
            });
            var window = Window(path, spanish: spanish, remote: Seen("203.0.113.7"));
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select(WebSettings.ProxiedSites);
                Assert.Equal(Visibility.Visible, window.ListEditor.Visibility);
                Assert.Equal(Visibility.Visible, window.SiteActions.Visibility);
                Assert.Equal(Visibility.Collapsed, window.ConnectionButton.Visibility);
                Assert.Equal("shop.example", Assert.Single(window.SiteSuggestions.Items.Cast<string>()));
                window.SiteSuggestions.SelectedIndex = 0;
                window.AddSiteButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal("shop.example", Assert.Single(window.Edit!.Items).Value);
                window.AddRowButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                window.ReasonBox.Text = "fixture";
                var free = window.Edit.Items[1];
                free.Value = "new\u001b.example";
                Assert.Contains(correction, window.ValidationText.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("\u001b", window.ValidationText.Text, StringComparison.Ordinal);
                Assert.False(window.SaveButton.IsEnabled);
                free.Value = "new\u202e.example";
                Assert.Contains("new�.example", window.ChangePreview.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("\u202e", window.ChangePreview.Text, StringComparison.Ordinal);
                free.Value = "new.example";
                Assert.True(window.SaveButton.IsEnabled);
                await window.SaveAsync();
                Assert.Equal("""["shop.example","new.example"]""", Stored(path, WebSettings.ProxiedSites).ToJsonString());
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task EveryCatalogSettingRoundTripsAnExampleThroughAdvancedJson() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path);
            try
            {
                window.Show();
                await window.LoadAsync();
                foreach (var (key, definition) in SettingCatalog.All)
                {
                    await window.Select(key);
                    Assert.Equal(Visibility.Visible, window.JsonSwitch.Visibility);
                    window.JsonSwitch.IsChecked = true;
                    Assert.Equal(SettingEditorKind.Json, window.Edit!.Kind);
                    var json = definition.Editor!.ExampleJson;
                    window.ValueEditor.Text = json;
                    Assert.Null(window.Edit.Proposed().Problem);
                    window.JsonSwitch.IsChecked = false;
                    Assert.False(window.JsonSwitch.IsChecked == true, key);
                    Assert.Equal(definition.Editor.Kind, window.Edit.Kind);
                    Assert.Equal(JsonNode.Parse(json)!.ToJsonString(), window.Edit.Proposed().Json);
                }

                await window.Select(WebSettings.ProxiedSites);
                Assert.Equal(Visibility.Collapsed, window.SiteActions.Visibility);
                window.AddRowButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                window.Edit!.Items[0].Value = "manual.example";
                window.ReasonBox.Text = "fixture";
                Assert.True(window.SaveButton.IsEnabled);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task LabelsAreEditedAsATableAndMyConnectionAddsTheReportedAddress() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(store => new EvidenceSettings(store).Set(AddressLabels.SettingKey, """{"203.0.113.0/24":"Scanner network"}""",
                "LAB\\earlier", "names"));
            var window = Window(path, remote: Seen("198.51.100.23", client: "192.0.2.200"));
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select(AddressLabels.SettingKey);
                Assert.Equal(Visibility.Visible, window.AddressEditor.Visibility);
                Assert.Equal(Visibility.Visible, window.RowActions.Visibility);
                Assert.True(window.ConnectionButton.IsEnabled);
                var tip = (string)window.ConnectionButton.ToolTip;
                Assert.Contains("198.51.100.23: the address this server sees for this Remote Desktop session", tip, StringComparison.Ordinal);
                // The client's own report explains a difference; it is never what gets added.
                Assert.Contains("Your client reports 192.0.2.200", tip, StringComparison.Ordinal);

                window.AddConnection();
                var edit = window.Edit!;
                Assert.Equal("198.51.100.23", edit.Addresses[^1].Address);
                // A new row has no label yet: the catalog says so and Save waits.
                Assert.Contains("1 to 64 characters", window.ValidationText.Text, StringComparison.Ordinal);
                edit.Addresses[^1].Label = "My \u202Econnection";
                window.ReasonBox.Text = "name my own connection";
                Assert.True(window.SaveButton.IsEnabled);
                Assert.Contains("My �connection", window.ChangePreview.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("\u202E", window.ChangePreview.Text, StringComparison.Ordinal);
                window.AddConnection();
                Assert.Equal(2, edit.Addresses.Count);

                await window.SaveAsync();

                var stored = Assert.IsType<JsonObject>(Stored(path, AddressLabels.SettingKey));
                Assert.Equal("Scanner network", stored["203.0.113.0/24"]!.GetValue<string>());
                // The store cleaned the label on write; the window shows what was stored, not what was typed.
                Assert.DoesNotContain("\u202E", stored["198.51.100.23"]!.GetValue<string>(), StringComparison.Ordinal);
                Assert.Equal(stored["198.51.100.23"]!.GetValue<string>(), window.Edit!.Addresses[1].Label);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task ResetNeedsAReasonAndBringsTheDefaultBack() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(store => new EvidenceSettings(store).Set("retention.event_days", "30", "LAB\\earlier", "less"));
            var window = Window(path);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select("retention.event_days");
                Assert.False(window.ResetButton.IsEnabled);
                window.ReasonBox.Text = "back to the default";
                Assert.True(window.ResetButton.IsEnabled);

                await window.ResetAsync();

                Assert.Equal(90, Stored(path, "retention.event_days").GetValue<int>());
                Assert.Contains("back to its default", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Contains("the default applies", window.ChangedValue.Text, StringComparison.Ordinal);
                Assert.Equal("default (reset)", window.HistoryRows.Items.OfType<SettingHistoryRow>().First().New);
                Assert.False(window.ResetButton.IsEnabled);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task WithoutElevationAReadableStoreIsShownReadOnly() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = Window(path, elevated: false, remote: Seen("192.0.2.44"));
            try
            {
                window.Show();
                await window.LoadAsync();
                Assert.Equal(SettingsAccess.ReadOnly, window.Snapshot!.Access);
                Assert.Equal(Visibility.Visible, window.Banner.Visibility);
                Assert.Equal(Visibility.Visible, window.ElevateButton.Visibility);
                Assert.Contains("cannot change", window.BannerText.Text, StringComparison.Ordinal);

                await window.Select("attacks.default_range");
                Assert.Equal("\"24h\"", window.CurrentValue.Text);
                Assert.False(window.Editors.IsEnabled);
                Assert.False(window.ReasonBox.IsEnabled);
                window.ChoiceEditor.SelectedValue = "7d";
                window.Edit!.Reason = "would be a change";
                Assert.Equal(("\"7d\"", (string?)null), window.Edit.Proposed());
                Assert.False(window.SaveButton.IsEnabled);
                Assert.Contains("administrator", (string)window.SaveButton.ToolTip, StringComparison.Ordinal);
                await window.SaveAsync();
                Assert.Equal("24h", Stored(path, "attacks.default_range").GetValue<string>());

                await window.Select(AddressLabels.SettingKey);
                Assert.False(window.ConnectionButton.IsEnabled);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Theory]
    [InlineData(false, "not elevated")]
    [InlineData(true, "no está elevada")]
    public Task WithoutElevationAStoreThatCannotBeOpenedIsCouldNotLookNotDefaults(bool spanish, string words) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(create: false);
            var window = Window(path, elevated: false, spanish: spanish);
            try
            {
                window.Show();
                await window.LoadAsync();
                Assert.Equal(SettingsAccess.CouldNotLook, window.Snapshot!.Access);
                Assert.Contains(words, window.BannerText.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("does not exist", window.BannerText.Text, StringComparison.Ordinal);
                Assert.Equal(Visibility.Visible, window.ElevateButton.Visibility);
                // Every key is still listed, with an unknown value - never its default.
                var rows = window.Keys.Items.OfType<SettingRow>().ToArray();
                Assert.Equal(SettingCatalog.All.Count, rows.Length);
                Assert.All(rows, r => Assert.Equal("—", r.Summary));
                await window.Select("retention.raw_days");
                Assert.StartsWith("—", window.CurrentValue.Text, StringComparison.Ordinal);
                Assert.Equal(Visibility.Collapsed, window.EditArea.Visibility);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task ElevatedWithoutAStoreItSaysWhichCommandCreatesItAndCreatesNothing() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(create: false);
            var missingDirectory = Path.Combine(Path.GetDirectoryName(path)!, "evidence", EvidenceStore.FileName);
            var noDirectory = Window(missingDirectory);
            var noFile = Window(path);
            try
            {
                noDirectory.Show();
                await noDirectory.LoadAsync();
                Assert.Equal(SettingsAccess.NoDirectory, noDirectory.Snapshot!.Access);
                Assert.Contains("does not exist", noDirectory.BannerText.Text, StringComparison.Ordinal);
                Assert.Contains("'wpshield install'", noDirectory.BannerText.Text, StringComparison.Ordinal);
                Assert.Contains("creates nothing", noDirectory.BannerText.Text, StringComparison.Ordinal);
                Assert.Equal(Visibility.Collapsed, noDirectory.ElevateButton.Visibility);

                noFile.Show();
                await noFile.LoadAsync();
                Assert.Equal(SettingsAccess.NoStore, noFile.Snapshot!.Access);
                Assert.Contains("'wpshield install'", noFile.BannerText.Text, StringComparison.Ordinal);
                await noFile.Select("attacks.default_range");
                Assert.Equal(Visibility.Collapsed, noFile.EditArea.Visibility);

                // Even asked directly, the store door never creates the file or the folder.
                var store = new EvidenceSettingsStore(path, () => true, () => Operator);
                Assert.ThrowsAny<Exception>(() => store.Save("attacks.default_range", "\"7d\"", "why", default));
                Assert.ThrowsAny<Exception>(() => new EvidenceSettingsStore(missingDirectory, () => true, () => Operator)
                    .Reset("attacks.default_range", "why", default));
                Assert.False(File.Exists(path));
                Assert.False(Directory.Exists(Path.GetDirectoryName(missingDirectory)));
            }
            finally
            {
                noDirectory.Close();
                noFile.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task AChangeMadeElsewhereSinceTheReadIsNotOverwrittenAndTheEditStays() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore(store => new EvidenceSettings(store).Set(AddressLabels.SettingKey, """{"192.0.2.7":"Office"}""", "LAB\\earlier", "names"));
            var window = Window(path);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select(AddressLabels.SettingKey);
                window.Edit!.AddAddress("198.51.100.9");
                window.Edit.Addresses[^1].Label = "Home";
                window.ReasonBox.Text = "add home";

                using (var cli = EvidenceStore.OpenForWriting(path))
                    new EvidenceSettings(cli).Set(AddressLabels.SettingKey, """{"192.0.2.7":"Office","203.0.113.5":"Partner"}""", "LAB\\cli", "partner");

                await window.SaveAsync();

                Assert.Contains("Not saved", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Contains("LAB\\cli", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Contains("still here", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Equal("Home", window.Edit!.Addresses[^1].Label);
                Assert.True(window.SaveButton.IsEnabled);
                var stored = Assert.IsType<JsonObject>(Stored(path, AddressLabels.SettingKey));
                Assert.Equal("Partner", stored["203.0.113.5"]!.GetValue<string>());
                Assert.False(stored.ContainsKey("198.51.100.9"));
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task AFailedSaveShowsTheReasonAndKeepsTheEdit() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var fake = new FakeStore { Fail = new SqliteException("database is locked", 5) };
            var window = new SettingsWindow(false, fake, () => Console, new MemoryAnalystKeys(), account: Operator);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select("example.future_list");
                window.Edit!.AddItem("192.0.2.0/24");
                window.ReasonBox.Text = "the lab";

                await window.SaveAsync();

                Assert.Contains("Not saved", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Contains("SQLite error 5", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Equal("192.0.2.0/24", Assert.Single(window.Edit!.Items).Value);
                Assert.True(window.SaveButton.IsEnabled);
            }
            finally { window.Close(); }
        });

    [Fact]
    public Task AKeyAddedToTheCatalogLaterIsListedAndEditableWithNoDesktopChange() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var fake = new FakeStore();
            var window = new SettingsWindow(true, fake, () => Seen("203.0.113.77"), new MemoryAnalystKeys(), account: Operator);
            try
            {
                window.Show();
                await window.LoadAsync();
                await window.Select("example.future_list");
                Assert.Equal("example.future_list", window.DetailName.Text);
                Assert.Equal("Otros", Assert.IsType<SettingRow>(window.Keys.SelectedItem).Group);
                Assert.Equal(FakeStore.Description, window.DetailDescription.Text);
                Assert.Equal(Visibility.Visible, window.ListEditor.Visibility);
                Assert.Equal(Visibility.Collapsed, window.AddressEditor.Visibility);
                Assert.StartsWith("Al próximo arranque", window.EffectValue.Text, StringComparison.Ordinal);

                window.AddConnection();
                Assert.Equal("203.0.113.77", Assert.Single(window.Edit!.Items).Value);
                window.ReasonBox.Text = "mi conexión";
                await window.SaveAsync();

                Assert.Equal(("example.future_list", """["203.0.113.77"]""", "mi conexión"), fake.Saved);
                Assert.Contains("Guardado", window.StatusText.Text, StringComparison.Ordinal);
                Assert.Contains("no reinicia nada", window.StatusText.Text, StringComparison.Ordinal);

                // Any shaped editor can be swapped for JSON and back.
                Assert.Equal(Visibility.Visible, window.JsonSwitch.Visibility);
                window.JsonSwitch.IsChecked = true;
                Assert.Equal(Visibility.Visible, window.ValueEditor.Visibility);
                Assert.Equal(Visibility.Collapsed, window.ListEditor.Visibility);
                Assert.Contains("203.0.113.77", window.ValueEditor.Text, StringComparison.Ordinal);
                window.ValueEditor.Text = "[\"203.0.113.77\", 5]";
                window.JsonSwitch.IsChecked = false;
                Assert.True(window.JsonSwitch.IsChecked);
                Assert.Contains("JSON", window.StatusText.Text, StringComparison.Ordinal);
                window.ValueEditor.Text = "[\"203.0.113.78\"]";
                window.JsonSwitch.IsChecked = false;
                Assert.Equal(Visibility.Visible, window.ListEditor.Visibility);
                Assert.Equal("203.0.113.78", Assert.Single(window.Edit!.Items).Value);
            }
            finally { window.Close(); }
        });

    [Fact]
    public Task WithoutARemoteAddressTheButtonIsDisabledAndSaysWhy() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var console = Window(path);
            var several = Window(path, spanish: true, remote: ConnectionResolver.Resolve(true, null, null,
                RemoteDesktopSnapshot.Of([IPAddress.Parse("203.0.113.5"), IPAddress.Parse("2001:db8::6")]), "192.0.2.200", DateTimeOffset.UtcNow));
            try
            {
                console.Show();
                await console.LoadAsync();
                await console.Select(AddressLabels.SettingKey);
                Assert.False(console.ConnectionButton.IsEnabled);
                Assert.Contains("not a Remote Desktop session", (string)console.ConnectionButton.ToolTip, StringComparison.Ordinal);
                Assert.True(ToolTipService.GetShowOnDisabled(console.ConnectionButton));
                console.AddConnection();
                Assert.Empty(console.Edit!.Addresses);

                // Two people connected and nothing says which is this session: list them, fill nothing.
                several.Show();
                await several.LoadAsync();
                await several.Select(AddressLabels.SettingKey);
                Assert.False(several.ConnectionButton.IsEnabled);
                var tip = (string)several.ConnectionButton.ToolTip;
                Assert.Contains("varias conexiones de Escritorio remoto (203.0.113.5, 2001:db8::6)", tip, StringComparison.Ordinal);
                several.AddConnection();
                Assert.Empty(several.Edit!.Addresses);
            }
            finally
            {
                console.Close();
                several.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task AConnectionReadThatFailsLeavesTheSettingsListed() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var window = new SettingsWindow(false, new EvidenceSettingsStore(path, () => true, () => Operator),
                () => throw new InvalidOperationException("synthetic failure"), new MemoryAnalystKeys(), account: Operator);
            try
            {
                window.Show();
                await window.LoadAsync();
                Assert.Equal(SettingCatalog.All.Count, window.Keys.Items.Count);
                await window.Select(AddressLabels.SettingKey);
                Assert.False(window.ConnectionButton.IsEnabled);
                Assert.Contains("InvalidOperationException", (string)window.ConnectionButton.ToolTip, StringComparison.Ordinal);
            }
            finally
            {
                window.Close();
                Remove(path);
            }
        });

    [Fact]
    public Task TypingIntoTheRowsUpdatesTheValueAndEveryBoxIsLabelled() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var path = TempStore();
            var labels = Window(path);
            var list = new SettingsWindow(false, new FakeStore(), () => Console, new MemoryAnalystKeys(), account: Operator);
            try
            {
                labels.Show();
                await labels.LoadAsync();
                await labels.Select(AddressLabels.SettingKey);
                labels.AddRowButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                labels.UpdateLayout();
                var boxes = Descendants<TextBox>(labels.AddressRows).ToArray();
                Assert.Equal(2, boxes.Length);
                boxes[0].Text = "192.0.2.15";
                boxes[1].Text = "Lab";
                Assert.Equal("192.0.2.15", labels.Edit!.Addresses[0].Address);
                Assert.Equal("Lab", labels.Edit.Addresses[0].Label);
                // A label for a screen reader that never resolved would fail silently; these must resolve.
                Assert.Same(labels.AddressHeader, AutomationProperties.GetLabeledBy(boxes[0]));
                Assert.Same(labels.LabelHeader, AutomationProperties.GetLabeledBy(boxes[1]));
                var remove = Descendants<Button>(labels.AddressRows).Single();
                Assert.Equal("Remove this row", AutomationProperties.GetName(remove));
                labels.ReasonBox.Text = "the lab";
                Assert.True(labels.SaveButton.IsEnabled);
                boxes[0].Text = "192.0.2.";
                Assert.False(labels.SaveButton.IsEnabled);
                Assert.Contains("is not an IP address or network", labels.ValidationText.Text, StringComparison.Ordinal);
                remove.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Empty(labels.Edit.Addresses);

                list.Show();
                await list.LoadAsync();
                await list.Select("example.future_list");
                list.AddRowButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                list.UpdateLayout();
                var entry = Descendants<TextBox>(list.ListRows).Single();
                entry.Text = "198.51.100.0/24";
                Assert.Equal("198.51.100.0/24", Assert.Single(list.Edit!.Items).Value);
                Assert.Same(list.EditorLabel, AutomationProperties.GetLabeledBy(entry));
            }
            finally
            {
                labels.Close();
                list.Close();
                Remove(path);
            }
        });

    private static IEnumerable<T> Descendants<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) yield return match;
            foreach (var nested in Descendants<T>(child)) yield return nested;
        }
    }

    /// <summary>A store whose catalog has a key this build of the desktop has never seen.</summary>
    private sealed class FakeStore : ISettingsStore
    {
        internal const string Description = "Addresses and networks the decision engine never blocks.";

        private static readonly SettingDefinition Allow = new("example.future_list", Description, new JsonArray(), SettingEffect.NextStart,
            node => node is JsonArray ? null : "a list of addresses");

        private SettingValue value = new("example.future_list", new JsonArray(), true, 0, null, null, SettingEffect.NextStart, Description);

        internal Exception? Fail { get; init; }

        internal (string Key, string Json, string Reason)? Saved { get; private set; }

        public string Path => @"C:\WPShield-test\evidence\wpshield-evidence.db";

        public IReadOnlyDictionary<string, SettingDefinition> Catalog { get; } =
            new Dictionary<string, SettingDefinition>(StringComparer.Ordinal) { [Allow.Key] = Allow };

        public SettingsSnapshot Read() => new(SettingsAccess.Writable, [value], null);

        public IReadOnlyList<SettingChange> History(string key) => [];

        public SettingChange Save(string key, string json, string reason, SettingStamp loaded)
        {
            if (Fail is not null) throw Fail;
            Saved = (key, json, reason);
            var at = DateTimeOffset.UtcNow;
            value = new(key, JsonNode.Parse(json)!, false, 1, at, Operator, SettingEffect.NextStart, Description);
            return new(key, null, json, at, Operator, reason, SettingEffect.NextStart);
        }

        public SettingChange Reset(string key, string reason, SettingStamp loaded) => throw new NotSupportedException();
    }
}
