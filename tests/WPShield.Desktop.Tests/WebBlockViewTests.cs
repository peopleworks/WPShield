using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Media;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// The desktop's web block list (ADR 0014, amendment 8): the list <c>wpshield proposals --web</c> prints, read the same
/// way, with a script to save and a switch to copy, and nothing that runs.
/// </summary>
public sealed class WebBlockViewTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 30, 0, TimeSpan.Zero);
    private const string InRule = "203.0.113.7";
    private const string Fresh = "203.0.113.8";
    private const string Watched = "198.51.100.20";
    private const string Allowed = "198.51.100.9";

    private static readonly FirewallRule WebRule =
        new(true, true, false, 6, "80,443", InRule, 7, null, WebBlockRule.Name, Group: "WPShield");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheTabShowsTheRuleTheCountsAndEveryState(bool spanish) =>
        Verify(Seed, [WebRule], async (window, reads) =>
        {
            Assert.Equal(1, reads.Firewall);
            Assert.Contains(spanish ? "ENCENDIDA · 1 direcciones" : "ON · 1 addresses", window.WebBlockRuleText.Text, StringComparison.Ordinal);
            Assert.Equal("2", Card(window, spanish ? "En la lista" : "Listed").Value);
            var fresh = Card(window, spanish ? "Aún fuera de tu regla" : "Not in your rule yet");
            Assert.Equal("1", fresh.Value);
            Assert.True(fresh.Alert);
            Assert.Equal("1", Card(window, spanish ? "En observación" : "Watching").Value);
            Assert.Equal("1", Card(window, spanish ? "Direcciones en tu regla" : "Addresses in your rule").Value);

            var rows = window.WebBlockRows.Items.Cast<AttacksWindow.WebBlockRow>().ToArray();
            Assert.Equal([InRule, Fresh, Watched, Allowed], rows.Select(row => row.Address));
            Assert.Equal(spanish ? "sí" : "yes", rows[0].InRuleText);
            Assert.Equal("", rows[1].InRuleText);
            Assert.Equal(2, rows[1].Distinct);
            Assert.Equal(spanish ? "rechazada" : "refused", rows[3].StateText);
            Assert.StartsWith(spanish ? "en la lista de permitidas" : "on the allow-list", rows[3].Reason, StringComparison.Ordinal);
            Assert.Contains("EXPOSE-PATH-001", rows[1].RuleIds, StringComparison.Ordinal);

            Assert.True(window.WebBlockSave.IsEnabled);
            Assert.True(window.WebBlockCopyOff.IsEnabled);
            Assert.Contains(WebBlockRule.SwitchOff, window.WebBlockCopyOff.ToolTip as string, StringComparison.Ordinal);
            // Its own window and source, said on screen: not the range chips, not the live tick.
            Assert.Equal(Visibility.Collapsed, window.RangeChips.Visibility);
            Assert.Equal(Visibility.Collapsed, window.Live.Visibility);
            Assert.Contains(spanish ? "últimos 7 días" : "last 7 days", window.WebBlockNote.Text, StringComparison.Ordinal);

            window.OpenWebView();
            await window.LoadWebAsync();
            Assert.Equal(Visibility.Visible, window.RangeChips.Visibility);
            Assert.Equal(1, reads.Firewall);
        }, spanish);

    [Fact]
    public Task TheListIsReadWhenTheTabOpensAndOnRefreshNeverMore() =>
        Verify(Seed, [WebRule], async (window, reads) =>
        {
            Assert.Equal(1, reads.Firewall);
            Assert.Equal(1, reads.Protection);
            await window.LoadWebBlockAsync();
            Assert.Equal(2, reads.Firewall);
            window.OpenWebView();
            await window.LoadWebAsync();
            await window.LoadWebAsync();
            Assert.Equal(2, reads.Firewall);
            window.OpenWebBlockView();
            await window.LoadWebBlockAsync();
            Assert.Equal(3, reads.Firewall);
        });

    [Fact]
    public Task ARuleThatBlocksEveryAddressIsSaidFirstAndInRed() =>
        Verify(Seed, [WebRule with { RemoteAddresses = "*" }], (window, _) =>
        {
            Assert.StartsWith("ON and blocking EVERY address", window.WebBlockRuleText.Text, StringComparison.Ordinal);
            Assert.Equal(Color(0xB3, 0x3A, 0x3A), ((SolidColorBrush)window.WebBlockRuleBox.BorderBrush).Color);
            Assert.True(window.WebBlockCopyOff.IsEnabled);
            return Task.CompletedTask;
        });

    [Fact]
    public Task UnreadableRulesAreUnknownNeverNone() =>
        Verify(Seed, null, (window, _) =>
        {
            Assert.Contains("could not be read (firewall-unreadable)", window.WebBlockRuleText.Text, StringComparison.Ordinal);
            Assert.Equal("—", Card(window, "Addresses in your rule").Value);
            // Nothing is known to be in the rule, so every listed address counts as one to add.
            Assert.Equal("2", Card(window, "Not in your rule yet").Value);
            Assert.True(window.WebBlockCopyOff.IsEnabled);
            Assert.True(window.WebBlockSave.IsEnabled);
            return Task.CompletedTask;
        });

    [Fact]
    public Task NoRuleYetSaysSoAndTheSwitchHasNothingToSwitch() =>
        Verify(Seed, [], (window, _) =>
        {
            Assert.StartsWith("Not created yet.", window.WebBlockRuleText.Text, StringComparison.Ordinal);
            Assert.False(window.WebBlockCopyOff.IsEnabled);
            Assert.False(window.WebBlockCopyOn.IsEnabled);
            Assert.True(window.WebBlockSave.IsEnabled);
            return Task.CompletedTask;
        });

    [Fact]
    public Task NothingListedMeansNothingToSave() =>
        Verify(store => Finding(store, Watched, "/.env", 4), [WebRule], (window, _) =>
        {
            Assert.False(window.WebBlockSave.IsEnabled);
            Assert.StartsWith("Nothing is listed", window.WebBlockSave.ToolTip as string, StringComparison.Ordinal);
            Assert.Equal("0", Card(window, "Listed").Value);
            return Task.CompletedTask;
        });

    /// <summary>
    /// Save reads the list again and writes the script; a folder it cannot write to, or a list it cannot read again, ends on
    /// the status line and never as an unhandled error in the window.
    /// </summary>
    [Fact]
    public Task SaveReadsAgainWritesTheScriptAndEveryFailureEndsOnTheStatusLine() =>
        Verify(Seed, [WebRule], async (window, reads) =>
        {
            var folder = Directory.CreateTempSubdirectory("wpshield-web-block-").FullName;
            try
            {
                var saved = Path.Combine(folder, "web-block.ps1");
                await window.SaveWebBlockAsync(saved);
                Assert.Equal(2, reads.Firewall);
                Assert.StartsWith("Saved web-block.ps1 with 2 addresses", window.WebBlockStatus.Text, StringComparison.Ordinal);
                Assert.Contains("New-NetFirewallRule -DisplayName 'WPShield web'", File.ReadAllText(saved), StringComparison.Ordinal);

                var missing = Path.Combine(folder, "missing", "web-block.ps1");
                await window.SaveWebBlockAsync(missing);
                Assert.False(File.Exists(missing));
                Assert.StartsWith("The script could not be saved there", window.WebBlockStatus.Text, StringComparison.Ordinal);
                Assert.True(window.WebBlockSave.IsEnabled);

                reads.Fail = true;
                await window.SaveWebBlockAsync(Path.Combine(folder, "again.ps1"));
                Assert.False(File.Exists(Path.Combine(folder, "again.ps1")));
                Assert.StartsWith("The list could not be read again", window.WebBlockStatus.Text, StringComparison.Ordinal);
            }
            finally
            {
                Directory.Delete(folder, recursive: true);
            }
        });

    [Fact]
    public Task AnUnreadableSessionTableRefusesEveryAddress() =>
        Verify(Seed, [WebRule], (window, _) =>
        {
            Assert.False(window.WebBlockSave.IsEnabled);
            Assert.All(window.WebBlockRows.Items.Cast<AttacksWindow.WebBlockRow>(),
                row => Assert.Equal("refused", row.StateText));
            return Task.CompletedTask;
        }, sessions: RemoteDesktopSnapshot.Unreadable("synthetic"));

    /// <summary>
    /// The file the desktop saves is the script the CLI prints, word for word, except the lines that say how to save it:
    /// ASCII only, one line that runs, and the switch and the removal as comments.
    /// </summary>
    [Fact]
    public void TheSavedScriptIsTheCliScript()
    {
        using var fixture = new StoreFixture();
        using (var store = EvidenceStore.OpenForWriting(fixture.Path)) Seed(store);
        var reads = new Reads();
        var view = Store(fixture.Path, [WebRule], reads, RemoteDesktopSnapshot.Of([])).ReadBlockList();

        var saved = AttacksWindow.WebBlockScript(view);
        using var printed = new StringWriter { NewLine = "\r\n" };
        ProposalsCommand.WriteWebScript(printed, view, saved: false);

        Assert.All(saved, c => Assert.True(c < 128, $"'{c}' is not ASCII; Windows PowerShell 5.1 would misread it."));
        var running = saved.Split("\r\n").Where(line => line.Length > 0 && !line.StartsWith('#')).ToArray();
        var apply = Assert.Single(running);
        Assert.Contains($"'{InRule}','{Fresh}'", apply, StringComparison.Ordinal);
        Assert.DoesNotContain(Allowed, apply, StringComparison.Ordinal);
        Assert.Contains("#   " + WebBlockRule.SwitchOff, saved, StringComparison.Ordinal);
        Assert.Contains("# Saved by the WPShield desktop", saved, StringComparison.Ordinal);
        Assert.DoesNotContain("> web-block.ps1", saved, StringComparison.Ordinal);
        Assert.Equal(printed.ToString().Split("\r\n").Where(line => !line.StartsWith("#   wpshield", StringComparison.Ordinal) &&
                !line.StartsWith("#   .\\", StringComparison.Ordinal) && !line.StartsWith("# The line is long", StringComparison.Ordinal)),
            saved.Split("\r\n").Where(line => !line.StartsWith("# Saved by", StringComparison.Ordinal) &&
                !line.StartsWith("# from its folder", StringComparison.Ordinal)));
    }

    /// <summary>From the button to the firewall and back: the confirmation says who enters and who leaves, and the tab reads again.</summary>
    [Theory]
    [InlineData(false, "Added: 1", "Leaving the rule", "Done.", "ON")]
    [InlineData(true, "Entran: 1", "Salen de la regla", "Listo.", "ENCENDIDA")]
    public Task ApplyNowShowsTheChangeAndWritesOnlyWhenConfirmed(bool spanish, string added, string leaving, string done, string on)
    {
        const string Gone = "198.51.100.77";
        var firewall = new FakeFirewall { Rules = { WebRule with { RemoteAddresses = InRule + "," + Gone } } };
        return Verify(Seed, firewall.Rules, async (window, reads) =>
        {
            Assert.True(window.WebBlockApply.IsEnabled);
            WebRuleWindow? shown = null;
            window.ShowWebRuleWindow = confirmation => shown = confirmation;

            // Opened and cancelled: nothing is written, and the tab has no reason to read again.
            await window.ApplyWebBlockAsync();
            Assert.Empty(firewall.Writes);
            Assert.Equal(1, reads.Firewall);

            await shown!.LoadAsync();
            var lines = shown.Changes.Items.Cast<WebRuleWindow.ChangeLine>().ToArray();
            Assert.Equal((added, Fresh), (lines[0].Title, lines[0].Detail));
            Assert.StartsWith(leaving, lines[1].Title, StringComparison.Ordinal);
            Assert.Equal(Gone, lines[1].Detail);
            Assert.Contains(on, lines[2].Detail, StringComparison.Ordinal);
            Assert.True(shown.Confirm.IsEnabled);
            Assert.False(shown.Confirm.IsDefault);
            Assert.True(shown.CloseButton.IsCancel);
            Assert.Contains(WebBlockRule.SwitchOff, shown.Undo.Text, StringComparison.Ordinal);
            Assert.Empty(firewall.Writes);

            await shown.ApplyAsync();
            Assert.StartsWith(done, shown.Status.Text, StringComparison.Ordinal);
            Assert.Equal(Visibility.Collapsed, shown.Confirm.Visibility);
            Assert.True(shown.Wrote);
            Assert.True(WebBlockRule.HoldsExactly(Assert.Single(firewall.Rules).RemoteAddresses, [InRule, Fresh]));
            shown.Close();
        }, spanish, blocker: firewall.Blocker());
    }

    [Fact]
    public Task AfterApplyingTheTabReadsTheRuleAgain()
    {
        var firewall = new FakeFirewall { Rules = { WebRule } };
        return Verify(Seed, firewall.Rules, async (window, reads) =>
        {
            window.ShowWebRuleWindow = confirmation =>
            {
                // What a modal window does until the person closes it.
                var work = Confirm(confirmation);
                var frame = new System.Windows.Threading.DispatcherFrame();
                _ = work.ContinueWith(finished => frame.Continue = false, TaskScheduler.FromCurrentSynchronizationContext());
                System.Windows.Threading.Dispatcher.PushFrame(frame);
                work.GetAwaiter().GetResult();
            };
            await window.ApplyWebBlockAsync();

            // The tab when it opened, the list in the confirmation and again when confirmed, and the tab afterwards.
            Assert.Equal(4, reads.Firewall);
            Assert.Equal("0", Card(window, "Not in your rule yet").Value);
            Assert.StartsWith("ON · 2 addresses", window.WebBlockRuleText.Text, StringComparison.Ordinal);

            static async Task Confirm(WebRuleWindow confirmation)
            {
                await confirmation.LoadAsync();
                await confirmation.ApplyAsync();
            }
        }, blocker: firewall.Blocker());
    }

    /// <summary>The tab says who applies the list, and it never says "nothing happens until you confirm" when that is not so.</summary>
    [Theory]
    [InlineData(false, "Automatic is OFF", "Automatic is ON", "the rule changes only when you apply the list", "WPShield applies this list by itself")]
    [InlineData(true, "El automático está APAGADO", "El automático está ENCENDIDO", "la regla solo cambia cuando aplicas la lista", "WPShield aplica esta lista solo")]
    public Task TheTabSaysWhetherTheListAppliesItself(bool spanish, string off, string on, string offFooter, string onFooter) =>
        Verify(Seed, [WebRule], async (window, reads) =>
        {
            Assert.Contains(off, window.WebBlockRuleText.Text, StringComparison.Ordinal);
            Assert.Contains(offFooter, window.WebBlockFooter.Text, StringComparison.Ordinal);
            Assert.NotNull(reads.Automatic);
            WebRuleWindow? shown = null;
            window.ShowWebRuleWindow = confirmation =>
            {
                shown = confirmation;
                reads.Automatic.Turn(true);
            };
            await window.ApplyWebBlockAsync();
            await window.LoadWebBlockAsync();

            await shown!.LoadAsync();
            Assert.Equal(Visibility.Visible, shown.AutomaticBox.Visibility);
            shown.Close();
            Assert.Contains(on, window.WebBlockRuleText.Text, StringComparison.Ordinal);
            Assert.Contains(onFooter, window.WebBlockFooter.Text, StringComparison.Ordinal);
        }, spanish, blocker: new FakeFirewall { Rules = { WebRule } }.Blocker());

    /// <summary>
    /// When the open sessions cannot be read every address is refused. That empty list is a check nobody could make, never
    /// "nothing is listed", and both the confirmation and the refresh say so.
    /// </summary>
    [Fact]
    public void AnUnreadableSessionTableIsNeverAnEmptyList()
    {
        using var fixture = new StoreFixture();
        using (var store = EvidenceStore.OpenForWriting(fixture.Path))
        {
            Seed(store);
            new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SiteSource(4), Now.AddDays(-8), Now);
        }
        var made = WebRule with { Description = ProposalCommands.WebDescription([InRule], Now.AddDays(-1), 90, 7) };
        var firewall = new FakeFirewall { Rules = { made } };
        WebRuleProblem? Problem(RemoteDesktopSnapshot sessions, bool alone)
        {
            var list = Store(fixture.Path, firewall.Rules, new Reads(), sessions).ReadBlockList;
            return (alone ? firewall.Blocker().PlanRefresh(list) : firewall.Blocker().PlanWeb(list)).Problem;
        }

        foreach (var alone in new[] { true, false })
        {
            Assert.Null(Problem(RemoteDesktopSnapshot.Of([]), alone));
            Assert.Equal(WebRuleProblem.ProtectionUnreadable, Problem(RemoteDesktopSnapshot.Unreadable("synthetic"), alone));
        }
    }

    /// <summary>With nothing listed there is nothing to apply, and the way to turn the refresh off must still open.</summary>
    [Fact]
    public Task WithNothingListedTheConfirmationStillOpensToTurnItOff() =>
        Verify(store =>
        {
            Finding(store, Watched, "/.env", 4);
            new EvidenceSettings(store).Set(ProposalSettings.WebAuto, "true", "test", "synthetic", confirmed: true);
        }, [WebRule], (window, _) =>
        {
            Assert.True(window.WebBlockApply.IsEnabled);
            Assert.Contains("where the automatic refresh is turned off", (string)window.WebBlockApply.ToolTip, StringComparison.Ordinal);
            return Task.CompletedTask;
        }, blocker: new FakeFirewall { Rules = { WebRule } }.Blocker());

    /// <summary>A site behind a proxy now never counts, its earlier requests included, and the tab says how many it left out.</summary>
    [Theory]
    [InlineData(false, "1 site behind a proxy never counts, earlier requests included")]
    [InlineData(true, "1 sitio detrás de un proxy nunca cuenta, tampoco sus peticiones anteriores")]
    public Task ASiteBehindAProxyNowIsLeftOutAndTheTabSaysSo(bool spanish, string said) =>
        Verify(store =>
        {
            Seed(store);
            new WebEvidenceWriter(store).RecordSites([new WebSiteState(4, "shop.example", "collected", null, null, false, Now)], Now);
            new EvidenceSettings(store).Set(WebSettings.ProxiedSites, """["shop.example"]""", "test", "behind a CDN", Now);
        }, [WebRule], (window, _) =>
        {
            Assert.Contains(said, window.WebBlockNote.Text, StringComparison.Ordinal);
            var rows = window.WebBlockRows.Items.Cast<AttacksWindow.WebBlockRow>().ToArray();
            Assert.Equal([Fresh], rows.Select(row => row.Address));
            Assert.Equal(1, rows[0].Distinct);
            return Task.CompletedTask;
        }, spanish);

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public Task ApplyNowSaysWhyItCannot(bool elevated, bool listed) =>
        Verify(listed ? Seed : store => Finding(store, Watched, "/.env", 4), [WebRule], (window, _) =>
        {
            Assert.Equal(Visibility.Visible, window.WebBlockApply.Visibility);
            Assert.False(window.WebBlockApply.IsEnabled);
            Assert.Equal(elevated ? "Nothing is listed, so there is nothing to apply: your rule, if you have one, keeps what it holds." : BlockMenu.NeedsElevation(false),
                window.WebBlockApply.ToolTip);
            return Task.CompletedTask;
        }, blocker: new FakeFirewall().Blocker(elevated: elevated));

    [Theory]
    [InlineData("holds a Remote Desktop session", "tiene una sesión de Escritorio remoto")]
    [InlineData("in the private range 10.0.0.0/8 (defense.include_private is false)", "en un rango privado (defense.include_private es false)")]
    [InlineData("on the allow-list (198.51.100.0/24)", "en la lista de permitidas (198.51.100.0/24)")]
    [InlineData("the Remote Desktop connections could not be read (x)", "no se pudieron leer las conexiones de Escritorio remoto")]
    [InlineData(WPShield.Evidence.Proposals.CloudflareRanges.Reason,
        "una dirección de Cloudflare, compartida por los visitantes de todos los sitios que están detrás")]
    [InlineData("something new", "something new")]
    public Task RefusalsAreSaidInSpanish(string reason, string expected) =>
        DesktopDispatcher.RunAsync(() =>
        {
            var window = new AttacksWindow(true, end => new AuthFailureSnapshot(end.AddDays(-1), end, [], []), (_, _) => new NoWatch());
            try { Assert.Equal(expected, window.RefusalText(reason)); }
            finally { window.Close(); }
            return Task.CompletedTask;
        });

    private static System.Windows.Media.Color Color(byte r, byte g, byte b) => System.Windows.Media.Color.FromRgb(r, g, b);

    private static AttacksWindow.WebCard Card(AttacksWindow window, string title) =>
        Assert.Single(window.WebBlockCards.Items.Cast<AttacksWindow.WebCard>(), card => card.Title == title);

    private sealed class Reads
    {
        public int Firewall;
        public int Protection;
        public bool Fail;
        public WebAutomaticSwitch Automatic = null!;
    }

    private static EvidenceWebStore Store(string path, IReadOnlyList<FirewallRule>? rules, Reads reads, RemoteDesktopSnapshot sessions) =>
        new(path, () => true, () => Now,
            () =>
            {
                reads.Firewall++;
                return rules is null ? (null, "firewall-unreadable") : (rules, null);
            },
            () =>
            {
                reads.Protection++;
                if (reads.Fail) throw new InvalidOperationException("synthetic: the session table could not be read");
                return new AddressProtection(() => [IPAddress.Parse("192.0.2.200")], () => sessions, () => RemoteDesktopLogons.Of([], []));
            });

    private static Task Verify(Action<EvidenceStore> seed, IReadOnlyList<FirewallRule>? rules, Func<AttacksWindow, Reads, Task> verify,
        bool spanish = false, RemoteDesktopSnapshot? sessions = null, FirewallBlocker? blocker = null) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            using var fixture = new StoreFixture();
            using (var store = EvidenceStore.OpenForWriting(fixture.Path)) seed(store);
            var reads = new Reads { Automatic = new(fixture.Path, () => true, () => "test") };
            var window = new AttacksWindow(spanish, end => new AuthFailureSnapshot(end.AddDays(-1), end, [],
                [new(AuthFailureFeed.SecurityChannel, "read", null, null, end.AddDays(-3), 0)]),
                (_, _) => new NoWatch(), null, new EvidenceSettingsStore(fixture.Path, () => true, () => "test"),
                Store(fixture.Path, rules, reads, sessions ?? RemoteDesktopSnapshot.Of([])), blocker: blocker, automatic: reads.Automatic);
            window.Live.IsChecked = false;
            window.Show();
            try
            {
                window.OpenWebBlockView();
                await window.LoadWebBlockAsync();
                await verify(window, reads);
            }
            finally
            {
                window.Close();
                await window.WaitForPendingReadsAsync();
            }
        });

    /// <summary>
    /// Two listed (one already in the rule), one watched with a single request, and one with two requests that the
    /// allow-list refuses.
    /// </summary>
    private static void Seed(EvidenceStore store)
    {
        Finding(store, InRule, "/.env", 4);
        Finding(store, InRule, "/.git/config", 4);
        Finding(store, Fresh, "/.env", 4);
        Finding(store, Fresh, "/.env", 7);
        Finding(store, Watched, "/.env", 4);
        Finding(store, Allowed, "/.env", 4);
        Finding(store, Allowed, "/backup.sql", 4);
        new EvidenceSettings(store).Set(DefenseSettings.Allow, $"[\"{Allowed}\"]", "test", "a partner", Now.AddDays(-1));
    }

    private static void Finding(EvidenceStore store, string address, string path, long site)
    {
        new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddDays(-8), Now, "collected");
        var at = Now.AddHours(-2);
        var rule = path.StartsWith("/.git", StringComparison.Ordinal) ? "EXPOSE-PATH-002"
            : path.EndsWith(".sql", StringComparison.Ordinal) ? "EXPOSE-PATH-004" : "EXPOSE-PATH-001";
        new WebEvidenceWriter(store).Write(new WebBatch(
            [new(at, site, address, "GET", path, 404, [new(rule, 100)], "", true, false, null)], [], [], []));
    }

    private sealed class NoWatch : IDisposable
    {
        public void Dispose() { }
    }

    private sealed class StoreFixture : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("wpshield-web-block-view-");

        internal string Path => System.IO.Path.Combine(directory.FullName, EvidenceStore.FileName);

        public void Dispose() => DesktopDispatcher.DeleteFixture(directory);
    }
}
