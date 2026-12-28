using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using WPShield.Analyst;
using WPShield.Cli.Notify;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using Xunit;

namespace WPShield.Desktop.Tests;

public sealed class CommandCenterTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 26, 12, 30, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Hour = Now.AddMinutes(-30);

    [Theory]
    [InlineData(false, "No snapshot yet", "Not configured", "Not measured yet")]
    [InlineData(true, "Aún sin instantánea", "Sin configurar", "Aún sin medición")]
    public Task EmptyStoreShowsGreyAndLocalizesUnavailablePanels(bool spanish, string missing, string analyst, string outbound) =>
        Verify(_ => { }, (view, _) =>
        {
            Assert.Equal(8, view.Tiles.Items.Count);
            Assert.All(view.Tiles.Items.Cast<CommandTile>(), tile => Assert.Equal(CommandTone.Grey, tile.Tone));
            Assert.StartsWith(missing, Tile(view, CommandSection.Health).Status, StringComparison.Ordinal);
            Assert.Equal(analyst, Tile(view, CommandSection.Analyst).Status);
            Assert.Equal(outbound, Tile(view, CommandSection.Outbound).Status);
            Assert.Equal(spanish ? "Sin datos" : "No data", Metric(Tile(view, CommandSection.Web), WebObservationIds.PhpOutsideEntryPoints).Value);
        }, spanish);

    [Fact]
    public Task StaleSnapshotKeepsTheReadTimeAndAge() =>
        Verify(store => new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Health, null,
            Now.AddMinutes(-6), Health())), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Health);
            Assert.Equal(CommandTone.Grey, tile.Tone);
            Assert.Contains("STALE · 6 min", tile.Status, StringComparison.Ordinal);
            Assert.Contains("12:24 UTC", tile.Status, StringComparison.Ordinal);
        });

    [Fact]
    public Task AnUnreadableFactShowsUnknownWithReasonAndRemedy() =>
        Verify(store => new HostFactsWriter(store).Write(HostFactReading.Failed(HostFacts.Posture, null,
            Now.AddMinutes(-1), HostFactStatus.NeedsElevation, "access-denied", "Run the collector elevated.")), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Posture);
            Assert.StartsWith("Unknown", tile.Status, StringComparison.Ordinal);
            Assert.Equal(CommandTone.Grey, tile.Tone);
            Assert.Contains("access-denied", tile.Status, StringComparison.Ordinal);
            Assert.Contains("Run the collector elevated.", tile.Status, StringComparison.Ordinal);
            Assert.Equal("Unknown", Metric(tile, "Pools as administrator").Value);
            Assert.Null(tile.Progress);
        });

    [Theory]
    [InlineData(1, false, "Red", "1")]
    [InlineData(0, false, "Grey", "No data")]
    [InlineData(0, true, "Green", "0")]
    public Task WebObservationGreenRequiresEverySiteForTheWholeRange(long observations, bool fullCoverage, string tone, string value) =>
        Verify(store => SeedWeb(store, observations, fullCoverage), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Web);
            var observation = Metric(tile, WebObservationIds.PhpOutsideEntryPoints);
            Assert.Equal(Enum.Parse<CommandTone>(tone), observation.Tone);
            Assert.Equal(value, observation.Value);
            Assert.Equal("2 / 2", Metric(tile, "Sites read").Value);
            Assert.Equal(fullCoverage ? "Full coverage" : "Partial coverage", tile.Status);
            var button = TileButton(view, tile);
            Assert.Equal(tone switch
            {
                "Red" => Color.FromRgb(179, 58, 58),
                "Green" => Color.FromRgb(86, 167, 142),
                _ => Color.FromRgb(207, 220, 226)
            }, Assert.IsType<SolidColorBrush>(button.BorderBrush).Color);
        });

    [Fact]
    public Task HealthShowsBugcheckCodesPatchFactsAndTrends() =>
        Verify(store =>
        {
            var facts = new HostFactsWriter(store);
            facts.Write(HostFactReading.Of(HostFacts.Health, null, Now, Health()));
            facts.RecordHealth(Health(), Now.AddHours(-2));
            facts.RecordHealth(Health(), Now.AddHours(-1));
            facts.RecordRestarts(
                [new("fixture-1", Now.AddDays(-3), [41, 1001], 0x133),
                 new("fixture-2", Now.AddDays(-5), [41, 1001], 0x133)]);
        }, (view, _) =>
        {
            var tile = Tile(view, CommandSection.Health);
            Assert.Equal("2 × 0x133 DPC_WATCHDOG_VIOLATION", Metric(tile, "Unexpected restarts · 30 d").Value);
            Assert.Equal("20348.1234", Metric(tile, "Windows build").Value);
            Assert.Equal("10.0.20348.1234", Metric(tile, "ntoskrnl.exe").Value);
            Assert.Contains("7 d ago", Metric(tile, "Last cumulative update").Value, StringComparison.Ordinal);
            Assert.All(new[] { "CPU", "Memory used", "Disk free" }, label => Assert.NotNull(Metric(tile, label).Trend));
        });

    [Fact]
    public Task PostureProgressMeasuresThePoolsThatNoLongerRunAsAdministrators() =>
        Verify(store =>
        {
            var facts = new HostFactsWriter(store);
            facts.Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddDays(-1),
                new HostPosture("collector", true, [], 10, 9, true, 3, 2)));
            facts.Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddMinutes(-5),
                new HostPosture("collector", true, [], 10, 6, false, 2, 1)));
        }, (view, _) =>
        {
            var tile = Tile(view, CommandSection.Posture);
            Assert.Equal("6 of 10", Metric(tile, "Pools as administrator").Value);
            Assert.Equal("No", Metric(tile, "Server-wide PHP").Value);
            Assert.Equal("2", Metric(tile, "Writable site folders").Value);
            Assert.NotNull(Metric(tile, "Pools as administrator").Trend);
            var progress = Assert.Single(Visuals<ProgressBar>(TileButton(view, tile)));
            Assert.Equal(0.4, progress.Value, 3);
        });

    private static readonly (string Id, string Severity)[] NoFindings =
        [.. PostureVerdict.RequiredChecks.Select(id => (id, "pass"))];

    /// <summary>A complete reading with every check, in which the ones named found something.</summary>
    private static HostPosture Checked(int administrators, int writable, params HostPostureFinding[] found) => new("collector", true,
        [.. NoFindings.Select(c => found.FirstOrDefault(f => f.Id == c.Id) ?? new(c.Id, c.Severity, 0))], 12, administrators, false, writable, 0);

    /// <summary>The card used to be green here: the color followed the share of pools alone.</summary>
    [Theory]
    [InlineData(false, "Critical · Site folders any account can write to: 2 · ", "2 · 1 not read")]
    [InlineData(true, "Crítico · Carpetas de sitios que cualquier cuenta puede modificar: 2 · ", "2 · 1 sin leer")]
    public Task ACriticalFindingIsShownAlthoughNoPoolIsAnAdministrator(bool spanish, string headline, string folders) =>
        Verify(store => new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddMinutes(-5),
            Checked(0, 2, new HostPostureFinding("AUDIT-005", "critical", 3)))), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Posture);
            Assert.Equal(CommandTone.Red, tile.Tone);
            Assert.StartsWith(headline, tile.Status, StringComparison.Ordinal);
            Assert.Equal(1, tile.Progress);
            var metric = Metric(tile, spanish ? "Carpetas de sitio escribibles" : "Writable site folders");
            Assert.Equal((folders, CommandTone.Red), (metric.Value, metric.Tone));
        }, spanish);

    [Fact]
    public Task AnOldCriticalFindingIsGreyAndSaidToBeFromThen() =>
        Verify(store => new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddHours(-19),
            Checked(0, 2, new HostPostureFinding("AUDIT-005", "critical", 2)))), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Posture);
            Assert.Equal(CommandTone.Grey, tile.Tone);
            Assert.StartsWith("Back then: Site folders any account can write to: 2 · STALE · 19 h", tile.Status, StringComparison.Ordinal);
            Assert.DoesNotContain(tile.Details!, m => m.Tone == CommandTone.Red);
        });

    /// <summary>The service is not an administrator: its own reading, every six hours, must not hide what a complete audit found.</summary>
    [Theory]
    [InlineData(2, true, "Critical · Site folders any account can write to: 2 · ")]
    [InlineData(19, false, "Back then: Site folders any account can write to: 2 · STALE · 19 h")]
    public Task AReadingThatCouldNotLookNeverHidesTheLastCompleteOne(int hoursOld, bool current, string status) =>
        Verify(store =>
        {
            var writer = new HostFactsWriter(store);
            writer.Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddHours(-hoursOld), Checked(0, 2, new HostPostureFinding("AUDIT-005", "critical", 2))));
            writer.Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddMinutes(-5),
                new HostPosture("collector", false, [new("AUDIT-001", "critical", 0)], null, null, null, null, null),
                HostFactStatus.NeedsElevation, "not-elevated", "Run the audit elevated."));
        }, (view, _) =>
        {
            var tile = Tile(view, CommandSection.Posture);
            Assert.Equal(current ? CommandTone.Red : CommandTone.Grey, tile.Tone);
            Assert.StartsWith(status, tile.Status, StringComparison.Ordinal);
            Assert.EndsWith("could not look at everything", tile.Status, StringComparison.Ordinal);
        });

    [Fact]
    public Task AReadingThatNeverCouldLookAtEverythingIsGreyAndSaysWhatItSaw() =>
        Verify(store => new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddMinutes(-5),
            new HostPosture("collector", false, [new("AUDIT-001", "critical", 0), new("AUDIT-002", "critical", 3)], 12, 3, null, null, null),
            HostFactStatus.NeedsElevation, "not-elevated", "Run the audit elevated.")), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Posture);
            Assert.Equal(CommandTone.Grey, tile.Tone);
            Assert.StartsWith("What it could see: Pools with administrator rights: 3 · ", tile.Status, StringComparison.Ordinal);
            Assert.Contains("Run the audit elevated.", tile.Status, StringComparison.Ordinal);
        });

    [Fact]
    public Task PostureIsGreenOnlyWhenEveryCheckRanAndFoundNothing() =>
        Verify(store => new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Posture, null, Now.AddMinutes(-5), Checked(0, 0))), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Posture);
            Assert.Equal(CommandTone.Green, tile.Tone);
            Assert.StartsWith("No warnings · ", tile.Status, StringComparison.Ordinal);
        });

    [Fact]
    public Task ExposureRedRequiresAnOpenSensitivePortAndCleansNamesForDisplayAndTooltip() =>
        Verify(store => new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Ports, null, Now,
            new HostPorts(
                [new("TCP", 445, "any", null, "invented\u001b[31m\u202e service.exe", null, ExposureVerdicts.OpenToAny, true),
                 new("TCP", 1433, "specific", "192.0.2.8", "synthetic-db.exe", null, ExposureVerdicts.Restricted, false),
                 new("TCP", 443, "any", null, "synthetic-web.exe", null, ExposureVerdicts.OpenToAny, false)], true))), (view, _) =>
        {
            var tile = Tile(view, CommandSection.Exposure);
            Assert.Contains(ExposureVerdicts.Source, tile.Status, StringComparison.Ordinal);
            var open = Assert.Single(tile.Metrics, m => m.Label.StartsWith("TCP 445", StringComparison.Ordinal));
            Assert.Equal(CommandTone.Red, open.Tone);
            Assert.Equal("Open to any address", open.Value);
            Assert.Contains("Restrict the firewall rule", open.Help, StringComparison.Ordinal);
            Assert.DoesNotContain(open.Label, char.IsControl);
            Assert.DoesNotContain('\u202e', open.Help);
            Assert.Contains("service.exe", open.Help, StringComparison.Ordinal);
            var restricted = Assert.Single(tile.Metrics, m => m.Label.StartsWith("TCP 1433", StringComparison.Ordinal));
            Assert.Equal(CommandTone.Neutral, restricted.Tone);
            Assert.Equal("Restricted", restricted.Value);
        });

    /// <summary>
    /// The attempts add SQL Server logins to Windows logons, so the tile says whether SQL Server's were recorded for the
    /// hour: a host whose SQL Server logins went unread must never read as one where nobody tried them.
    /// </summary>
    [Theory]
    [InlineData("full", "Last hour · Windows and SQL Server", false)]
    [InlineData("none", "Last hour · Windows logons only", false)]
    [InlineData("partial", "Last hour · SQL Server coverage incomplete", false)]
    [InlineData("full", "Última hora · Windows y SQL Server", true)]
    [InlineData("full", "Last hour · SQL Server writes no failures", false, 0)]
    [InlineData("partial", "Última hora · SQL Server no escribe los fallidos", true, 1)]
    [InlineData("full", "Last hour · SQL Server setting not known", false, null)]
    public Task TheAttacksTileSaysWhetherSqlServerLoginsWereRecordedForTheHour(string sql, string status, bool spanish, int? level = 2) =>
        Verify(store =>
        {
            var writer = new EvidenceWriter(store);
            writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddDays(-7), Now);
            if (sql == "full") writer.BeginCoverage(EvidenceWriter.SqlServerSource, Now.AddDays(-7), Now);
            if (sql == "partial") writer.BeginCoverage(EvidenceWriter.SqlServerSource, Now.AddMinutes(-20), Now);
            writer.Append([new AuthFailure(Now.AddMinutes(-2), AttemptPairing.SecurityChannel, IPAddress.Parse("203.0.113.7"),
                null, "fixture-account", "bad-password", 3, 1)]);
            if (level is { } value) new HostFactsWriter(store).Write(SqlLoginAudit.Read([new("MSSQLSERVER", value, true)], null, Now));
        }, (view, _) =>
        {
            var attacks = Tile(view, CommandSection.Attacks);
            Assert.Equal(spanish ? "Ataques a inicios de sesión" : "Logon attacks", attacks.Title);
            Assert.Equal(status, attacks.Status);
            Assert.Equal(sql == "partial" || level != 2 ? CommandTone.Grey : CommandTone.Neutral, attacks.Tone);
            Assert.Equal("1", Metric(attacks, spanish ? "Intentos fallidos" : "Failed attempts").Value);
        }, spanish);

    [Fact]
    public Task AttacksShowsRecordedCountsNetworksAndTheFullNameIndicator() =>
        Verify(store =>
        {
            var writer = new EvidenceWriter(store);
            writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddDays(-7), Now);
            writer.Append([new AuthFailure(Now.AddMinutes(-2), AttemptPairing.SecurityChannel, IPAddress.Parse("203.0.113.7"),
                null, "fixture-account", "bad-password", 3, 1)]);
            writer.RecordEngineStart(Now.AddHours(-1));
            writer.RecordDecision(new(Now.AddMinutes(-5), DecisionActions.WouldBlock, "203.0.113.7", DecisionRules.RepeatedFailures,
                DecisionActions.MonitorMode, "synthetic test", AttemptPairing.SecurityChannel, Now.AddMinutes(10)));
            new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Inventory, HostFacts.Accounts, Now, new HostAccounts([], true, 2)));
        }, (view, _) =>
        {
            var attacks = Tile(view, CommandSection.Attacks);
            Assert.Equal("1", Metric(attacks, "Failed attempts").Value);
            Assert.Equal("1", Metric(attacks, "Would block · Monitor").Value);
            Assert.Equal("203.0.113.0/24", Metric(attacks, "Most active network").Value);
            Assert.Equal("YES (2)", Metric(attacks, "Real account full names tried").Value);
        });

    /// <summary>ADR 0013, amendment 3: red with a logon after failures, a count of none only when every logon was checked.</summary>
    [Theory]
    [InlineData(6, 0, "1", "Red")]
    [InlineData(2, 0, "0", "Neutral")]
    [InlineData(2, 3, "Unknown", "Grey")]
    public Task AttacksShowRemoteDesktopLogonsAfterFailures(int failures, int unrecordedHours, string value, string toneName) =>
        Verify(store =>
        {
            var writer = new EvidenceWriter(store);
            // Recording starts the given hours after the day before the logon began.
            writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddHours(-25 + unrecordedHours), Now);
            writer.Append([.. Enumerable.Range(1, failures).Select(i => new AuthFailure(Now.AddHours(-1).AddMinutes(-10.0 * i),
                AttemptPairing.SecurityChannel, IPAddress.Parse("203.0.113.7"), null, "fixture-account", "bad-password", 10, i))]);
            new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Sessions, null, Now.AddMinutes(-5), new HostSessions([],
                [new HostRdpLogon(Now.AddHours(-1), @"HOST\operator", "203.0.113.7", "logon")])));
        }, (view, _) =>
        {
            var metric = Metric(Tile(view, CommandSection.Attacks), "Remote Desktop logons after failures · 7 days");
            var tone = Enum.Parse<CommandTone>(toneName);
            Assert.Equal(value, metric.Value);
            Assert.Equal(tone, metric.Tone);
            Assert.StartsWith("A logon from an address that failed 5 or more times in the 24 hours before.", metric.Tooltip, StringComparison.Ordinal);
            if (tone == CommandTone.Red)
                Assert.Contains("from 203.0.113.7, after 6 failures. Was it you?", metric.Tooltip, StringComparison.Ordinal);
            if (tone == CommandTone.Grey)
                Assert.Contains("1 logon(s) could not be checked", metric.Tooltip, StringComparison.Ordinal);
        });

    [Fact]
    public Task HomeTilesAreClickableAndRefreshPausesWhenMinimized() =>
        Verify(_ => { }, (view, owner) =>
        {
            CommandSection? selected = null;
            view.OpenTile = tile => selected = tile.Section;
            TileButton(view, Tile(view, CommandSection.Web)).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Equal(CommandSection.Web, selected);
            Assert.True(view.Live);
            Assert.Equal(TimeSpan.FromSeconds(30), CommandCenterView.RefreshInterval);
            owner.WindowState = WindowState.Minimized;
            Assert.False(view.Live);
        });

    [Fact]
    public Task TheMainWindowStartsOnTheFirstNavigationEntry() =>
        DesktopDispatcher.RunAsync(() =>
        {
            var window = new ListenerWindow();
            try
            {
                var nav = Assert.IsType<StackPanel>(window.HomeButton.Parent);
                Assert.Same(window.HomeButton, nav.Children[0]);
                Assert.Equal(Visibility.Visible, window.Home.Visibility);
                Assert.Equal(Visibility.Collapsed, window.Listeners.Visibility);
            }
            finally { window.Close(); }
            return Task.CompletedTask;
        });

    [Fact]
    public Task ConfiguredAnalystPointsToItsUsageAndReports() =>
        Verify(store =>
        {
            var settings = new EvidenceSettings(store);
            settings.Set(AnalystSettings.Enabled, "true", "test", "synthetic configuration");
            settings.Set(AnalystSettings.Provider, "\"anthropic\"", "test", "synthetic configuration");
        }, (view, _) =>
        {
            var tile = Tile(view, CommandSection.Analyst);
            Assert.Equal(CommandTone.Grey, tile.Tone);
            Assert.Contains("open analyst for usage and reports", tile.Status, StringComparison.Ordinal);
        });

    /// <summary>
    /// Nobody is at the server when the refresh runs, so this page is where it says that it needs a person: on the tile and in
    /// a line over everything else, with a button that opens the list.
    /// </summary>
    [Theory]
    [InlineData(false, "Automatic block", "Off", "On · not checked yet", "Needs you", "no rule 'WPShield web' now")]
    [InlineData(true, "Bloqueo automático", "Apagado", "Encendido · sin comprobar", "Te necesita", "no hay ninguna regla 'WPShield web'")]
    public Task TheAutomaticBlockSaysHereThatItNeedsAPerson(bool spanish, string label, string off, string waiting, string needsYou, string why) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = Directory.CreateTempSubdirectory("wpshield-command-center-test-");
            var path = Path.Combine(directory.FullName, EvidenceStore.FileName);
            using (EvidenceStore.OpenForWriting(path)) { }
            WebRefreshReading? last = null;
            var view = new CommandCenterView(spanish, new CommandCenterStore(path, () => true).Read, () => Now) { WebRefresh = () => last };
            var opened = 0;
            view.OpenWebBlock = () => opened++;
            var owner = new Window { Width = 1180, Height = 850, Content = view };
            try
            {
                owner.Show();
                await view.LoadAsync();
                Assert.Equal(off, Metric(Tile(view, CommandSection.Web), label).Value);
                Assert.Equal(Visibility.Collapsed, view.AutomaticBox.Visibility);

                new WebAutomaticSwitch(path, () => true, () => "test").Turn(true);
                await view.LoadAsync();
                Assert.Equal(waiting, Metric(Tile(view, CommandSection.Web), label).Value);
                Assert.Equal(Visibility.Collapsed, view.AutomaticBox.Visibility);

                last = new(Now, Now, true, new WebRuleOutcome(BlockStatus.Skipped, WebRulePlan.Stopped(WebRuleProblem.NoRule), Kept: true));
                await view.LoadAsync();
                var metric = Metric(Tile(view, CommandSection.Web), label);
                Assert.Equal((needsYou, CommandTone.Red), (metric.Value, metric.Tone));
                Assert.Equal(Visibility.Visible, view.AutomaticBox.Visibility);
                Assert.Contains(why, view.AutomaticAlert.Text, StringComparison.Ordinal);
                view.AutomaticOpen.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(1, opened);

                // Turned off, the old problem is not a problem any more.
                new WebAutomaticSwitch(path, () => true, () => "test").Turn(false);
                await view.LoadAsync();
                Assert.Equal(off, Metric(Tile(view, CommandSection.Web), label).Value);
                Assert.Equal(Visibility.Collapsed, view.AutomaticBox.Visibility);
            }
            finally
            {
                owner.Close();
                await view.PendingReads;
                DesktopDispatcher.DeleteFixture(directory);
            }
        });

    /// <summary>
    /// A mail that stops looks like a quiet day in the mailbox, so this page says it: on the tile, and in a line over everything
    /// else when it needs a person. A server where nobody set it up says so without asking for anything.
    /// </summary>
    [Theory]
    [InlineData(false, "Mail signal", "Not set up", "Working", "Not sent", "refused the account or the password", "Stopped", "has been written down since 2026-11-26 11:00 UTC")]
    [InlineData(true, "Aviso por correo", "Sin configurar", "Funciona", "No salió", "rechazó la cuenta o la contraseña", "Detenido", "anotada desde 2026-11-26 11:00 UTC")]
    public Task AMailThatStoppedIsSaidHere(bool spanish, string label, string notSetUp, string working, string notSent, string why, string stopped, string since) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = Directory.CreateTempSubdirectory("wpshield-command-center-test-");
            var path = Path.Combine(directory.FullName, EvidenceStore.FileName);
            using (EvidenceStore.OpenForWriting(path)) { }
            var mail = new MailSignalReading(MailSignalState.NotSetUp);
            var view = new CommandCenterView(spanish, new CommandCenterStore(path, () => true, _ => mail).Read, () => Now);
            var owner = new Window { Width = 1180, Height = 850, Content = view };
            async Task Shows(MailSignalReading reading, string value, CommandTone tone, string? alert)
            {
                mail = reading;
                await view.LoadAsync();
                var metric = Metric(Tile(view, CommandSection.Protection), label);
                Assert.Equal((value, tone), (metric.Value, metric.Tone));
                Assert.Equal(alert is null ? Visibility.Collapsed : Visibility.Visible, view.MailBox.Visibility);
                Assert.Contains(alert ?? "", view.MailAlert.Text, StringComparison.Ordinal);
            }
            try
            {
                owner.Show();
                await view.LoadAsync();
                await Shows(mail, notSetUp, CommandTone.Grey, null);
                await Shows(new(MailSignalState.NotSent, Now, null, "auth"), notSent, CommandTone.Red, why);
                await Shows(new(MailSignalState.Stopped, Now.AddMinutes(-90)), stopped, CommandTone.Red, since);
                await Shows(new(MailSignalState.NeverRan), spanish ? "Nunca salió" : "Never sent", CommandTone.Red, "wpshield notify task");
                await Shows(new(MailSignalState.FolderUnsafe), stopped, CommandTone.Red, "wpshield notify status");
                await Shows(new(MailSignalState.Unknown), spanish ? "Desconocido" : "Unknown", CommandTone.Grey, null);
                await Shows(new(MailSignalState.Working, Now, Now), working, CommandTone.Green, null);
            }
            finally
            {
                owner.Close();
                await view.PendingReads;
                DesktopDispatcher.DeleteFixture(directory);
            }
        });

    /// <summary>
    /// Every reason the sender gives has its own words, and a code nobody knows is not repeated on the screen. The codes are the
    /// sender's own list, so a new one falls into "a reason this version does not know" only by failing here.
    /// </summary>
    [Fact]
    public void EveryReasonForAMailNotSentIsInWords()
    {
        foreach (var spanish in new[] { false, true })
        {
            var text = new MailSignalText(spanish);
            var reasons = MailSender.Codes.Select(text.Why).Append(text.Why("<b>marker</b>")).ToArray();
            Assert.Equal(reasons.Length, reasons.Distinct(StringComparer.Ordinal).Count());
            Assert.All(reasons, reason => Assert.DoesNotContain("marker", reason, StringComparison.Ordinal));
        }
    }

    /// <summary>The operator sees whether today's review was made; reports that cannot be read are unknown, never "none yet".</summary>
    [Theory]
    [InlineData("none", "None yet")]
    [InlineData("complete", "2026-11-26 08:00 UTC")]
    [InlineData("partial", "2026-11-26 08:00 UTC · partial")]
    [InlineData("unread", "2026-11-26 08:00 UTC · partial")]
    [InlineData("damaged", "Unknown")]
    public Task TheAnalystTileSaysWhenTheLastDailyReviewWas(string reports, string expected) =>
        Verify(store =>
        {
            var settings = new EvidenceSettings(store);
            settings.Set(AnalystSettings.Enabled, "true", "test", "synthetic configuration");
            settings.Set(AnalystSettings.Provider, "\"anthropic\"", "test", "synthetic configuration");
        }, (view, _) => Assert.Equal(expected, Metric(Tile(view, CommandSection.Analyst), "Last daily review").Value),
        beside: evidence =>
        {
            var path = AnalystReportStore.PathBeside(evidence);
            if (reports == "damaged") File.WriteAllText(path, "not a database, only text that is long enough to be read as a header");
            if (reports is not ("complete" or "partial" or "unread")) return;
            using var written = AnalystReportStore.Open(path);
            var at = new DateTimeOffset(2026, 11, 26, 8, 0, 0, TimeSpan.Zero);
            var id = written.Begin(new(at, "anthropic", true, "synthetic", AnalystRole.Daily, "24h", null, "en"));
            // A completed review that never made its readings is not complete (ADR 0010, amendment 15).
            if (reports != "unread")
                foreach (var (reading, index) in AnalystPrompts.DailyPlan.Select((reading, index) => (reading, index)))
                    written.AddToolCall(id, index + 1, reading.Tool, reading.Arguments, isError: false);
            written.Finish(id, new(at, reports == "partial" ? ReportStatus.Partial : ReportStatus.Completed, Text: "synthetic"));
        });

    [Theory]
    [InlineData(false, "Daily review")]
    [InlineData(true, "Revisión diaria")]
    public Task TheDailyReviewIsOneClickAwayAndOnlyOpensTheAnalyst(bool spanish, string text) =>
        Verify(_ => { }, (view, _) =>
        {
            var opened = 0;
            view.OpenDaily = () => opened++;
            Assert.Equal(text, view.DailyButton.Content);
            view.DailyButton.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
            Assert.Equal(1, opened);
        }, spanish);

    private static HostHealth Health() => new(Now.AddDays(-2), 172_800, 42, 1000, 420, [new("X:", 1000, 600, true)], 200,
        new HostPatchLevel("20348", 1234, "21H2", "10.0.20348.1234", true, "Cumulative Update (synthetic)", Now.AddDays(-7), 0));

    private static void SeedWeb(EvidenceStore store, long observations, bool fullCoverage)
    {
        var writer = new WebEvidenceWriter(store);
        writer.RecordSites([new(4, "blog.example", "collected", null, null, false, Now),
            new(7, "shop.example", "collected", null, null, false, Now)], Now);
        var coverage = new EvidenceWriter(store);
        coverage.BeginCoverage(WebEvidenceWriter.SensorSource, Hour.AddHours(-1), Now);
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(4), Hour.AddHours(-1), Now);
        coverage.BeginCoverage(WebEvidenceWriter.SiteSource(7), fullCoverage ? Hour.AddHours(-1) : Hour, Now);
        writer.Write(new WebBatch([], [new(4, Hour, 120, 0, 0, 0, observations, 0, 0, 200)], [], []));
    }

    private static CommandTile Tile(CommandCenterView view, CommandSection section) =>
        Assert.Single(view.Tiles.Items.Cast<CommandTile>(), tile => tile.Section == section);

    private static CommandMetric Metric(CommandTile tile, string label) => Assert.Single(tile.Metrics, metric => metric.Label == label);

    private static Button TileButton(CommandCenterView view, CommandTile tile)
    {
        view.UpdateLayout();
        var container = Assert.IsType<ContentPresenter>(view.Tiles.ItemContainerGenerator.ContainerFromItem(tile));
        return Assert.Single(Visuals<Button>(container));
    }

    private static IEnumerable<T> Visuals<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T result) yield return result;
            foreach (var descendant in Visuals<T>(child)) yield return descendant;
        }
    }

    /// <summary>
    /// A site added later is unread until somebody grants its folder, and nobody opens the Web page to look at it: this page says
    /// it by itself, and stops when it is granted or left so on purpose.
    /// </summary>
    [Theory]
    [InlineData(false, "1 of 2 IIS sites is not being read.", "access denied", "Copied")]
    [InlineData(true, "1 de 2 sitios de IIS sin leer.", "acceso denegado", "Copiado")]
    public Task AnUnreadSiteIsSaidHereWithoutChoosingIt(bool spanish, string headline, string reason, string copied) =>
        Verify(store =>
        {
            SeedWeb(store, 0, true);
            new WebEvidenceWriter(store).RecordSites([new(4, "blog.example", "collected", null, null, false, Now),
                new(7, "shop.example", "unavailable", "access-denied", "a remedy", false, Now),
                new(9, "ftp.example", "ignored", "no-http-binding", null, false, Now)], Now);
        }, (view, _) =>
        {
            Assert.Equal(Visibility.Visible, view.SitesBox.Visibility);
            Assert.StartsWith(headline, view.SitesNotice.Text, StringComparison.Ordinal);
            Assert.Contains("shop.example · " + reason, view.SitesNotice.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("blog.example", view.SitesNotice.Text, StringComparison.Ordinal);
            Assert.Equal("1 / 2", Metric(Tile(view, CommandSection.Web), spanish ? "Sitios leídos" : "Sites read").Value);

            string? text = null;
            var opened = 0;
            view.CopyText = value => text = value;
            view.OpenWeb = () => opened++;
            view.SitesCopy.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            view.SitesOpen.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Contains("$_.id -in 7 }", text, StringComparison.Ordinal);
            Assert.DoesNotContain("shop.example", text, StringComparison.Ordinal);
            Assert.Equal((copied, 1), ((string)view.SitesCopy.Content, opened));
        }, spanish);

    [Theory]
    [InlineData("collected", null, """["shop.example"]""", null)]
    [InlineData("collected", null, "[]", "1 of 2 IIS sites")]
    [InlineData("unavailable", "iis-configuration-unreadable", "[]", "Nobody can tell which IIS sites are being read")]
    public Task TheSitesNoticeFollowsTheSettingAndSaysWhenNobodyKnows(string sensor, string? why, string onPurpose, string? notice) =>
        Verify(store =>
        {
            SeedWeb(store, 0, true);
            new WebEvidenceWriter(store).RecordSites([new(4, "blog.example", "collected", null, null, false, Now),
                new(7, "shop.example", "unavailable", "logging-disabled", null, false, Now)], Now);
            if (sensor != "collected")
                new EvidenceWriter(store).BeginCoverage(WebEvidenceWriter.SensorSource, Now, Now, sensor, why);
            new EvidenceSettings(store).Set(WebSettings.UnwatchedSites, onPurpose, "test", "a test", Now);
        }, (view, _) =>
        {
            Assert.Equal(notice is null ? Visibility.Collapsed : Visibility.Visible, view.SitesBox.Visibility);
            Assert.StartsWith(notice ?? "", view.SitesNotice.Text, StringComparison.Ordinal);
            // Only a refused folder has a command to copy.
            Assert.Equal(Visibility.Collapsed, view.SitesCopy.Visibility);
        });

    private static Task Verify(Action<EvidenceStore> seed, Action<CommandCenterView, Window> verify, bool spanish = false,
        Action<string>? beside = null) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = Directory.CreateTempSubdirectory("wpshield-command-center-test-");
            var path = Path.Combine(directory.FullName, EvidenceStore.FileName);
            using (var store = EvidenceStore.OpenForWriting(path)) seed(store);
            beside?.Invoke(path);
            var view = new CommandCenterView(spanish, new CommandCenterStore(path, () => true).Read, () => Now);
            var owner = new Window { Width = 1180, Height = 850, Content = view };
            try
            {
                owner.Show();
                await view.LoadAsync();
                verify(view, owner);
            }
            finally
            {
                owner.Close();
                await view.PendingReads;
                DesktopDispatcher.DeleteFixture(directory);
            }
        });
}
