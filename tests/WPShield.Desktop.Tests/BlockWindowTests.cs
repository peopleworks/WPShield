using System.Net;
using System.Windows;
using System.Windows.Controls;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// "Block in the firewall…" from the tables to the confirmation and back, over a firewall in memory. Synthetic RFC 5737
/// addresses only.
/// </summary>
public sealed class BlockWindowTests
{
    private const string Attacker = "203.0.113.10";

    private sealed class NoWatch : IDisposable
    {
        public void Dispose() { }
    }

    private static AuthFailureSnapshot Attack(DateTimeOffset end) => new(end.AddHours(-24), end,
    [
        new(end.AddMinutes(-9), AttemptPairing.SecurityChannel, IPAddress.Parse(Attacker), null, "admin", "bad-password", 3, 1),
        new(end.AddMinutes(-8), AttemptPairing.SecurityChannel, IPAddress.Parse(Attacker), null, "root", "unknown-account", 3, 2),
        new(end.AddMinutes(-7), AttemptPairing.SecurityChannel, IPAddress.Parse("203.0.113.11"), null, "root", "unknown-account", 3, 3),
        new(end.AddMinutes(-6), AttemptPairing.SqlServerChannel, IPAddress.Parse("198.51.100.4"), null, "sa", "bad-password", null, 4)
    ],
    [
        new(AuthFailureFeed.SecurityChannel, "read", null, null, end.AddDays(-3), 4),
        new(AuthFailureFeed.RdpCoreChannel, "read", null, null, end.AddDays(-3), 0)
    ]);

    private static AttacksWindow Window(FirewallBlocker? blocker, bool spanish = false) =>
        new(spanish, Attack, (_, _) => new NoWatch(), null, null, clock: FakeFirewall.Clock, blocker: blocker);

    private static BlockWindow Confirmation(FakeFirewall firewall, bool removing = false, bool spanish = false, FirewallBlocker? blocker = null,
        params string[] targets) =>
        new(spanish, blocker ?? firewall.Blocker(), [.. targets.Select(target => new BlockRequest(target, Logons: 12))], removing);

    private static MenuItem[] Items(DataGrid grid) => [.. grid.ContextMenu.Items.OfType<MenuItem>()];

    [Theory]
    [InlineData(false, "will be blocked", "Block in the firewall", "WPShield block 203.0.113.10")]
    [InlineData(true, "se bloqueará", "Bloquear en el firewall", "WPShield block 203.0.113.10")]
    public Task TheConfirmationSaysWhatItWillDoAndWritesOnlyWhenConfirmed(bool spanish, string state, string button, string rule) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var firewall = new FakeFirewall();
            var window = Confirmation(firewall, spanish: spanish, targets: Attacker);
            try
            {
                Assert.False(window.Confirm.IsEnabled);
                await window.LoadAsync();

                Assert.Equal(state, Assert.Single(window.Targets.Items.Cast<BlockWindow.TargetLine>()).State);
                Assert.True(window.Confirm.IsEnabled);
                Assert.Equal(button, window.Confirm.Content);
                Assert.False(window.Confirm.IsDefault);
                Assert.True(window.CloseButton.IsCancel);
                Assert.Contains("Remove-NetFirewallRule -DisplayName '" + rule + "'", window.Undo.Text, StringComparison.Ordinal);
                Assert.Contains("SQL Server", window.Intro.Text, StringComparison.Ordinal);
                Assert.Empty(firewall.Writes);
                Assert.Null(window.Blocks);

                await window.ApplyAsync();

                Assert.Equal(["add " + rule], firewall.Writes);
                Assert.Contains(rule, Assert.Single(window.Targets.Items.Cast<BlockWindow.TargetLine>()).Detail, StringComparison.Ordinal);
                Assert.Equal(Visibility.Collapsed, window.Confirm.Visibility);
                Assert.True(window.Blocks!.For(Attacker)!.Done);

                // A second press changes nothing: the action was spent.
                await window.ApplyAsync();
                Assert.Single(firewall.Writes);
            }
            finally
            {
                window.Close();
            }
        });

    [Fact]
    public Task WhatIsRefusedIsExplainedAndTheButtonStaysOff() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var firewall = new FakeFirewall();
            var me = IPAddress.Parse(Attacker);
            var window = Confirmation(firewall, spanish: true, blocker: firewall.Blocker(() => RemoteDesktopSnapshot.Of([me]),
                RemoteDesktopLogons.Of([me], [me])), targets: "203.0.113.0/24");
            try
            {
                await window.LoadAsync();

                var line = Assert.Single(window.Targets.Items.Cast<BlockWindow.TargetLine>());
                Assert.Contains("tiene una sesión de Escritorio remoto", line.Detail, StringComparison.Ordinal);
                Assert.False(window.Confirm.IsEnabled);
                await window.ApplyAsync();
                Assert.Empty(firewall.Writes);
            }
            finally
            {
                window.Close();
            }
        });

    /// <summary>The question names what will change: of two selected addresses, one is blocked already.</summary>
    [Fact]
    public Task TheQuestionCountsOnlyWhatWillChange() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var firewall = new FakeFirewall();
            firewall.Rules.Add(FakeFirewall.Blocking("WPShield block 198.51.100.0/24", "198.51.100.0/24"));
            var window = Confirmation(firewall, targets: [Attacker, "198.51.100.4"]);
            try
            {
                Assert.Equal("Block 2 targets?", window.Heading.Text);
                await window.LoadAsync();

                Assert.Equal($"Block {Attacker}?", window.Heading.Text);
                Assert.Equal(["will be blocked", "nothing to do"], window.Targets.Items.Cast<BlockWindow.TargetLine>().Select(line => line.State));
            }
            finally
            {
                window.Close();
            }
        });

    [Fact]
    public Task AnEarlierLogonAndAFirewallThatIsOffAreWarnedAbout() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var firewall = new FakeFirewall { Disabled = FakeFirewall.Public };
            var window = Confirmation(firewall, blocker: firewall.Blocker(logons: RemoteDesktopLogons.Of([IPAddress.Parse(Attacker)], [])), targets: Attacker);
            try
            {
                await window.LoadAsync();

                Assert.Equal(Visibility.Visible, window.WarningBox.Visibility);
                Assert.Contains("OFF", window.WarningText.Text, StringComparison.Ordinal);
                Assert.Contains("Somebody logged on by Remote Desktop from " + Attacker, window.WarningText.Text, StringComparison.Ordinal);
            }
            finally
            {
                window.Close();
            }
        });

    [Fact]
    public Task AnOutcomeNobodyCouldProveTellsTheOperatorWhatToRun() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var firewall = new FakeFirewall();
            firewall.OnRead = reads => firewall.Problem = reads > 2 ? "firewall-unreadable: COMException" : null;
            var window = Confirmation(firewall, targets: Attacker);
            try
            {
                await window.LoadAsync();
                await window.ApplyAsync();

                Assert.Contains("by hand", window.Status.Text, StringComparison.Ordinal);
                Assert.Contains("Remove-NetFirewallRule -DisplayName 'WPShield block " + Attacker + "'", window.Status.Text, StringComparison.Ordinal);
                Assert.Null(window.Blocks);
            }
            finally
            {
                window.Close();
            }
        });

    [Fact]
    public Task TheMenuNamesTheRowItsNetworkAndEverySelectedRow() =>
        DesktopDispatcher.RunAsync(() =>
        {
            var grid = new DataGrid { ItemsSource = new[] { "203.0.113.10", "203.0.113.11", "198.51.100.4" } };
            IReadOnlyList<BlockRequest>? asked = null;
            var removing = false;
            var elevated = true;
            var menu = BlockMenu.Attach<string>(grid, spanish: false, row => new BlockRequest(row), row => new BlockRequest(row[..row.LastIndexOf('.')] + ".0/24"),
                () => elevated, (requests, remove) => (asked, removing) = (requests, remove));

            menu.Prepare("198.51.100.4");
            Assert.Equal("Block 198.51.100.4 in the firewall…", menu.Block.Header);
            Assert.Equal("Block its network 198.51.100.0/24…", menu.Network!.Header);
            menu.Remove.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Assert.Equal("198.51.100.4", Assert.Single(asked!).Target);
            Assert.True(removing);

            grid.SelectedItems.Add("203.0.113.10");
            grid.SelectedItems.Add("203.0.113.11");
            menu.Prepare("203.0.113.11");
            Assert.Equal("Block 2 in the firewall…", menu.Block.Header);
            // Two addresses of one network are one network.
            Assert.Equal("Block its network 203.0.113.0/24…", menu.Network.Header);
            menu.Block.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Assert.Equal(["203.0.113.10", "203.0.113.11"], asked!.Select(request => request.Target));
            Assert.False(removing);

            // A row outside the selection is the one the operator pointed at.
            menu.Prepare("198.51.100.4");
            Assert.Equal("Block 198.51.100.4 in the firewall…", menu.Block.Header);

            menu.Prepare(null);
            Assert.False(menu.Block.IsEnabled);

            elevated = false;
            menu.Prepare("198.51.100.4");
            Assert.False(menu.Block.IsEnabled || menu.Network.IsEnabled || menu.Remove.IsEnabled);
            Assert.Contains("administrator", (string)menu.Block.ToolTip, StringComparison.Ordinal);
            return Task.CompletedTask;
        });

    [Fact]
    public Task EveryTableOfAttackersOffersTheBlockAndNoneWithoutABlocker() =>
        DesktopDispatcher.RunAsync(() =>
        {
            var window = Window(new FakeFirewall().Blocker(), spanish: true);
            var plain = Window(null);
            try
            {
                foreach (var grid in new[] { window.Rows, window.WebRows, window.WebBlockRows, window.NetworkRows, window.NetworkDetailRows })
                {
                    Assert.Single(Items(grid), item => item.Header as string == "Bloquear en el firewall…");
                    Assert.Single(Items(grid), item => item.Header as string == "Quitar mi bloqueo…");
                    Assert.Single(Items(grid), item => item.Header as string == "Analizar con IA…");
                }
                Assert.Equal(Items(plain.Rows).Length + 3, Items(window.Rows).Length);
                Assert.Equal(Items(plain.NetworkRows).Length + 2, Items(window.NetworkRows).Length);
            }
            finally
            {
                window.Close();
                plain.Close();
            }
            return Task.CompletedTask;
        });

    /// <summary>The store's reading is up to 15 minutes old, so the row is marked from the firewall as it was read after the write.</summary>
    [Fact]
    public Task AfterABlockTheRowIsMarkedAtOnceAndItsButtonOffersTheWayBack() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var firewall = new FakeFirewall();
            var window = Window(firewall.Blocker());
            var opened = new List<string>();
            window.ShowBlockWindow = confirmation =>
            {
                opened.Add((string)confirmation.Confirm.Content);
                // The confirmation's own work runs off this thread; the modal loop of a real window would wait the same way.
                var work = Run(confirmation);
                var frame = new System.Windows.Threading.DispatcherFrame();
                _ = work.ContinueWith(_ => frame.Continue = false, TaskScheduler.Default);
                System.Windows.Threading.Dispatcher.PushFrame(frame);
                work.GetAwaiter().GetResult();
                confirmation.Close();
            };
            try
            {
                window.Show();
                await window.LoadAsync();
                window.Rows.SelectedItem = window.Rows.Items.Cast<AttackSource>().Single(row => row.Address == Attacker);
                Assert.Equal(Visibility.Visible, window.BlockButton.Visibility);
                Assert.Equal("Block…", window.BlockButton.Content);

                window.BlockButton.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));

                Assert.Equal("WPShield block " + Attacker, Assert.Single(firewall.Rules).Name);
                Assert.Contains("2 failed logons", firewall.Rules[0].Description, StringComparison.Ordinal);
                var row = window.Rows.Items.Cast<AttackSource>().Single(item => item.Address == Attacker);
                Assert.True(row.Blocked);
                Assert.Equal("Blocked by you · WPShield block " + Attacker, row.Firewall);
                Assert.Equal("Remove my block…", window.BlockButton.Content);

                window.BlockButton.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));

                Assert.Empty(firewall.Rules);
                Assert.False(window.Rows.Items.Cast<AttackSource>().Single(item => item.Address == Attacker).Blocked);
                Assert.Equal(["Block in the firewall", "Remove the block"], opened);
            }
            finally
            {
                window.Close();
            }

            static async Task Run(BlockWindow confirmation)
            {
                await confirmation.LoadAsync();
                await confirmation.ApplyAsync();
            }
        });

    /// <summary>The store's snapshot can be older than what the desktop just read after a block: it must not unmark the row.</summary>
    [Fact]
    public Task AnOlderSnapshotNeverUndoesTheReadingTakenAfterABlock() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var window = Window(new FakeFirewall().Blocker());
            OperatorBlockIndex Reading(double minutesAgo, params FirewallRule[] rules)
            {
                var taken = FakeFirewall.Now.AddMinutes(-minutesAgo);
                return OperatorBlockIndex.From(FirewallBlocks.Read(new FirewallPolicy(FakeFirewall.Public, 0, 0, rules), null, taken), FakeFirewall.Now);
            }
            bool Blocked() => window.Rows.Items.Cast<AttackSource>().Single(row => row.Address == Attacker).Blocked;
            try
            {
                window.Show();
                await window.LoadAsync();
                window.TakeBlocks(Reading(0, FakeFirewall.Blocking("WPShield block " + Attacker, Attacker)));
                window.TakeBlocks(Reading(10));
                await window.LoadAsync();
                Assert.True(Blocked());

                // A newer snapshot is the truth again, whatever it says.
                window.TakeBlocks(Reading(-1));
                await window.LoadAsync();
                Assert.False(Blocked());
            }
            finally
            {
                window.Close();
            }
        });

    [Fact]
    public Task WithoutElevationTheDetailSaysWhyItCannotBlock() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var window = Window(new FakeFirewall().Blocker(elevated: false), spanish: true);
            try
            {
                window.Show();
                await window.LoadAsync();
                window.Rows.SelectedItem = window.Rows.Items.Cast<AttackSource>().First();

                Assert.False(window.BlockButton.IsEnabled);
                Assert.Contains("administrador", (string)window.BlockButton.ToolTip, StringComparison.Ordinal);
            }
            finally
            {
                window.Close();
            }
        });

    /// <summary>"3" told the operator nothing: the column says what was attacked, and "RDP" only when Remote Desktop's own log confirms it.</summary>
    [Fact]
    public Task TheTypeColumnSaysWhatWasAttacked() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var window = Window(null, spanish: true);
            try
            {
                window.Show();
                await window.LoadAsync();

                var types = window.Rows.Items.Cast<AttackSource>().ToDictionary(row => row.Address, row => row.Type);
                Assert.Equal("RDP o SMB", types[Attacker]);
                Assert.Equal("SQL", types["198.51.100.4"]);
                Assert.Equal("Type", ((System.Windows.Data.Binding)((DataGridTextColumn)window.Rows.Columns[6]).Binding).Path.Path);
            }
            finally
            {
                window.Close();
            }
        });

    [Theory]
    [InlineData("3", "RDP or SMB", "RDP o SMB")]
    [InlineData("RDP", "RDP", "RDP")]
    [InlineData("RDP, 3", "RDP, network", "RDP, red")]
    [InlineData("SQL, 8, 2, 9", "SQL, IIS basic, Local, Type 9", "SQL, IIS básica, Local, Tipo 9")]
    [InlineData("", "", "")]
    [InlineData("—", "—", "—")]
    public void TheTypeIsWordedForTheOperator(string tokens, string english, string spanish)
    {
        Assert.Equal(english, AttacksWindow.TypeText(tokens, spanish: false));
        Assert.Equal(spanish, AttacksWindow.TypeText(tokens, spanish: true));
    }
}
