using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using WPShield.Cli.Analyst;
using WPShield.Cli.Host;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;

namespace WPShield.Desktop.Demo;

internal static class Screenshots
{
    private const int Width = 1440;
    private const int Height = 900;
    private const int Dpi = 96;
    private static readonly string[] Languages = ["en", "es"];
    private static readonly string[] Views = ["command-center", "attacks", "block", "web", "web-sites", "web-routes", "web-block", "web-apply", "web-automatic", "web-task", "protection", "settings", "audit-references", "analyst"];
    private static readonly TimeProvider Clock = new DemoClock();

    internal static readonly IReadOnlyList<string> Filenames =
        Languages.SelectMany(language => Views.Select(view => $"{view}-{language}.png")).ToArray();

    internal static async Task RenderAsync(DemoWorkspace workspace, string store, string audit)
    {
        foreach (var language in Languages)
        {
            var spanish = language == "es";
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US");
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture;
            string Output(string view) => workspace.FilePath($"{view}-{language}.png");

            var settings = new DemoSettings(store);
            var automatic = new WebAutomaticSwitch(store, () => true, () => @"WPSHIELD-LAB\operator");
            var center = new CommandCenterView(spanish, new CommandCenterStore(store, () => true).Read, Clock.GetUtcNow);
            await Capture(new ListenerWindow(spanish, center), Output("command-center"), async () =>
            {
                await center.LoadAsync();
                RequireContent(center.ProblemBox.Visibility == Visibility.Collapsed && center.Tiles.Items.Count == 8, "Command center");
            });

            AttacksWindow Attacks() => new(spanish, DemoData.RecentLogons, (_, _) => new NoWatch(),
                new EvidenceAttackStore(store, () => true), settings, new EvidenceWebStore(store, () => true, Clock.GetUtcNow,
                    () => (DemoData.FirewallRules, null), DemoData.Protection), Clock, blocker: DemoFirewall.Blocker(Clock), automatic: automatic);
            var attacks = Attacks();
            await Capture(attacks, Output("attacks"), async () =>
            {
                await attacks.LoadAsync();
                RequireContent(attacks.Rows.HasItems, "Attacks");
            });
            // What the right-click opens: one address ready, one refused because its network is blocked already.
            var confirmation = new BlockWindow(spanish, DemoFirewall.Blocker(Clock),
                [.. new[] { "203.0.113.22", "198.51.100.41" }.Select(address => new BlockRequest(address, Logons: 412, First: DemoData.Now.AddDays(-6), Last: DemoData.Now.AddMinutes(-9)))], removing: false);
            await Capture(confirmation, Output("block"), async () =>
            {
                await confirmation.LoadAsync();
                RequireContent(confirmation.Confirm.IsEnabled, "Block");
            }, 640, 420);
            var web = Attacks();
            await Capture(web, Output("web"), async () =>
            {
                await web.LoadAsync();
                web.OpenWebView();
                await web.LoadWebAsync();
                RequireContent(web.WebRows.HasItems, "Web");
            });
            var sites = Attacks();
            await Capture(sites, Output("web-sites"), async () =>
            {
                await sites.LoadAsync();
                sites.OpenWebView();
                sites.WebSitesMode.IsChecked = true;
                await sites.LoadWebAsync();
                RequireContent(sites.SiteRows.HasItems, "Attacks by site");
            });
            var failing = Attacks();
            await Capture(failing, Output("web-routes"), async () =>
            {
                await failing.LoadAsync();
                failing.OpenWebView();
                failing.WebRoutesMode.IsChecked = true;
                await failing.LoadWebAsync();
                RequireContent(failing.RouteRows.HasItems, "Failing routes");
            });
            var block = Attacks();
            await Capture(block, Output("web-block"), async () =>
            {
                await block.LoadAsync();
                block.OpenWebBlockView();
                await block.LoadWebBlockAsync();
                RequireContent(block.WebBlockRows.HasItems, "Web block list");
            });
            // What Apply now opens: addresses that enter, and one blocked long enough ago to leave.
            WebRuleWindow Apply() => new(spanish, DemoFirewall.Blocker(Clock), new EvidenceWebStore(store, () => true, Clock.GetUtcNow,
                () => (DemoData.FirewallRules, null), DemoData.Protection).ReadBlockList, automatic);
            var apply = Apply();
            await Capture(apply, Output("web-apply"), async () =>
            {
                await apply.LoadAsync();
                RequireContent(apply.Confirm.IsEnabled && apply.Changes.Items.Count == 3, "Apply the web block list");
            }, 640, 640);
            // The same window with the automatic refresh ticked: the sites and what to check come first. Nothing is stored.
            var refresh = Apply();
            await Capture(refresh, Output("web-automatic"), async () =>
            {
                await refresh.LoadAsync();
                refresh.AutomaticChoice.IsChecked = true;
                RequireContent(refresh.Confirm.IsEnabled && refresh.Changes.Items.Count > 3 && !automatic.IsOn(), "Turn the automatic refresh on");
            }, 640, 760);
            // Once it is on: the line that creates the scheduled task, over a program only administrators can change (ADR 0016,
            // amendment 1). The switch lives in a store of its own, so no other view sees it on; the task is read from nowhere.
            var onPath = workspace.FilePath($"web-task-{language}.db");
            using (EvidenceStore.OpenForWriting(onPath))
            {
            }
            var on = new WebAutomaticSwitch(onPath, () => true, () => @"WPSHIELD-LAB\operator");
            on.Turn(true);
            const string Program = @"C:\Program Files\WPShield Desktop\WPShield.Desktop.exe";
            var task = new WebRuleWindow(spanish, DemoFirewall.Blocker(Clock), new EvidenceWebStore(store, () => true, Clock.GetUtcNow,
                () => (DemoData.FirewallRules, null), DemoData.Protection).ReadBlockList, on,
                () => new(Program, new(WebRefreshTaskText.SafeFolder), new(TaskFound.Missing)));
            await Capture(task, Output("web-task"), async () =>
            {
                await task.LoadAsync();
                RequireContent(task.TaskCommandRow.Visibility == Visibility.Visible && task.TaskCommand.Text == WebRefreshTask.Create(Program), "Scheduled task");
            }, 640, 760);

            var protection = new ProtectionWindow(spanish, new EvidenceProtectionStore(store, () => true),
                () => new ServiceReading(ServiceState.Running), () => { }, () => { }, Clock);
            await Capture(protection, Output("protection"), async () =>
            {
                await protection.LoadAsync();
                RequireContent(protection.Rows.HasItems, "Protection");
            });

            var configuration = new SettingsWindow(spanish, settings,
                () => new OwnConnection("203.0.113.27", OwnConnection.ThisSession, ["203.0.113.27"],
                    "203.0.113.27", null, null, DemoData.Now), NoAnalystKeys.Instance, DefenseSettings.Allow, Clock,
                account: @"WPSHIELD-LAB\operator");
            await Capture(configuration, Output("settings"), async () =>
            {
                await configuration.LoadAsync();
                RequireContent(configuration.Snapshot?.Read == true, "Settings");
            });

            var references = new AuditReferenceWindow(spanish, _ => { });
            await Capture(references, Output("audit-references"), async () =>
            {
                await references.LoadSnapshotAsync(audit);
                RequireContent(references.Entries.HasItems, "Audit references");
            });
            var analyst = new AnalystWindow(spanish, AnalystDemo.Service(store, spanish, Clock), copyAnswer: _ => { });
            await Capture(analyst, Output("analyst"), async () =>
            {
                await analyst.LoadAsync();
                analyst.FreeBox.Text = AnalystDemo.Question(spanish);
                await analyst.PreviewReady;
                analyst.ConsentBox.IsChecked = true;
                await analyst.SendAsync();
                RequireContent(analyst.Transcript.Items.Count > 0, "Analyst");
            });
        }
    }

    private static async Task Capture(Window window, string path, Func<Task> load, int width = Width, int height = Height)
    {
        // Render the root visual only. A transparent, non-activating window gives WPF its normal
        // Loaded events and templates without capturing any pixels or chrome from the desktop.
        var content = (FrameworkElement)window.Content;
        window.Content = null;
        var surface = new Border
        {
            Child = content,
            Background = window.Background,
            Width = width,
            Height = height,
            Language = XmlLanguage.GetLanguage(CultureInfo.CurrentUICulture.Name)
        };
        TextOptions.SetTextRenderingMode(surface, TextRenderingMode.Grayscale);
        // A canvas keeps the surface at design size on smaller monitors without detaching WPF templates.
        // It is not hit-testable: the window is shown, if transparently, so wherever the pointer happens to
        // rest would otherwise draw a hover border or a highlighted row into the capture.
        var host = new Canvas { IsHitTestVisible = false };
        host.Children.Add(surface);
        window.Content = host;
        window.SizeToContent = SizeToContent.Manual;
        window.Width = width;
        window.Height = height;
        window.WindowStyle = WindowStyle.None;
        window.ResizeMode = ResizeMode.NoResize;
        window.ShowActivated = false;
        window.ShowInTaskbar = false;
        window.Opacity = 0;
        try
        {
            window.Show();
            await load();
            await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
            var bitmap = new RenderTargetBitmap(width, height, Dpi, Dpi, PixelFormats.Pbgra32);
            bitmap.Render(surface);
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(new FormatConvertedBitmap(bitmap, PixelFormats.Bgr24, null, 0)));
            using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            encoder.Save(output);
        }
        finally { window.Close(); }
    }

    private static void RequireContent(bool loaded, string view)
    {
        if (!loaded) throw new InvalidOperationException($"{view} did not load the synthetic evidence.");
    }

    private sealed class DemoClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DemoData.Now;
    }

    private sealed class NoWatch : IDisposable
    {
        public void Dispose() { }
    }

    // The actual temporary directory may contain a user's name. The Settings subtitle reads
    // Path, while queries still open the private synthetic database through the normal reader.
    private sealed class DemoSettings(string path) : ISettingsStore
    {
        private readonly EvidenceSettingsStore inner = new(path, () => true, () => "demo-operator");

        public string Path => "demo-evidence.db";
        public IReadOnlyDictionary<string, SettingDefinition> Catalog => inner.Catalog;
        public SettingsSnapshot Read() => inner.Read();
        public IReadOnlyList<SettingChange> History(string key) => inner.History(key);
        public SettingChange Save(string key, string json, string reason, SettingStamp loaded) => throw new NotSupportedException();
        public SettingChange Reset(string key, string reason, SettingStamp loaded) => throw new NotSupportedException();
    }
}
