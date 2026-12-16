using System.Runtime.CompilerServices;

namespace WPShield.Desktop;

/// <summary>
/// The desktop's entry point. With <see cref="ScheduledRefresh.Argument"/> it is the scheduled refresh of the web list and
/// nothing else: no window, no WPF, one refresh and an exit code (ADR 0016, amendment 1).
/// </summary>
internal static class Program
{
    [STAThread]
    private static int Main(string[] args) =>
        args.Contains(ScheduledRefresh.Argument, StringComparer.Ordinal) ? ScheduledRefresh.Run() : Windows();

    /// <summary>The program with its windows. Kept apart so that the scheduled run never loads them.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int Windows()
    {
        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}
