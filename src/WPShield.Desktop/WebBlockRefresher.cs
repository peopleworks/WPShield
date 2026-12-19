using WPShield.Cli;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>What the last automatic refresh found or did, and the totals since this program opened.</summary>
/// <param name="On">Whether the operator's switch was on, or <see langword="null"/> when it could not be read: unknown is never off.</param>
/// <param name="Error">Why there is no outcome, as a code: the switch could not be read, or the refresh itself failed.</param>
/// <param name="Proved">When the rule was last read to hold exactly the list, or <see langword="null"/> if it has not been.</param>
/// <param name="Entered">Addresses put into the rule since <paramref name="Since"/>.</param>
/// <param name="Left">Addresses taken out of it since then.</param>
internal sealed record WebRefreshReading(DateTimeOffset Since, DateTimeOffset At, bool? On, WebRuleOutcome? Outcome = null, string? Error = null,
    DateTimeOffset? Proved = null, long Entered = 0, long Left = 0);

/// <summary>
/// Keeps the <c>WPShield web</c> rule up to date while the desktop is open as administrator (ADR 0016, stage 1): every 15
/// minutes it asks whether the operator's switch is on and, if it is, runs the same checks and write as <b>Apply now…</b>.
/// The scheduled task runs <see cref="Run"/> once, with no window, while the desktop is closed (amendment 1).
/// </summary>
/// <remarks>
/// <para>
/// <b>It can do one thing.</b> It is given a function that refreshes the web rule, not the class that blocks addresses, so
/// nothing here can create, change or remove any other rule.
/// </para>
/// <para>
/// <b>It belongs to the program, not to a window.</b> It runs with every window minimised and with the Remote Desktop session
/// disconnected, and it never shows a dialog: what happened is in <see cref="Last"/>, which the command center shows.
/// </para>
/// </remarks>
internal sealed class WebBlockRefresher(Func<bool> on, Func<WebRuleOutcome> refresh, TimeProvider clock) : IDisposable
{
    internal static readonly TimeSpan Every = WebBlockRule.RefreshEvery;

    /// <summary>How long closing the program waits for a write under way: ending between two of its steps would lose the rule.</summary>
    private static readonly TimeSpan Finish = TimeSpan.FromSeconds(30);

    private readonly CancellationTokenSource stop = new();
    private readonly DateTimeOffset since = clock.GetUtcNow();
    private Task? loop;
    private volatile WebRefreshReading? last;

    internal static WebBlockRefresher ForThisHost()
    {
        var blocker = FirewallBlocker.ForThisHost();
        var store = new EvidenceWebStore(WPShield.Evidence.EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, () => DateTimeOffset.UtcNow,
            ProposalsCommand.ReadFirewallRules, WPShield.SecurityMonitor.HostProbes.Protection);
        return new(WebAutomaticSwitch.ForThisHost().IsOn, () => blocker.RefreshWeb(store.ReadBlockList), TimeProvider.System);
    }

    /// <summary>The last refresh, or <see langword="null"/> before the first one ends.</summary>
    internal WebRefreshReading? Last => last;

    /// <summary>Refreshes now and then every <see cref="Every"/>, until it is disposed.</summary>
    internal void Start() => loop ??= Task.Run(LoopAsync);

    private async Task LoopAsync()
    {
        using var timer = new PeriodicTimer(Every, clock);
        try
        {
            do Run();
            while (await timer.WaitForNextTickAsync(stop.Token).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // The program is closing.
        }
    }

    /// <summary>One refresh. Whatever goes wrong becomes the reading: nobody may be there to close a dialog.</summary>
    internal void Run()
    {
        var at = clock.GetUtcNow();
        var before = last ?? new(since, at, null);
        try
        {
            if (!on())
            {
                last = new(since, at, false, Proved: before.Proved, Entered: before.Entered, Left: before.Left);
                return;
            }
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            last = before with { At = at, On = null, Outcome = null, Error = Code(exception) };
            return;
        }
        try
        {
            var outcome = refresh();
            var done = outcome.Status == BlockStatus.Done;
            last = before with
            {
                At = at,
                On = true,
                Outcome = outcome,
                Error = null,
                Proved = done || outcome.Plan is { Problem: null, Current: true } ? at : before.Proved,
                Entered = before.Entered + (done ? outcome.Plan.Added.Count : 0),
                Left = before.Left + (done ? outcome.Plan.Leaving.Count : 0)
            };
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            last = before with { At = at, On = true, Outcome = null, Error = Code(exception) };
        }
    }

    private static string Code(Exception exception) =>
        exception is EvidenceAccessException access ? access.Problem.ToString() : exception.GetType().Name;

    public void Dispose()
    {
        stop.Cancel();
        try
        {
            loop?.Wait(Finish);
        }
        catch (AggregateException)
        {
            // It ended by itself already; there is nothing left to wait for.
        }
        if (loop is null or { IsCompleted: true }) stop.Dispose();
    }
}
