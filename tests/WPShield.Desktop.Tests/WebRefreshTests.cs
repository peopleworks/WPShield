using System.Net;
using System.Windows;
using System.Windows.Controls.Primitives;
using WPShield.Cli;
using WPShield.Cli.Host;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// ADR 0016, stage 1: the web list that keeps itself up to date, over a firewall in memory. Nobody is looking when it runs,
/// so most of these are about when it must write nothing. Documentation addresses only.
/// </summary>
public sealed class WebRefreshTests
{
    private const string Old = FirewallWebRuleTests.Old;
    private const string Both = FirewallWebRuleTests.Both;
    private const string New = FirewallWebRuleTests.New;
    private static readonly DateTimeOffset Now = FakeFirewall.Now;

    /// <summary>The rule as WPShield left it: these addresses, and a description that says so.</summary>
    internal static FirewallRule Made(string[] addresses, bool enabled = true) =>
        new(enabled, true, false, 6, "80,443", string.Join(",", addresses.Select(address => address + "/255.255.255.255")), int.MaxValue, null,
            WebBlockRule.Name, Group: ProposalCommands.Group, Description: ProposalCommands.WebDescription(addresses, Now.AddDays(-1), 90, 7));

    internal static Func<ProposalsCommand.WebBlockView> Listed(params string[] addresses) => () => View(addresses);

    private static ProposalsCommand.WebBlockView View(string[] addresses, bool recording = true) => new(new(Now, Now.AddDays(-7), WebBlockOptions.Default,
        [.. addresses.Select(address => new WebBlockEntry(address, WebBlockStates.Listed, null, 4, 3, 2, Now.AddDays(-1), Now.AddHours(-1), ["EXPOSE-PATH-001"], false))],
        [new EvidenceCoverage("iis-w3svc9", Now.AddDays(-7), Now.AddDays(-6), "unavailable", "synthetic")], false)
    { Recording = recording }, null, null);

    /// <summary>One refresh over a real firewall, for the test that runs only on a disposable computer.</summary>
    internal static WebRuleOutcome LiveRefresh(FirewallBlocker real, string[] addresses) => real.RefreshWeb(Listed(addresses));

    internal static void LiveFirewallRefresh(FirewallBlocker real, string[] addresses, Func<FirewallRule> read)
    {
        Assert.True(WebBlockRule.Untouched(read()), "The rule the script made is not known as WPShield's: " + read());
        var outcome = LiveRefresh(real, addresses);
        Assert.Equal((null, BlockStatus.Done, null), (outcome.Plan.Problem, outcome.Status, outcome.Error));
        Assert.True(WebBlockRule.Untouched(read()) && WebBlockRule.HoldsExactly(read().RemoteAddresses, addresses));
        Assert.True(LiveRefresh(real, addresses).Plan.Current);
    }

    private static string[] Many(int count) => [.. Enumerable.Range(0, count).Select(i => $"198.18.{i / 250}.{i % 250 + 1}")];

    private static FirewallRule Web(FakeFirewall firewall) => Assert.Single(firewall.Rules, WebBlockRule.Is);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ItPutsInWhoEntersTakesOutWhoLeavesAndKeepsTheSwitch(bool enabled)
    {
        var firewall = new FakeFirewall { Rules = { Made([Old, Both], enabled) } };

        var outcome = firewall.Blocker().RefreshWeb(Listed(Both, New));

        Assert.Equal((BlockStatus.Done, null), (outcome.Status, outcome.Error));
        Assert.Equal([New], outcome.Plan.Added);
        Assert.Equal([Old], outcome.Plan.Leaving);
        var rule = Web(firewall);
        Assert.Equal(enabled, rule.Enabled);
        Assert.True(WebBlockRule.HoldsExactly(rule.RemoteAddresses, [Both, New]));
        // So the next refresh still knows the rule as its own.
        Assert.True(WebBlockRule.Untouched(rule));
    }

    [Fact]
    public void NothingIsWrittenWhenNothingChanged()
    {
        var firewall = new FakeFirewall { Rules = { Made([Old, Both]) } };

        var outcome = firewall.Blocker().RefreshWeb(Listed(Both, Old));

        Assert.Equal((BlockStatus.Skipped, true), (outcome.Status, outcome.Plan.Current));
        Assert.Empty(firewall.Writes);
    }

    public static TheoryData<string> Doubts => ["not-elevated", "settings", "firewall", "list", "empty", "several", "outbound", "allow",
        "missing", "everybody", "earlier-version", "by-hand", "ports", "not-recording", "flood", "logons", "sessions"];

    /// <summary>Everything the confirmation refuses, and everything it would have shown to a person: the last list stays as it was.</summary>
    [Theory]
    [MemberData(nameof(Doubts))]
    public void WithADoubtNothingIsWritten(string doubt)
    {
        var made = Made([Old, Both]);
        var firewall = new FakeFirewall { Rules = { made } };
        var blocker = firewall.Blocker();
        var list = Listed(Both, New);
        FirewallRule[] rules = [made];
        WebRuleProblem expected;
        switch (doubt)
        {
            case "not-elevated":
                blocker = firewall.Blocker(elevated: false);
                expected = WebRuleProblem.NotElevated;
                break;
            case "settings":
                blocker = firewall.Blocker(settings: () => throw new EvidenceAccessException(EvidenceProblem.Unreadable, "synthetic"));
                expected = WebRuleProblem.SettingsUnreadable;
                break;
            case "firewall":
                firewall.Problem = "firewall-rule-bound";
                expected = WebRuleProblem.FirewallUnreadable;
                break;
            case "list":
                list = () => throw new InvalidOperationException("synthetic");
                expected = WebRuleProblem.ListUnreadable;
                break;
            case "empty":
                list = Listed();
                expected = WebRuleProblem.NothingListed;
                break;
            case "several":
                rules = [made, Made([New]) with { Name = "wpshield WEB" }];
                expected = WebRuleProblem.SeveralRules;
                break;
            case "outbound":
                rules = [made with { Inbound = false }];
                expected = WebRuleProblem.NotABlock;
                break;
            case "allow":
                rules = [made with { Allow = true }];
                expected = WebRuleProblem.NotABlock;
                break;
            case "missing":
                rules = [];
                expected = WebRuleProblem.NoRule;
                break;
            case "everybody":
                rules = [made with { RemoteAddresses = "*" }];
                expected = WebRuleProblem.EveryAddress;
                break;
            case "earlier-version":
                rules = [FirewallWebRuleTests.Held()];
                expected = WebRuleProblem.ChangedByHand;
                break;
            case "by-hand":
                rules = [made with { RemoteAddresses = made.RemoteAddresses + ",198.51.100.99" }];
                expected = WebRuleProblem.ChangedByHand;
                break;
            case "ports":
                rules = [made with { LocalPorts = "80" }];
                expected = WebRuleProblem.ChangedByHand;
                break;
            case "not-recording":
                list = () => View([Both, New], recording: false);
                expected = WebRuleProblem.NotRecording;
                break;
            case "sessions":
                list = () => View([]) with { Unchecked = true };
                expected = WebRuleProblem.ProtectionUnreadable;
                break;
            case "flood":
                list = Listed([Old, Both, .. Many(FirewallBlocker.MaxAddedAlone + 1)]);
                expected = WebRuleProblem.TooManyNew;
                break;
            default:
                blocker = firewall.Blocker(logons: RemoteDesktopLogons.Unusable("log-too-short"));
                expected = WebRuleProblem.LogonsUnknown;
                break;
        }
        firewall.Rules.Clear();
        firewall.Rules.AddRange(rules);

        var outcome = blocker.RefreshWeb(list);

        Assert.Equal((BlockStatus.Skipped, expected, true), (outcome.Status, outcome.Plan.Problem, outcome.Kept));
        Assert.Empty(firewall.Writes);
        Assert.Equal(rules, firewall.Rules);
        // And the operator is told, in words, never with a code alone.
        foreach (var spanish in new[] { false, true })
        {
            var line = new WebRuleText(spanish).Refresh(true, new(Now, Now, true, outcome), Now);
            Assert.Equal(expected == WebRuleProblem.NothingListed, line.Alert is null);
            Assert.NotEqual(CommandTone.Green, line.Tone);
            Assert.DoesNotContain(expected.ToString(), line.Help, StringComparison.Ordinal);
        }
    }

    /// <summary>What stops the refresh does not stop the person: the confirmation still repairs the rule or shows the flood.</summary>
    [Fact]
    public void TheConfirmationStillDoesWhatTheRefreshWillNot()
    {
        string[] flood = [Old, Both, .. Many(FirewallBlocker.MaxAddedAlone + 1)];
        Assert.True(new FakeFirewall { Rules = { Made([Old, Both]) } }.Blocker().PlanWeb(Listed(flood)).Ready);
        Assert.True(new FakeFirewall().Blocker().PlanWeb(Listed(New)).Ready);
        Assert.True(new FakeFirewall { Rules = { Made([Old]) with { RemoteAddresses = "*" } } }.Blocker().PlanWeb(Listed(New)).Ready);
        Assert.True(new FakeFirewall { Rules = { FirewallWebRuleTests.Held() } }.Blocker().PlanWeb(() => View([New], recording: false)).Ready);
    }

    [Fact]
    public void TheBrakeLetsThroughExactlyItsLimit()
    {
        var firewall = new FakeFirewall { Rules = { Made([Old]) } };
        var blocker = firewall.Blocker();

        var over = blocker.RefreshWeb(Listed([Old, .. Many(FirewallBlocker.MaxAddedAlone + 1)]));
        Assert.Equal((WebRuleProblem.TooManyNew, "201"), (over.Plan.Problem, over.Plan.ProblemDetail));

        Assert.Equal(BlockStatus.Done, blocker.RefreshWeb(Listed([Old, .. Many(FirewallBlocker.MaxAddedAlone)])).Status);
        Assert.Equal(FirewallBlocker.MaxAddedAlone + 1, WebBlockRule.Named(Web(firewall).RemoteAddresses).Count);
    }

    /// <summary>It may be the operator's own address: it stays out until a person puts it in, and the rest of the list goes ahead.</summary>
    [Fact]
    public void AnAddressSomebodyLoggedOnFromWaitsForAPerson()
    {
        var firewall = new FakeFirewall { Rules = { Made([Both]) } };
        var blocker = firewall.Blocker(logons: RemoteDesktopLogons.Of([IPAddress.Parse(Old), IPAddress.Parse(Both)], []));

        var outcome = blocker.RefreshWeb(Listed(Old, Both, New));

        Assert.Equal(BlockStatus.Done, outcome.Status);
        Assert.Equal([Old], outcome.Plan.HeldBack);
        Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [Both, New]));
        var line = new WebRuleText(false).Refresh(true, new(Now, Now, true, outcome), Now);
        Assert.Contains(Old, line.Alert, StringComparison.Ordinal);
        Assert.Contains("password", line.Alert, StringComparison.Ordinal);

        // With nothing else to change it still says so, and it does not write the same list again.
        firewall.Writes.Clear();
        outcome = blocker.RefreshWeb(Listed(Old, Both, New));
        Assert.Equal((BlockStatus.Skipped, true), (outcome.Status, outcome.Plan.Current));
        Assert.Equal([Old], outcome.Plan.HeldBack);
        Assert.Empty(firewall.Writes);

        // A person puts it in, and from then on the refresh leaves it there.
        Assert.Equal(BlockStatus.Done, blocker.ApplyWeb(blocker.PlanWeb(Listed(Old, Both, New)), Listed(Old, Both, New)).Status);
        outcome = blocker.RefreshWeb(Listed(Old, Both, New));
        Assert.True(outcome.Plan.Current);
        Assert.Empty(outcome.Plan.HeldBack);
    }

    /// <summary>
    /// A server that has been up for months may not hold every logon since it started. What matters here is the list's own
    /// days, so a log that covers them lets the refresh work, and one that does not stops it.
    /// </summary>
    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    public void AShortLogIsEnoughWhenItCoversTheDaysOfTheList(int minutesLate, bool enough)
    {
        var firewall = new FakeFirewall { Rules = { Made([Both]) } };
        var blocker = firewall.Blocker(logons: RemoteDesktopLogons.Short("log-too-short", [IPAddress.Parse(Old)], Now.AddDays(-7).AddMinutes(minutesLate)));

        var outcome = blocker.RefreshWeb(Listed(Old, Both, New));

        Assert.Equal(enough ? null : WebRuleProblem.LogonsUnknown, outcome.Plan.Problem);
        Assert.Equal(enough ? [Old] : [], outcome.Plan.HeldBack);
        Assert.Equal(enough, WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [Both, New]));
        // A person is still told that the whole of it is not known.
        Assert.Equal("log-too-short", firewall.Blocker(logons: RemoteDesktopLogons.Short("log-too-short", [], Now.AddDays(-30))).PlanWeb(Listed("203.0.113.99")).LogonsUnknown);
    }

    /// <summary>Between the look and the write the world can change, and the second look is the one that counts.</summary>
    [Fact]
    public void TheChecksRunAgainJustBeforeWriting()
    {
        var firewall = new FakeFirewall { Rules = { Made([Old]) } };
        firewall.OnRead = read =>
        {
            if (read == 2) firewall.Rules[0] = firewall.Rules[0] with { RemoteAddresses = firewall.Rules[0].RemoteAddresses + ",198.51.100.99" };
        };

        Assert.Equal(WebRuleProblem.ChangedByHand, firewall.Blocker().RefreshWeb(Listed(Old, New)).Plan.Problem);
        Assert.Empty(firewall.Writes);
    }

    /// <summary>A list that did not stick is never left half done, and the earlier one comes back still known as WPShield's.</summary>
    [Fact]
    public void AfterAFailureTheEarlierListIsBackAndTheNextRefreshCanTryAgain()
    {
        var firewall = new FakeFirewall { Rules = { Made([Old]) } };
        firewall.KeepWeb.Add(_ => null);
        firewall.KeepWeb.Add(rule => rule);
        var blocker = firewall.Blocker();

        var outcome = blocker.RefreshWeb(Listed(Old, New));
        Assert.Equal((BlockStatus.Failed, true), (outcome.Status, outcome.Restored));
        Assert.Equal(CommandTone.Red, new WebRuleText(false).Refresh(true, new(Now, Now, true, outcome), Now).Tone);

        Assert.Equal(BlockStatus.Done, blocker.RefreshWeb(Listed(Old, New)).Status);
        Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [Old, New]));
    }

    /// <summary>A rule made before the fingerprint existed holds the right list, and turning the refresh on still has to mark it.</summary>
    [Fact]
    public void TurningItOnMarksARuleThatAlreadyHoldsTheList()
    {
        var firewall = new FakeFirewall { Rules = { FirewallWebRuleTests.Held(enabled: false) } };
        var blocker = firewall.Blocker();
        var plan = blocker.PlanWeb(Listed(Old, Both));
        Assert.Equal((true, false), (plan.Current, plan.Untouched));

        Assert.Equal(BlockStatus.Skipped, blocker.ApplyWeb(plan, Listed(Old, Both)).Status);
        Assert.Empty(firewall.Writes);

        Assert.Equal(BlockStatus.Done, blocker.ApplyWeb(plan, Listed(Old, Both), mark: true).Status);
        Assert.True(WebBlockRule.Untouched(Web(firewall)));
        Assert.False(Web(firewall).Enabled);
        // Marked once is enough.
        firewall.Writes.Clear();
        Assert.Equal(BlockStatus.Skipped, blocker.ApplyWeb(blocker.PlanWeb(Listed(Old, Both)), Listed(Old, Both), mark: true).Status);
        Assert.Empty(firewall.Writes);
    }

    /// <summary>Two windows never write the rule at once, and one that died holding the turn does not stop the rest for ever.</summary>
    [Fact]
    public void OnlyOneWindowWritesTheRuleAtATime()
    {
        var name = "WPShield.Tests." + Guid.NewGuid().ToString("N");
        var firewall = new FakeFirewall { Rules = { Made([Old]) } };
        var blocker = firewall.Blocker(turn: name);
        using var taken = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        using var held = new Mutex(false, name);
        var other = new Thread(() =>
        {
            held.WaitOne();
            taken.Set();
            release.Wait();
            // It ends without giving the turn back, like a program that was closed by force.
        });
        other.Start();
        taken.Wait();
        try
        {
            Assert.Equal(WebRuleProblem.Busy, blocker.RefreshWeb(Listed(Old, New)).Plan.Problem);
            Assert.Equal(WebRuleProblem.Busy, blocker.ApplyWeb(blocker.PlanWeb(Listed(Old, New)), Listed(Old, New)).Plan.Problem);
            Assert.Empty(firewall.Writes);
        }
        finally
        {
            release.Set();
            other.Join();
        }

        Assert.Equal(BlockStatus.Done, blocker.RefreshWeb(Listed(Old, New)).Status);
        Assert.Equal(BlockStatus.Done, blocker.RefreshWeb(Listed(Old)).Status);
    }

    [Fact]
    public void WithTheSwitchOffTheFirewallIsNotEvenRead()
    {
        var refreshed = 0;
        using var refresher = new WebBlockRefresher(() => false, () => { refreshed++; throw new InvalidOperationException(); }, FakeFirewall.Clock);

        refresher.Run();

        Assert.Equal((false, 0), (refresher.Last!.On, refreshed));
        Assert.Equal(CommandTone.Grey, new WebRuleText(false).Refresh(false, refresher.Last, Now).Tone);
    }

    /// <summary>A switch nobody could read is not off, and a refresh that broke is said: neither opens a dialog or ends the loop.</summary>
    [Fact]
    public void WhateverGoesWrongBecomesTheReading()
    {
        var firewall = new FakeFirewall { Rules = { Made([Old]) } };
        var blocker = firewall.Blocker();
        Func<bool> on = () => true;
        Func<WebRuleOutcome> refresh = () => blocker.RefreshWeb(Listed(Old, New));
        using var refresher = new WebBlockRefresher(() => on(), () => refresh(), FakeFirewall.Clock);

        refresher.Run();
        Assert.Equal((true, 1L, 0L, (DateTimeOffset?)Now), (refresher.Last!.On, refresher.Last.Entered, refresher.Last.Left, refresher.Last.Proved));

        on = () => throw new EvidenceAccessException(EvidenceProblem.Unreadable, "synthetic");
        refresher.Run();
        Assert.Equal((null, "Unreadable", 1L), (refresher.Last!.On, refresher.Last.Error, refresher.Last.Entered));
        Assert.Contains("could not run", new WebRuleText(false).Refresh(true, refresher.Last, Now).Alert, StringComparison.Ordinal);

        on = () => true;
        refresh = () => throw new InvalidOperationException("synthetic");
        refresher.Run();
        Assert.Equal((true, "InvalidOperationException", null), (refresher.Last!.On, refresher.Last.Error, refresher.Last.Outcome));

        refresh = () => blocker.RefreshWeb(Listed(New));
        refresher.Run();
        Assert.Equal((1L, 1L, null), (refresher.Last!.Entered, refresher.Last.Left, refresher.Last.Error));
    }

    /// <summary>Closing the program in the middle of a write waits for it: between two of its steps there is no rule at all.</summary>
    [Fact]
    public async Task ClosingWaitsForTheWriteUnderWay()
    {
        using var started = new ManualResetEventSlim();
        using var finish = new ManualResetEventSlim();
        var finished = false;
        var firewall = new FakeFirewall { Rules = { Made([Old]) } };
        var refresher = new WebBlockRefresher(() => true, () =>
        {
            started.Set();
            finish.Wait();
            finished = true;
            return firewall.Blocker().RefreshWeb(Listed(Old));
        }, TimeProvider.System);
        refresher.Start();
        Assert.True(started.Wait(TimeSpan.FromSeconds(30)));

        var closing = Task.Run(refresher.Dispose);
        await Task.Delay(100);
        Assert.False(closing.IsCompleted);
        finish.Set();
        await closing.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.True(finished);
        Assert.NotNull(refresher.Last);
    }

    /// <summary>On is not the same as working: only a recent refresh that proved the rule is green.</summary>
    [Theory]
    [InlineData(false, "On · checked 14:00 UTC", "On · not checked yet", "Needs you", "On, but the rule is OFF")]
    [InlineData(true, "Encendido · 14:00 UTC", "Encendido · sin comprobar", "Te necesita", "Encendido; regla APAGADA")]
    public void TheCommandCenterSaysWhatTheLastRefreshDid(bool spanish, string working, string notYet, string needsYou, string ruleOff)
    {
        var text = new WebRuleText(spanish);
        var blocker = new FakeFirewall { Rules = { Made([Old]) } }.Blocker();
        var reading = new WebRefreshReading(Now.AddHours(-3), Now, true, blocker.RefreshWeb(Listed(Old)), Proved: Now, Entered: 12, Left: 3);

        Assert.Equal((working, CommandTone.Green, null), (text.Refresh(true, reading, Now).Value, text.Refresh(true, reading, Now).Tone, text.Refresh(true, reading, Now).Alert));
        Assert.Contains("12", text.Refresh(true, reading, Now).Help, StringComparison.Ordinal);
        Assert.Equal(notYet, text.Refresh(true, null, Now).Value);
        // It was just turned on, and the last time it looked it was still off.
        Assert.Equal(notYet, text.Refresh(true, new(Now, Now, false), Now).Value);

        var stopped = text.Refresh(true, reading, Now + WebBlockRefresher.Every * 2 + TimeSpan.FromMinutes(1));
        Assert.Equal((needsYou, CommandTone.Red), (stopped.Value, stopped.Tone));
        Assert.Contains("2026-12-12 14:00 UTC", stopped.Alert, StringComparison.Ordinal);

        var off = new FakeFirewall { Rules = { Made([Old], enabled: false) } }.Blocker().RefreshWeb(Listed(Old));
        Assert.Equal((ruleOff, CommandTone.Grey), (text.Refresh(true, reading with { Outcome = off }, Now).Value, text.Refresh(true, reading with { Outcome = off }, Now).Tone));
        var firewallOff = new FakeFirewall { Rules = { Made([Old]) }, Disabled = FakeFirewall.Public }.Blocker().RefreshWeb(Listed(Old));
        Assert.Equal(CommandTone.Red, text.Refresh(true, reading with { Outcome = firewallOff }, Now).Tone);
    }

    /// <summary>
    /// A site just added to http.proxied_sites is shown as never counting at once, as the list already leaves it out, even
    /// before the sensor reads the setting again.
    /// </summary>
    [Fact]
    public Task ASiteJustAddedToTheSettingIsShownAsNeverCounting() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, Listed(Old, New), false, (window, _, _) =>
        {
            window.AutomaticChoice.IsChecked = true;

            var lines = window.Changes.Items.Cast<WebRuleWindow.ChangeLine>().ToArray();
            Assert.Equal("Sites the list is built from: 0", lines[1].Title);
            Assert.Equal("Marked as behind a proxy, so they never count: 2", lines[2].Title);
            Assert.Equal("one.example · behind.example", lines[2].Detail);
            return Task.CompletedTask;
        }, proxiedSetting: """["ONE.example"]""");

    /// <summary>The confirmation lists the sites and what to check, applies the list, and only then turns the refresh on.</summary>
    [Theory]
    [InlineData(false, "behind a CDN or a proxy", "Apply and turn automatic on", "Automatic is ON")]
    [InlineData(true, "detrás de una CDN o un proxy", "Aplicar y encender el automático", "El automático está ENCENDIDO")]
    public Task TurningItOnShowsTheSitesFirst(bool spanish, string check, string button, string on) =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, Listed(Old, New), spanish, async (window, firewall, automatic) =>
        {
            Assert.Equal(Visibility.Visible, window.AutomaticChoice.Visibility);
            Assert.False(window.AutomaticChoice.IsChecked);
            var changes = window.Changes.Items.Count;

            window.AutomaticChoice.IsChecked = true;

            var lines = window.Changes.Items.Cast<WebRuleWindow.ChangeLine>().ToArray();
            Assert.Contains(check, lines[0].Title, StringComparison.Ordinal);
            Assert.Contains("http.proxied_sites", lines[0].Detail, StringComparison.Ordinal);
            Assert.Equal("one.example", lines[1].Detail);
            Assert.Equal("behind.example", lines[2].Detail);
            Assert.Equal(changes + 4, lines.Length);
            Assert.Equal(button, window.Confirm.Content);
            Assert.False(window.Confirm.IsDefault);
            Assert.Empty(firewall.Writes);
            Assert.False(automatic.IsOn());

            await window.ApplyAsync();

            Assert.Contains(on, window.Status.Text, StringComparison.Ordinal);
            Assert.True(window.Switched && window.Wrote && automatic.IsOn());
            Assert.True(WebBlockRule.HoldsExactly(Web(firewall).RemoteAddresses, [Old, New]));
            Assert.Equal(Visibility.Visible, window.AutomaticOff.Visibility);
        });

    [Fact]
    public Task TurningItOnWithTheListAlreadyInPlaceOnlyTurnsItOn() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, Listed(Old), false, async (window, firewall, automatic) =>
        {
            Assert.False(window.Confirm.IsEnabled);
            window.AutomaticChoice.IsChecked = true;
            Assert.Equal((true, "Turn automatic on"), (window.Confirm.IsEnabled, window.Confirm.Content));
            window.AutomaticChoice.IsChecked = false;
            Assert.False(window.Confirm.IsEnabled);
            window.AutomaticChoice.IsChecked = true;

            await window.ApplyAsync();

            Assert.True(automatic.IsOn());
            Assert.Empty(firewall.Writes);
        });

    /// <summary>Applying without the box is what it always was.</summary>
    [Fact]
    public Task ApplyingWithoutTheBoxLeavesItOff() =>
        Confirmation(new FakeFirewall(), Listed(Old), false, async (window, firewall, automatic) =>
        {
            await window.ApplyAsync();

            Assert.StartsWith("Done.", window.Status.Text, StringComparison.Ordinal);
            Assert.True(window.Wrote && !window.Switched && !automatic.IsOn());
            Assert.Single(firewall.Rules);
        });

    [Fact]
    public Task AListThatWasNotAppliedDoesNotTurnItOn() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) }, WebRefused = true }, Listed(Old, New), false, async (window, _, automatic) =>
        {
            window.AutomaticChoice.IsChecked = true;
            await window.ApplyAsync();

            Assert.Contains("The automatic refresh was not turned on.", window.Status.Text, StringComparison.Ordinal);
            Assert.False(automatic.IsOn());
        });

    /// <summary>Somebody is here now and in fifteen minutes there may be nobody, so a refresh that cannot work is said at once.</summary>
    [Fact]
    public Task TurningItOnSaysAtOnceWhenItCannotWork() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, () => View([Old, New], recording: false), false, async (window, _, automatic) =>
        {
            window.AutomaticChoice.IsChecked = true;
            await window.ApplyAsync();

            Assert.True(automatic.IsOn());
            Assert.Contains("right now it could change nothing", window.Status.Text, StringComparison.Ordinal);
            Assert.Contains("WPShield service is running", window.Status.Text, StringComparison.Ordinal);
        });

    /// <summary>Off is the safe direction: one click, no second question, and it works when the firewall cannot be read.</summary>
    [Fact]
    public Task ItIsTurnedOffInOneClickEvenWhenNothingElseCanBeRead() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) }, Problem = "firewall-unreadable" }, Listed(Old), false, async (window, firewall, automatic) =>
        {
            Assert.Equal((Visibility.Collapsed, Visibility.Visible), (window.AutomaticChoice.Visibility, window.AutomaticOff.Visibility));
            Assert.False(window.Confirm.IsEnabled);

            await window.TurnOffAsync();

            Assert.False(automatic.IsOn());
            Assert.True(window.Switched && !window.Wrote);
            Assert.Contains("keeps blocking what it holds", window.AutomaticText.Text, StringComparison.Ordinal);
            Assert.Empty(firewall.Writes);
        }, on: true);

    /// <summary>The sites are what the operator has to check, so without them there is nothing to agree to.</summary>
    [Fact]
    public Task WithoutKnownSitesItCannotBeTurnedOn() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, Listed(Old, New), false, (window, _, _) =>
        {
            Assert.False(window.AutomaticChoice.IsEnabled);
            Assert.Contains("does not know your sites yet", window.AutomaticText.Text, StringComparison.Ordinal);
            return Task.CompletedTask;
        }, sites: false);

    /// <summary>
    /// With the refresh on and only administrators able to change the program, the confirmation offers the task's command;
    /// WPShield runs nothing itself. Turned off, it says nothing about a task that does not exist.
    /// </summary>
    [Fact]
    public Task TheConfirmationOffersTheTaskOnlyOnceItIsOn() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, Listed(Old), false, async (window, _, _) =>
        {
            Assert.Equal(Visibility.Visible, window.TaskCommandRow.Visibility);
            Assert.Equal(WebRefreshTask.Create(Program), window.TaskCommand.Text);
            Assert.Contains("PowerShell opened as administrator", window.TaskText.Text, StringComparison.Ordinal);

            await window.TurnOffAsync();
            Assert.Equal((Visibility.Collapsed, Visibility.Collapsed), (window.TaskText.Visibility, window.TaskCommandRow.Visibility));
        }, on: true, task: () => new(Program, new(@"C:\Program Files\WPShield Desktop"), new(TaskFound.Missing)));

    /// <summary>A task that runs, as SYSTEM, a program others can change is said first and in red, with the line that removes it.</summary>
    [Fact]
    public Task ATaskOverAFolderOthersCanChangeIsToBeRemoved() =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, Listed(Old), true, (window, _, _) =>
        {
            Assert.Equal(WebRefreshTask.Delete, window.TaskCommand.Text);
            Assert.Contains("Quita la tarea ahora", window.TaskText.Text, StringComparison.Ordinal);
            Assert.Contains("S-1-5-32-545 puede cambiar", window.TaskText.Text, StringComparison.Ordinal);
            return Task.CompletedTask;
        }, task: () => new(Program, new(@"C:\Tools\WPShield", "writable", @"C:\Tools\WPShield\WPShield.Desktop.dll", "S-1-5-32-545"),
            new(TaskFound.Ours, Now, 0)));

    private const string Program = @"C:\Program Files\WPShield Desktop\WPShield.Desktop.exe";

    /// <summary>What turning it on says follows the task the window shows: there, to create, or not offered at all.</summary>
    [Theory]
    [InlineData("ours", true, "The scheduled task shown above also applies the list while WPShield is closed.")]
    [InlineData("missing", true, "or create the scheduled task shown above: you can disconnect Remote Desktop, but without the task do not sign out.")]
    [InlineData("missing", false, "Leave WPShield open as administrator: you can disconnect Remote Desktop, but do not sign out.")]
    [InlineData("other", true, "Leave WPShield open as administrator: you can disconnect Remote Desktop, but do not sign out.")]
    public Task WhatTurningItOnSaysFollowsTheTask(string found, bool safe, string said) =>
        Confirmation(new FakeFirewall { Rules = { Made([Old]) } }, Listed(Old, New), false, async (window, _, _) =>
        {
            window.AutomaticChoice.IsChecked = true;
            await window.ApplyAsync();

            Assert.Contains(said, window.Status.Text, StringComparison.Ordinal);
        }, task: () => new(Program,
            safe ? new(@"C:\Program Files\WPShield Desktop") : new(@"C:\Tools\WPShield", "writable", @"C:\Tools\WPShield", "S-1-5-32-545"),
            new(found switch { "ours" => TaskFound.Ours, "missing" => TaskFound.Missing, _ => TaskFound.Other })));

    [Fact]
    public Task AnUnreadableStoreIsNeverShownAsOff() =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var missing = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "wpshield-no-store-" + Guid.NewGuid().ToString("N"), EvidenceStore.FileName);
            var window = new WebRuleWindow(false, new FakeFirewall().Blocker(), Listed(Old), new(missing, () => true, () => "test"));
            try
            {
                await window.LoadAsync();
                Assert.Contains("could not be read", window.AutomaticText.Text, StringComparison.Ordinal);
                Assert.Equal((Visibility.Collapsed, Visibility.Collapsed), (window.AutomaticChoice.Visibility, window.AutomaticOff.Visibility));
            }
            finally
            {
                window.Close();
            }
        });

    private static Task Confirmation(FakeFirewall firewall, Func<ProposalsCommand.WebBlockView> list, bool spanish,
        Func<WebRuleWindow, FakeFirewall, WebAutomaticSwitch, Task> verify, bool on = false, bool sites = true, string? proxiedSetting = null,
        Func<WebRefreshTaskReading>? task = null) =>
        DesktopDispatcher.RunAsync(async () =>
        {
            var directory = System.IO.Directory.CreateTempSubdirectory("wpshield-web-refresh-test-");
            var path = System.IO.Path.Combine(directory.FullName, EvidenceStore.FileName);
            using (var store = EvidenceStore.OpenForWriting(path))
                if (sites)
                {
                    new WebEvidenceWriter(store).RecordSites([new(1, "one.example", "collected", null, null, false, Now), new(2, "behind.example", "collected", null, null, true, Now)], Now);
                    if (proxiedSetting is not null)
                        new EvidenceSettings(store).Set(WebSettings.ProxiedSites, proxiedSetting, "test", "behind a CDN", Now);
                }
            var automatic = new WebAutomaticSwitch(path, () => true, () => "test");
            if (on) automatic.Turn(true);
            var window = new WebRuleWindow(spanish, firewall.Blocker(), list, automatic, task, new(spanish, sid => sid));
            try
            {
                await window.LoadAsync();
                await verify(window, firewall, automatic);
            }
            finally
            {
                window.Close();
                DesktopDispatcher.DeleteFixture(directory);
            }
        });
}
