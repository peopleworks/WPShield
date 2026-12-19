using WPShield.Cli;
using WPShield.Cli.Host;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>The scheduled refresh (ADR 0016, amendment 1): one run, no window, and a code a person can read in Task Scheduler.</summary>
[Collection(nameof(Ending))]
public sealed class ScheduledRefreshTests
{
    private const string Old = FirewallWebRuleTests.Old;
    private const string New = FirewallWebRuleTests.New;
    private const string Program = @"C:\Program Files\WPShield Desktop\WPShield.Desktop.exe";
    private static readonly DateTimeOffset Now = FakeFirewall.Now;
    private static readonly ProgramFolderVerdict Safe = new(@"C:\Program Files\WPShield Desktop");

    private static RefreshExit Once(Func<bool> on, Func<WebRuleOutcome> refresh) =>
        ScheduledRefresh.Run(() => true, () => Safe, () => new WebBlockRefresher(on, refresh, FakeFirewall.Clock), TimeSpan.FromSeconds(30), () => { }, () => false);

    /// <summary>Zero and one need nobody. Every other code is what the command center would show as needing a person.</summary>
    [Fact]
    public void TheCodeIsWhatTheCommandCenterWouldSay()
    {
        Assert.Equal(RefreshExit.Off, Once(() => false, () => throw new InvalidOperationException("never read")));

        var firewall = new FakeFirewall { Rules = { WebRefreshTests.Made([Old]) } };
        Assert.Equal(RefreshExit.UpToDate, Once(() => true, () => firewall.Blocker().RefreshWeb(WebRefreshTests.Listed(Old, New))));
        Assert.Equal(RefreshExit.UpToDate, Once(() => true, () => firewall.Blocker().RefreshWeb(WebRefreshTests.Listed(Old, New))));
        Assert.Equal(RefreshExit.NeedsYou, Once(() => true, () => new FakeFirewall().Blocker().RefreshWeb(WebRefreshTests.Listed(Old))));
        Assert.Equal(RefreshExit.Unreadable, Once(() => throw new EvidenceAccessException(EvidenceProblem.Missing, "synthetic"), () => throw new InvalidOperationException()));
        Assert.Equal(RefreshExit.Unreadable, Once(() => true, () => throw new InvalidOperationException("synthetic")));

        var plan = WebRulePlan.Stopped(WebRuleProblem.NothingListed);
        WebRefreshReading Reading(WebRuleOutcome outcome) => new(Now, Now, true, outcome);
        Assert.Equal(RefreshExit.UpToDate, ScheduledRefresh.Exit(Reading(new(BlockStatus.Skipped, plan, Kept: true))));
        Assert.Equal(RefreshExit.NeedsYou, ScheduledRefresh.Exit(Reading(new(BlockStatus.Skipped, plan with { HeldBack = [New] }, Kept: true))));
        Assert.Equal(RefreshExit.NeedsYou, ScheduledRefresh.Exit(Reading(new(BlockStatus.Done, plan with { Problem = null, FirewallOff = true }))));
        Assert.Equal(RefreshExit.Failed, ScheduledRefresh.Exit(Reading(new(BlockStatus.Failed, plan with { Problem = null }, Restored: true))));
        Assert.Equal(RefreshExit.Failed, ScheduledRefresh.Exit(Reading(new(BlockStatus.Unknown, plan with { Problem = null }))));
        Assert.Equal(RefreshExit.Unreadable, ScheduledRefresh.Exit(null));
    }

    /// <summary>Not elevated, or a program others can change: nothing is read, nothing is written.</summary>
    [Fact]
    public void ARunReadsNothingUntilItKnowsItMay()
    {
        var made = 0;
        WebBlockRefresher Refresher()
        {
            made++;
            return new(() => throw new InvalidOperationException("never read"), () => throw new InvalidOperationException("never read"), FakeFirewall.Clock);
        }

        Assert.Equal(RefreshExit.NotElevated, ScheduledRefresh.Run(() => false, () => Safe, Refresher, TimeSpan.FromSeconds(30), () => { }, () => false));
        Assert.Equal(RefreshExit.FolderUnsafe, ScheduledRefresh.Run(() => true, () => Safe with { Problem = "writable" }, Refresher, TimeSpan.FromSeconds(30), () => { }, () => false));
        Assert.Equal(RefreshExit.Unreadable, ScheduledRefresh.Run(() => true, () => throw new UnauthorizedAccessException(), Refresher, TimeSpan.FromSeconds(30), () => { }, () => false));
        Assert.Equal(0, made);
    }

    /// <summary>A read that never ends does not keep the task running for days: the run ends with its own code.</summary>
    [Fact]
    public void ARunThatHangsEndsWithItsOwnCode()
    {
        using var release = new ManualResetEventSlim();
        var stopped = 0;
        try
        {
            Assert.Equal(RefreshExit.TimedOut, ScheduledRefresh.Run(() => true, () => Safe,
                () => new(() => { release.Wait(); return false; }, () => throw new InvalidOperationException(), FakeFirewall.Clock), TimeSpan.FromMilliseconds(100), () => stopped++, () => false));
        }
        finally
        {
            release.Set();
        }
        Assert.Equal(1, stopped);
        Assert.True(WebRefreshTask.Limit > ScheduledRefresh.Limit, "Task Scheduler must not end a run before the run ends itself.");
    }

    /// <summary>Out of time, a write that has not started does not start, and the rule stays as it was.</summary>
    [Fact]
    public void AWriteThatHasNotStartedDoesNotStartOnceTheRunEnds() => Ending.Alone(() =>
    {
        var firewall = new FakeFirewall { Rules = { WebRefreshTests.Made([Old]) } };

        var outcome = firewall.Blocker().RefreshWeb(WebRefreshTests.Listed(Old, New));

        Assert.Equal((BlockStatus.Skipped, "ending", true), (outcome.Status, outcome.Error, outcome.Kept));
        // Building the new rule outside the policy changes nothing; removing the old one or adding the new one would.
        Assert.DoesNotContain(firewall.Writes, write => write.StartsWith("remove", StringComparison.Ordinal) || write == "add web");
        Assert.True(WebBlockRule.HoldsExactly(Assert.Single(firewall.Rules, WebBlockRule.Is).RemoteAddresses, [Old]));
    });

    /// <summary>
    /// A task nobody created reads as missing, never as unreadable, so the window offers the line. Read-only, and asked under a
    /// name nobody has, so it runs on any computer. Windows answers 0x80070002, which the runtime hands over as a missing file.
    /// </summary>
    [Fact]
    public void ATaskNobodyCreatedIsMissing()
    {
        if (!OperatingSystem.IsWindows()) return;

        var state = WebRefreshTask.Read(Program, "WPShield test " + Guid.NewGuid().ToString("N"));

        Assert.Equal(new SystemTaskState(TaskFound.Missing), state);
    }

    /// <summary>The line the window shows is the task the amendment describes, and it pastes as itself into Windows PowerShell 5.1.</summary>
    [Fact]
    public void TheCommandMakesOneTaskThatRunsThisProgramAsSystem()
    {
        var command = WebRefreshTask.Create(Program)!;

        Assert.StartsWith("Register-ScheduledTask -TaskName 'WPShield web refresh' -User 'SYSTEM' -RunLevel Highest ", command, StringComparison.Ordinal);
        Assert.Contains($"-Execute '{Program}' -Argument '--refresh-web-list'", command, StringComparison.Ordinal);
        Assert.Contains("-RepetitionInterval (New-TimeSpan -Minutes 15)", command, StringComparison.Ordinal);
        Assert.Contains("-ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew", command, StringComparison.Ordinal);
        Assert.All(command, c => Assert.InRange(c, ' ', '~'));
        Assert.Equal("Unregister-ScheduledTask -TaskName 'WPShield web refresh' -Confirm:$false", WebRefreshTask.Delete);

        // A quote would end the path early and let the rest of it be read as PowerShell.
        foreach (var path in (string[])[@"C:\It's\WPShield.Desktop.exe", "C:\\Its\u2019\\WPShield.Desktop.exe", "C:\\A\nB\\WPShield.Desktop.exe"])
            Assert.Null(WebRefreshTask.Create(path));
        Assert.NotNull(WebRefreshTask.Create(@"C:\Program Files\WPShield Escritorio ñ\WPShield.Desktop.exe"));
    }

    /// <summary>Every state of the folder and the task says something different, and only the right ones carry a command.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheWindowSaysWhatTheTaskIsAndOffersOnlyTheRightLine(bool spanish)
    {
        var text = new WebRefreshTaskText(spanish, sid => sid);
        var unsafeFolder = new ProgramFolderVerdict(@"C:\Tools\WPShield", "writable", @"C:\Tools\WPShield", "S-1-5-11");
        WebRefreshTaskReading Reading(ProgramFolderVerdict folder, SystemTaskState task) => new(Program, folder, task);
        var ours = new SystemTaskState(TaskFound.Ours, Now, 0);

        var create = text.Advice(true, Reading(Safe, new(TaskFound.Missing)))!;
        Assert.Equal((WebRefreshTask.Create(Program), false), (create.Command, create.Urgent));
        Assert.Null(text.Advice(false, Reading(Safe, new(TaskFound.Missing))));
        Assert.Null(text.Advice(false, Reading(unsafeFolder, new(TaskFound.Missing))));

        var notOffered = text.Advice(true, Reading(unsafeFolder, new(TaskFound.Missing)))!;
        Assert.Null(notOffered.Command);
        Assert.Contains(WebRefreshTaskText.SafeFolder, notOffered.Text, StringComparison.Ordinal);
        Assert.Contains("S-1-5-11", notOffered.Text, StringComparison.Ordinal);

        var remove = text.Advice(false, Reading(unsafeFolder, ours))!;
        Assert.Equal((WebRefreshTask.Delete, true), (remove.Command, remove.Urgent));

        var running = text.Advice(true, Reading(Safe, ours))!;
        Assert.Equal((WebRefreshTask.Delete, false), (running.Command, running.Urgent));
        Assert.Contains("2026", running.Text, StringComparison.Ordinal);
        Assert.Contains(text.Meaning(0), running.Text, StringComparison.Ordinal);
        Assert.NotEqual(running.Text, text.Advice(false, Reading(Safe, ours))!.Text);
        Assert.Contains(spanish ? "DESHABILITADA" : "DISABLED", text.Advice(true, Reading(Safe, ours with { Enabled = false }))!.Text, StringComparison.Ordinal);

        var other = text.Advice(true, Reading(Safe, new(TaskFound.Other, Why: "not-system")))!;
        Assert.Equal(WebRefreshTask.Delete, other.Command);
        Assert.Contains("SYSTEM", other.Text, StringComparison.Ordinal);

        var unknown = text.Advice(true, Reading(Safe, new(TaskFound.Unreadable, Why: "task-scheduler: 0x80070005")))!;
        Assert.Null(unknown.Command);
        Assert.Contains("0x80070005", unknown.Text, StringComparison.Ordinal);

        var quoted = text.Advice(true, new(@"C:\It's\WPShield.Desktop.exe", Safe, new(TaskFound.Missing)))!;
        Assert.Null(quoted.Command);
        Assert.Contains(WebRefreshTaskText.SafeFolder, quoted.Text, StringComparison.Ordinal);
    }

    /// <summary>Each code has its own words, and the first runs are not mistaken for a result.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EveryCodeHasItsOwnMeaning(bool spanish)
    {
        var text = new WebRefreshTaskText(spanish);
        var meanings = Enum.GetValues<RefreshExit>().Select(code => text.Meaning((int)code)).ToArray();

        Assert.Equal(meanings.Length, meanings.Distinct(StringComparer.Ordinal).Count());
        Assert.DoesNotContain(meanings, meaning => meaning.Contains("0x", StringComparison.Ordinal));
        Assert.Contains("0x8007052E", text.Meaning(unchecked((int)0x8007052E)), StringComparison.Ordinal);
        Assert.NotEqual(text.Last(new(TaskFound.Ours, Now, WebRefreshTask.NotRunYet)), text.Last(new(TaskFound.Ours, Now, WebRefreshTask.Running)));
        Assert.Equal(text.Last(new(TaskFound.Ours)), text.Last(new(TaskFound.Ours, Now, WebRefreshTask.NotRunYet)));
    }
}

/// <summary>Tests that stop every write of this process, so they run alone and give writing back.</summary>
[CollectionDefinition(nameof(Ending), DisableParallelization = true)]
public sealed class Ending
{
    internal static void Alone(Action test)
    {
        FirewallBlocker.StopWriting();
        try
        {
            test();
        }
        finally
        {
            FirewallBlocker.ResumeWriting();
        }
    }
}
