using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using WPShield.Cli.Host;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// A test that creates a scheduled task, copies the program under Program Files and puts an evidence store at its default
/// path. It runs only where <c>WPSHIELD_SCHEDULED_TASK_TEST=1</c> says the computer is disposable, in a CI step of its own so
/// that no other test sees that store.
/// </summary>
internal sealed class ScheduledTaskFactAttribute : FactAttribute
{
    public ScheduledTaskFactAttribute()
    {
        // Asked for and not elevated is a failure, never a skip: a step that skips its only test is green and proves nothing.
        if (Environment.GetEnvironmentVariable("WPSHIELD_SCHEDULED_TASK_TEST") != "1")
            Skip = "Creates a scheduled task, an evidence store and a firewall rule: only on a disposable computer (WPSHIELD_SCHEDULED_TASK_TEST=1).";
    }
}

/// <summary>
/// The scheduled refresh as Windows runs it (ADR 0016, amendment 1): the task is made with the very line the confirmation
/// shows, runs the program as SYSTEM in session 0, and its last result is read back the way the confirmation reads it.
/// </summary>
public sealed class ScheduledTaskSystemTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromMinutes(3);

    [ScheduledTaskFact]
    public void TaskSchedulerRunsTheProgramAsSystemWithNoWindowAndReadsItsCode()
    {
        Assert.True(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator),
            "Creating a task that runs as SYSTEM needs administrator rights.");
        var built = AppContext.BaseDirectory;
        var safe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WPShield Desktop CI");
        // Under the drive's root every user may change a new folder, which is the case the program must refuse.
        var open = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "WPShieldDesktopOpenCI");
        var evidence = Path.GetDirectoryName(EvidenceStore.DefaultPath)!;
        var made = Ancestors(evidence).Where(folder => !Directory.Exists(folder)).ToArray();
        Assert.True(File.Exists(Path.Combine(built, "WPShield.Desktop.exe")), "The desktop program is not beside the tests: " + built);
        Assert.False(File.Exists(EvidenceStore.DefaultPath), "This computer has an evidence store; the expected codes depend on there being none.");
        Assert.DoesNotContain(new WindowsFirewallRules().Read().Policy!.Rules, WebBlockRule.Is);
        try
        {
            var program = Copy(built, safe);
            Assert.Equal(TaskFound.Missing, WebRefreshTask.Read(program).Found);
            Assert.True(ProgramFolder.ForThisHost().Check(safe).Safe, ProgramFolder.ForThisHost().Check(safe).ToString());
            PowerShell(WebRefreshTask.Create(program)!);
            Assert.Equal(TaskFound.Ours, WebRefreshTask.Read(program).Found);
            Assert.Equal("PT15M|PT10M|IgnoreNew", PowerShell(
                $"$t = Get-ScheduledTask -TaskName '{WebRefreshTask.Name}'; " +
                "Write-Output ($t.Triggers[0].Repetition.Interval + '|' + $t.Settings.ExecutionTimeLimit + '|' + $t.Settings.MultipleInstances)"));

            // No store: SYSTEM started the program with no window, and it stopped at the first read.
            Assert.Equal((int)RefreshExit.Unreadable, RunOnce(program));

            // A store with the switch off: SYSTEM read it, and did nothing.
            Directory.CreateDirectory(evidence);
            using (EvidenceStore.OpenForWriting(EvidenceStore.DefaultPath))
            {
            }
            Assert.Equal((int)RefreshExit.Off, RunOnce(program));

            // On, with no rule: it never creates one, and says a person is needed.
            new WebAutomaticSwitch(EvidenceStore.DefaultPath, () => true, () => "ci").Turn(true);
            Assert.Equal((int)RefreshExit.NeedsYou, RunOnce(program));
            Assert.DoesNotContain(new WindowsFirewallRules().Read().Policy!.Rules, WebBlockRule.Is);

            // A rule WPShield made, an address the list now holds and a log read now: SYSTEM reads the store, the firewall, the
            // Remote Desktop sessions and the logons, and replaces the rule's addresses.
            var now = DateTimeOffset.UtcNow;
            using (var writable = EvidenceStore.OpenForWriting(EvidenceStore.DefaultPath))
            {
                new WebEvidenceWriter(writable).Write(new WebBatch([Finding(now, "/.env", "EXPOSE-PATH-001"), Finding(now, "/.git/config", "EXPOSE-PATH-002")],
                    [], [], []));
                new EvidenceWriter(writable).BeginCoverage("iis-w3svc4", now.AddHours(-2), now.AddMinutes(10), "collected");
            }
            PowerShell(ProposalCommands.ForWebRule([Before], now, 90, 7).Apply);
            var policy = new WindowsFirewallRules().Read().Policy!;
            var expected = (policy.ActiveProfiles & policy.Disabled) != 0 ? RefreshExit.NeedsYou : RefreshExit.UpToDate;
            Assert.Equal((int)expected, RunOnce(program));
            Assert.True(WebBlockRule.HoldsExactly(Assert.Single(new WindowsFirewallRules().Read().Policy!.Rules, WebBlockRule.Is).RemoteAddresses, [Listed]),
                "The task did not put the list into the rule.");

            PowerShell(WebRefreshTask.Delete);
            Assert.Equal(TaskFound.Missing, WebRefreshTask.Read(program).Found);

            // A copy anybody can change: the confirmation would not offer the task, and a run reads nothing.
            var exposed = Copy(built, open);
            Assert.Equal("writable", ProgramFolder.ForThisHost().Check(open).Problem);
            PowerShell(WebRefreshTask.Create(exposed)!);
            Assert.Equal((int)RefreshExit.FolderUnsafe, RunOnce(exposed));
        }
        finally
        {
            PowerShell($"Unregister-ScheduledTask -TaskName '{WebRefreshTask.Name}' -Confirm:$false -ErrorAction SilentlyContinue", check: false);
            PowerShell($"Remove-NetFirewallRule -DisplayName '{WebBlockRule.Name}' -ErrorAction SilentlyContinue", check: false);
            // Best effort: a failure to clean up must not hide the assertion that failed.
            foreach (var folder in (string[])[safe, open])
                Quietly(() => { if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true); });
            foreach (var file in (string[])["", "-wal", "-shm"])
                Quietly(() => File.Delete(EvidenceStore.DefaultPath + file));
            foreach (var folder in made)
                Quietly(() => { if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true); });
        }
    }

    private static void Quietly(Action clean)
    {
        try
        {
            clean();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private const string Before = "203.0.113.7";
    private const string Listed = "203.0.113.50";

    /// <summary>One of two requests for different secrets from one address: enough to list it.</summary>
    private static WebFinding Finding(DateTimeOffset now, string path, string rule) =>
        new(now.AddMinutes(-30), 4, Listed, "GET", path, 404, [new WebHit(rule, 100)], "agent", true, false, null);

    /// <summary>The folder and every folder above it, deepest first, so that only those this test made are removed.</summary>
    private static IEnumerable<string> Ancestors(string folder)
    {
        for (var current = folder; current is not null; current = Path.GetDirectoryName(current)) yield return current;
    }

    /// <summary>Starts the task and waits for its run to end; returns the program's exit code as Task Scheduler kept it.</summary>
    private static int RunOnce(string program)
    {
        // The trigger may start a run of its own right after the task is made, and a second one is never started beside it.
        var before = Until(program, state => state.LastResult != WebRefreshTask.Running).LastRun;
        Thread.Sleep(1100);
        PowerShell($"Start-ScheduledTask -TaskName '{WebRefreshTask.Name}'");
        return Until(program, state => state.LastRun is { } at && at != before &&
            state.LastResult is not (WebRefreshTask.Running or WebRefreshTask.NotRunYet)).LastResult!.Value;
    }

    private static SystemTaskState Until(string program, Func<SystemTaskState, bool> ended)
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < Wait)
        {
            var state = WebRefreshTask.Read(program);
            Assert.Equal(TaskFound.Ours, state.Found);
            if (ended(state)) return state;
            Thread.Sleep(1000);
        }
        Assert.Fail("The task did not end within " + Wait);
        return null!;
    }

    private static string Copy(string from, string to)
    {
        if (Directory.Exists(to)) Directory.Delete(to, recursive: true);
        Directory.CreateDirectory(to);
        foreach (var directory in Directory.EnumerateDirectories(from, "*", SearchOption.AllDirectories))
            Directory.CreateDirectory(Path.Combine(to, Path.GetRelativePath(from, directory)));
        foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
            File.Copy(file, Path.Combine(to, Path.GetRelativePath(from, file)));
        return Path.Combine(to, "WPShield.Desktop.exe");
    }

    private static string PowerShell(string command, bool check = true)
    {
        using var process = Process.Start(new ProcessStartInfo("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; " + command])
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true })!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(120_000), "PowerShell did not finish.");
        if (check) Assert.True(process.ExitCode == 0, error);
        return output.Result.Trim();
    }
}
