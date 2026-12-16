using System.Diagnostics;
using System.IO;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// The scheduled refresh as Windows runs it (ADR 0016, amendment 1): the task is made with the very line the confirmation
/// shows, runs the program as SYSTEM in session 0, and its last result is read back the way the confirmation reads it. Only
/// on a disposable computer: it creates a task, copies the program under Program Files and removes both.
/// </summary>
public sealed class ScheduledTaskSystemTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromMinutes(3);

    [WindowsFirewallWriteFact]
    public void TaskSchedulerRunsTheProgramAsSystemWithNoWindowAndReadsItsCode()
    {
        var built = AppContext.BaseDirectory;
        var safe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WPShield Desktop CI");
        // Under the drive's root every user may change a new folder, which is the case the program must refuse.
        var open = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "WPShieldDesktopOpenCI");
        Assert.True(File.Exists(Path.Combine(built, "WPShield.Desktop.exe")), "The desktop program is not beside the tests: " + built);
        // With no store the switch cannot be read, so the run must stop there, as SYSTEM, and say so with its code.
        Assert.False(File.Exists(EvidenceStore.DefaultPath), "This computer has an evidence store; the expected code depends on there being none.");
        try
        {
            var program = Copy(built, safe);
            Assert.True(ProgramFolder.ForThisHost().Check(safe).Safe, ProgramFolder.ForThisHost().Check(safe).ToString());
            PowerShell(WebRefreshTask.Create(program)!);
            Assert.Equal(TaskFound.Ours, WebRefreshTask.Read(program).Found);
            Assert.Equal("PT15M|PT10M|IgnoreNew", PowerShell(
                $"$t = Get-ScheduledTask -TaskName '{WebRefreshTask.Name}'; " +
                "Write-Output ($t.Triggers[0].Repetition.Interval + '|' + $t.Settings.ExecutionTimeLimit + '|' + $t.Settings.MultipleInstances)"));

            Assert.Equal((int)RefreshExit.Unreadable, RunOnce(program));
            Assert.DoesNotContain(new WindowsFirewallRules().Read().Policy!.Rules, WebBlockRule.Is);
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
            foreach (var folder in (string[])[safe, open])
                if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    /// <summary>Starts the task and waits for its run to end; returns the program's exit code as Task Scheduler kept it.</summary>
    private static int RunOnce(string program)
    {
        PowerShell($"Start-ScheduledTask -TaskName '{WebRefreshTask.Name}'");
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < Wait)
        {
            Thread.Sleep(1000);
            var state = WebRefreshTask.Read(program);
            if (state is { LastRun: not null, LastResult: { } code } && code is not (WebRefreshTask.Running or WebRefreshTask.NotRunYet)) return code;
        }
        Assert.Fail("The task did not end within " + Wait);
        return -1;
    }

    private static string Copy(string from, string to)
    {
        if (Directory.Exists(to)) Directory.Delete(to, recursive: true);
        foreach (var directory in Directory.EnumerateDirectories(from, "*", SearchOption.AllDirectories))
            Directory.CreateDirectory(Path.Combine(to, Path.GetRelativePath(from, directory)));
        Directory.CreateDirectory(to);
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
