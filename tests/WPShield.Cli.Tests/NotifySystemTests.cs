using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using WPShield.Cli.Host;
using WPShield.Cli.Notify;
using Xunit;

namespace WPShield.Cli.Tests;

/// <summary>
/// A test that creates a scheduled task, copies the program under Program Files and writes mail settings at their real place.
/// It runs only where <c>WPSHIELD_SCHEDULED_TASK_TEST=1</c> says the computer is disposable, in a CI step of its own.
/// </summary>
internal sealed class NotifyTaskFactAttribute : FactAttribute
{
    public NotifyTaskFactAttribute()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("WPSHIELD_SCHEDULED_TASK_TEST") != "1")
            Skip = "Creates a scheduled task and mail settings under ProgramData: only on a disposable computer (WPSHIELD_SCHEDULED_TASK_TEST=1).";
    }
}

/// <summary>
/// ADR 0017 as Windows runs it: an administrator saves the settings, the line 'notify task' prints makes the task, and SYSTEM
/// decrypts what the administrator saved, reaches the mail server and stops where it offers no TLS - before the password.
/// </summary>
public sealed class NotifySystemTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromMinutes(3);
    private const string Password = "pw-marker-ci-4K";

    [NotifyTaskFact]
    public void TaskSchedulerRunsNotifyAsSystemOverTheSettingsAnAdministratorSaved()
    {
        Assert.True(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator),
            "Creating a task that runs as SYSTEM needs administrator rights.");
        var built = AppContext.BaseDirectory;
        Assert.True(File.Exists(Path.Combine(built, "wpshield.exe")), "The CLI is not beside the tests: " + built);
        var safe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WPShield Notify CI");
        var vault = new MailVault(MailVault.DefaultFolder);
        Assert.False(Directory.Exists(vault.Folder), "This computer has mail settings; this test writes its own at the same place.");
        var made = Ancestors(vault.Folder).Where(folder => !Directory.Exists(folder)).ToArray();
        using var server = new LoopbackSmtp(tls: false);
        try
        {
            var program = Copy(built, safe);
            var (setup, said) = Run(program, Password, "notify", "setup", "--host", "127.0.0.1", "--port", server.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--user", "sender@mail.example", "--from", "wpshield@mail.example", "--to", "operator@mail.example", "--language", "en", "--password-stdin");
            Assert.True(setup == 0, said);
            Assert.DoesNotContain(Password, said, StringComparison.Ordinal);

            // The folder as Windows keeps it: nobody but SYSTEM and Administrators, nothing inherited, and the check agrees.
            var security = new DirectoryInfo(vault.Folder).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);
            Assert.All(security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>(),
                rule => Assert.Contains(rule.IdentityReference.Value, (string[])["S-1-5-18", "S-1-5-32-544"]));
            Assert.True(ProgramFolder.ForThisHost().Check(vault.Folder, secret: true).Safe, ProgramFolder.ForThisHost().Check(vault.Folder, secret: true).ToString());
            // The folder above keeps the ordinary shape 'wpshield install' gives it: inherited from ProgramData, where every
            // user may create folders. The check above judged that shape, not one this test locked.
            Assert.False(new DirectoryInfo(Path.GetDirectoryName(vault.Folder)!).GetAccessControl().AreAccessRulesProtected);
            Assert.DoesNotContain(Password, Encoding.Latin1.GetString(File.ReadAllBytes(vault.FilePath)), StringComparison.Ordinal);

            var (task, line) = Run(program, null, "notify", "task");
            Assert.True(task == 0, line);
            PowerShell(line.Split('\n').Select(text => text.Trim()).Single(text => text.StartsWith("Register-ScheduledTask", StringComparison.Ordinal)));
            Assert.Equal(TaskFound.Ours, SystemTask.Read(NotifyCommand.TaskName, program, NotifyCommand.TaskArgument).Found);

            // SYSTEM decrypted the settings an administrator saved: it reached the mail server, which offers no TLS, and said no
            // password. The run keeps the code of why.
            Assert.Equal((int)NotifyExit.NotSent, RunOnce(program));
            Assert.Equal("EHLO [127.0.0.1]", server.Heard[0]);
            Assert.DoesNotContain(server.Heard, heard => heard.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase) ||
                heard.Contains(Password, StringComparison.Ordinal));
            using (var state = JsonDocument.Parse(File.ReadAllBytes(vault.StatePath)))
                Assert.Equal("no-tls", state.RootElement.GetProperty("LastError").GetString());

            // Real permissions, not made-up ones: once users can read the folder, the run reads nothing and says so.
            var heard = server.Heard.Count;
            var readable = new DirectoryInfo(vault.Folder).GetAccessControl();
            readable.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
                AccessControlType.Allow));
            new DirectoryInfo(vault.Folder).SetAccessControl(readable);
            Assert.Equal((int)NotifyExit.FolderUnsafe, RunOnce(program));
            Assert.Equal(heard, server.Heard.Count);

            var (removed, _) = Run(program, null, "notify", "remove", "--yes");
            Assert.Equal(0, removed);
            Assert.Equal((int)NotifyExit.NotSetUp, RunOnce(program));
        }
        finally
        {
            PowerShell($"Unregister-ScheduledTask -TaskName '{NotifyCommand.TaskName}' -Confirm:$false -ErrorAction SilentlyContinue", check: false);
            // Best effort: a failure to clean up must not hide the assertion that failed.
            Quietly(() => { if (Directory.Exists(safe)) Directory.Delete(safe, recursive: true); });
            Quietly(() => { if (Directory.Exists(vault.Folder)) Directory.Delete(vault.Folder, recursive: true); });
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

    /// <summary>The folder and every folder above it, deepest first, so that only those this test made are removed.</summary>
    private static IEnumerable<string> Ancestors(string folder)
    {
        for (var current = folder; current is not null; current = Path.GetDirectoryName(current)) yield return current;
    }

    /// <summary>Starts the task and waits for its run to end; returns the program's exit code as Task Scheduler kept it.</summary>
    private static int RunOnce(string program)
    {
        // The trigger may start a run of its own right after the task is made, and a second one is never started beside it.
        var before = Until(program, state => state.LastResult != SystemTask.Running).LastRun;
        Thread.Sleep(1100);
        PowerShell($"Start-ScheduledTask -TaskName '{NotifyCommand.TaskName}'");
        return Until(program, state => state.LastRun is { } at && at != before &&
            state.LastResult is not (SystemTask.Running or SystemTask.NotRunYet)).LastResult!.Value;
    }

    private static SystemTaskState Until(string program, Func<SystemTaskState, bool> ended)
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < Wait)
        {
            var state = SystemTask.Read(NotifyCommand.TaskName, program, NotifyCommand.TaskArgument);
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
        return Path.Combine(to, "wpshield.exe");
    }

    /// <summary>Runs the copied program as this elevated test, with <paramref name="input"/> as its first line of input.</summary>
    private static (int Code, string Output) Run(string program, string? input, params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(program, arguments)
        { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
        if (input is not null) process.StandardInput.WriteLine(input);
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(120_000), "wpshield did not finish.");
        return (process.ExitCode, output.Result + error);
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
