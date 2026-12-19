using System.Globalization;
using System.IO;
using System.Text;
using Microsoft.Data.Sqlite;
using WPShield.Cli.Host;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Cli.Notify;

/// <summary>What a run of <c>wpshield notify run</c> answers Task Scheduler with, as its last result.</summary>
internal enum NotifyExit
{
    /// <summary>Sent, or nothing new to say, or held back by the limit until a later run may send it.</summary>
    Done = 0,

    NotSetUp = 1,

    /// <summary>The mail server did not take the mail. Nothing is marked as said: the next run tries again.</summary>
    NotSent = 2,

    /// <summary>Something nobody planned for stopped the run. Nothing is marked as said.</summary>
    Failed = 3,

    /// <summary>The settings or the run's memory could not be read or written.</summary>
    Unreadable = 4,

    /// <summary>Somebody but administrators can change this program, or read or change the settings' folder.</summary>
    FolderUnsafe = 5,

    NotElevated = 6
}

/// <summary>Everything the verb reads from the computer, so that tests hand in their own.</summary>
/// <param name="Folder">Whether only administrators can change a folder; with <c>secret</c>, read it too.</param>
/// <param name="Program">This program's path, for the scheduled task's line.</param>
/// <param name="Password">Asks the operator for the password; <see langword="null"/> when nobody can be asked.</param>
internal sealed record NotifyHost(Func<bool> Elevated, Func<DateTimeOffset> Now, TimeZoneInfo Zone, string StorePath, MailVault Vault,
    Func<string, bool, ProgramFolderVerdict> Folder, string Program, Func<SystemTaskState> WebTask, Func<string, SystemTaskState> NotifyTask,
    IMailSender Sender, Func<TextWriter, bool, string?> Password)
{
    internal static NotifyHost ForThisHost()
    {
        var program = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "wpshield.exe");
        var folders = ProgramFolder.ForThisHost();
        return new(EvidenceAccess.IsElevated, () => DateTimeOffset.UtcNow, TimeZoneInfo.Local, EvidenceStore.DefaultPath, new(MailVault.DefaultFolder),
            (path, secret) => folders.Check(path, secret), program,
            () => SystemTask.Read(WebBlockRule.TaskName, program: null, WebBlockRule.TaskArgument),
            path => SystemTask.Read(NotifyCommand.TaskName, path, NotifyCommand.TaskArgument),
            new MailSender(), NotifyCommand.ReadPassword);
    }
}

/// <summary>
/// <c>wpshield notify</c>: a bare signal by mail through the operator's own mail server (ADR 0017). It sends and never reads.
/// <b>WPShield never creates the task that runs it:</b> <c>task</c> prints the line an administrator runs.
/// </summary>
internal static class NotifyCommand
{
    internal const string TaskName = "WPShield notify";
    internal const string TaskArgument = "notify run";

    /// <summary>How often the task runs, and the backstop Task Scheduler ends a run at.</summary>
    internal static readonly TimeSpan Every = TimeSpan.FromMinutes(15), Limit = TimeSpan.FromMinutes(10);

    public const string Help = """
        wpshield notify - a bare signal by mail when WPShield needs you (ADR 0017).

        Usage:
          wpshield notify setup --host <name> --user <account> --from <address> --to <address>[,<address>]
                                [--port 587|465] [--security starttls|tls] [--label <text>]
                                [--language en|es] [--daily-at <hour>] [--password-stdin]
          wpshield notify test
          wpshield notify task
          wpshield notify status
          wpshield notify remove --yes
          wpshield notify run

        Every form needs an elevated prompt.

        A mail says what kind of thing happened and how many times, in UTC, and nothing else: no
        address, account, site or detail, on purpose. Open WPShield on the server to see what happened.
        It is sent when a Remote Desktop logon follows 5 or more failures, when WPShield stops or starts
        recording again, when more IIS sites than before are not being read and when none is left, when the
        task 'WPShield web refresh' needs you, and once a day with the counts of the last 24 hours. At most 4 mails an hour and 24 a day; what the limit holds back is sent
        later, never dropped.

        setup keeps the settings and the password encrypted for this machine in
        %ProgramData%\WPShield\notify, a folder only SYSTEM and Administrators can open. The password is
        asked for without showing it, or read from the first line of the input with --password-stdin;
        never give it on the command line. Use an account that can only send. Port 465 speaks TLS from
        the start; any other port must offer STARTTLS, and a server that does not is refused before the
        password is sent. The certificate is always checked, its revocation included. The mail names
        nothing about this computer: not its name, its address or its time zone.

        test sends one mail now. task prints the PowerShell line that creates the task 'WPShield notify',
        which runs 'notify run' as SYSTEM every 15 minutes; run it yourself in a PowerShell opened as
        administrator. It is printed only when nobody but administrators can change this program's
        folder: run task from the folder 'wpshield install' made. WPShield never creates the task.

        Exit codes of 'notify run', which Task Scheduler shows as the task's last result:
          0   sent, or nothing new, or held back by the limit until a later run
          1   not set up
          2   the mail server did not take the mail; the next run tries again
          3   something unexpected stopped the run
          4   the settings could not be read
          5   somebody but administrators can change this program, or read the settings' folder
          6   not elevated
        The other forms: 0 done; 1 an argument was wrong, the prompt is not elevated, or mail is not set
        up; 2 not sent; 5 somebody but administrators can change this program or the settings' folder.
        """;

    private static readonly string[] ValueOptions =
        ["--host", "--port", "--security", "--user", "--from", "--to", "--label", "--language", "--daily-at"];

    public static int Run(IReadOnlyList<string> args, TextWriter output, TextWriter error) =>
        Run(args, output, error, NotifyHost.ForThisHost());

    internal static int Run(IReadOnlyList<string> args, TextWriter output, TextWriter error, NotifyHost host)
    {
        ArgumentNullException.ThrowIfNull(args);
        var (positionals, options) = Split(args);
        options.RejectRepeated();
        var action = positionals.Count > 0 ? positionals[0].Trim().ToLowerInvariant() : "status";
        if (positionals.Count > 1) throw new CliArgumentException("notify takes one action word; write the options after it.");
        if (action == "run")
        {
            options.RejectUnknown();
            var code = RunOnce(host, output);
            return (int)code;
        }
        if (!host.Elevated()) throw new CliArgumentException("wpshield notify needs a PowerShell opened as administrator.");
        return action switch
        {
            "setup" => Setup(options, output, host),
            "test" => Test(options, output, host),
            "task" => TaskLine(options, output, host),
            "status" => Status(options, output, host),
            "remove" => Remove(options, output, host),
            _ => throw new CliArgumentException(
                $"Unknown notify action '{NetworkMonitorCommand.ConsoleLabel(action)}'. Use setup, test, task, status, remove or run.")
        };
    }

    /// <summary>One run, as the task starts it: decides, sends at most one mail, and answers with a code.</summary>
    /// <remarks>Task Scheduler's last result is all anybody sees of a run, so nothing escapes it as an unplanned code.</remarks>
    internal static NotifyExit RunOnce(NotifyHost host, TextWriter output)
    {
        try
        {
            return Once(host, output);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            output.WriteLine("Stopped: " + exception.GetType().Name);
            return NotifyExit.Failed;
        }
    }

    private static NotifyExit Once(NotifyHost host, TextWriter output)
    {
        if (!host.Elevated()) return NotifyExit.NotElevated;
        if (!host.Folder(Path.GetDirectoryName(host.Program)!, false).Safe) return NotifyExit.FolderUnsafe;
        if (!host.Vault.Exists) return NotifyExit.NotSetUp;
        if (!host.Folder(host.Vault.Folder, true).Safe) return NotifyExit.FolderUnsafe;
        MailVaultContent content;
        NotifyState state;
        try
        {
            content = host.Vault.Load() ?? throw new InvalidDataException("The mail settings disappeared.");
            state = host.Vault.LoadState();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return NotifyExit.Unreadable;
        }

        var now = host.Now();
        var store = ReadStore(host.StorePath, now);
        var task = host.WebTask();
        // The task runs its program as SYSTEM: a folder somebody else can change makes it theirs, whatever its last result says.
        var web = new WebTaskFacts(task, task.Found == TaskFound.Ours && task.Program is { } program &&
            Path.GetDirectoryName(program) is { } folder && !host.Folder(folder, false).Safe);
        var plan = NotifySignals.Plan(state, store, web, now, TimeZoneInfo.ConvertTime(now, host.Zone), content.Settings.DailyHour);
        try
        {
            if (plan.Notices.Count == 0)
            {
                host.Vault.SaveState(plan.Sent with { LastCode = 0, LastError = null });
                return NotifyExit.Done;
            }
            if (plan.Limited)
            {
                // Only the run's time is kept: the next run raises the same signals and sends them once the limit allows.
                host.Vault.SaveState(state with { LastRun = now, LastCode = 0, LastError = null });
                output.WriteLine($"Held back by the limit: {plan.Notices.Count} signal(s), sent by a later run.");
                return NotifyExit.Done;
            }
            var text = NotifyMessage.Build(plan.Notices, store.Counts, content.Settings.Label, content.Settings.Spanish, now);
            var failure = Send(host, content, text);
            if (failure is null)
            {
                host.Vault.SaveState(plan.Sent with { LastCode = 0, LastError = null });
                output.WriteLine($"Sent: {string.Join(", ", plan.Notices.Select(notice => notice.Kind))}.");
                return NotifyExit.Done;
            }
            host.Vault.SaveState(state with { LastRun = now, LastCode = (int)NotifyExit.NotSent, LastError = failure });
            output.WriteLine("Not sent: " + failure);
            return NotifyExit.NotSent;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return NotifyExit.Unreadable;
        }
    }

    /// <summary>What the store says now, read-only. A store that cannot be read is itself something to say.</summary>
    internal static StoreFacts ReadStore(string path, DateTimeOffset now)
    {
        try
        {
            using var store = EvidenceAccess.OpenReadOnly(path, elevated: true);
            var queries = new EvidenceQueries(store);
            var from = now - NotifyRules.Day;
            var collected = queries.ActiveDecisions(now).CollectedUntil;
            var logons = LogonsAfterFailures.Read(store, now);
            var after = logons.Logons.Where(check => check.AfterFailures).Select(check => check.Logon.At).ToArray();
            var afterToday = after.Count(at => at >= from);
            var summary = queries.Summary(from, now);
            var webQueries = new WebEvidenceQueries(store);
            var web = webQueries.Summary(from, now);
            var watch = WebSiteWatch.From(store, now);
            var recording = collected is { } at && at >= now - NotifyRules.Silent;
            // Each count says how much of the day it speaks for: a count nobody could take is never written as zero.
            var logonReach = summary.CoveredFrom is not { } covered ? Reach.None : covered > from ? Reach.Part : Reach.Whole;
            var rdpReach = logons.Complete ? Reach.Whole : logons.State != LogonsAfterFailures.Current && afterToday == 0 ? Reach.None : Reach.Part;
            return new(collected, after, new(new(summary.Attempts, logonReach), new(summary.Sources, logonReach),
                new(web.Findings, WebReach(webQueries.Coverage(from, now), from, now)), new(afterToday, rdpReach), recording),
                Sites: Sites(watch, now));
        }
        catch (EvidenceAccessException exception)
        {
            // A closed set of codes this file spells, never an exception's text.
            return StoreFacts.Failed(exception.Problem switch
            {
                EvidenceProblem.Missing => "missing",
                EvidenceProblem.NotElevated => "not-elevated",
                EvidenceProblem.AccessDenied => "access-denied",
                EvidenceProblem.Schema => "schema",
                _ => "unreadable"
            });
        }
        catch (Exception exception) when (exception is SqliteException or InvalidOperationException or InvalidCastException or IOException or
            UnauthorizedAccessException)
        {
            return StoreFacts.Failed("unreadable");
        }
    }

    /// <summary>The count of unread sites, and whether not knowing it lasts. Right after a start nobody can tell yet, and that passes.</summary>
    internal static SiteFacts Sites(WebSiteWatch watch, DateTimeOffset now) =>
        watch.Known ? new(watch.Settled ? watch.NeedYou.Count : null)
            : new(null, Lost: watch.Unknown != WebSiteWatch.NotRecording || watch.Until is not { } until || until < now - NotifyRules.Silent);

    /// <summary>
    /// How much of the day the web sensor recorded: its collected intervals, joined where they touch, the way the logon summary
    /// reads its own. One that reaches the last hour and starts by the day's start is the whole day, <b>unless a site's log went
    /// unread in it</b>: the sensor runs on while a folder refuses it, and what that site received is in no count.
    /// </summary>
    internal static Reach WebReach(IReadOnlyList<EvidenceCoverage> coverage, DateTimeOffset from, DateTimeOffset now)
    {
        var intervals = coverage.Where(c => c.Status == "collected" && c.Source == WebEvidenceWriter.SensorSource).OrderBy(c => c.From).ToArray();
        if (intervals.Length == 0) return Reach.None;
        var start = intervals[0].From;
        var end = intervals[0].To;
        foreach (var interval in intervals.Skip(1))
        {
            if (interval.From > end) start = interval.From;
            if (interval.To > end) end = interval.To;
        }
        if (coverage.Any(WebSiteWatch.Missed))
            return coverage.Any(c => c.Status == "collected" && c.Source != WebEvidenceWriter.SensorSource) ? Reach.Part : Reach.None;
        return start <= from && end >= now - TimeSpan.FromHours(1) ? Reach.Whole : Reach.Part;
    }

    private static string? Send(NotifyHost host, MailVaultContent content, MailText text)
    {
        using var deadline = new CancellationTokenSource(MailSender.Timeout * 3);
        try
        {
            return host.Sender.SendAsync(content.Settings, content.Password, text, deadline.Token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            return "timeout";
        }
    }

    private static int Setup(CliOptions options, TextWriter output, NotifyHost host)
    {
        options.RejectUnknown([.. ValueOptions, "--password-stdin"]);
        var port = options.Integer("--port", 587);
        var security = options.Get("--security")?.Trim().ToLowerInvariant() switch
        {
            null => port == 465 ? MailSecurity.Tls : MailSecurity.StartTls,
            "tls" => MailSecurity.Tls,
            "starttls" => MailSecurity.StartTls,
            _ => throw new CliArgumentException("--security takes starttls or tls. There is no plain choice.")
        };
        var language = options.Get("--language")?.Trim().ToLowerInvariant()
            ?? (CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "es" ? "es" : "en");
        if (language is not ("en" or "es")) throw new CliArgumentException("--language takes en or es.");
        var settings = new MailSettings(
            Required(options, "--host"), port, security, Required(options, "--user"), Required(options, "--from"),
            [.. Required(options, "--to").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)],
            options.Get("--label")?.Trim() ?? "", language == "es", options.Integer("--daily-at", 7)).Checked();

        var password = host.Password(output, options.Has("--password-stdin"));
        if (string.IsNullOrEmpty(password)) throw new CliArgumentException("No password was given. Nothing was saved.");

        if (host.Vault.Prepare() is { } refused)
        {
            output.WriteLine("Nothing was saved: " + refused);
            return (int)NotifyExit.FolderUnsafe;
        }
        var folder = host.Folder(host.Vault.Folder, true);
        if (!folder.Safe)
        {
            output.WriteLine($"Nothing was saved: {Folder(folder)}");
            return (int)NotifyExit.FolderUnsafe;
        }
        host.Vault.Save(new(settings, password));
        if (!File.Exists(host.Vault.StatePath))
        {
            // Logons that happened before the mail was set up are in the day's counts, never in a mail of their own.
            host.Vault.SaveState(new NotifyState { RdpUntil = host.Now() });
        }
        output.WriteLine($"Saved, encrypted for this machine, in {host.Vault.Folder}.");
        output.WriteLine("Next: 'wpshield notify test' sends one mail now; 'wpshield notify task' prints the line that creates the task.");
        return 0;
    }

    private static int Test(CliOptions options, TextWriter output, NotifyHost host)
    {
        options.RejectUnknown();
        var content = Loaded(output, host);
        if (content is null) return (int)NotifyExit.NotSetUp;
        var failure = Send(host, content, NotifyMessage.Test(content.Settings.Label, content.Settings.Spanish, host.Now()));
        if (failure is null)
        {
            output.WriteLine($"Sent to {string.Join(", ", content.Settings.To)}. If it does not arrive, look in the spam folder.");
            return 0;
        }
        output.WriteLine("Not sent: " + Failure(failure));
        return (int)NotifyExit.NotSent;
    }

    private static int TaskLine(CliOptions options, TextWriter output, NotifyHost host)
    {
        options.RejectUnknown();
        var folder = host.Folder(Path.GetDirectoryName(host.Program)!, false);
        var line = folder.Safe ? SystemTask.Line(TaskName, host.Program, TaskArgument, Every, Limit) : null;
        if (line is null)
        {
            output.WriteLine(folder.Safe
                ? "This program's path has a character the line cannot carry. Run task from the folder 'wpshield install' made."
                : $"No task line: {Folder(folder)} A task runs this program as SYSTEM, so only administrators may be able to change it. " +
                  "Run task from the folder 'wpshield install' made.");
            output.WriteLine();
            output.WriteLine("To remove a task made earlier:");
            output.WriteLine("  " + SystemTask.Removal(TaskName));
            return (int)NotifyExit.FolderUnsafe;
        }
        output.WriteLine("Run this in a PowerShell opened as administrator. WPShield never creates the task itself:");
        output.WriteLine();
        output.WriteLine("  " + line);
        output.WriteLine();
        output.WriteLine("Then check its last result in Task Scheduler: 0 means it ran. To remove it:");
        output.WriteLine("  " + SystemTask.Removal(TaskName));
        return 0;
    }

    private static int Status(CliOptions options, TextWriter output, NotifyHost host)
    {
        options.RejectUnknown();
        var content = Loaded(output, host);
        var task = host.NotifyTask(host.Program);
        output.WriteLine($"Task '{TaskName}': {TaskText(task)}");
        if (content is null) return (int)NotifyExit.NotSetUp;
        var settings = content.Settings;
        output.WriteLine($"Server  : {settings.Host}:{settings.Port.ToString(CultureInfo.InvariantCulture)} ({(settings.Security == MailSecurity.Tls ? "TLS" : "STARTTLS")}), as {settings.User}");
        output.WriteLine($"From    : {settings.From}");
        output.WriteLine($"To      : {string.Join(", ", settings.To)}");
        output.WriteLine($"Label   : {(settings.Label.Length == 0 ? "(none)" : settings.Label)}");
        output.WriteLine($"Language: {(settings.Spanish ? "es" : "en")}; the day's counts after {settings.DailyHour.ToString("00", CultureInfo.InvariantCulture)}:00 local time");
        output.WriteLine("Password: saved, encrypted for this machine");
        var state = host.Vault.LoadState();
        var now = host.Now();
        output.WriteLine($"Last run: {Time(state.LastRun)}, code {(state.LastCode?.ToString(CultureInfo.InvariantCulture) ?? "-")}" +
            (state.LastError is null ? "" : $", {state.LastError}: {Failure(state.LastError)}"));
        output.WriteLine($"Sent    : {state.Sent.Count(at => at > now - NotifyRules.Day).ToString(CultureInfo.InvariantCulture)} in the last 24 hours");
        return 0;
    }

    private static int Remove(CliOptions options, TextWriter output, NotifyHost host)
    {
        options.RejectUnknown("--yes");
        if (!options.Has("--yes")) throw new CliArgumentException("notify remove deletes the saved mail settings and password. Add --yes.");
        output.WriteLine(host.Vault.Remove() ? "The mail settings and password were deleted." : "There were no mail settings to delete.");
        output.WriteLine("A task made earlier keeps running and ends with code 1. To remove it, in a PowerShell opened as administrator:");
        output.WriteLine("  " + SystemTask.Removal(TaskName));
        return 0;
    }

    private static MailVaultContent? Loaded(TextWriter output, NotifyHost host)
    {
        if (!host.Vault.Exists)
        {
            output.WriteLine("Mail is not set up. Run 'wpshield notify setup' first.");
            return null;
        }
        var folder = host.Folder(host.Vault.Folder, true);
        if (!folder.Safe) throw new CliArgumentException("The mail settings were not read: " + Folder(folder));
        try
        {
            return host.Vault.Load();
        }
        catch (InvalidDataException exception)
        {
            throw new CliArgumentException(exception.Message + " Run 'wpshield notify setup' again.");
        }
    }

    internal static string Failure(string code) => code switch
    {
        "no-tls" => "the mail server does not offer TLS on that port (use 587 with STARTTLS, or 465 with --security tls)",
        "certificate" => "the mail server's certificate was not accepted (expired, for another name, or its revocation could not be checked)",
        "auth" => "the mail server refused the account or the password",
        "refused" => "the mail server refused the mail (sender or recipient not allowed)",
        "timeout" => "the mail server did not answer in time",
        "connect" => "no connection to the mail server (name, port or a firewall)",
        "address" => "an address of the settings could not be read; run 'wpshield notify setup' again",
        _ => code
    };

    private static string Folder(ProgramFolderVerdict verdict) => verdict.Problem switch
    {
        "writable" => $"{verdict.Account} can change {verdict.Item}.",
        "readable" => $"{verdict.Account} can read {verdict.Item}.",
        "owner" => $"{verdict.Item} belongs to {verdict.Account}, who is not an administrator.",
        "link" => $"{verdict.Item} is a link.",
        "missing" => $"{verdict.Folder} does not exist.",
        "too-many" => $"{verdict.Folder} holds more than {ProgramFolder.MaxItems.ToString(CultureInfo.InvariantCulture)} items.",
        _ => $"the permissions of {verdict.Item ?? verdict.Folder} could not be read."
    };

    private static string TaskText(SystemTaskState task) => task.Found switch
    {
        TaskFound.Missing => "not created (see 'wpshield notify task')",
        TaskFound.Unreadable => "could not be read (" + task.Why + ")",
        TaskFound.Other => "has that name but does something else (" + task.Why + "): remove it",
        _ => (task.Enabled ? "runs this program as SYSTEM" : "DISABLED") + ", last run " + Time(task.LastRun) + ", last result " +
            task.LastResult switch
            {
                null => "-",
                SystemTask.NotRunYet => "not run yet",
                SystemTask.Running => "running now",
                var code => code.Value.ToString(CultureInfo.InvariantCulture)
            }
    };

    private static string Time(DateTimeOffset? at) =>
        at is { } value ? value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC" : "never";

    private static string Required(CliOptions options, string name) =>
        options.Get(name)?.Trim() is { Length: > 0 } value ? value : throw new CliArgumentException($"{name} is required.");

    /// <summary>The password, asked without showing it, or the first line of the input. Never an argument.</summary>
    internal static string? ReadPassword(TextWriter output, bool fromInput)
    {
        if (fromInput) return Console.In.ReadLine();
        if (Console.IsInputRedirected) return null;
        output.Write("Password of the mail account (it is not shown): ");
        var buffer = new StringBuilder();
        while (buffer.Length <= 512)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0) buffer.Length--;
                continue;
            }
            if (!char.IsControl(key.KeyChar)) buffer.Append(key.KeyChar);
        }
        output.WriteLine();
        return buffer.ToString();
    }

    /// <summary>The action word apart from the options; only the options that take a value consume the token after them.</summary>
    private static (List<string> Positionals, CliOptions Options) Split(IReadOnlyList<string> args)
    {
        var positionals = new List<string>();
        var options = new List<string>();
        for (var i = 0; i < args.Count; i++)
        {
            var token = args[i];
            if (!token.StartsWith("--", StringComparison.Ordinal))
            {
                positionals.Add(token);
                continue;
            }
            options.Add(token);
            if (!token.Contains('=', StringComparison.Ordinal) && ValueOptions.Contains(token, StringComparer.OrdinalIgnoreCase) &&
                i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                options.Add(args[++i]);
        }
        return (positionals, CliOptions.Parse(options));
    }
}
