using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using WPShield.Cli.Host;
using WPShield.Cli.Notify;
using WPShield.Evidence;
using Xunit;

namespace WPShield.Cli.Tests;

/// <summary>
/// The mail signal of ADR 0017: a kind and a count, never who or where; bounded, because attackers cause the events; sent only
/// over TLS; and the settings readable only where the folder check says nobody else can read them.
/// </summary>
public sealed class NotifyTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);
    private const string Attacker = "203.0.113.66";
    private const string Account = "markeraccount";
    private const string Password = "pw-marker-7Q";
    private const string Program = @"C:\Program Files\WPShield\wpshield.exe";

    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-notify-tests", Guid.NewGuid().ToString("N"));
    private readonly MailVault vault;

    public NotifyTests()
    {
        Directory.CreateDirectory(directory);
        vault = new(Path.Combine(directory, "notify"), harden: false);
    }

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string StorePath => Path.Combine(directory, EvidenceStore.FileName);

    private static MailSettings Settings(int dailyHour = 23, string label = "", bool spanish = false) =>
        new("mail.example", 587, MailSecurity.StartTls, "sender@mail.example", "wpshield@mail.example", ["operator@mail.example"], label, spanish, dailyHour);

    private sealed class FakeSender(string? failure = null) : IMailSender
    {
        internal List<MailText> Sent { get; } = [];

        public Task<string?> SendAsync(MailSettings settings, string password, MailText text, CancellationToken cancellation)
        {
            Assert.Equal(Password, password);
            if (failure is null) Sent.Add(text);
            return Task.FromResult(failure);
        }
    }

    private const string WebProgram = @"C:\Tools\WPShield Desktop\WPShield.Desktop.exe";

    private NotifyHost Host(IMailSender sender, bool elevated = true, string? programProblem = null, string? vaultProblem = null,
        SystemTaskState? webTask = null, DateTimeOffset? now = null, string? webProblem = null) =>
        new(() => elevated, () => now ?? Now, TimeZoneInfo.Utc, StorePath, vault,
            (path, secret) => new(path, secret ? vaultProblem : path == Path.GetDirectoryName(WebProgram) ? webProblem : programProblem, path,
                "S-1-5-32-545"),
            Program, () => webTask ?? new(TaskFound.Missing), _ => new(TaskFound.Missing), sender, (_, _) => Password);

    private void SetUp(MailSettings? settings = null, NotifyState? state = null)
    {
        vault.Prepare();
        vault.Save(new(settings ?? Settings(), Password));
        vault.SaveState(state ?? new NotifyState { RdpUntil = Now.AddDays(-2) });
    }

    /// <summary>A recorded store with a Remote Desktop logon from an address that failed six times in the hour before.</summary>
    private void Seed(DateTimeOffset? collectedUntil = null)
    {
        using var store = EvidenceStore.OpenForWriting(StorePath);
        var writer = new EvidenceWriter(store);
        writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddDays(-3), collectedUntil ?? Now);
        var logon = Now.AddHours(-1);
        writer.Append([.. Enumerable.Range(1, 6).Select(i => new AuthFailure(logon - TimeSpan.FromMinutes(5) * i, AttemptPairing.SecurityChannel,
            IPAddress.Parse(Attacker), 50000, Account, "bad-password", 10, 1000 + i))]);
        new HostFactsWriter(store).Write(HostFactReading.Of(HostFacts.Sessions, null, Now.AddMinutes(-5),
            new HostSessions([], [new HostRdpLogon(logon, @"HOST\" + Account, Attacker, "logon")])));
    }

    [Fact]
    public void ALogonAfterFailuresIsMailedOnceAsACountWithNoAddressOrName()
    {
        Seed();
        SetUp();
        var sender = new FakeSender();

        Assert.Equal(NotifyExit.Done, NotifyCommand.RunOnce(Host(sender), TextWriter.Null));
        Assert.Equal(NotifyExit.Done, NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(15)), TextWriter.Null));

        var mail = Assert.Single(sender.Sent);
        Assert.Equal("WPShield: needs you", mail.Subject);
        Assert.Contains("1 Remote Desktop logon(s) after 5 or more failed attempts", mail.Body, StringComparison.Ordinal);
        Assert.Contains("2026-12-09 11:00 UTC", mail.Body, StringComparison.Ordinal);
        foreach (var marker in new[] { Attacker, "203.0.113", Account, "HOST", "http" })
        {
            Assert.DoesNotContain(marker, mail.Subject, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(marker, mail.Body, StringComparison.OrdinalIgnoreCase);
        }
        // What the run remembers carries no address or name either.
        var remembered = File.ReadAllText(vault.StatePath);
        Assert.DoesNotContain(Attacker, remembered, StringComparison.Ordinal);
        Assert.DoesNotContain(Account, remembered, StringComparison.Ordinal);
    }

    [Fact]
    public void TheDaysCountsGoOutOnceADayAfterTheHourWithNoNames()
    {
        Seed();
        SetUp(Settings(dailyHour: 7), new NotifyState { RdpUntil = Now });
        var sender = new FakeSender();

        NotifyCommand.RunOnce(Host(sender, now: Now.AddHours(-6)), TextWriter.Null);
        Assert.Empty(sender.Sent);
        NotifyCommand.RunOnce(Host(sender), TextWriter.Null);
        NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(15)), TextWriter.Null);

        var mail = Assert.Single(sender.Sent);
        Assert.Equal("WPShield: the day's counts", mail.Subject);
        Assert.Contains("- Failed logons: 6\r\n", mail.Body, StringComparison.Ordinal);
        Assert.Contains("- Addresses they came from: 1\r\n", mail.Body, StringComparison.Ordinal);
        Assert.Contains("- Remote Desktop logons after 5 or more failures: 1\r\n", mail.Body, StringComparison.Ordinal);
        // The web sensor recorded nothing: that is said, never written as zero.
        Assert.Contains("- Web attack requests: not recorded", mail.Body, StringComparison.Ordinal);
        Assert.Contains("WPShield is recording.", mail.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(Attacker, mail.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(Account, mail.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void StoppingAndRecordingAgainAreEachSaidOnce()
    {
        Seed(collectedUntil: Now.AddMinutes(-45));
        SetUp(state: new NotifyState { RdpUntil = Now });
        var sender = new FakeSender();

        NotifyCommand.RunOnce(Host(sender), TextWriter.Null);
        NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(15)), TextWriter.Null);
        Assert.Contains("WPShield stopped recording logons. Last recorded: 2026-12-09 11:15 UTC.", Assert.Single(sender.Sent).Body, StringComparison.Ordinal);

        var state = NotifySignals.Plan(vault.LoadState(), new(Now.AddMinutes(29), [], DailyCounts.Unknown), new(new(TaskFound.Missing)),
            Now.AddMinutes(30), Now.AddMinutes(30), 23);
        Assert.Equal("recording-again", Assert.Single(state.Notices).Kind);
        Assert.False(state.Sent.Stopped);
    }

    [Fact]
    public void AStoreThatCannotBeReadIsItselfASignal()
    {
        SetUp(state: new NotifyState { RdpUntil = Now });
        var sender = new FakeSender();

        NotifyCommand.RunOnce(Host(sender), TextWriter.Null);

        Assert.Contains("The evidence store could not be read (missing)", Assert.Single(sender.Sent).Body, StringComparison.Ordinal);
    }

    /// <summary>Sites of the store: the names and the folder of the remedy must never reach a mail.</summary>
    private void SeedSites(DateTimeOffset at, string sensor = "collected", string? reason = null, int denied = 0, int read = 1)
    {
        using var store = EvidenceStore.OpenForWriting(StorePath);
        var coverage = new EvidenceWriter(store);
        coverage.BeginCoverage(EvidenceWriter.RawSource, at.AddDays(-2), at);
        coverage.BeginCoverage(WebEvidenceWriter.SensorSource, at.AddMinutes(-10), at, sensor, reason);
        new WebEvidenceWriter(store).RecordSites(
        [
            .. Enumerable.Range(1, read).Select(id => new WebSiteState(id, $"markersite{id}.example", "collected", null, null, false, at)),
            .. Enumerable.Range(100, denied).Select(id => new WebSiteState(id, $"markersite{id}.example", "unavailable", "access-denied",
                $@"Grant the service read access to ""D:\markerfolder\W3SVC{id}"".", false, at))
        ], at);
    }

    [Fact]
    public void UnreadSitesAreMailedAsABareCountWhenTheyGoUpAndOnceWhenNoneIsLeft()
    {
        SetUp(state: new NotifyState { RdpUntil = Now });
        var sender = new FakeSender();
        var at = Now;
        void Run(int denied)
        {
            SeedSites(at, denied: denied);
            Assert.Equal(NotifyExit.Done, NotifyCommand.RunOnce(Host(sender, now: at), TextWriter.Null));
            at = at.AddMinutes(30);
        }

        Run(0);
        Assert.Empty(sender.Sent);
        Run(2);
        Run(2);
        Assert.Contains("- 2 IIS site(s) are not being read: attacks on them are not recorded.", Assert.Single(sender.Sent).Body, StringComparison.Ordinal);
        Run(1);
        Assert.Single(sender.Sent);
        Run(3);
        Assert.Contains("- 3 IIS site(s) are not being read", sender.Sent[^1].Body, StringComparison.Ordinal);
        Run(0);
        Run(0);
        Assert.Equal(3, sender.Sent.Count);
        Assert.Contains("No IIS site needs your attention any more", sender.Sent[^1].Body, StringComparison.Ordinal);

        var remembered = File.ReadAllText(vault.StatePath);
        foreach (var marker in new[] { "markersite", "markerfolder", "W3SVC", "access-denied", "icacls", ":\\" })
        {
            Assert.All(sender.Sent, mail => Assert.DoesNotContain(marker, mail.Subject + mail.Body, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(marker, remembered, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void NotKnowingWhichSitesAreReadIsSaidOnceAndNeverAsNone()
    {
        SetUp(state: new NotifyState { RdpUntil = Now });
        var sender = new FakeSender();

        // Nothing was ever known here: this may be a computer without IIS, and there is nothing to say.
        SeedSites(Now, "unavailable", "iis-configuration-unreadable", read: 0);
        NotifyCommand.RunOnce(Host(sender), TextWriter.Null);
        Assert.Empty(sender.Sent);

        SeedSites(Now.AddMinutes(30), denied: 1);
        NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(30)), TextWriter.Null);
        foreach (var minutes in new[] { 60, 90 })
        {
            SeedSites(Now.AddMinutes(minutes), "unavailable", "iis-configuration-unreadable", denied: 1);
            NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(minutes)), TextWriter.Null);
        }
        Assert.Equal(2, sender.Sent.Count);
        Assert.Contains("can no longer tell which IIS sites are being read", sender.Sent[^1].Body, StringComparison.Ordinal);
        Assert.DoesNotContain("IIS site(s)", sender.Sent[^1].Body, StringComparison.Ordinal);

        // Known again with the same one unread: it is said again, because the mail before said nobody knew.
        SeedSites(Now.AddMinutes(120), denied: 1);
        NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(120)), TextWriter.Null);
        Assert.Contains("1 IIS site(s) are not being read", sender.Sent[^1].Body, StringComparison.Ordinal);
    }

    /// <summary>In the seconds after a start some sites are not tried yet: a lower count then is not good news.</summary>
    [Fact]
    public void AServiceThatHasJustStartedChangesNothing()
    {
        var state = new NotifyState { SitesUnread = 3 };
        foreach (var sites in new[] { new SiteFacts(null), null })
        {
            var plan = NotifySignals.Plan(state, new(Now, [], DailyCounts.Unknown, Sites: sites), new(new(TaskFound.Missing)), Now, Now, 23);
            Assert.Empty(plan.Notices);
            Assert.Equal(3, plan.Sent.SitesUnread);
        }
    }

    /// <summary>The sensor runs on while a folder refuses it, so its own coverage alone called the day's count whole.</summary>
    [Theory]
    [InlineData("collected", null, true, "0")]
    [InlineData("unavailable", "access-denied", true, "0 (at least)")]
    [InlineData("unavailable", "no-log-folder", true, "0")]
    [InlineData("unavailable", "access-denied", false, "not recorded")]
    public void TheDaysWebCountIsALowerBoundWhileASiteIsUnread(string status, string? reason, bool anotherRead, string count)
    {
        Seed();
        using (var store = EvidenceStore.OpenForWriting(StorePath))
        {
            var coverage = new EvidenceWriter(store);
            coverage.BeginCoverage(WebEvidenceWriter.SensorSource, Now.AddDays(-2), Now);
            coverage.BeginCoverage(WebEvidenceWriter.SiteSource(7), Now.AddDays(-2), Now, status, reason);
            if (anotherRead) coverage.BeginCoverage(WebEvidenceWriter.SiteSource(4), Now.AddDays(-2), Now);
        }
        SetUp(Settings(dailyHour: 7), new NotifyState { RdpUntil = Now });
        var sender = new FakeSender();

        NotifyCommand.RunOnce(Host(sender), TextWriter.Null);

        Assert.Contains($"- Web attack requests: {count}\r\n", Assert.Single(sender.Sent).Body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("missing", true, 0, 0, null)]
    [InlineData("missing", false, 0, 0, "missing")]
    [InlineData("unreadable", true, 0, 0, null)]
    [InlineData("ours", true, 0, -1, "unsafe")]
    [InlineData("ours", true, 0, 10, null)]
    [InlineData("ours", true, 1, 10, null)]
    [InlineData("ours", true, SystemTask.Running, 10, null)]
    [InlineData("ours", true, 2, 10, "result 2")]
    [InlineData("ours", true, 5, 10, "result 5")]
    [InlineData("ours", true, 0, 90, "idle")]
    [InlineData("ours", false, 0, 10, "disabled")]
    [InlineData("other", true, 0, 10, "changed")]
    public void TheWebTaskNeedsYouWhenItIsNotWellOrGoneAfterItWasSeen(string found, bool enabled, int result, int minutesAgo, string? problem)
    {
        // A missing row marked disabled stands for a task that was seen before; minutes -1, for a program folder others can change.
        var task = new SystemTaskState(Enum.Parse<TaskFound>(found, ignoreCase: true), Now.AddMinutes(-Math.Abs(minutesAgo)), result, enabled || found == "missing");
        Assert.Equal(problem, NotifySignals.TaskProblem(new(task, FolderUnsafe: minutesAgo < 0), Now, seen: found == "missing" && !enabled));
    }

    [Fact]
    public void AWebTaskProblemIsMailedOnceUntilTheTaskIsWellAgain()
    {
        var facts = new StoreFacts(Now, [], DailyCounts.Unknown);
        WebTaskFacts Result(int code) => new(new(TaskFound.Ours, Now.AddMinutes(-5), code));
        var state = new NotifyState();
        string[] Kinds(int code)
        {
            var plan = NotifySignals.Plan(state, facts, Result(code), Now, Now, 23);
            state = plan.Sent;
            return [.. plan.Notices.Select(notice => notice.Detail ?? notice.Kind)];
        }

        Assert.Equal(["result 2"], Kinds(2));
        Assert.Empty(Kinds(2));
        Assert.Empty(Kinds(0));
        Assert.Equal(["result 2"], Kinds(2));
        Assert.Equal(["result 3"], Kinds(3));
    }

    /// <summary>An attacker can cause logons and stop the collector; nothing they do makes more mail than the limit, and nothing is lost.</summary>
    [Fact]
    public void TheLimitDelaysASignalAndNeverDropsIt()
    {
        Seed();
        SetUp(state: new NotifyState
        {
            RdpUntil = Now.AddDays(-2),
            Sent = [Now.AddMinutes(-50), Now.AddMinutes(-40), Now.AddMinutes(-30), Now.AddMinutes(-20)]
        });
        var sender = new FakeSender();

        Assert.Equal(NotifyExit.Done, NotifyCommand.RunOnce(Host(sender), TextWriter.Null));
        Assert.Empty(sender.Sent);
        Assert.Equal(Now.AddDays(-2), vault.LoadState().RdpUntil);

        // Once the hour has passed, the same logon is mailed, with the stop that came after it.
        NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(45)), TextWriter.Null);
        var mail = Assert.Single(sender.Sent);
        Assert.Contains("1 Remote Desktop logon(s) after 5 or more failed attempts", mail.Body, StringComparison.Ordinal);
        Assert.Contains("WPShield stopped recording logons", mail.Body, StringComparison.Ordinal);

        // A day of mail is the bound an attacker meets, even when the last hour sent none.
        var plan = NotifySignals.Plan(new NotifyState { Sent = [.. Enumerable.Range(0, NotifyRules.PerDay).Select(i => Now.AddMinutes(-70 - 40.0 * i))] },
            StoreFacts.Failed("missing"), new(new(TaskFound.Missing)), Now, Now, 23);
        Assert.True(plan.Limited);
    }

    [Fact]
    public void AMailTheServerRefusedIsTriedAgainNextRun()
    {
        Seed();
        SetUp();

        Assert.Equal(NotifyExit.NotSent, NotifyCommand.RunOnce(Host(new FakeSender("auth")), TextWriter.Null));
        var state = vault.LoadState();
        Assert.Equal(("auth", 2), (state.LastError, state.LastCode));
        Assert.Equal(Now.AddDays(-2), state.RdpUntil);

        var sender = new FakeSender();
        Assert.Equal(NotifyExit.Done, NotifyCommand.RunOnce(Host(sender, now: Now.AddMinutes(15)), TextWriter.Null));
        Assert.Contains("Remote Desktop logon", Assert.Single(sender.Sent).Body, StringComparison.Ordinal);
    }

    /// <summary>A mail server that refuses for more than a day must not make a logon vanish: it is said once mail goes through.</summary>
    [Fact]
    public void ALogonIsStillMailedAfterADayOfRefusedMail()
    {
        Seed();
        SetUp(state: new NotifyState { RdpUntil = Now.AddHours(-2) });

        Assert.Equal(NotifyExit.NotSent, NotifyCommand.RunOnce(Host(new FakeSender("certificate")), TextWriter.Null));
        var sender = new FakeSender();
        Assert.Equal(NotifyExit.Done, NotifyCommand.RunOnce(Host(sender, now: Now.AddHours(25)), TextWriter.Null));

        var mail = Assert.Single(sender.Sent);
        Assert.Contains("1 Remote Desktop logon(s) after 5 or more failed attempts", mail.Body, StringComparison.Ordinal);
        Assert.Contains("Latest: 2026-12-09 11:00 UTC", mail.Body, StringComparison.Ordinal);
    }

    /// <summary>
    /// Whether the mail is leaving is read from what the runs wrote. A server that refuses the password, a task that stopped and
    /// one nobody created must each say so, because the mailbox shows the same nothing for all three.
    /// </summary>
    [Fact]
    public void AMailThatStopsLeavingIsSeenFromTheServer()
    {
        MailSignalReading At(DateTimeOffset now, bool elevated = true, bool closed = true) => MailSignal.Read(vault, () => elevated, _ => closed, now);

        Assert.Equal(MailSignalState.NotSetUp, At(Now).State);
        SetUp();
        Assert.Equal(new(MailSignalState.NeverRan), At(Now));

        Seed();
        NotifyCommand.RunOnce(Host(new FakeSender()), TextWriter.Null);
        Assert.Equal(new(MailSignalState.Working, Now, Now), At(Now.AddMinutes(10)));

        var refused = Now.AddHours(12);
        Assert.Equal(NotifyExit.NotSent, NotifyCommand.RunOnce(Host(new FakeSender("auth"), now: refused), TextWriter.Null));
        Assert.Equal(new(MailSignalState.NotSent, refused, Now, "auth"), At(refused.AddMinutes(10)));

        // One run can be late. After three, nothing is running, whatever the last one said.
        Assert.Equal(MailSignalState.NotSent, At(refused + MailSignal.Late).State);
        Assert.Equal(MailSignalState.Stopped, At(refused + MailSignal.Late + TimeSpan.FromMinutes(1)).State);

        // Somebody who can write in that folder can write that all is well; and without elevation it looks empty.
        Assert.Equal(new(MailSignalState.FolderUnsafe), At(refused, closed: false));
        Assert.Equal(new(MailSignalState.Unknown), At(refused, elevated: false));
    }

    /// <summary>The answer needs no password: with settings nobody can decrypt, the runs' memory still says how it is.</summary>
    [Fact]
    public void WhetherTheMailLeavesIsReadWithoutThePassword()
    {
        SetUp(state: new NotifyState { LastRun = Now, LastCode = 0 });
        File.WriteAllBytes(vault.FilePath, [1, 2, 3]);

        Assert.Equal(new(MailSignalState.Working, Now), MailSignal.Read(vault, () => true, _ => true, Now));

        File.WriteAllBytes(vault.StatePath, new byte[MailVault.MaxBytes + 1]);
        Assert.Equal(new(MailSignalState.Unknown), MailSignal.Read(vault, () => true, _ => true, Now));
    }

    /// <summary>Each refusal reads nothing past the check that refused, and sends nothing.</summary>
    [Fact]
    public void ARunRefusesBeforeReadingWhatItMayNot()
    {
        var sender = new FakeSender();
        Assert.Equal(NotifyExit.NotElevated, NotifyCommand.RunOnce(Host(sender, elevated: false), TextWriter.Null));
        Assert.Equal(NotifyExit.FolderUnsafe, NotifyCommand.RunOnce(Host(sender, programProblem: "writable"), TextWriter.Null));
        Assert.Equal(NotifyExit.NotSetUp, NotifyCommand.RunOnce(Host(sender), TextWriter.Null));
        SetUp();
        Assert.Equal(NotifyExit.FolderUnsafe, NotifyCommand.RunOnce(Host(sender, vaultProblem: "readable"), TextWriter.Null));
        File.WriteAllBytes(vault.FilePath, [1, 2, 3]);
        Assert.Equal(NotifyExit.Unreadable, NotifyCommand.RunOnce(Host(sender), TextWriter.Null));
        Assert.Empty(sender.Sent);
    }

    [Fact]
    public void ThePasswordIsKeptEncryptedForThisMachine()
    {
        if (!OperatingSystem.IsWindows()) return;
        SetUp(Settings(label: "Server A"));

        Assert.DoesNotContain(Password, Encoding.UTF8.GetString(File.ReadAllBytes(vault.FilePath)), StringComparison.Ordinal);
        Assert.DoesNotContain("mail.example", Encoding.UTF8.GetString(File.ReadAllBytes(vault.FilePath)), StringComparison.Ordinal);
        var loaded = vault.Load()!;
        Assert.Equal((Password, "Server A", "mail.example"), (loaded.Password, loaded.Settings.Label, loaded.Settings.Host));

        var other = new byte[64];
        Random.Shared.NextBytes(other);
        File.WriteAllBytes(vault.FilePath, other);
        Assert.Throws<InvalidDataException>(() => vault.Load());
    }

    [Theory]
    [InlineData("mail.example", 587, "sender", "a@mail.example", "b@mail.example", "", null)]
    [InlineData("mail example", 587, "sender", "a@mail.example", "b@mail.example", "", "--host")]
    [InlineData("mail.example", 0, "sender", "a@mail.example", "b@mail.example", "", "--port")]
    [InlineData("mail.example", 587, "", "a@mail.example", "b@mail.example", "", "--user")]
    [InlineData("mail.example", 587, "sender", "a@mail.example\r\nBcc: c@mail.example", "b@mail.example", "", "--from")]
    [InlineData("mail.example", 587, "sender", "a@mail.example", "<b@mail.example>", "", "--to")]
    [InlineData("mail.example", 587, "sender", "a@mail.example", "b@mail.example", "Servidor Ñ", "--label")]
    [InlineData("mail.example", 587, "sender", "a@mail.example", "b@mail.example", "line\nbreak", "--label")]
    public void SettingsThatCouldCarryAHeaderAreRefused(string host, int port, string user, string from, string to, string label, string? refused)
    {
        var settings = new MailSettings(host, port, MailSecurity.StartTls, user, from, [to], label, false, 7);
        if (refused is null)
        {
            settings.Checked();
            return;
        }
        Assert.StartsWith(refused, Assert.Throws<CliArgumentException>(() => settings.Checked()).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TheMailIsFixedTextInEitherLanguageWithNoLinks()
    {
        Notice[] notices = [new("rdp-after-failures", 2, Now), new("web-task", Detail: "result 2"), new("daily")];
        var counts = new DailyCounts(new(1234, Reach.Part), new(56, Reach.Part), new(7, Reach.Whole), Tally.Unknown, false);

        var en = NotifyMessage.Build(notices, counts, "Server A", spanish: false, Now);
        var es = NotifyMessage.Build(notices, counts, "Server A", spanish: true, Now);

        Assert.Equal("WPShield (Server A): needs you", en.Subject);
        Assert.Equal("WPShield (Server A): necesita atención", es.Subject);
        Assert.Contains("- Failed logons: 1,234 (at least)", en.Body, StringComparison.Ordinal);
        Assert.Contains("- Inicios de sesión fallidos: 1.234 (como mínimo)", es.Body, StringComparison.Ordinal);
        Assert.Contains("WPShield is NOT recording.", en.Body, StringComparison.Ordinal);
        Assert.Contains("su última ejecución terminó con resultado 2", es.Body, StringComparison.Ordinal);
        Assert.Contains("- Web attack requests: 7\r\n", en.Body, StringComparison.Ordinal);
        Assert.Contains("- Remote Desktop logons after 5 or more failures: could not be checked", en.Body, StringComparison.Ordinal);
        Assert.Contains("- Entradas por Escritorio remoto tras 5 fallos o más: no se pudo revisar", es.Body, StringComparison.Ordinal);
        foreach (var text in new[] { en.Body, es.Body })
        {
            Assert.DoesNotContain("http", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("www.", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void TheTaskLineIsPrintedOnlyOverAFolderOnlyAdministratorsCanChange()
    {
        var output = new StringWriter();
        Assert.Equal(0, NotifyCommand.Run(["task"], output, TextWriter.Null, Host(new FakeSender())));
        Assert.Contains($"Register-ScheduledTask -TaskName 'WPShield notify' -User 'SYSTEM' -RunLevel Highest -Action (New-ScheduledTaskAction -Execute '{Program}' -Argument 'notify run')",
            output.ToString(), StringComparison.Ordinal);
        Assert.Contains("New-TimeSpan -Minutes 15", output.ToString(), StringComparison.Ordinal);

        output = new StringWriter();
        Assert.Equal(5, NotifyCommand.Run(["task"], output, TextWriter.Null, Host(new FakeSender(), programProblem: "writable")));
        Assert.DoesNotContain("Register-ScheduledTask", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("Unregister-ScheduledTask -TaskName 'WPShield notify' -Confirm:$false", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void SetupSavesWhatItWasGivenAndTheNextRunMailsNothingOld()
    {
        Seed();
        var output = new StringWriter();

        var code = NotifyCommand.Run(["setup", "--host", "mail.example", "--port", "465", "--user", "sender@mail.example", "--from", "wpshield@mail.example",
            "--to", "a@mail.example, b@mail.example", "--label", "Server A", "--language", "es", "--daily-at", "23"], output, TextWriter.Null, Host(new FakeSender()));

        Assert.Equal(0, code);
        var saved = vault.Load()!;
        Assert.Equal((MailSecurity.Tls, 465, true), (saved.Settings.Security, saved.Settings.Port, saved.Settings.Spanish));
        Assert.Equal(["a@mail.example", "b@mail.example"], saved.Settings.To);
        Assert.DoesNotContain(Password, output.ToString(), StringComparison.Ordinal);
        var sender = new FakeSender();
        NotifyCommand.RunOnce(Host(sender), TextWriter.Null);
        Assert.Empty(sender.Sent);
    }

    [Fact]
    public void EveryFormButRunNeedsAnElevatedPrompt() =>
        Assert.Throws<CliArgumentException>(() => NotifyCommand.Run(["status"], TextWriter.Null, TextWriter.Null, Host(new FakeSender(), elevated: false)));

    /// <summary>
    /// A server that does not offer STARTTLS is refused before the password is said: a loopback server on a port of its own,
    /// which offers AUTH and no TLS, never hears AUTH.
    /// </summary>
    [Fact]
    public async Task AServerWithoutTlsNeverHearsThePassword()
    {
        using var server = new LoopbackSmtp(tls: false);
        var settings = new MailSettings("127.0.0.1", server.Port, MailSecurity.StartTls, "sender@mail.example", "wpshield@mail.example", ["operator@mail.example"], "", false, 7);

        var failure = await new MailSender(TimeSpan.FromSeconds(10)).SendAsync(settings, Password, new("WPShield: test", "test"), CancellationToken.None);

        Assert.Equal("no-tls", failure);
        var heard = server.Heard;
        // The greeting names the loopback address, never this computer's name or its own address.
        Assert.Equal("EHLO [127.0.0.1]", heard[0]);
        Assert.DoesNotContain(heard, line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase) || line.Contains(Password, StringComparison.Ordinal));
        Assert.DoesNotContain(heard, line => line.StartsWith("MAIL", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Nothing in the mail names this computer: not its name, its address or its time zone.</summary>
    [Fact]
    public void TheMailNamesNothingAboutThisComputer()
    {
        var message = MailSender.Message(Settings(), new("WPShield: needs you", "body"), new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.FromHours(-4)));
        using var stream = new MemoryStream();
        message.WriteTo(stream);
        var wire = Encoding.UTF8.GetString(stream.ToArray());

        Assert.Contains("Date: Wed, 09 Dec 2026 12:00:00 +0000", wire, StringComparison.Ordinal);
        Assert.EndsWith("@mail.example", message.MessageId, StringComparison.Ordinal);
        foreach (var name in new[] { Environment.MachineName, System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().HostName,
            Environment.UserName })
            Assert.DoesNotContain(name, wire, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("X-Mailer", wire, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A certificate Windows does not trust is refused before the password is said, whatever the server answers.</summary>
    [Fact]
    public async Task AnUntrustedCertificateIsRefusedBeforeThePassword()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var server = new LoopbackSmtp(tls: true);
        var settings = new MailSettings("127.0.0.1", server.Port, MailSecurity.Tls, "sender@mail.example", "wpshield@mail.example", ["operator@mail.example"], "", false, 7);

        var failure = await new MailSender(TimeSpan.FromSeconds(10)).SendAsync(settings, Password, new("WPShield: test", "test"), CancellationToken.None);

        Assert.Equal("certificate", failure);
        Assert.Empty(server.Heard);
    }

    [Fact]
    public void AnUnplannedFailureIsItsOwnCodeAndMarksNothingAsSaid()
    {
        Seed();
        SetUp();

        Assert.Equal(NotifyExit.Failed, NotifyCommand.RunOnce(Host(new ThrowingSender()), TextWriter.Null));
        Assert.Equal(Now.AddDays(-2), vault.LoadState().RdpUntil);
    }

    private sealed class ThrowingSender : IMailSender
    {
        public Task<string?> SendAsync(MailSettings settings, string password, MailText text, CancellationToken cancellation) =>
            throw new InvalidOperationException("unplanned");
    }

    /// <summary>The web task runs its program as SYSTEM, so a folder others can change is mailed, whatever its last result.</summary>
    [Fact]
    public void AWebTaskWhoseProgramOthersCanChangeIsMailed()
    {
        SetUp(state: new NotifyState { RdpUntil = Now, Daily = "2026-12-09" });
        Seed();
        var sender = new FakeSender();

        NotifyCommand.RunOnce(Host(sender, webTask: new(TaskFound.Ours, Now.AddMinutes(-5), 0, Program: WebProgram), webProblem: "writable"), TextWriter.Null);

        Assert.Contains("Somebody but administrators can change the program the task 'WPShield web refresh' runs", Assert.Single(sender.Sent).Body,
            StringComparison.Ordinal);
    }

    /// <summary>
    /// Any local account can create folders under ProgramData. One made before setup is never taken over: through a link, its
    /// permissions would be those of whatever the link points to.
    /// </summary>
    [Fact]
    public void SetupNeverTouchesAFolderThroughALinkOrOneSomebodyElseOwns()
    {
        if (!OperatingSystem.IsWindows()) return;
        var target = Directory.CreateDirectory(Path.Combine(directory, "target")).FullName;
        var link = Path.Combine(directory, "link");
        using (var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", link, target])
        { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true })!)
            mklink.WaitForExit();
        Assert.True(File.GetAttributes(link).HasFlag(FileAttributes.ReparsePoint), "No junction was made.");

        Assert.Contains("is a link", new MailVault(Path.Combine(link, "notify")).Prepare(), StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(target));

        var theirs = Directory.CreateDirectory(Path.Combine(directory, "theirs"));
        var security = theirs.GetAccessControl();
        security.SetOwner(System.Security.Principal.WindowsIdentity.GetCurrent().User!);
        theirs.SetAccessControl(security);
        Assert.Contains("was made by", new MailVault(theirs.FullName).Prepare(), StringComparison.Ordinal);
        Assert.False(theirs.GetAccessControl().AreAccessRulesProtected, "Its permissions were changed.");
        Directory.Delete(link);
    }

    /// <summary>
    /// The sender's codes are one list: the codes it returns are that list, and the command line has its own words for each.
    /// A new code fails here until it is listed and has words, rather than reaching an operator as a bare code.
    /// </summary>
    [Fact]
    public void EveryCodeTheSenderReturnsIsListedAndInWords()
    {
        var source = File.ReadAllText(Path.Combine(RepositoryRoot(), "src", "WPShield.Cli", "Notify", "MailSender.cs"));
        var returned = Regex.Matches(source, "return \"(?<code>[^\"]+)\";").Select(match => match.Groups["code"].Value).Distinct();

        Assert.Equal(MailSender.Codes.Order(StringComparer.Ordinal), returned.Order(StringComparer.Ordinal));
        Assert.All(MailSender.Codes, code => Assert.NotEqual(code, NotifyCommand.Failure(code)));
        var words = MailSender.Codes.Select(NotifyCommand.Failure).ToArray();
        Assert.Equal(words.Length, words.Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>One file talks to a mail server and one keeps the password; nothing reads mail.</summary>
    [Fact]
    public void OnlyTheSenderNamesTheMailClientAndOnlyTheVaultTheEncryption()
    {
        var root = RepositoryRoot();
        var sources = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(path => !path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal) &&
                !path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(path => (Name: Path.GetRelativePath(Path.Combine(root, "src"), path).Replace('\\', '/'), Text: File.ReadAllText(path)))
            .ToArray();
        string[] Mentioning(string what) => [.. sources.Where(source => source.Text.Contains(what, StringComparison.Ordinal)).Select(source => source.Name).Order()];

        Assert.Equal(["WPShield.Cli/Notify/MailSender.cs"], Mentioning("MailKit"));
        Assert.Equal(["WPShield.Cli/Notify/MailSender.cs"], Mentioning("SmtpClient"));
        Assert.Equal(["WPShield.Cli/Notify/MailVault.cs"], Mentioning("ProtectedData"));
        Assert.Empty(Mentioning("ImapClient"));
        Assert.Empty(Mentioning("Pop3Client"));
    }

    private static string RepositoryRoot()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "WPShield.slnx"))) root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("No repository root.");
        return root;
    }
}
