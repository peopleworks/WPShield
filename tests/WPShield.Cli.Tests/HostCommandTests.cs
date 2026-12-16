using System.Text.Json;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.SecurityMonitor;

namespace WPShield.Cli.Tests;

/// <summary>
/// <c>wpshield host</c>: every fact with its age and status, "no snapshot yet" where nothing was read, stale
/// snapshots marked, verdicts labelled with their source, and a live read that writes nothing. Synthetic names only.
/// </summary>
public sealed class HostCommandTests : IDisposable
{
    private static readonly DateTimeOffset Now = EvidenceTestStore.Now;
    private readonly EvidenceTestStore store = new();

    public void Dispose() => store.Dispose();

    private (int Exit, string Output, string Error) Run(params string[] args) => Run(new Source(), args);

    private (int Exit, string Output, string Error) Run(IHostFactSource source, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = HostCommand.Run(args, output, error, store.Path, () => true, () => Now, () => source);
        return (exit, output.ToString(), error.ToString());
    }

    private void Recorded() => store.Write(s =>
    {
        var writer = new HostFactsWriter(s);
        var source = new Source();
        writer.Write(source.ReadHealth(null, default) with { TakenAt = Now.AddMinutes(-3) });
        writer.Write(source.ReadPorts(default) with { TakenAt = Now.AddMinutes(-10) });
        // Six hours old for a fifteen-minute cadence: stale.
        writer.Write(source.ReadSessions(Now, default) with { TakenAt = Now.AddHours(-6) });
        writer.Write(HostFactReading.Failed(HostFacts.Sites, null, Now.AddMinutes(-10), HostFactStatus.NeedsElevation, "not-elevated",
            "Run the collector elevated: IIS is readable by administrators only."));
        writer.Write(source.ReadInventory(HostFacts.Accounts, default).WithFullNameIndicator(["synthetic person"]) with { TakenAt = Now.AddHours(-1) });
        writer.Write(source.ReadInventory(HostFacts.Services, default).Reading with { TakenAt = Now.AddHours(-1) });
        writer.RecordRestarts(HostRestarts.Group([new HostRestartRecord(Now.AddDays(-2), 70, 41, null),
            new HostRestartRecord(Now.AddDays(-2).AddMinutes(2), 71, 1001, 0x133)]));
    });

    [Fact]
    public void TheSummaryShowsEveryFactWithItsAgeAndSaysWhatWasNeverRead()
    {
        Recorded();

        var (exit, output, _) = Run();

        Assert.Equal(0, exit);
        Assert.Contains("Nothing on this server is changed.", output, StringComparison.Ordinal);
        Assert.Contains("unexpected restarts in 30 days: 1 (0x133 DPC_WATCHDOG_VIOLATION)", output, StringComparison.Ordinal);
        Assert.Contains("needs-elevation", output, StringComparison.Ordinal);
        Assert.Contains("Run the collector elevated: IIS is readable by administrators only.", output, StringComparison.Ordinal);
        Assert.Contains("iis_posture      no snapshot yet", output, StringComparison.Ordinal);
        Assert.Contains("tasks            no snapshot yet", output, StringComparison.Ordinal);
        Assert.Contains("STALE", Line(output, "rdp_sessions"), StringComparison.Ordinal);
        Assert.DoesNotContain("STALE", Line(output, "host_health"), StringComparison.Ordinal);
        Assert.Contains("attackers try a real account's full name: YES (1)", output, StringComparison.Ordinal);
        Assert.Contains("RED: 445", output, StringComparison.Ordinal);
    }

    private void Logons(params HostRdpLogon[] logons) => store.Write(s =>
        new HostFactsWriter(s).Write(HostFactReading.Of(HostFacts.Sessions, null, Now.AddMinutes(-5), new HostSessions([], logons))));

    /// <summary>ADR 0013, amendment 3: a Remote Desktop logon after many failures is marked, and an unrecorded day is never clean.</summary>
    [Fact]
    public void SessionsMarkALogonAfterFailuresAndNeverCallAnUnrecordedDayClean()
    {
        store.Covered(Now.AddHours(-30), Now);
        // Six failures, twenty minutes apart, in the two hours before the logon.
        store.Append([.. Enumerable.Range(1, 6).Select(i => store.Failure(60 + 20.0 * i, "203.0.113.7"))]);
        Logons(new HostRdpLogon(Now.AddHours(-1), @"HOST\operator", "203.0.113.7", "logon"),
            new HostRdpLogon(Now.AddHours(-29), @"HOST\operator", "198.51.100.20", "reconnect"));

        var (exit, output, _) = Run("sessions");
        var (_, json, _) = Run("sessions", "--json");

        Assert.Equal(0, exit);
        Assert.EndsWith("203.0.113.7  AFTER 6 FAILURES", Row(output, "203.0.113.7"), StringComparison.Ordinal);
        Assert.EndsWith("198.51.100.20  failures before: not recorded", Row(output, "198.51.100.20"), StringComparison.Ordinal);
        Assert.Contains("Logons after failures (5 or more failed Windows logons from the same address in the 24 hours before): 1.", output, StringComparison.Ordinal);
        Assert.Contains("Was it you? If not, change that account's password", output, StringComparison.Ordinal);
        Assert.Contains("Blocking the address is not enough: it already got in.", output, StringComparison.Ordinal);
        var after = JsonDocument.Parse(json).RootElement.GetProperty("afterFailures");
        Assert.False(after.GetProperty("complete").GetBoolean());
        var first = after.GetProperty("logons")[0];
        Assert.Equal(6, first.GetProperty("failuresBefore").GetInt64());
        Assert.True(first.GetProperty("afterFailures").GetBoolean());
        Assert.Equal(JsonValueKind.Null, after.GetProperty("logons")[1].GetProperty("afterFailures").ValueKind);
    }

    [Fact]
    public void SessionsSayNoneOnlyWhenEveryLogonWasChecked()
    {
        store.Covered(Now.AddHours(-30), Now);
        store.Append(store.Failure(70, "192.0.2.44"), store.Failure(65, "192.0.2.44"));
        Logons(new HostRdpLogon(Now.AddHours(-1), @"HOST\operator", "192.0.2.44", "logon"));

        var (_, output, _) = Run("sessions");

        Assert.DoesNotContain("AFTER", output, StringComparison.Ordinal);
        Assert.Contains("Logons after failures (5 or more failed Windows logons from the same address in the 24 hours before): none.", output, StringComparison.Ordinal);
    }

    [Fact]
    public void PortsSayTheirVerdictsAreByTheFirewallRulesNeverReachable()
    {
        Recorded();

        var (_, output, _) = Run("ports");

        Assert.Contains("Verdicts are by the Windows Firewall rules", output, StringComparison.Ordinal);
        Assert.Contains("never shown as \"reachable\"", output, StringComparison.Ordinal);
        Assert.Contains("RED  TCP   445", output, StringComparison.Ordinal);
        Assert.Contains("restrict every rule named under the port", output, StringComparison.Ordinal);
    }

    [Fact]
    public void ARedPortNamesTheRulesThatOpenItAndTheOthersWaitForAll()
    {
        var source = new Source
        {
            Ports = new HostPorts(
            [
                new HostListener("TCP", 5900, "any", null, "vncserver.exe", @"C:\Program Files\Vnc\vncserver.exe", ExposureVerdicts.OpenToAny, true,
                    ["Synthetic VNC server [program rule, any port]", "Synthetic\u001b[31m VNC port"]),
                new HostListener("TCP", 49670, "any", null, "vncserver.exe", @"C:\Program Files\Vnc\vncserver.exe", ExposureVerdicts.OpenToAny, false,
                    ["Synthetic VNC server [program rule, any port]"]),
                new HostListener("TCP", 445, "any", null, "System", "System", ExposureVerdicts.OpenToAny, true)
            ], true)
        };

        var (_, output, _) = Run(source, "ports", "--live");
        var (_, all, _) = Run(source, "ports", "--all", "--live");

        Assert.Contains("opened by: Synthetic VNC server [program rule, any port]; Synthetic?[31m VNC port", output, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", output, StringComparison.Ordinal);
        Assert.Contains("opened by: unknown (this snapshot did not name the rules)", output, StringComparison.Ordinal);
        Assert.Contains("a program rule open on any port overrides a port rule", output, StringComparison.Ordinal);
        Assert.Contains("The rules behind the other 1 listener(s) open to any address: wpshield host ports --all", output, StringComparison.Ordinal);
        // The red port's rules by default; the same program rule behind the second port only with --all.
        Assert.Equal(1, CountOf(output, "Synthetic VNC server"));
        Assert.Equal(2, CountOf(all, "Synthetic VNC server"));
        Assert.DoesNotContain("--all", all.Split("Remedy")[1], StringComparison.Ordinal);
    }

    [Fact]
    public void HealthShowsHowFarBackTheLogsReachAndWhatFillsThem()
    {
        var source = new Source
        {
            Logs =
            [
                new HostLogHorizon("System", true, 20L << 20, 63_818, Now.AddHours(-6), 7036, "Service Control Manager", 4_986, 5_000),
                new HostLogHorizon("Security", false, null, null, null, null, null, null, null, "access-denied"),
                new HostLogHorizon("Application", true, 20L << 20, 900, Now.AddDays(-40), 1000, "Synthetic App", 300, 900)
            ]
        };

        var (_, health, _) = Run(source, "health", "--live");
        var (_, summary, _) = Run(source, "--live");

        Assert.Contains("System log        reaches back 6 h (20.0 MB, 63,818 records); 99.7% of the newest 5,000 records are 7036 Service Control Manager",
            health, StringComparison.Ordinal);
        Assert.Contains("Security log      unknown (access-denied)", health, StringComparison.Ordinal);
        Assert.Contains("Application log   reaches back 40 d 0 h", health, StringComparison.Ordinal);
        Assert.Contains("loses the records of crashes and logons", health, StringComparison.Ordinal);
        Assert.Contains("wevtutil sl System /ms:268435456", health, StringComparison.Ordinal);
        Assert.Contains("; System log reaches back 6 h", summary, StringComparison.Ordinal);
    }

    [Fact]
    public void ALongHorizonNeedsNoNote()
    {
        var source = new Source { Logs = [new HostLogHorizon("System", true, 256L << 20, 500_000, Now.AddDays(-30), 7036, "Service Control Manager", 10, 5_000)] };

        var (_, health, _) = Run(source, "health", "--live");

        Assert.Contains("System log        reaches back 30 d 0 h", health, StringComparison.Ordinal);
        Assert.DoesNotContain("wevtutil", health, StringComparison.Ordinal);
    }

    [Fact]
    public void AKernelRevisionBelowTheUbrIsNormalAndTheNewestHotfixStandsInForAnEmptyUpdateLog()
    {
        var source = new Source
        {
            Patch = new HostPatchLevel("20348", 5761, "21H2", "10.0.20348.5756", true, null, null, 0, Now.AddDays(-200),
                "KB5090002", new DateTimeOffset(2026, 11, 2, 0, 0, 0, TimeSpan.Zero), true)
        };

        var (_, health, _) = Run(source, "health", "--live");
        var (_, summary, _) = Run(source, "--live");

        Assert.Contains("revision below the registry's UBR 5761: normal, because not every update replaces ntoskrnl.exe", health, StringComparison.Ordinal);
        Assert.Contains("Last cumulative   not found in the Windows Update log", health, StringComparison.Ordinal);
        Assert.Contains("Newest hotfix     KB5090002 installed 2026-11-02   (source: Win32_QuickFixEngineering)", health, StringComparison.Ordinal);
        Assert.Contains("; newest hotfix: KB5090002 installed 2026-11-02", summary, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnreadableHotfixListIsUnknownNeverNone()
    {
        var source = new Source { Patch = new HostPatchLevel("20348", 5761, "21H2", "10.0.20348.5761", true, null, null, 0, null, HotfixListRead: false) };

        var (_, health, _) = Run(source, "health", "--live");

        Assert.Contains("Newest hotfix     unknown (the hotfix list could not be read)", health, StringComparison.Ordinal);
        Assert.DoesNotContain("differs", health, StringComparison.Ordinal);
        Assert.DoesNotContain("revision", health, StringComparison.Ordinal);
    }

    [Fact]
    public void ServicesInAStartLoopAreCountedAndExplained()
    {
        var source = new Source
        {
            Services = new HostServices(
            [
                new HostService("synthetic-worker", "Synthetic Worker", "startpending", "automatic", @".\synthetic", @"C:\Tools\nssm.exe",
                    HostSignature.Unsigned, null, [ServiceStates.NotRunning, ServiceStates.StartPending, ServiceStates.Flapping]),
                new HostService("synthetic-api", "Synthetic API", "running", "automatic", "LocalSystem", @"C:\Program Files\Api\api.exe",
                    HostSignature.Signed, "Synthetic Vendor", [])
            ], 0)
        };

        var (_, summary, _) = Run(source, "--live");
        var (_, services, _) = Run(source, "inventory", "services", "--live");

        Assert.Contains("automatic but not running 1; flapping 1", summary, StringComparison.Ordinal);
        Assert.Contains("not-running start-pending flapping", services, StringComparison.Ordinal);
        Assert.Contains("fills the System log and pushes out the records of crashes", services, StringComparison.Ordinal);
    }

    [Fact]
    public void QuietMicrosoftScriptHostTasksAreFoldedIntoACountUnlessAllIsAsked()
    {
        var source = new Source
        {
            Tasks = new HostTasks(
            [
                new HostTask(@"\Microsoft\Windows\Synthetic\Cleanup", "ready", "SYSTEM", null, null, @"%windir%\system32\rundll32.exe",
                    HostSignature.Signed, "Microsoft Windows", [CommandFlags.HasArguments]),
                new HostTask(@"\Microsoft\Windows\Synthetic\Encoded", "ready", "SYSTEM", null, null, @"%windir%\system32\cmd.exe",
                    HostSignature.Signed, "Microsoft Windows", [CommandFlags.HasArguments, CommandFlags.EncodedCommand]),
                new HostTask(@"\Vendor\Backup", "ready", "SYSTEM", null, null, @"C:\Vendor\backup.exe", HostSignature.Unsigned, null, [])
            ], 0)
        };

        var (_, summary, _) = Run(source, "--live");
        var (_, tasks, _) = Run(source, "inventory", "tasks", "--live");
        var (_, all, _) = Run(source, "inventory", "tasks", "--all", "--live");

        Assert.Contains("3 tasks listed (1 of them Microsoft tasks listed only for a script host)", summary, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\Microsoft\Windows\Synthetic\Cleanup", tasks, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Synthetic\Encoded", tasks, StringComparison.Ordinal);
        Assert.Contains("+ 1 Microsoft task(s)", tasks, StringComparison.Ordinal);
        Assert.Contains("wpshield host inventory tasks --all shows them", tasks, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Synthetic\Cleanup", all, StringComparison.Ordinal);
        Assert.DoesNotContain("+ 1 Microsoft task(s)", all, StringComparison.Ordinal);
    }

    private static int CountOf(string text, string value)
    {
        var count = 0;
        for (var index = text.IndexOf(value, StringComparison.Ordinal); index >= 0; index = text.IndexOf(value, index + value.Length, StringComparison.Ordinal))
            count++;
        return count;
    }

    [Fact]
    public void AnInventoryNeverShowsArgumentsAndCleansNamesForTheConsole()
    {
        Recorded();

        var (_, output, _) = Run("inventory", "services");

        Assert.Contains("encoded-command", output, StringComparison.Ordinal);
        Assert.Contains("Arguments are never stored or shown", output, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", output, StringComparison.Ordinal);
    }

    [Fact]
    public void HealthListsEveryRestartWithItsCode()
    {
        Recorded();

        var (_, output, _) = Run("health");

        Assert.Contains("Unexpected restarts in the last 30 days: 1", output, StringComparison.Ordinal);
        Assert.Contains("events 41/1001  0x133 DPC_WATCHDOG_VIOLATION", output, StringComparison.Ordinal);
        Assert.Contains("(IIS logs)", output, StringComparison.Ordinal);
    }

    [Fact]
    public void ThePatchLevelIsShownAsFactsWithTheDaysSinceTheLastCumulativeUpdate()
    {
        Recorded();

        var (_, summary, _) = Run();
        var (_, health, _) = Run("health");

        Assert.Contains("build 20348.2849; last cumulative update: 2026-11-02 12:00 UTC, 22 days ago; failed installs in 30 days: 1", summary, StringComparison.Ordinal);
        Assert.Contains("OS build          20348.2849 (21H2)", health, StringComparison.Ordinal);
        Assert.Contains("Kernel file       10.0.20348.2849", health, StringComparison.Ordinal);
        Assert.DoesNotContain("differs from the registry", health, StringComparison.Ordinal);
        Assert.Contains("22 days ago: 2026-11 Cumulative Update", health, StringComparison.Ordinal);
        Assert.Contains("never calls a host outdated", health, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnreadableUpdateLogIsUnknownNeverNone()
    {
        var (_, output, _) = Run(new Source { UpdateLogReadable = false }, "health", "--live");

        Assert.Contains("Last cumulative   unknown (the Windows Update log could not be read)", output, StringComparison.Ordinal);
        Assert.Contains("Failed installs   unknown", output, StringComparison.Ordinal);
        Assert.Contains("revision above the registry's UBR 2849", output, StringComparison.Ordinal);
        Assert.DoesNotContain("none", output, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void JsonCarriesTheSnapshotsTheirStatusAndTheRestarts()
    {
        Recorded();

        var (exit, output, _) = Run("--json");

        Assert.Equal(0, exit);
        using var document = JsonDocument.Parse(output);
        var snapshots = document.RootElement.GetProperty("snapshots");
        Assert.Contains(snapshots.EnumerateArray(), s => s.GetProperty("fact").GetString() == HostFacts.Sessions && s.GetProperty("stale").GetBoolean());
        Assert.Equal("by the Windows Firewall rules", document.RootElement.GetProperty("exposureVerdictsAre").GetString());
        Assert.Equal(0x133, document.RootElement.GetProperty("restarts")[0].GetProperty("bugCheckCode").GetInt32());
    }

    [Fact]
    public void ALiveReadWritesNothing()
    {
        Recorded();
        var before = File.ReadAllBytes(store.Path);

        var (exit, output, _) = Run(new Source(), "--live");

        Assert.Equal(0, exit);
        Assert.Contains("LIVE READ. Nothing was written", output, StringComparison.Ordinal);
        Assert.Contains("iis_sites", output, StringComparison.Ordinal);
        Assert.Equal(before, File.ReadAllBytes(store.Path));
        using var reader = EvidenceStore.OpenReadOnly(store.Path);
        Assert.Null(new HostFactsQueries(reader).Latest(HostFacts.Posture));
    }

    [Fact]
    public void ALiveReaderThatFailsIsReportedAsUnreadableNotAsEmpty()
    {
        var (exit, output, _) = Run(new Source { Fail = true }, "sites", "--live");

        Assert.Equal(0, exit);
        Assert.Contains("unreadable", output, StringComparison.Ordinal);
        Assert.Contains("read-failed: InvalidOperationException", output, StringComparison.Ordinal);
    }

    [Fact]
    public void AStoreWithNoSnapshotSaysSoAndAMissingStoreIsNotAnEmptyHost()
    {
        store.Write(_ => { });
        var (exit, output, _) = Run();
        Assert.Equal(2, exit);
        Assert.Contains("no snapshot yet", output, StringComparison.Ordinal);

        using var missingOutput = new StringWriter();
        using var missingError = new StringWriter();
        var missing = HostCommand.Run([], missingOutput, missingError, Path.Combine(store.DirectoryPath, "none.db"), () => true, () => Now,
            () => new Source());
        Assert.Equal(3, missing);
    }

    [Theory]
    [InlineData("firewall")]
    [InlineData("inventory")]
    [InlineData("inventory", "drivers")]
    [InlineData("health", "extra")]
    [InlineData("--live=yes")]
    [InlineData("--unknown")]
    [InlineData("health", "--all")]
    [InlineData("inventory", "services", "--all")]
    [InlineData("--all")]
    public void AWrongArgumentIsRefused(params string[] args) =>
        Assert.Throws<CliArgumentException>(() => HostCommand.Parse(args));

    [Theory]
    [InlineData("ports", "--all")]
    [InlineData("inventory", "tasks", "--all")]
    public void AllGoesWithPortsAndTasks(params string[] args) =>
        Assert.True(HostCommand.Parse(args).Options.Has("--all"));

    [Fact]
    public void BlocksListsYourRulesTheirPortsAndAddressesAndNeverAnotherPrograms()
    {
        var (exit, output, _) = Run("blocks", "--live");

        Assert.Equal(0, exit);
        Assert.Contains("WPShield only reads them.", output, StringComparison.Ordinal);
        Assert.Contains("blocks those ports only", output, StringComparison.Ordinal);
        Assert.Contains("block     all                      2  WPShield_WEB_BLOCK", output, StringComparison.Ordinal);
        Assert.Contains("block     TCP 3389                 2  WPShield_RDP_BLOCK", output, StringComparison.Ordinal);
        Assert.Contains("review by 2027-03-01", output, StringComparison.Ordinal);
        Assert.Contains("entries WPShield cannot check: 1", output, StringComparison.Ordinal);
        Assert.Contains("disabled", Line(output, "disabled"), StringComparison.Ordinal);
        Assert.Contains("not counted as a block: it is disabled.", output, StringComparison.Ordinal);
        Assert.Contains("203.0.113.0/255.255.255.0, 198.51.100.0/24", output, StringComparison.Ordinal);
        Assert.DoesNotContain("Another program's rule", output, StringComparison.Ordinal);
        Assert.DoesNotContain("203.0.113.9", output, StringComparison.Ordinal);
    }

    [Fact]
    public void ALongRuleShowsTwentyEntriesUnlessAllIsAsked()
    {
        var entries = string.Join(",", Enumerable.Range(1, 25).Select(i => $"198.51.100.{i}"));
        var source = new Source { Rules = [new(true, true, false, 256, null, entries, 7, null, "WPShield_WEB_BLOCK")] };

        var (_, output, _) = Run(source, "blocks", "--live");
        var (_, all, _) = Run(source, "blocks", "--all", "--live");

        Assert.Contains("and 5 more: wpshield host blocks --all", output, StringComparison.Ordinal);
        Assert.DoesNotContain("198.51.100.25", output, StringComparison.Ordinal);
        Assert.Contains("198.51.100.25", all, StringComparison.Ordinal);
        Assert.DoesNotContain("more: wpshield host blocks --all", all, StringComparison.Ordinal);
    }

    [Fact]
    public void ManyRulesShowTheOnesThatNeedReadingFirstAndSayHowManyAreLeft()
    {
        FirewallRule One(int i) => new(true, true, false, 256, null, $"198.51.100.{i}", 7, null, $"WPShield block 198.51.100.{i}");
        var source = new Source { Rules = [.. Enumerable.Range(1, 60).Select(One), One(61) with { Name = "WPShield off", Enabled = false }] };

        var (_, output, _) = Run(source, "blocks", "--live");
        var (_, all, _) = Run(source, "blocks", "--all", "--live");

        Assert.Contains("and 11 more rules: wpshield host blocks --all", output, StringComparison.Ordinal);
        Assert.Contains("WPShield off", output, StringComparison.Ordinal);
        Assert.DoesNotContain("198.51.100.50", output, StringComparison.Ordinal);
        Assert.Contains("198.51.100.60", all, StringComparison.Ordinal);
        Assert.DoesNotContain("more rules", all, StringComparison.Ordinal);
    }

    [Fact]
    public void TheSummaryCountsYourBlockingRulesAndSaysWhenTheyWereNeverRead()
    {
        Recorded();
        var (_, never, _) = Run();
        store.Write(s => new HostFactsWriter(s).Write(new Source().ReadBlocks([], default) with { TakenAt = Now.AddMinutes(-5) }));
        var (_, read, _) = Run();

        Assert.Contains("firewall_blocks  no snapshot yet", never, StringComparison.Ordinal);
        Assert.Contains("3 of your rules, 2 blocking 4 addresses or networks; limited to some ports: 1; entries WPShield cannot check: 1",
            Line(read, "firewall_blocks"), StringComparison.Ordinal);
    }

    /// <summary>ADR 0014, amendment 7: from the store only, never from a live read, and never worded as a failure.</summary>
    [Fact]
    public void BlocksSaysWhichCoveredAddressesWereSeenAgainFromTheStoreOnly()
    {
        store.Covered(Now.AddHours(-4), Now);
        store.Write(s =>
        {
            var writer = new HostFactsWriter(s);
            for (var at = Now.AddHours(-2); at <= Now.AddMinutes(-5); at += TimeSpan.FromMinutes(15))
                writer.Write(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0,
                    [new FirewallRule(true, true, false, 256, null, "203.0.113.0/24", 7, null, "WPShield_WEB_BLOCK")]), null, at));
        });
        store.Append(store.Failure(30, "203.0.113.7"), store.Failure(29, "203.0.113.7"));

        var (exit, output, _) = Run("blocks");
        var (_, live, _) = Run("blocks", "--live");
        var (_, json, _) = Run("blocks", "--json");

        Assert.Equal(0, exit);
        Assert.Contains("Seen again after your rules covered them", output, StringComparison.Ordinal);
        Assert.Contains("Judged: 1 rule(s)", output, StringComparison.Ordinal);
        var row = Line(output, "203.0.113.7");
        Assert.Contains(">= 2026-11-24 10:00 UTC", row, StringComparison.Ordinal);
        Assert.Contains(">= 2", row, StringComparison.Ordinal);
        Assert.Contains("WPShield_WEB_BLOCK", row, StringComparison.Ordinal);
        Assert.Contains("Seen again is not proof a rule failed.", output, StringComparison.Ordinal);
        Assert.DoesNotContain("failed.", output.Replace("not proof a rule failed.", "", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.DoesNotContain("Seen again", live, StringComparison.Ordinal);
        Assert.Contains("\"seenAgain\"", json, StringComparison.Ordinal);
        Assert.Contains("\"coveredSinceAtLeast\": true", json, StringComparison.Ordinal);
    }

    /// <summary>Right after the collector starts there is one reading of the rules: the verb answers, and says why nothing is judged yet.</summary>
    [Fact]
    public void BlocksWithOneReadingSaysSeenAgainStartsWithTheNext()
    {
        store.Covered(Now.AddHours(-4), Now);
        store.Write(s => new HostFactsWriter(s).Write(FirewallBlocks.Read(new FirewallPolicy(1, 0, 0,
            [new FirewallRule(true, true, false, 256, null, "203.0.113.0/24", 7, null, "WPShield_WEB_BLOCK")]), null, Now.AddMinutes(-1))));
        store.Append(store.Failure(30, "203.0.113.7"));

        var (exit, output, error) = Run("blocks");
        var (jsonExit, json, _) = Run("blocks", "--json");

        Assert.Equal(0, exit);
        Assert.Equal("", error);
        Assert.Contains("Judged: 1 rule(s)", output, StringComparison.Ordinal);
        Assert.Contains("Your rules have been read once so far, at 2026-11-24 11:59 UTC. Seen again starts with the next reading, within 15 minutes.",
            output, StringComparison.Ordinal);
        Assert.DoesNotContain("Nothing was seen again", output, StringComparison.Ordinal);
        Assert.Equal(0, jsonExit);
        Assert.Contains("\"followed\": false", json, StringComparison.Ordinal);
    }

    /// <summary>A silent instance is marked, the remedy names the restart it costs, and the setting is said to be the configured one.</summary>
    [Fact]
    public void TheSqlSectionMarksAnInstanceThatWritesNoFailedLogins()
    {
        store.Write(s => new HostFactsWriter(s).Write(SqlLoginAudit.Read(
            [new("MSSQLSERVER", 2, true), new("REPORTS", 1, true), new("OLD", 0, false)], null, Now.AddMinutes(-5))));

        var (exit, output, _) = Run("sql");
        var (_, summary, _) = Run();

        Assert.Equal(0, exit);
        Assert.Contains("written", Line(output, "running   failed logins only"), StringComparison.Ordinal);
        Assert.Contains("NOT WRITTEN", Line(output, "running   successful logins only"), StringComparison.Ordinal);
        Assert.Contains("REPORTS", Line(output, "running   successful logins only"), StringComparison.Ordinal);
        Assert.Contains("the setting as configured", output, StringComparison.Ordinal);
        Assert.Contains("WPShield never changes it", output, StringComparison.Ordinal);
        Assert.Contains("only when it restarts", output, StringComparison.Ordinal);
        Assert.Contains("3 SQL Server instance(s), 2 running; set not to write failed logins: 1", Line(summary, "sql_login_audit"), StringComparison.Ordinal);
    }

    [Fact]
    public void TheSqlSectionSaysWhenThereIsNoSqlServerAndWhenNobodyCouldLook()
    {
        store.Write(s => new HostFactsWriter(s).Write(SqlLoginAudit.Read([], null, Now.AddMinutes(-5))));
        var (_, none, _) = Run("sql");
        Assert.Contains("No SQL Server instance is installed on this server.", none, StringComparison.Ordinal);

        store.Write(s => new HostFactsWriter(s).Write(SqlLoginAudit.Read([], "access-denied", Now.AddMinutes(-1))));
        var (_, denied, _) = Run("sql");
        Assert.Contains("needs-elevation", denied, StringComparison.Ordinal);
        Assert.Contains("whether they record failed logins is unknown", denied, StringComparison.Ordinal);
        Assert.DoesNotContain("No SQL Server instance", denied, StringComparison.Ordinal);

        // The default source says it did not look, never "no instance".
        var (_, live, _) = Run("sql", "--live");
        Assert.Contains("not-measured", live, StringComparison.Ordinal);
    }

    private static string Row(string output, string text) =>
        output.Split('\n').First(l => l.Contains(text, StringComparison.Ordinal)).TrimEnd();

    private static string Line(string output, string label) =>
        output.Split('\n').First(l => l.TrimStart().StartsWith(label, StringComparison.Ordinal));

    /// <summary>A host with synthetic answers.</summary>
    private sealed class Source : IHostFactSource
    {
        public bool Fail { get; init; }

        public bool UpdateLogReadable { get; init; } = true;

        public HostPatchLevel? Patch { get; init; }

        public IReadOnlyList<HostLogHorizon>? Logs { get; init; }

        public HostPorts? Ports { get; init; }

        public HostServices? Services { get; init; }

        public HostTasks? Tasks { get; init; }

        public HostFactReading ReadHealth(string? storePath, CancellationToken cancellationToken) =>
            HostFactReading.Of(HostFacts.Health, null, Now,
                new HostHealth(Now.AddDays(-3), 3 * 86_400, 12.5, 32L << 30, 8L << 30, [new HostVolume(@"C:\", 500L << 30, 120L << 30, true)], 1 << 20,
                    Patch ?? (UpdateLogReadable
                        ? new HostPatchLevel("20348", 2849, "21H2", "10.0.20348.2849", true,
                            "2026-11 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5090001)", Now.AddDays(-22), 1)
                        : new HostPatchLevel("20348", 2849, "21H2", "10.0.20348.4405", false, null, null, null)), Logs));

        public HostRestartReading ReadRestarts(DateTimeOffset since, CancellationToken cancellationToken) =>
            new(Now, HostFactStatus.Ok, null, null, []);

        public HostFactReading ReadSites(CancellationToken cancellationToken) =>
            Fail ? throw new InvalidOperationException("synthetic")
                : HostFactReading.Of(HostFacts.Sites, null, Now, new HostSites([new HostSite(2, "shop.example", "Started", [], "shop", "SpecificUser", true)]));

        public HostFactReading ReadPosture(CancellationToken cancellationToken) =>
            HostFactReading.Of(HostFacts.Posture, null, Now, new HostPosture("collector", true, [], 3, 2, true, 1, 0));

        public HostFactReading ReadPorts(CancellationToken cancellationToken) =>
            HostFactReading.Of(HostFacts.Ports, null, Now, Ports ?? new HostPorts(
            [
                new HostListener("TCP", 445, "any", null, "System", "System", ExposureVerdicts.OpenToAny, true),
                new HostListener("TCP", 3306, "any", null, "mysqld.exe", @"C:\MySQL\mysqld.exe", ExposureVerdicts.Restricted, false),
                new HostListener("TCP", 1433, "loopback", "127.0.0.1", "sqlservr.exe", null, ExposureVerdicts.LocalOnly, false)
            ], true));

        public IReadOnlyList<FirewallRule> Rules { get; init; } =
        [
            new(true, true, false, 256, null, "203.0.113.0/255.255.255.0,198.51.100.0/24", 7, null, "WPShield_WEB_BLOCK"),
            new(true, true, false, 6, "3389", "192.0.2.0/24,LocalSubnet", 7, null, "WPShield_RDP_BLOCK",
                Description: "WPShield proposal: review by 2027-03-01"),
            new(false, true, false, 256, null, "192.0.2.77", 7, null, "WPShield old block"),
            new(true, true, false, 256, null, "203.0.113.9", 7, null, "Another program's rule")
        ];

        public HostFactReading ReadBlocks(IReadOnlyList<string> ruleNames, CancellationToken cancellationToken) =>
            FirewallBlocks.Read(new FirewallPolicy(1, 0, 0, Rules), null, Now, ruleNames);

        public HostFactReading ReadSessions(DateTimeOffset since, CancellationToken cancellationToken) =>
            HostFactReading.Of(HostFacts.Sessions, null, Now,
                new HostSessions([new HostSession(2, "active", @"HOST\operator", Now.AddHours(-1))], [new HostRdpLogon(Now.AddHours(-1), @"HOST\operator", "198.51.100.20", "logon")]));

        public HostInventoryReading ReadInventory(string kind, CancellationToken cancellationToken) => kind switch
        {
            HostFacts.Accounts => new(HostFactReading.Of(HostFacts.Inventory, kind, Now,
                new HostAccounts([new HostAccount("operator", true, true, true, Now.AddDays(-1), 30, false)], null, null)), ["Synthetic Person"]),
            HostFacts.Services => new(HostFactReading.Of(HostFacts.Inventory, kind, Now, Services ?? new HostServices(
                [new HostService("updater\u001b[31m", "Updater", "running", "automatic", "LocalSystem", @"C:\ProgramData\u\u.exe", HostSignature.Unsigned, null,
                    [CommandFlags.HasArguments, CommandFlags.EncodedCommand])], 0))),
            _ => new(HostFactReading.Of(HostFacts.Inventory, kind, Now, Tasks ?? new HostTasks([], 0)))
        };
    }
}
