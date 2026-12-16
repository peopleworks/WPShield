using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Cli.Tests;

/// <summary>
/// <c>wpshield proposals</c> (ADR 0014): what it proposes, the commands it prints for a person to run, and the
/// structural promise that nothing behind it can run one. Synthetic RFC 5737 addresses only.
/// </summary>
public sealed class ProposalsCommandTests : IDisposable
{
    private static readonly DateTimeOffset Now = EvidenceTestStore.Now;
    private readonly EvidenceTestStore store = new();

    public void Dispose() => store.Dispose();

    private static DecisionRecord Decision(double daysAgo, string target, string rule = DecisionRules.NonexistentAccounts) =>
        new(Now.AddDays(-daysAgo), DecisionActions.WouldBlock, target, rule, DecisionActions.MonitorMode, "synthetic", "security-4625",
            Now.AddDays(-daysAgo).AddHours(6));

    private EvidenceTestStore Seed() => store.Write(s =>
    {
        var writer = new EvidenceWriter(s);
        foreach (var address in new[] { "203.0.113.7", "203.0.113.9", "198.51.100.4" })
        {
            writer.RecordDecision(Decision(9, address));
            writer.RecordDecision(Decision(0.1, address));
        }
        writer.Append([store.Failure(60, "203.0.113.7"), store.Failure(70, "203.0.113.9"), store.Failure(80, "198.51.100.4")]);
    });

    /// <summary>Whether every Remote Desktop client has a recorded logon, as a real session does.</summary>
    private bool loggedOn = true;

    private (int Exit, string Output, string Error) Run(IReadOnlyList<FirewallRule>? rules, IPAddress[]? rdpClients, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = ProposalsCommand.Run(CliOptions.Parse(args), output, error, store.Path, () => true, () => Now,
            () => new AddressProtection(() => [IPAddress.Parse("192.0.2.200")],
                () => rdpClients is null ? RemoteDesktopSnapshot.Unreadable("synthetic") : RemoteDesktopSnapshot.Of(rdpClients),
                () => loggedOn ? RemoteDesktopLogons.Of(rdpClients ?? [], rdpClients ?? []) : RemoteDesktopLogons.Of([], [])),
            () => (rules, rules is null ? "firewall-unreadable: synthetic" : null));
        return (exit, output.ToString(), error.ToString());
    }

    [Fact]
    public void ItListsTheProposalsAndNamesWhatItWillNeverDo()
    {
        Seed();

        var (exit, output, _) = Run([], []);

        Assert.Equal(0, exit);
        Assert.Contains("never runs a command", output, StringComparison.Ordinal);
        Assert.Contains("PROPOSED", output, StringComparison.Ordinal);
        Assert.Contains("203.0.113.0/24", output, StringComparison.Ordinal);
        Assert.Contains("198.51.100.4", output, StringComparison.Ordinal);
        Assert.Contains("rolled up from 2 proposed addresses: 203.0.113.7, 203.0.113.9", output, StringComparison.Ordinal);
        Assert.Contains("wpshield proposals --commands powershell", output, StringComparison.Ordinal);
    }

    [Fact]
    public void CommandsComeWithTheirUndoAndTheRuleOfWhoRunsThem()
    {
        Seed();

        var (exit, output, _) = Run([], [], "--commands", "powershell", "--ports", "3389");

        Assert.Equal(0, exit);
        Assert.Contains("# WPShield never runs them.", output, StringComparison.Ordinal);
        Assert.Contains("New-NetFirewallRule -DisplayName 'WPShield block 203.0.113.0/24' -Group 'WPShield'", output, StringComparison.Ordinal);
        Assert.Contains("-Protocol TCP -LocalPort 3389", output, StringComparison.Ordinal);
        Assert.Contains("#   Remove-NetFirewallRule -DisplayName 'WPShield block 203.0.113.0/24'", output, StringComparison.Ordinal);
    }

    [Fact]
    public void TheProviderListIsOnlyCidrsOnStdout()
    {
        Seed();

        var (exit, output, error) = Run([], [], "--export", "cidr");

        Assert.Equal(0, exit);
        Assert.Equal(["203.0.113.0/24", "198.51.100.4/32"], output.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains("Nothing was changed", error, StringComparison.Ordinal);
    }

    [Fact]
    public void ARemoteDesktopClientInsideATargetRefusesIt()
    {
        Seed();

        var (_, output, _) = Run([], [IPAddress.Parse("198.51.100.4")], "--export", "cidr");
        var (_, text, _) = Run([], [IPAddress.Parse("198.51.100.4")]);

        Assert.DoesNotContain("198.51.100.4", output, StringComparison.Ordinal);
        Assert.Contains("REFUSED", text, StringComparison.Ordinal);
        Assert.Contains("holds a Remote Desktop session", text, StringComparison.Ordinal);
    }

    /// <summary>An attacker whose attempt is open when the command runs is still proposed (ADR 0014, amendment 2).</summary>
    [Fact]
    public void AConnectionWithoutARecordedLogonDoesNotRefuseAProposal()
    {
        Seed();
        loggedOn = false;

        var (_, output, _) = Run([], [IPAddress.Parse("198.51.100.4")], "--export", "cidr");

        Assert.Contains("198.51.100.4/32", output, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnreadableSessionTableRefusesEverything()
    {
        Seed();

        var (_, output, _) = Run([], null, "--export", "cidr");

        Assert.Equal("", output.Trim());
    }

    [Fact]
    public void YourOwnRulesMakeATargetBlockedAndAnUnreadableFirewallIsSaid()
    {
        Seed();

        var (_, text, _) = Run([new FirewallRule(true, true, false, ExposureVerdicts.ProtocolAny, null, "198.51.100.4", 7, null,
            "WPShield_RDP_Block")], []);
        var (_, unread, _) = Run(null, []);

        Assert.Contains("BLOCKED BY YOUR RULES", text, StringComparison.Ordinal);
        Assert.Contains("covered by your rule WPShield_RDP_Block", text, StringComparison.Ordinal);
        Assert.Contains("'blocked' cannot be shown", unread, StringComparison.Ordinal);
    }

    [Fact]
    public void TheWebRuleIsNeverTheBlockOfAnAddressThatTriesLogons()
    {
        Seed();

        // It covers 198.51.100.4, but on TCP 80 and 443 only: Remote Desktop stays open to it, so it is still proposed.
        var (_, text, _) = Run([new FirewallRule(true, true, false, 6, "80,443", "198.51.100.4", 7, null, "WPShield web", Group: "WPShield")], []);

        Assert.DoesNotContain("BLOCKED BY YOUR RULES", text, StringComparison.Ordinal);
        Assert.Contains("198.51.100.4", text, StringComparison.Ordinal);
    }

    private EvidenceTestStore SeedWeb() => store.Write(s => new WebEvidenceWriter(s).Write(new WebBatch(
    [
        WebHitFinding("203.0.113.50", "/.env", 4), WebHitFinding("203.0.113.50", "/.env", 5),
        WebHitFinding("203.0.113.51", "/.env", 4),
    ], [], [], [])));

    private static WebFinding WebHitFinding(string address, string path, long site) =>
        new(Now.AddHours(-1), site, address, "GET", path, 404, [new WebHit("EXPOSE-PATH-001", 100)], "agent", true, false, null);

    [Fact]
    public void TheWebListShowsWhoGoesIntoTheRuleAndWhetherTheRuleIsOn()
    {
        SeedWeb();

        var (exit, output, _) = Run([new FirewallRule(false, true, false, 6, "80,443", "203.0.113.50", 7, null, "WPShield web", Group: "WPShield")], [],
            "--web");

        Assert.Equal(0, exit);
        Assert.Contains("This command changes nothing", output, StringComparison.Ordinal);
        Assert.Contains("'WPShield web', TCP 80, 443 only: OFF, 1 address(es)", output, StringComparison.Ordinal);
        Assert.Contains("Automatic        off: you apply the list.", output, StringComparison.Ordinal);
        Assert.Contains("listed 1 (new 0, already in your rule 1) · watching 1 · refused 0", output, StringComparison.Ordinal);
        Assert.Contains("LISTED (goes into your rule)", output, StringComparison.Ordinal);
        Assert.Contains("203.0.113.50                   *", output, StringComparison.Ordinal);
        Assert.Contains("WATCHING", output, StringComparison.Ordinal);
        Assert.Contains("wpshield proposals --web --commands powershell", output, StringComparison.Ordinal);
    }

    /// <summary>"On" is the operator's switch; whether it works, only the open desktop knows, and the answer says so.</summary>
    [Fact]
    public void TheWebListSaysWhoAppliesItAndNeverThatItIsWorking()
    {
        SeedWeb();
        store.Write(s => new EvidenceSettings(s).Set(ProposalSettings.WebAuto, "true", "test", "synthetic", confirmed: true));

        var text = Run([], [], "--web").Output;
        Assert.Contains("Automatic        on: the desktop applies the list every 15 minutes while it is open as administrator", text, StringComparison.Ordinal);
        Assert.Contains("and a scheduled task does while it is closed, if you created one", text, StringComparison.Ordinal);
        Assert.Contains("the command center shows the open program's last check; Task Scheduler the task's", text, StringComparison.Ordinal);

        var json = JsonNode.Parse(Run([], [], "--web", "--json").Output)!;
        Assert.True((bool)json["Automatic"]!);
    }

    /// <summary>A site put behind a proxy later loses its earlier requests too, and the list says how many sites it left out.</summary>
    [Fact]
    public void TheWebListLeavesOutASiteBehindAProxyNow()
    {
        SeedWeb();
        store.Write(s =>
        {
            new WebEvidenceWriter(s).RecordSites([new WebSiteState(4, "shop.example", "collected", null, null, false, Now)], Now);
            new EvidenceSettings(s).Set(WebSettings.ProxiedSites, """["shop.example"]""", "test", "behind a CDN", Now);
        });

        var text = Run([], [], "--web").Output;

        Assert.Contains("listed 0 (new 0, already in your rule 0) · watching 1 · refused 0", text, StringComparison.Ordinal);
        Assert.Contains("1 site behind a proxy (http.proxied_sites) never counts, earlier requests included.", text, StringComparison.Ordinal);
    }

    /// <summary>The general command turns it off from anywhere, and never on: the sites have to be seen first.</summary>
    [Fact]
    public void SettingsSetCannotTurnTheAutomaticRefreshOn()
    {
        SeedWeb();
        using var output = new StringWriter();
        using var error = new StringWriter();
        int Settings(params string[] args) => SettingsCommand.Run(args, output, error, store.Path, () => true, () => "test", () => Now);

        var refused = Assert.Throws<CliArgumentException>(() => Settings("set", ProposalSettings.WebAuto, "true", "--reason", "synthetic"));
        Assert.Contains("turned on in the desktop", refused.Message, StringComparison.Ordinal);
        Assert.Contains("Automatic        off", Run([], [], "--web").Output, StringComparison.Ordinal);

        store.Write(s => new EvidenceSettings(s).Set(ProposalSettings.WebAuto, "true", "test", "synthetic", confirmed: true));
        Assert.Equal(0, Settings("set", ProposalSettings.WebAuto, "false", "--reason", "synthetic"));
        Assert.Contains("Automatic        off", Run([], [], "--web").Output, StringComparison.Ordinal);
    }

    [Fact]
    public void TheWebCommandsFillOneRuleAndPrintItsSwitchAsComments()
    {
        SeedWeb();

        var (exit, output, _) = Run([], [], "--web", "--commands", "powershell");

        Assert.Equal(0, exit);
        Assert.Contains("it can never cut Remote Desktop, SMB or SQL Server", output, StringComparison.Ordinal);
        Assert.Contains("not created yet", output, StringComparison.Ordinal);
        Assert.Contains("$wpshieldWeb = @('203.0.113.50'); ", output, StringComparison.Ordinal);
        Assert.DoesNotContain("203.0.113.51", output, StringComparison.Ordinal);
        // The switch is printed commented: pasting the whole output never turns the rule off and on again.
        Assert.Contains("#   Disable-NetFirewallRule -DisplayName 'WPShield web'", output, StringComparison.Ordinal);
        Assert.Contains("#   Enable-NetFirewallRule -DisplayName 'WPShield web'", output, StringComparison.Ordinal);
        Assert.DoesNotContain(output.Split('\n'), line => line.StartsWith("Disable-", StringComparison.Ordinal) ||
                                                          line.StartsWith("Enable-", StringComparison.Ordinal) ||
                                                          line.StartsWith("Remove-", StringComparison.Ordinal));
    }

    [Fact]
    public void AnEmptyWebListPrintsNoApplyLine()
    {
        store.Write(s => new WebEvidenceWriter(s).Write(new WebBatch([WebHitFinding("203.0.113.51", "/.env", 4)], [], [], [])));

        var (exit, output, _) = Run([], [], "--web", "--commands", "powershell");

        Assert.Equal(0, exit);
        Assert.Contains("Nothing is listed, so there is nothing to apply", output, StringComparison.Ordinal);
        Assert.DoesNotContain("New-NetFirewallRule", output, StringComparison.Ordinal);
        Assert.DoesNotContain("Set-NetFirewallRule", output, StringComparison.Ordinal);
    }

    [Fact]
    public void AWebRuleThatBlocksEveryAddressIsSaidFirst()
    {
        SeedWeb();

        var (_, output, _) = Run([new FirewallRule(true, true, false, 6, "80,443", "*", 7, null, "WPShield web", Group: "WPShield")], [], "--web");

        Assert.Contains("ON and blocking EVERY address - every site on this host is unreachable", output, StringComparison.Ordinal);
        Assert.Contains("Disable-NetFirewallRule -DisplayName 'WPShield web'", output, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnreadableSessionTableRefusesEveryWebAddressAndPrintsNoApplyLine()
    {
        SeedWeb();

        var (_, output, _) = Run([], null, "--web", "--commands", "powershell");

        Assert.Contains("Nothing is listed", output, StringComparison.Ordinal);
        Assert.DoesNotContain("$wpshieldWeb", output, StringComparison.Ordinal);
    }

    /// <summary>
    /// The apply line is what the operator runs elevated on a production host, so it is parsed by Windows PowerShell 5.1 -
    /// the shell a Windows Server has - and every parameter it names is looked up on the cmdlet. Nothing is run: the
    /// parser reads the text, and Get-Command only describes the cmdlets.
    /// </summary>
    [Fact]
    public void TheApplyLineParsesInWindowsPowerShellAndNamesOnlyRealParameters()
    {
        var shell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!OperatingSystem.IsWindows() || !File.Exists(shell)) return;
        var addresses = Enumerable.Range(0, 500).Select(i => $"203.0.{i / 256}.{i % 256}")
            .Concat(Enumerable.Range(0, 500).Select(i => $"2001:db8:ffff:ffff:ffff:ffff:ffff:{i:x}")).ToArray();
        var line = WPShield.Evidence.Proposals.ProposalCommands.ForWebRule(addresses, Now, 90, 7).Apply;
        var directory = Path.Combine(Path.GetTempPath(), "wpshield-webblock-parse", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var target = Path.Combine(directory, "apply.ps1");
            File.WriteAllText(target, line);
            var checker = Path.Combine(directory, "check.ps1");
            File.WriteAllText(checker, """
                param($Path)
                $tokens = $null; $errors = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
                if ($errors.Count -gt 0) { 'PARSE ' + $errors[0].Message; exit 1 }
                $commands = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
                foreach ($c in $commands) {
                  $info = Get-Command $c.GetCommandName() -ErrorAction Stop
                  foreach ($p in $c.CommandElements) {
                    if ($p -is [System.Management.Automation.Language.CommandParameterAst] -and -not $info.Parameters.ContainsKey($p.ParameterName)) {
                      'MISSING ' + $c.GetCommandName() + ' -' + $p.ParameterName; exit 2
                    }
                  }
                }
                'OK ' + $commands.Count
                """);
            using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(shell,
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", checker, target])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            })!;
            var standardOutput = process.StandardOutput.ReadToEnd();
            var standardError = process.StandardError.ReadToEnd();
            Assert.True(process.WaitForExit(120_000), "Windows PowerShell did not answer.");
            Assert.True(process.ExitCode == 0, standardOutput + standardError);
            Assert.Equal("OK 3", standardOutput.Trim());
        }
        finally
        {
            try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void TheWebJsonCarriesTheRuleAndEveryAddress()
    {
        SeedWeb();

        var (_, output, _) = Run(null, [], "--web", "--json");

        using var document = JsonDocument.Parse(output);
        Assert.Equal("WPShield web", document.RootElement.GetProperty("Rule").GetString());
        Assert.Equal(JsonValueKind.Null, document.RootElement.GetProperty("RuleState").ValueKind);
        Assert.Equal(2, document.RootElement.GetProperty("List").GetProperty("Entries").GetArrayLength());
    }

    [Fact]
    public void JsonCarriesEveryTargetAndItsState()
    {
        Seed();

        var (_, output, _) = Run([], [], "--json");

        using var document = JsonDocument.Parse(output);
        var targets = document.RootElement.GetProperty("Proposals").GetProperty("Targets");
        Assert.Equal(2, targets.GetArrayLength());
        Assert.All(targets.EnumerateArray(), t => Assert.Equal("proposed", t.GetProperty("State").GetString()));
    }

    [Theory]
    [InlineData("--commands", "bash")]
    [InlineData("--export", "xml")]
    [InlineData("--ports", "3389")]
    [InlineData("--commands", "powershell", "--ports", "0")]
    [InlineData("--commands", "powershell", "--export", "cidr")]
    [InlineData("--commands", "powershell", "--json")]
    [InlineData("--web", "--commands", "netsh")]
    [InlineData("--web", "--ports", "80")]
    [InlineData("--web", "--export", "cidr")]
    [InlineData("--web", "yes")]
    public void WrongArgumentsAreRefused(params string[] args)
    {
        Assert.Throws<CliArgumentException>(() => Run([], [], args));
    }

    /// <summary>
    /// ADR 0014, section 4: WPShield prints commands and never runs them. A source scan, like the IIS write boundary:
    /// a future edit that starts a process or calls the firewall's COM interface from the proposal code - or from the
    /// desktop's web block list, whose script is written by <c>ScriptFile</c> and nowhere else - fails here, in the file a
    /// reviewer reads.
    /// </summary>
    [Fact]
    public void NothingBehindProposalsCanRunACommandOrWriteTheFirewall()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var files = Directory.EnumerateFiles(Path.Combine(root, "src", "WPShield.Evidence", "Proposals"), "*.cs")
            .Append(Path.Combine(root, "src", "WPShield.Cli", "ProposalsCommand.cs"))
            // The desktop's web block list (amendment 8): it saves the script and copies the switch, and runs nothing.
            .Append(Path.Combine(root, "src", "WPShield.Desktop", "AttacksWindow.WebBlock.cs"))
            .ToArray();
        Assert.True(files.Length >= 4 && files.All(File.Exists), "The proposal sources were not found from " + root);
        string[] forbidden = ["Process", "ProcessStartInfo", "InvokeMember", "ComLateBound", "Activator", "Marshal", "DllImport",
            "LibraryImport", "PowerShell.Create", "RunspaceFactory", "WriteAllText", "File.Open"];
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            foreach (var word in forbidden)
                Assert.False(text.Contains(word, StringComparison.Ordinal),
                    $"{Path.GetFileName(file)} mentions '{word}'. ADR 0014: WPShield prints commands and never runs them.");
        }
    }
}
