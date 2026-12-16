using System.IO;
using System.Security.Principal;
using WPShield.Cli.Host;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// A test that writes to the Windows Firewall of the computer it runs on, with a documentation address (RFC 5737) and its
/// removal. It runs only where <c>WPSHIELD_FIREWALL_WRITE_TEST=1</c> says the computer is disposable: the repository's CI
/// runner. Nobody's own computer, and no server, is ever written to by running the tests.
/// </summary>
internal sealed class WindowsFirewallWriteFactAttribute : FactAttribute
{
    public WindowsFirewallWriteFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("WPSHIELD_FIREWALL_WRITE_TEST") != "1")
            Skip = "Writes to the Windows Firewall: only on a disposable computer (WPSHIELD_FIREWALL_WRITE_TEST=1).";
        else if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            Skip = "Writing to the Windows Firewall needs administrator rights.";
    }
}

public sealed class WindowsFirewallRulesTests
{
    /// <summary>Windows itself checks the values, on an object that belongs to no policy: nothing is in force and nothing is written.</summary>
    [Theory]
    [InlineData("203.0.113.7")]
    [InlineData("203.0.113.0/24")]
    [InlineData("2001:db8::7")]
    [InlineData("2001:db8:1:2::/64")]
    public void WindowsKeepsExactlyTheAddressOnTheRuleObject(string target)
    {
        var rule = WindowsFirewallRules.Create(new("WPShield block " + target, target, "WPShield desktop: test"));

        Assert.True(WPShield.Evidence.Decisions.AddressRanges.TryParseCanonical(target, out var network));
        Assert.True(OperatorBlocks.IsExactly(ComLateBound.GetString(rule, "RemoteAddresses"), network), ComLateBound.GetString(rule, "RemoteAddresses"));
        Assert.Equal("WPShield block " + target, ComLateBound.GetString(rule, "Name"));
        Assert.Equal(ProposalCommands.Group, ComLateBound.GetString(rule, "Grouping"));
        Assert.Equal((1, 0, 256), (ComLateBound.GetInt(rule, "Direction"), ComLateBound.GetInt(rule, "Action"), ComLateBound.GetInt(rule, "Protocol")));
        Assert.Equal(7, ComLateBound.GetInt(rule, "Profiles") & 7);
        Assert.True(ComLateBound.GetBool(rule, "Enabled"));
    }

    /// <summary>A whole list of both kinds of address comes back as itself, on the web ports only, on or off as asked.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WindowsKeepsExactlyTheWebListOnTheRuleObject(bool enabled)
    {
        var addresses = WebList(WebBlockRule.MaxAddresses);
        var rule = WindowsFirewallRules.CreateWeb(new(addresses, enabled, "WPShield web block list: test"));

        Assert.True(WebBlockRule.HoldsExactly(ComLateBound.GetString(rule, "RemoteAddresses"), addresses));
        Assert.Equal((WebBlockRule.Name, "80,443"), (ComLateBound.GetString(rule, "Name"), ComLateBound.GetString(rule, "LocalPorts")));
        Assert.Equal((1, 0, 6), (ComLateBound.GetInt(rule, "Direction"), ComLateBound.GetInt(rule, "Action"), ComLateBound.GetInt(rule, "Protocol")));
        Assert.Equal(enabled, ComLateBound.GetBool(rule, "Enabled"));
    }

    /// <summary>Windows takes an empty list without an error and reads it as everybody, so no list may ever be empty or odd.</summary>
    [Fact]
    public void AWebListWithoutAddressesOrWithAnythingElseIsNeverMade()
    {
        foreach (string[] addresses in (string[][])[[], [""], ["*"], ["Any"], ["203.0.113.0/24"], ["203.0.113.7", ""], ["203.0.113.7,203.0.113.8"], [.. WebList(WebBlockRule.MaxAddresses + 1)]])
            Assert.Throws<ArgumentException>(() => WindowsFirewallRules.CreateWeb(new(addresses, true, "test")));
    }

    /// <summary>Documentation addresses only: IPv4 from RFC 5737, then IPv6 from RFC 3849.</summary>
    private static string[] WebList(int count) =>
        [.. Enumerable.Range(0, count).Select(i => i < 500 ? $"{(i < 250 ? "203.0.113" : "198.51.100")}.{i % 250 + 1}" : $"2001:db8::{i:x}")];

    /// <summary>An address nobody gave is the one mistake that blocks the whole world, so it cannot even become an object.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("Any")]
    [InlineData("LocalSubnet")]
    [InlineData("203.0.113.7,203.0.113.8")]
    [InlineData("203.0.113.7/24")]
    public void ARuleWithoutOneCanonicalTargetIsNeverMade(string target) =>
        Assert.Throws<ArgumentException>(() => WindowsFirewallRules.Create(new("WPShield block test", target, "test")));

    [WindowsFirewallWriteFact]
    public void TheRealFirewallTakesTheRuleReadsItBackAndGivesItUp()
    {
        const string Target = "203.0.113.0/24";
        var real = new WindowsFirewallRules();
        var action = new FirewallBlocker(real, WPShield.SecurityMonitor.HostProbes.Protection, WPShield.SecurityMonitor.HostProbes.RemoteDesktopLogons,
            () => new(WPShield.Evidence.Decisions.DefenseOptions.Default, [], 90), () => true, TimeProvider.System);
        try
        {
            var plan = action.Plan([new BlockRequest(Target, Logons: 10)]);
            Assert.Equal(BlockVerdict.Ready, Assert.Single(plan.Items).Verdict);

            var blocked = action.Block(plan);
            Assert.Equal((BlockStatus.Done, null), (Assert.Single(blocked.Results).Status, blocked.Results[0].Error));
            Assert.True(blocked.Blocks!.For("203.0.113.7")!.Done);
            Assert.Equal(BlockReason.AlreadyBlocked, Assert.Single(action.Plan([new BlockRequest(Target)]).Items).Why);

            var removed = action.Remove(action.PlanRemoval([new BlockRequest(Target)]));
            Assert.Equal((BlockStatus.Done, null), (Assert.Single(removed.Results).Status, removed.Results[0].Error));
            Assert.Null(removed.Blocks!.For("203.0.113.7"));
        }
        finally
        {
            real.Remove(FirewallBlocker.RuleName(Target));
        }
    }

    /// <summary>An operator under attack has hundreds of rules: the next attacker is blocked, marked and given up all the same.</summary>
    [WindowsFirewallWriteFact]
    public void TheRealFirewallTakesOneMoreRuleAfterHundreds()
    {
        const int Rules = 300;
        const string Target = "203.0.113.7";
        static string Address(int i) => $"198.18.{i / 250}.{i % 250 + 1}";
        var real = new WindowsFirewallRules();
        var action = new FirewallBlocker(real, WPShield.SecurityMonitor.HostProbes.Protection, WPShield.SecurityMonitor.HostProbes.RemoteDesktopLogons,
            () => new(WPShield.Evidence.Decisions.DefenseOptions.Default, [], 90), () => true, TimeProvider.System);
        try
        {
            for (var i = 0; i < Rules; i++) real.Add(new(FirewallBlocker.RuleName(Address(i)), Address(i), "WPShield desktop: test"));

            // Two readings of the same rules are the same text, which is what lets the store keep them once.
            string Reading() => WPShield.Evidence.FirewallBlocks.Read(real.Read().Policy, null, DateTimeOffset.UnixEpoch).Payload!.ToJsonString();
            Assert.Equal(Reading(), Reading());

            var blocked = action.Block(action.Plan([new BlockRequest(Target)]));
            Assert.Equal((BlockStatus.Done, null), (Assert.Single(blocked.Results).Status, blocked.Results[0].Error));
            Assert.True(blocked.Blocks!.Complete);
            Assert.All([Target, Address(0), Address(Rules - 1)], address => Assert.True(blocked.Blocks.For(address)!.Done));

            var removed = action.Remove(action.PlanRemoval([new BlockRequest(Target)]));
            Assert.Equal(BlockStatus.Done, Assert.Single(removed.Results).Status);
            Assert.Null(removed.Blocks!.For(Target));
            Assert.True(removed.Blocks.For(Address(Rules - 1))!.Done);
        }
        finally
        {
            real.Remove(FirewallBlocker.RuleName(Target));
            for (var i = 0; i < Rules; i++) real.Remove(FirewallBlocker.RuleName(Address(i)));
        }
    }

    /// <summary>The rule the operator made with the printed script is replaced on a real firewall, keeps its switch, and holds a full list.</summary>
    [WindowsFirewallWriteFact]
    public void TheRealFirewallTakesTheWebListInPlaceOfTheScriptsRule()
    {
        var real = new WindowsFirewallRules();
        // Nobody logged on: this computer's own record may not reach back a week, and what is checked here is the firewall.
        var action = new FirewallBlocker(real, WPShield.SecurityMonitor.HostProbes.Protection, () => WPShield.Evidence.Decisions.RemoteDesktopLogons.Of([], []),
            () => new(WPShield.Evidence.Decisions.DefenseOptions.Default, [], 90), () => true, TimeProvider.System);
        WPShield.Evidence.FirewallRule Web() => Assert.Single(real.Read().Policy!.Rules, WebBlockRule.Is);
        Assert.DoesNotContain(real.Read().Policy!.Rules, WebBlockRule.Is);
        try
        {
            var script = ProposalCommands.ForWebRule(["203.0.113.7", "203.0.113.8"], DateTimeOffset.UtcNow, 90, 7);
            PowerShell(script.Apply);
            PowerShell(script.Off);

            string[] few = ["203.0.113.8", "2001:db8::9"];
            var plan = action.PlanWeb(FirewallWebRuleTests.Listed(few));
            Assert.Equal((null, false), (plan.Problem, plan.Enabled));
            Assert.Equal(["203.0.113.7"], plan.Leaving);
            var applied = action.ApplyWeb(plan, FirewallWebRuleTests.Listed(few));
            Assert.Equal((BlockStatus.Done, null), (applied.Status, applied.Error));
            Assert.False(Web().Enabled);
            Assert.True(WebBlockRule.HoldsExactly(Web().RemoteAddresses, few));

            // The switch the desktop copies still finds the rule, and a full list keeps it on.
            PowerShell(script.On);
            var full = WebList(WebBlockRule.MaxAddresses);
            applied = action.ApplyWeb(action.PlanWeb(FirewallWebRuleTests.Listed(full)), FirewallWebRuleTests.Listed(full));
            Assert.Equal((BlockStatus.Done, null), (applied.Status, applied.Error));
            Assert.True(Web().Enabled && WebBlockRule.Shaped(Web()) && WebBlockRule.HoldsExactly(Web().RemoteAddresses, full));
            Assert.True(action.PlanWeb(FirewallWebRuleTests.Listed(full)).Current);

            // And the script still refills the rule the desktop made.
            PowerShell(script.Apply);
            Assert.True(WebBlockRule.HoldsExactly(Web().RemoteAddresses, ["203.0.113.7", "203.0.113.8"]));

            // The automatic refresh knows that rule as WPShield's, as Windows gives it back, and replaces it on its own.
            WebRefreshTests.LiveFirewallRefresh(action, few, Web);

            // A change made by hand stops it, and nothing it would have written reaches the firewall.
            PowerShell($"Set-NetFirewallRule -DisplayName '{WebBlockRule.Name}' -RemoteAddress @('203.0.113.8','203.0.113.99')");
            var byHand = WebRefreshTests.LiveRefresh(action, few);
            Assert.Equal((BlockStatus.Skipped, WebRuleProblem.ChangedByHand), (byHand.Status, byHand.Plan.Problem));
            Assert.True(WebBlockRule.HoldsExactly(Web().RemoteAddresses, ["203.0.113.8", "203.0.113.99"]));
        }
        finally
        {
            real.Remove(WebBlockRule.Name);
        }
    }

    private static void PowerShell(string command)
    {
        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; " + command])
        { UseShellExecute = false, RedirectStandardError = true })!;
        var error = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(60_000), "PowerShell did not finish.");
        Assert.True(process.ExitCode == 0, error);
    }

    /// <summary>
    /// The write lives in one file of the desktop and is reached from one place. The service, the CLI, the MCP server and the
    /// analyst do not reference the desktop at all, so none of them can block anything (ADR 0015).
    /// </summary>
    [Fact]
    public void OnlyTheDesktopsConfirmedActionCanReachTheWriter()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src"));
        var sources = Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Where(file => !file.Split(Path.DirectorySeparatorChar).Any(part => part is "obj" or "bin")).ToArray();
        Assert.True(sources.Length > 100, "The sources were not found from " + root);
        string[] Mentioning(string word) => [.. sources.Where(file => File.ReadAllText(file).Contains(word, StringComparison.Ordinal))
            .Select(file => Path.GetRelativePath(root, file).Replace('\\', '/')).Order(StringComparer.Ordinal)];

        Assert.Equal(["WPShield.Desktop/FirewallRules.cs"], Mentioning("HNetCfg.FwRule"));
        Assert.Equal(["WPShield.Desktop/FirewallRules.cs"], Mentioning("BindingFlags.SetProperty"));
        Assert.Equal(["WPShield.Desktop/FirewallBlocker.cs", "WPShield.Desktop/FirewallRules.cs"], Mentioning("WindowsFirewallRules"));
        Assert.Equal(["WPShield.Desktop/FirewallBlocker.WebRule.cs", "WPShield.Desktop/FirewallRules.cs"], Mentioning("PrepareWeb("));
        Assert.Equal(["WPShield.Desktop/FirewallBlocker.WebRule.cs", "WPShield.Desktop/WebRuleWindow.xaml.cs"], Mentioning("ApplyWeb("));
        // The automatic refresh (ADR 0016, stage 1) is given the one function that refreshes the web rule, and only the
        // program itself makes one: no window, test or tool can start it.
        Assert.Equal(["WPShield.Desktop/FirewallBlocker.WebRule.cs", "WPShield.Desktop/WebBlockRefresher.cs"], Mentioning("RefreshWeb("));
        Assert.Equal(["WPShield.Desktop/App.xaml.cs", "WPShield.Desktop/ScheduledRefresh.cs"], Mentioning("WebBlockRefresher.ForThisHost("));
        // The scheduled task starts the program, and only its entry point runs the one refresh (ADR 0016, amendment 1).
        Assert.Equal(["WPShield.Desktop/Program.cs"], Mentioning("ScheduledRefresh.Run("));
        // WPShield never creates, changes or removes a scheduled task: the confirmation shows the operator the lines that do.
        Assert.Equal(["WPShield.Desktop/WebRefreshTask.cs"], Mentioning("Register-ScheduledTask"));
        Assert.Equal(["WPShield.Desktop/WebRefreshTask.cs"], Mentioning("Unregister-ScheduledTask"));
        Assert.Empty(Mentioning("RegisterTask"));
        Assert.Empty(Mentioning("DeleteTask"));
        Assert.Empty(Mentioning("schtasks"));
        Assert.Equal(["WPShield.Desktop/WebRefreshTask.cs", "WPShield.Host/Host/HostInventoryReader.cs"], Mentioning("Schedule.Service"));
        Assert.Equal(["WPShield.Desktop/AttacksWindow.xaml.cs", "WPShield.Desktop/WebBlockRefresher.cs"], Mentioning("FirewallBlocker.ForThisHost("));
        // Turning it on is the confirmation's alone.
        Assert.Equal(["WPShield.Desktop/WebAutomaticSwitch.cs"], Mentioning("confirmed: true"));
        Assert.Equal(["WPShield.Desktop/WebRuleWindow.xaml.cs"], Mentioning(".Turn(true)"));
        var fields = typeof(WebBlockRefresher).GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        Assert.DoesNotContain(fields, field => field.FieldType == typeof(FirewallBlocker) || field.FieldType == typeof(IFirewallRules));
        Assert.All(Directory.EnumerateFiles(root, "*.csproj", SearchOption.AllDirectories), project =>
            Assert.DoesNotContain("WPShield.Desktop.csproj\"", File.ReadAllText(project), StringComparison.Ordinal));
    }
}
