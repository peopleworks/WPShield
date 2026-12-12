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
        Assert.All(Directory.EnumerateFiles(root, "*.csproj", SearchOption.AllDirectories), project =>
            Assert.DoesNotContain("WPShield.Desktop.csproj\"", File.ReadAllText(project), StringComparison.Ordinal));
    }
}
