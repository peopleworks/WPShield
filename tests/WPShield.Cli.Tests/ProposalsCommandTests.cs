using System.Net;
using System.Text.Json;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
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
    public void WrongArgumentsAreRefused(params string[] args)
    {
        Assert.Throws<CliArgumentException>(() => Run([], [], args));
    }

    /// <summary>
    /// ADR 0014, section 4: WPShield prints commands and never runs them. A source scan, like the IIS write boundary:
    /// a future edit that starts a process or calls the firewall's COM interface from the proposal code fails here, in
    /// the file a reviewer reads.
    /// </summary>
    [Fact]
    public void NothingBehindProposalsCanRunACommandOrWriteTheFirewall()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var files = Directory.EnumerateFiles(Path.Combine(root, "src", "WPShield.Evidence", "Proposals"), "*.cs")
            .Append(Path.Combine(root, "src", "WPShield.Cli", "ProposalsCommand.cs"))
            .ToArray();
        Assert.True(files.Length >= 3, "The proposal sources were not found from " + root);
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
