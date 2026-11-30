using System.Net;
using System.Text.Json;
using WPShield.NetworkFilter;
using WPShield.NetworkFilter.Tests.Support;

namespace WPShield.Cli.Tests;

public sealed class NetworkFilterCommandTests
{
    [Fact]
    public void DefaultMonitorDoesNotOpenWfp()
    {
        using var output = new StringWriter();
        var code = NetworkFilterCommand.Run(CliOptions.Parse(["--block", "198.51.100.4"]), output,
            () => throw new InvalidOperationException("Monitor opened WFP."),
            () => throw new InvalidOperationException("Monitor should exit after previewing."));

        Assert.Equal(0, code);
        Assert.Contains("Would block (Monitor mode)", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void DuplicateAllowListsAreRejected()
    {
        Assert.Throws<CliArgumentException>(() => NetworkFilterCommand.Run(
            CliOptions.Parse(["--allow", "192.0.2.1", "--allow", "192.0.2.2"]), TextWriter.Null));
    }

    [Theory]
    [InlineData("--install-driver")]
    [InlineData("--syn-rules-may-block")]
    [InlineData("--block-list")]
    public void RetiredOptionsAreRejected(string option)
    {
        Assert.Equal(1, ProgramMain.Run(["network-filter", option]));
    }

    [Fact]
    public void CheckExercisesTheNativeOperationsThroughTheCurrentIdentity()
    {
        using var output = new StringWriter();
        var session = new FakeWfpSession();

        var code = NetworkFilterCommand.Run(CliOptions.Parse(["--check"]), output, () => session, () => { });

        Assert.Equal(0, code);
        Assert.Contains("Windows identity:", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("PASS", output.ToString(), StringComparison.Ordinal);
        Assert.Single(session.Added);
        Assert.Single(session.Deleted);
        Assert.True(session.Disposed);
    }

    /// <summary>The check is run as the service account and its output shared: counts and reasons, never an address.</summary>
    [Theory]
    [InlineData("checked", "connected to Remote Desktop: 2; with a recorded logon: 1.")]
    [InlineData("nobody", "connected to Remote Desktop: 0; every one counts as a session (its logons could not be checked (access-denied)).")]
    [InlineData("unreadable", "could not be read. Block would not start.")]
    [InlineData("throws", "could not be read (InvalidOperationException). Block would not start.")]
    public void CheckReportsWhatTheLockoutGuardCanReadWithoutChangingItsResult(string host, string expected)
    {
        IPAddress[] two = [IPAddress.Parse("203.0.113.50"), IPAddress.Parse("198.51.100.9")];
        var probe = host switch
        {
            "checked" => new LockoutProbe(() => two, connected => new LockoutSessions([.. connected.Take(1)])),
            "nobody" => new LockoutProbe(() => [], connected => new LockoutSessions(connected, "its logons could not be checked (access-denied)")),
            "unreadable" => new LockoutProbe(() => null, _ => throw new InvalidOperationException("synthetic")),
            _ => new LockoutProbe(() => two, _ => throw new InvalidOperationException("198.51.100.9")),
        };
        using var output = new StringWriter();

        var code = NetworkFilterCommand.Run(CliOptions.Parse(["--check"]), output, () => new FakeWfpSession(), () => { }, probe);

        Assert.Equal(0, code);
        Assert.Contains("Lockout guard: ", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(expected, output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("203.0.113.50", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("198.51.100.9", output.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The command's own guard, with no WFP call: a refusal is printed and nothing is enforced.</summary>
    [Fact]
    public void BlockPrintsTheGuardsRefusalAndNeverOpensWfp()
    {
        IPAddress[] one = [IPAddress.Parse("198.51.100.9")];
        using var output = new StringWriter();

        var code = NetworkFilterCommand.Run(CliOptions.Parse(["--mode", "Block", "--allow", "203.0.113.50"]), output,
            () => throw new InvalidOperationException("Opened WFP before the guard."),
            () => throw new InvalidOperationException("A refused Block must not wait."),
            new LockoutProbe(() => one, connected => new LockoutSessions(connected)));

        Assert.Equal(1, code);
        Assert.Contains("holding a Remote Desktop session and not on the allow-list: 198.51.100.9", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void CheckReturnsFailureWhenWfpAccessIsDenied()
    {
        using var output = new StringWriter();
        var code = NetworkFilterCommand.Run(CliOptions.Parse(["--check"]), output,
            () => throw new WfpException("Open dynamic session was denied."), () => { });

        Assert.Equal(1, code);
        Assert.Contains("Open dynamic session was denied.", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void TheJsonLineUsesTheGatewayEnvelope()
    {
        var json = NetworkFilterEventWriter.ToJson(new NetworkFilterEvent(
            new DateTimeOffset(2026, 11, 1, 12, 0, 0, TimeSpan.Zero),
            NetworkFilterEventLevel.Warning,
            "Blocked.",
            new Dictionary<string, object> { ["action"] = "blocked", ["source_ip"] = "198.51.100.9", ["lifetime_minutes"] = 60 }));

        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert.Equal(["timestamp", "level", "category", "message", "state"], root.EnumerateObject().Select(p => p.Name));
        Assert.Equal("WPShield.NetworkFilter", root.GetProperty("category").GetString());
        Assert.Equal("Warning", root.GetProperty("level").GetString());
        Assert.Equal(60, root.GetProperty("state").GetProperty("lifetime_minutes").GetInt32());
        Assert.DoesNotContain('\n', json);
    }
}
