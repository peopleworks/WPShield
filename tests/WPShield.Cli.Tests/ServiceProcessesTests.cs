using WPShield.Cli.Host;
using Xunit;

namespace WPShield.Cli.Tests;

/// <summary>The services each listener's process hosts, for firewall rules scoped to a service. Synthetic IDs only.</summary>
public sealed class ServiceProcessesTests
{
    [Fact]
    public void OnThisMachineTheRunningServicesAreFoundByTheirProcess()
    {
        var (hosted, problem) = ServiceProcesses.Read();

        Assert.Null(problem);
        Assert.NotNull(hosted);
        // The RPC endpoint mapper runs on every Windows machine.
        Assert.Contains(hosted!.Values, services => services.Contains("rpcss"));
        Assert.DoesNotContain(0u, hosted.Keys);
    }

    [Fact]
    public void AListenerKnowsItsServicesOnlyWhenItsOwnerAndTheListAreKnown()
    {
        var hosted = new Dictionary<uint, IReadOnlySet<string>> { [812] = new HashSet<string> { "TermService" } };

        Assert.Equal(["TermService"], HostPortsReader.Services(812, hosted));
        Assert.Empty(HostPortsReader.Services(900, hosted)!);
        Assert.Null(HostPortsReader.Services(null, hosted));
        Assert.Null(HostPortsReader.Services(812, null));
        // The kernel's listeners (SMB, HTTP.sys) are not a service process WPShield can see into.
        Assert.Null(HostPortsReader.Services(4, hosted));
    }
}
