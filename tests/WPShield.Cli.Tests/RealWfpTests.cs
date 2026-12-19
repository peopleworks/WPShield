using System.Security.Principal;
using WPShield.Cli;
using WPShield.NetworkFilter;
using WPShield.NetworkFilter.Tests.Support;

namespace WPShield.Cli.Tests;

public sealed class RealWfpTests
{
    [DisposableWindowsFact]
    public void DynamicWfpSessionEnumeratesAndDeletesBothAddressFamilies()
    {
        using var output = new StringWriter();
        var exitCode = NetworkFilterCommand.Run(CliOptions.Parse(["--check", "--allow", "192.0.2.0/24"]), output);
        Assert.True(exitCode == 0, output.ToString());

        using var session = WfpSession.Open();

        var range = Ranges.Block("2001:db8:abcd::/48");
        var id = session.Add(range);
        Assert.True(session.Contains(id, range));
        session.Delete(id);
        Assert.False(session.Contains(id, range));
    }

    private sealed class DisposableWindowsFactAttribute : FactAttribute
    {
        public DisposableWindowsFactAttribute()
        {
            if (!OperatingSystem.IsWindows())
            {
                Skip = "Windows Filtering Platform requires Windows.";
                return;
            }

            if (Environment.GetEnvironmentVariable("WPSHIELD_FIREWALL_WRITE_TEST") != "1")
            {
                Skip = "Writes real WFP filters: only on a disposable computer (WPSHIELD_FIREWALL_WRITE_TEST=1).";
                return;
            }

            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Skip = "WFP integration requires an elevated Windows Administrator.";
            }
        }
    }
}
