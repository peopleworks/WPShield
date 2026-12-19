using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using WPShield.Cli.Install;
using Xunit;

namespace WPShield.Cli.Tests;

/// <summary>Windows hands a service's whole handle to an administrator only, as the installer is.</summary>
internal sealed class ElevatedFactAttribute : FactAttribute
{
    public ElevatedFactAttribute()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) Skip = "Needs administrator rights. It only reads.";
    }
}

/// <summary>
/// An upgrade copies files only after the old process is gone: "stopped" comes first, and its files stay in use until then.
/// </summary>
public sealed class ServiceProcessTests
{
    [Fact]
    public void AProcessIsGoneOnlyOnceItHasClosed()
    {
        // It waits on its own input, so it ends when the test says so and not before.
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", "/d /q /k")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        })!;
        try
        {
            Assert.False(ServiceProcess.WaitUntilGone(process.Id, TimeSpan.FromMilliseconds(300)));
            process.StandardInput.Close();
            Assert.True(ServiceProcess.WaitUntilGone(process.Id, TimeSpan.FromSeconds(30)));
        }
        finally
        {
            if (!process.HasExited) process.Kill();
        }
    }

    /// <summary>Read only, from a service every Windows runs.</summary>
    [ElevatedFact]
    public void WindowsNamesTheProcessOfARunningService()
    {
        using var controller = new ServiceController("EventLog");
        using var process = Process.GetProcessById(ServiceProcess.IdOf(controller));
        Assert.Equal("svchost", process.ProcessName, ignoreCase: true);
    }

    /// <summary>A service with no process, or one Windows did not name, is nothing to wait for.</summary>
    [Fact]
    public void NoProcessIsNothingToWaitFor() => Assert.True(ServiceProcess.WaitUntilGone(0, TimeSpan.Zero));
}
