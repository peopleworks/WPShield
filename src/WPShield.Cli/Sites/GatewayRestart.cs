using System.ComponentModel;
using System.ServiceProcess;
using WPShield.Cli.Install;

namespace WPShield.Cli.Sites;

internal enum RestartOutcome
{
    Restarted,
    NotRunning,
    NotInstalled,
    Failed
}

internal sealed record RestartResult(RestartOutcome Outcome, string? Problem = null);

/// <summary>
/// Restarts the WPShield service, and no other. The gateway reads its configuration once, at startup, so a saved file nothing
/// has read is a change that did not happen.
/// </summary>
internal static class GatewayRestart
{
    private const int ServiceDoesNotExist = 1060;
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    public static RestartResult Run()
    {
        try
        {
            using var service = new ServiceController(Installer.ServiceName);
            if (service.Status is ServiceControllerStatus.Stopped)
            {
                return new(RestartOutcome.NotRunning);
            }

            // Windows says stopped before the process has closed, and until then it holds the port the new one needs.
            var process = ServiceProcess.IdOf(service);
            service.Stop();
            service.WaitForStatus(ServiceControllerStatus.Stopped, Patience);
            ServiceProcess.WaitUntilGone(process, Patience);

            service.Start();
            service.WaitForStatus(ServiceControllerStatus.Running, Patience);
            return new(RestartOutcome.Restarted);
        }
        catch (InvalidOperationException exception) when (exception.InnerException is Win32Exception { NativeErrorCode: ServiceDoesNotExist })
        {
            return new(RestartOutcome.NotInstalled);
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or Win32Exception or System.ServiceProcess.TimeoutException)
        {
            return new(RestartOutcome.Failed, exception.InnerException?.Message ?? exception.Message);
        }
    }
}
