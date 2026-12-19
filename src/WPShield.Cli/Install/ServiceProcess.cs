using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace WPShield.Cli.Install;

/// <summary>
/// The process behind a service. Windows reports a service as stopped when it says so, which is before its process has
/// closed: until it does, its files cannot be replaced, and an upgrade that copies in that moment stops halfway.
/// </summary>
internal static class ServiceProcess
{
    private const int StatusProcessInfo = 0;

    /// <summary>The service's process, or 0 when it has none or Windows did not say.</summary>
    internal static int IdOf(ServiceController controller)
    {
        ArgumentNullException.ThrowIfNull(controller);
        return QueryServiceStatusEx(controller.ServiceHandle, StatusProcessInfo, out var status, (uint)Marshal.SizeOf<Status>(), out _)
            ? (int)status.ProcessId : 0;
    }

    /// <summary>
    /// Whether the process is gone within <paramref name="patience"/>. It asks by number, which needs no right over a process
    /// that runs as another account.
    /// </summary>
    internal static bool WaitUntilGone(int id, TimeSpan patience)
    {
        var watch = Stopwatch.StartNew();
        while (IsRunning(id))
        {
            if (watch.Elapsed >= patience) return false;
            Thread.Sleep(100);
        }
        return true;
    }

    private static bool IsRunning(int id)
    {
        if (id <= 0) return false;
        try
        {
            using var process = Process.GetProcessById(id);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Status
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(SafeHandle service, int level, out Status status, uint size, out uint needed);
}
