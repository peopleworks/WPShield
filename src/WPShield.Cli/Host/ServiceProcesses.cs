using System.Runtime.InteropServices;

namespace WPShield.Cli.Host;

/// <summary>
/// Which running services each process hosts, so a firewall rule scoped to a service is judged against the process that
/// owns the port. One <c>svchost.exe</c> hosts many services, and a rule for one of them (Windows' FTP passive rule names
/// the FTP service) does not open a port another one owns. Read-only: the service manager is opened for enumeration only.
/// </summary>
internal static class ServiceProcesses
{
    private const uint ScManagerEnumerateService = 0x0004;
    private const int ScEnumProcessInfo = 0;
    private const uint ServiceWin32 = 0x30;
    private const uint ServiceActive = 0x1;
    private const int ErrorMoreData = 234;
    private const int MaxBytes = 4 * 1024 * 1024;
    private const int MaxServices = 5_000;
    private const int MaxCalls = 64;

    /// <summary>
    /// Process ID to the short names of the services it runs, or <see langword="null"/> and why when the list cannot be
    /// read. A process with no entry hosts no running service.
    /// </summary>
    internal static (IReadOnlyDictionary<uint, IReadOnlySet<string>>? Hosted, string? Problem) Read()
    {
        var manager = OpenSCManager(null, null, ScManagerEnumerateService);
        if (manager == IntPtr.Zero) return (null, "services-unreadable: " + Marshal.GetLastWin32Error());
        try
        {
            var hosted = new Dictionary<uint, HashSet<string>>();
            var seen = 0;
            uint resume = 0;
            var size = 64 * 1024;
            for (var call = 0; call < MaxCalls; call++)
            {
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    var done = EnumServicesStatusEx(manager, ScEnumProcessInfo, ServiceWin32, ServiceActive, buffer, (uint)size,
                        out var needed, out var returned, ref resume, null);
                    var error = done ? 0 : Marshal.GetLastWin32Error();
                    if (!done && error != ErrorMoreData) return (null, "services-unreadable: " + error);
                    var stride = Marshal.SizeOf<EnumServiceStatusProcess>();
                    for (var i = 0; i < returned && seen < MaxServices; i++, seen++)
                    {
                        var entry = Marshal.PtrToStructure<EnumServiceStatusProcess>(buffer + i * stride);
                        if (entry.ProcessId == 0 || Marshal.PtrToStringUni(entry.ServiceName) is not { Length: > 0 } name) continue;
                        if (!hosted.TryGetValue(entry.ProcessId, out var names))
                            hosted[entry.ProcessId] = names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        names.Add(name);
                    }
                    if (done || seen >= MaxServices)
                        return (hosted.ToDictionary(p => p.Key, p => (IReadOnlySet<string>)p.Value),
                            seen >= MaxServices ? "service-bound" : null);
                    // More data: the next call resumes. Grow the buffer only when not even one entry fitted.
                    if (returned > 0) continue;
                    if (needed > MaxBytes) return (null, "services-unreadable: too-large");
                    size = (int)Math.Min(MaxBytes, Math.Max((long)needed, size * 2L));
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            return (null, "services-unreadable: too-many-calls");
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EnumServiceStatusProcess
    {
        public IntPtr ServiceName;
        public IntPtr DisplayName;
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

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusEx(IntPtr manager, int infoLevel, uint serviceType, uint serviceState, IntPtr services,
        uint bufferSize, out uint bytesNeeded, out uint servicesReturned, ref uint resumeHandle, string? groupName);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
