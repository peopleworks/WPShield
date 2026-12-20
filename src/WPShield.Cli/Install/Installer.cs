using System.Globalization;
using System.Security.AccessControl;
using System.ServiceProcess;
using WPShield.Cli.Preflight;
using WPShield.Evidence;
using WPShield.SecurityMonitor;

namespace WPShield.Cli.Install;

internal sealed record InstallOptions
{
    public required string SourcePath { get; init; }
    public string InstallPath { get; init; } = Installer.DefaultInstallPath;
    public string LogPath { get; init; } = @"C:\ProgramData\WPShield\logs";

    /// <summary>
    /// The evidence store's directory. Not an option: it is the directory of the gateway's default
    /// <c>Evidence:Path</c>, so the directory this hardens is the one the collector writes to.
    /// </summary>
    public string EvidencePath { get; init; } = Installer.DefaultEvidencePath;
    public string? ConfigurationPath { get; init; }
    public bool AllowWebRootPaths { get; init; }
    public bool Start { get; init; }
    public bool DryRun { get; init; }
}

/// <summary>
/// Installs the gateway as a Windows service with a least-privilege identity and restricted
/// directories. <b>Touches nothing in IIS.</b>
/// </summary>
/// <remarks>
/// <para>
/// The order below is load-bearing and is asserted by tests rather than left to be read. The
/// per-service SID has to exist before it can be named in an ACL, which is why the directories are
/// restricted <i>after</i> the service is registered — and that ordering is exactly what made a
/// failure between the two steps leave the gateway running as <c>LocalSystem</c> with an evidence log
/// readable by every account on the machine.
/// </para>
/// <para>
/// Every step is announced before it happens. A dry run performs none of them and does not require
/// elevation: the point of a preview is that an operator can read what a tool intends before deciding
/// to let it, and requiring administrator rights to read that makes the preview harder to reach than
/// the thing it previews.
/// </para>
/// </remarks>
internal sealed class Installer(IInstallEnvironment environment, InstallOptions options)
{
    /// <summary>Where an install lands unless told otherwise, and what a preview assumes.</summary>
    public const string DefaultInstallPath = @"C:\Program Files\WPShield";

    /// <summary>
    /// Derived from <see cref="EvidenceStore.DefaultPath"/> rather than written a second time. This
    /// installer once hardened a log directory the gateway never wrote to; one source for the path
    /// is what keeps the evidence directory from repeating that.
    /// </summary>
    public static readonly string DefaultEvidencePath = Path.GetDirectoryName(EvidenceStore.DefaultPath)!;

    public const string ServiceName = "WPShield";
    public const string ServiceDisplayName = "WPShield gateway";
    public const string VirtualAccount = @"NT SERVICE\WPShield";
    public const string ExecutableName = "WPShield.Gateway.exe";
    public const string SettingsFileName = "appsettings.json";
    public const string OverlayFileName = "appsettings.Local.json";

    private const string ServiceDescription =
        "WPShield defensive security gateway for WordPress on IIS. Research preview: not approved for production traffic.";

    private readonly IInstallEnvironment _environment = environment ?? throw new ArgumentNullException(nameof(environment));
    private readonly InstallOptions _options = options ?? throw new ArgumentNullException(nameof(options));

    public int Run()
    {
        Validate();

        var existing = _environment.QueryService(ServiceName);

        Say($"Source      : {_options.SourcePath}");
        Say($"Install to  : {_options.InstallPath}");
        Say($"Logs to     : {_options.LogPath}  (written into {SettingsFileName}, not just created)");
        Say($"Evidence to : {_options.EvidencePath}  (the default Evidence:Path; the collector never creates it)");
        Say($"Service     : {ServiceName}{(existing is null ? " (new)" : $" (upgrade, currently {existing.State})")}");
        Say($"Identity    : {VirtualAccount}");

        Step("1. Stop the service if it is already running");
        if (existing is not null && existing.State != "Stopped")
        {
            Do($"stop {ServiceName}", () => _environment.StopService(ServiceName));
        }
        else
        {
            Say("nothing to stop");
        }

        Step("2. Create the directories");
        foreach (var directory in new[] { _options.InstallPath, _options.LogPath, _options.EvidencePath })
        {
            if (_environment.DirectoryExists(directory))
            {
                Say($"exists: {directory}");
            }
            else
            {
                Do($"create {directory}", () => _environment.CreateDirectory(directory));
            }
        }

        Step("3. Copy the build");
        KeepTheOperatorConfiguration();
        Do($"copy the published build into {_options.InstallPath}", () =>
        {
            _environment.CopyTree(_options.SourcePath, _options.InstallPath);
            Say($"{_environment.CountFiles(_options.InstallPath)} files in place");

            // Immediately after the copy, because the copy just replaced the file being edited.
            _environment.SetLogDirectory(Path.Combine(_options.InstallPath, SettingsFileName), _options.LogPath);
            Say($"Logging:File:Directory set to {_options.LogPath}");
        });

        if (!string.IsNullOrWhiteSpace(_options.ConfigurationPath))
        {
            var destination = Path.Combine(_options.InstallPath, OverlayFileName);
            Do($"install the operator configuration at {destination}",
                () => _environment.CopyFile(_options.ConfigurationPath!, destination));
        }

        // The copy brought back the .example sites of the shipped file, and the gateway refuses to start on them beside real
        // ones. Over a site that is already in the path, an upgrade that stopped there would take it down.
        Do("keep only the operator's sites, if there are any", () =>
        {
            // Reported and not thrown: the service is stopped and half the install is done, and stopping here would leave it so.
            try
            {
                Say(_environment.ClearShippedSites(_options.InstallPath)
                    ? $"emptied the placeholder sites of {SettingsFileName}: {OverlayFileName} has the real ones"
                    : "no sites of the operator's, or no placeholders left");
            }
            catch (Exception exception) when (exception is CliArgumentException or InvalidOperationException)
            {
                Say($"WARNING: the sites of {OverlayFileName} could not be read, so the placeholders stay: {exception.Message}");
            }
        });

        Step("4. Register the service");
        var executable = Path.Combine(_options.InstallPath, ExecutableName);

        if (existing is null)
        {
            Do($"create the Windows service {ServiceName}",
                () => _environment.CreateService(ServiceName, executable, ServiceDisplayName, ServiceDescription));
        }
        else
        {
            Do($"update the binary path of {ServiceName}",
                () => _environment.SetServiceBinaryPath(ServiceName, executable));
        }

        // The service SID has to be in the token before NT SERVICE\WPShield means anything as an
        // identity, and it has to exist before it can be granted anything in an ACL. That is why
        // step 5 comes after this one rather than before.
        Do("enable the per-service SID", () => _environment.EnableServiceSid(ServiceName));
        Do($"set the service identity to {VirtualAccount}",
            () => _environment.SetServiceIdentity(ServiceName, VirtualAccount));
        Do("configure restart-on-failure: 5s, 15s, 60s",
            () => _environment.ConfigureServiceRecovery(ServiceName));

        Step("5. Lock down the directories");
        Do($"replace the permissions on {_options.InstallPath}, {_options.LogPath} and {_options.EvidencePath}", () =>
        {
            var sid = _environment.ResolveServiceSid(ServiceName);

            // Read and execute on the program files. The service runs the binaries; it has no
            // business rewriting them, and a gateway that can overwrite its own executable is a
            // persistence mechanism waiting for a bug.
            _environment.HardenDirectory(_options.InstallPath, FileSystemRights.ReadAndExecute, sid);
            Say($"{_options.InstallPath}: SYSTEM and Administrators full, service read+execute");

            // Modify on the logs, because writing is the point.
            _environment.HardenDirectory(_options.LogPath, FileSystemRights.Modify, sid);
            Say($"{_options.LogPath}: SYSTEM and Administrators full, service modify");

            // Modify on the evidence store (ADR 0007): the service is its only writer. Replaced, not
            // added to - a directory that inherited ProgramData would let every local user read the
            // failed-logon history and the block decisions.
            _environment.HardenDirectory(_options.EvidencePath, FileSystemRights.Modify, sid);
            Say($"{_options.EvidencePath}: SYSTEM and Administrators full, service modify");

            var broad = _environment.BroadAccess(_options.InstallPath)
                .Concat(_environment.BroadAccess(_options.LogPath))
                .Concat(_environment.BroadAccess(_options.EvidencePath))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            Say(broad.Length == 0
                ? "no unprivileged account can read any of the three directories"
                : $"WARNING: a broad group still has access: {string.Join(", ", broad)}");
        });

        Step("6. Start");
        // After the directories are restricted, so a failure here leaves nothing open. A new service already starts with
        // Windows. One that was there keeps what it had, and a disabled one refuses to start at all: the install would end
        // with nothing recording.
        if (existing is { StartMode: not ServiceStartMode.Automatic })
        {
            Do($"set {ServiceName} to start with Windows (it was {existing.StartMode?.ToString() ?? "unknown"})", () =>
            {
                _environment.SetServiceStartsWithWindows(ServiceName);
                Say($"{ServiceName} starts with Windows now (it was {existing.StartMode?.ToString() ?? "unknown"})");
            });
        }

        var configurationInstalled =
            !string.IsNullOrWhiteSpace(_options.ConfigurationPath) ||
            _environment.FileExists(Path.Combine(_options.InstallPath, OverlayFileName));

        if (!_options.Start)
        {
            Say($"not started: pass --start, or use Start-Service, once the configuration is in place");
        }
        else if (!configurationInstalled)
        {
            Say($"not started: add {OverlayFileName} with site settings or Evidence:CollectorOnly enabled.");
        }
        else
        {
            Do($"start {ServiceName}", () => _environment.StartService(ServiceName));
        }

        WriteClosingNotes(configurationInstalled);
        return 0;
    }

    /// <summary>
    /// Everything that can refuse, before anything is created, copied or registered.
    /// </summary>
    private void Validate()
    {
        if (!_environment.DirectoryExists(_options.SourcePath))
        {
            throw new CliArgumentException($"The published build was not found at {_options.SourcePath}. Nothing was changed.");
        }

        if (!_environment.FileExists(Path.Combine(_options.SourcePath, ExecutableName)))
        {
            throw new CliArgumentException(
                $"{_options.SourcePath} does not look like a WPShield build: it has no {ExecutableName}. Nothing was changed.");
        }

        // Copying a folder into itself or into one of its own folders stops half-way, with the service already stopped.
        if (PreflightRunner.PathIsInside(_options.InstallPath, _options.SourcePath))
        {
            throw new CliArgumentException(
                $"The build at {_options.SourcePath} cannot be installed into itself ({_options.InstallPath}). " +
                "Unpack the build in a folder of its own and run the install from there. Nothing was changed.");
        }

        // A published build must not carry operator topology. The publish verb refuses to produce
        // one that does, but this build may have arrived by some other route.
        if (_environment.FileExists(Path.Combine(_options.SourcePath, OverlayFileName)))
        {
            Say($"WARNING: the build directory contains {OverlayFileName}. That file carries real hostnames and topology and should not travel inside a build.");
        }

        if (!string.IsNullOrWhiteSpace(_options.ConfigurationPath) &&
            !_environment.FileExists(_options.ConfigurationPath!))
        {
            throw new CliArgumentException($"The configuration file was not found at {_options.ConfigurationPath}. Nothing was changed.");
        }

        AssertNotUnderWebRoot();

        // A real run requires elevation; a dry run does not, and refusing it there would be the
        // wrong trade.
        if (!_options.DryRun && !_environment.IsElevated)
        {
            throw new CliArgumentException("This must run from an elevated prompt. Nothing was changed.");
        }
    }

    /// <summary>
    /// WPShield is not an IIS application and must not live inside one.
    /// </summary>
    /// <remarks>
    /// Installed under a served directory the evidence log sits in the tree IIS hands out, and
    /// <c>.json</c> is in the default IIS MIME map — so <c>appsettings.Local.json</c>, which names
    /// every host this gateway protects and the private port behind each, is fetchable over HTTP. A
    /// webshell on any neighbouring site reads all of it without an HTTP request at all. WPShield was
    /// unpacked into <c>C:\inetpub\wwwroot\WPShield</c> on the server this was written for.
    /// </remarks>
    private void AssertNotUnderWebRoot()
    {
        var roots = _environment.ServedDirectories();
        var offences = new List<string>();

        foreach (var candidate in new[] { _options.InstallPath, _options.LogPath, _options.EvidencePath })
        {
            foreach (var root in roots)
            {
                if (PreflightRunner.PathIsInside(candidate, root))
                {
                    offences.Add($"{candidate} is inside {root}");
                    break;
                }
            }
        }

        if (offences.Count == 0)
        {
            return;
        }

        if (_options.AllowWebRootPaths)
        {
            Say("WARNING: installing inside a directory IIS serves.");
            foreach (var offence in offences)
            {
                Say($"  {offence}");
            }

            Say("Continuing because --allow-web-root-paths was given.");
            return;
        }

        throw new CliArgumentException(
            "WPShield would be installed inside a directory IIS serves, and it refuses to be. " +
            string.Join("; ", offences) +
            ". WPShield is not an IIS application: it is a separate process on a loopback port that IIS " +
            "forwards to, so nothing of it belongs under a web root. There, appsettings.Local.json is " +
            "fetchable over HTTP - .json is in the default IIS MIME map - and it names every host this " +
            "gateway protects. Use the defaults, or pass --install-path and --log-path outside every " +
            "served directory. Nothing was changed.");
    }

    /// <summary>
    /// Keeps the operator's configuration beside the one that replaces it. The file names the sites and their private ports
    /// and nothing else holds it, so an install given the wrong file must not be what loses it. The copy stays in the
    /// installation folder, under the same permissions.
    /// </summary>
    private void KeepTheOperatorConfiguration()
    {
        var installed = Path.Combine(_options.InstallPath, OverlayFileName);
        if (!_environment.FileExists(installed)) return;

        var carried = Path.Combine(_options.SourcePath, OverlayFileName);
        var replacement = !string.IsNullOrWhiteSpace(_options.ConfigurationPath) ? _options.ConfigurationPath
            : _environment.FileExists(carried) ? carried : null;
        if (replacement is null || _environment.SameContents(installed, replacement)) return;

        var kept = $"{installed}.{DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture)}.bak";
        Do($"keep the current configuration as {kept}", () =>
        {
            _environment.CopyFile(installed, kept);
            Say($"the configuration that was there is kept as {kept}");
        });
    }

    private void WriteClosingNotes(bool configurationInstalled)
    {
        _environment.Report(string.Empty);
        _environment.Report(_options.DryRun
            ? "--dry-run: nothing above was actually done."
            : "Installed. IIS was not touched.");
        _environment.Report(string.Empty);
        _environment.Report("Still to do, by hand, in this order:");

        // The notes must not tell an operator to do what this tool just did.
        _environment.Report(configurationInstalled
            ? $"  1. Read back the site table the gateway resolves at startup. The configuration is in place:"
            : $"  1. For collection alone, set Evidence:Enabled=true and Evidence:CollectorOnly=true in {OverlayFileName}. For site routing, 'wpshield preflight' prints a configuration.");
        _environment.Report($"     {Path.Combine(_options.InstallPath, OverlayFileName)}");
        _environment.Report("  2. Let the service read the Security log, so it can record failed logons. This");
        _environment.Report("     is a server setting, so it is yours to make; preflight reports it as PRE-020:");
        _environment.Report($"     {EvidenceCollector.EventLogReadersRemedy}");
        _environment.Report("     A service reads its group memberships when it starts: restart it afterwards.");
        WriteOptionalIisReadGrants();
        _environment.Report("  3. Start the service and confirm it listens, before any IIS change.");
        _environment.Report("     For collection alone, this completes setup. The remaining steps are for a lab traffic path.");
        _environment.Report("  4. To put a site behind WPShield, one at a time: wpshield setup --site <name> --dry-run, and then");
        _environment.Report("     without --dry-run. It says what only you can change, rehearses before any visitor is sent through,");
        _environment.Report("     and reverts if the site does not answer. 'wpshield preflight' prints the same steps by hand.");
        _environment.Report("  5. Watch the log with the sites in Monitor mode before changing anything to Block.");
        _environment.Report(string.Empty);
        _environment.Report("Know the bypass before you enable the rule: once IIS forwards to the gateway,");
        _environment.Report("stopping this service DOES NOT bypass WPShield - it takes the site down, because");
        _environment.Report("IIS keeps forwarding to a port with nothing behind it. The bypass is disabling");
        _environment.Report("the rewrite rule.");
    }

    private void WriteOptionalIisReadGrants()
    {
        Say("     Optional: let the service read the IIS configuration and the logs of every site. Paste the whole");
        Say("     block in an elevated PowerShell. Without the first icacls, on the folder, IIS never answers the service.");
        foreach (var command in IisReadGrants.Commands)
        {
            Say($"     {command}");
        }

        Say("     For fewer sites, leave out the last four lines and grant (OI)(CI)RX on each W3SVC<id> folder you choose.");
        Say("     A site added later needs its folder granted too.");
    }

    private void Step(string title)
    {
        _environment.Report(string.Empty);
        _environment.Report(title);
    }

    private void Say(string line) => _environment.Report(line);

    /// <summary>Announces a change, then makes it — unless this is a dry run.</summary>
    private void Do(string description, Action action)
    {
        if (_options.DryRun)
        {
            _environment.Report($"would {description}");
            return;
        }

        action();
    }
}
