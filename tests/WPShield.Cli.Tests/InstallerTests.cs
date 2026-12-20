using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using WPShield.Cli.Install;
using WPShield.Cli.Preflight;

namespace WPShield.Cli.Tests;

/// <summary>
/// The verbs that change the machine, and the order they change it in.
/// </summary>
/// <remarks>
/// The PowerShell installer could be checked for these properties only by reading it. That is how it
/// shipped able to throw between registering the service and restricting the directories, leaving the
/// gateway running as <c>LocalSystem</c> with an evidence log readable by every account on a
/// sixty-six-site server — while every summary it had printed said otherwise.
/// </remarks>
public sealed class InstallerTests
{
    private const string Source = @"C:\staging\wpshield";

    // =============================================================================================
    //  The guards, and that they run before anything is touched.
    // =============================================================================================

    [Fact]
    public void AnInstallPathInsideAServedDirectory_IsRefusedBeforeAnythingIsTouched()
    {
        var environment = Ready();
        environment.Served.Add(@"C:\inetpub\wwwroot");

        var exception = Assert.Throws<CliArgumentException>(
            () => Install(environment, o => o with { InstallPath = @"C:\inetpub\wwwroot\WPShield" }));

        Assert.Contains("refuses to be", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed", exception.Message, StringComparison.Ordinal);
        Assert.Empty(environment.Mutations);
    }

    [Fact]
    public void ALogPathInsideAServedDirectory_IsRefused()
    {
        var environment = Ready();
        environment.Served.Add(@"C:\inetpub\wwwroot");

        Assert.Throws<CliArgumentException>(
            () => Install(environment, o => o with { LogPath = @"C:\inetpub\wwwroot\WPShield\logs" }));

        Assert.Empty(environment.Mutations);
    }

    [Fact]
    public void TheWebRootRefusal_CanBeOverriddenExplicitly()
    {
        var environment = Ready();
        environment.Served.Add(@"C:\inetpub\wwwroot");

        Install(environment, o => o with
        {
            InstallPath = @"C:\inetpub\wwwroot\WPShield",
            AllowWebRootPaths = true
        });

        Assert.NotEmpty(environment.Mutations);
        Assert.Contains(environment.Lines, line => line.Contains("--allow-web-root-paths", StringComparison.Ordinal));
    }

    [Fact]
    public void ASourceWithoutTheGatewayExecutable_IsRefused()
    {
        var environment = Ready();
        environment.Files.Remove(Path.Combine(Source, "WPShield.Gateway.exe"));

        var exception = Assert.Throws<CliArgumentException>(() => Install(environment));

        Assert.Contains("does not look like a WPShield build", exception.Message, StringComparison.Ordinal);
        Assert.Empty(environment.Mutations);
    }

    [Fact]
    public void ARealRunWithoutElevation_IsRefusedBeforeAnythingIsTouched()
    {
        var environment = Ready();
        environment.IsElevated = false;

        Assert.Throws<CliArgumentException>(() => Install(environment));
        Assert.Empty(environment.Mutations);
    }

    /// <summary>
    /// A dry run does not require elevation, and refusing it there would be the wrong trade: the
    /// point of a preview is that an operator can read what a tool intends before deciding to let it.
    /// </summary>
    [Fact]
    public void ADryRunDoesNotRequireElevationAndChangesNothing()
    {
        var environment = Ready();
        environment.IsElevated = false;

        Install(environment, o => o with { DryRun = true });

        Assert.Empty(environment.Mutations);
        Assert.Contains(environment.Lines, line => line.Contains("nothing above was actually done", StringComparison.Ordinal));
    }

    [Fact]
    public void ADryRunAnnouncesEveryStepItWouldTake()
    {
        var environment = Ready();

        Install(environment, o => o with { DryRun = true });

        var announced = environment.Lines.Where(line => line.StartsWith("would ", StringComparison.Ordinal)).ToArray();
        Assert.Contains(announced, line => line.Contains("create the Windows service", StringComparison.Ordinal));
        Assert.Contains(announced, line => line.Contains("set the service identity", StringComparison.Ordinal));
        Assert.Contains(announced, line => line.Contains("replace the permissions", StringComparison.Ordinal));
    }

    // =============================================================================================
    //  The order. This is the defect, asserted.
    // =============================================================================================

    [Fact]
    public void TheServiceSidIsEnabledBeforeTheDirectoriesAreHardened()
    {
        var environment = Ready();

        Install(environment);

        var sid = environment.Mutations.IndexOf("EnableServiceSid");
        var harden = environment.Mutations.IndexOf("HardenDirectory:C:\\Program Files\\WPShield");

        Assert.True(sid >= 0 && harden >= 0, string.Join(", ", environment.Mutations));
        Assert.True(
            sid < harden,
            "The per-service SID has to exist before it can be named in an ACL. Hardening first would grant nothing.");
    }

    [Fact]
    public void TheIdentityIsSetBeforeTheDirectoriesAreHardened()
    {
        var environment = Ready();

        Install(environment);

        Assert.True(
            environment.Mutations.IndexOf("SetServiceIdentity") <
            environment.Mutations.IndexOf("HardenDirectory:C:\\ProgramData\\WPShield\\logs"));
    }

    /// <summary>
    /// The copy replaces <c>appsettings.json</c>, so writing the log directory into it has to come
    /// after. Doing it before would be overwritten and silently lost.
    /// </summary>
    [Fact]
    public void TheLogDirectoryIsWrittenIntoTheConfigurationAfterTheCopy()
    {
        var environment = Ready();

        Install(environment);

        Assert.True(environment.Mutations.IndexOf("CopyTree") < environment.Mutations.IndexOf("SetLogDirectory"));
    }

    /// <summary>
    /// The copy brings the shipped <c>.example</c> sites back, and the gateway refuses to start on them beside real ones: an
    /// upgrade of a server whose site is already behind WPShield would take that site down.
    /// </summary>
    [Fact]
    public void AnUpgradeEmptiesThePlaceholderSitesAgain_AfterTheCopyAndBeforeTheStart()
    {
        var environment = Ready();
        environment.Files.Add(@"C:\Program Files\WPShield\appsettings.Local.json");

        Install(environment, options => options with { Start = true });

        Assert.True(environment.Mutations.IndexOf("CopyTree") < environment.Mutations.IndexOf("ClearShippedSites"));
        Assert.True(environment.Mutations.IndexOf("ClearShippedSites") < environment.Mutations.IndexOf("StartService"));
    }

    /// <summary>The service is stopped and half the install is done: stopping there would leave it so.</summary>
    [Fact]
    public void AConfigurationThatCannotBeReadDoesNotStopTheUpgradeHalfway()
    {
        var environment = new FakeEnvironment { ClearSitesFails = "it is not JSON" };
        environment.Files.Add(Path.Join(Source, "WPShield.Gateway.exe"));
        environment.Directories.Add(Source);

        Install(environment);

        Assert.Contains(environment.Lines, line => line.Contains("it is not JSON", StringComparison.Ordinal));
        Assert.Contains(@"HardenDirectory:C:\Program Files\WPShield", environment.Mutations);
    }

    [Fact]
    public void BothDirectoriesAreHardened()
    {
        var environment = Ready();

        Install(environment);

        Assert.Contains(@"HardenDirectory:C:\Program Files\WPShield", environment.Mutations);
        Assert.Contains(@"HardenDirectory:C:\ProgramData\WPShield\logs", environment.Mutations);
    }

    /// <summary>
    /// A gateway that can overwrite its own executable is a persistence mechanism waiting for a bug.
    /// </summary>
    [Fact]
    public void TheServiceGetsReadAndExecuteOnTheProgramFilesAndModifyOnTheLogs()
    {
        var environment = Ready();

        Install(environment);

        Assert.Equal(FileSystemRights.ReadAndExecute, environment.Rights[@"C:\Program Files\WPShield"]);
        Assert.Equal(FileSystemRights.Modify, environment.Rights[@"C:\ProgramData\WPShield\logs"]);
    }

    /// <summary>
    /// The evidence store's directory (ADR 0007): created by the install, never by the writer, with
    /// replaced permissions and modify for the service, its only writer.
    /// </summary>
    [Fact]
    public void TheEvidenceDirectoryIsCreatedAndHardenedWithModifyForTheService()
    {
        var environment = Ready();

        Install(environment);

        Assert.Contains($"CreateDirectory:{Installer.DefaultEvidencePath}", environment.Mutations);
        Assert.Contains($"HardenDirectory:{Installer.DefaultEvidencePath}", environment.Mutations);
        Assert.Equal(FileSystemRights.Modify, environment.Rights[Installer.DefaultEvidencePath]);
        Assert.True(
            environment.Mutations.IndexOf("SetServiceIdentity") <
            environment.Mutations.IndexOf($"HardenDirectory:{Installer.DefaultEvidencePath}"));
    }

    /// <summary>One source for the path: the directory hardened is the one the collector writes to.</summary>
    [Fact]
    public void TheEvidenceDirectoryIsTheDirectoryOfTheStoresDefaultPath()
    {
        Assert.Equal(Path.GetDirectoryName(WPShield.Evidence.EvidenceStore.DefaultPath), Installer.DefaultEvidencePath);
        Assert.Equal(Installer.DefaultEvidencePath, new InstallOptions { SourcePath = Source }.EvidencePath);
    }

    [Fact]
    public void AnEvidencePathInsideAServedDirectory_IsRefused()
    {
        var environment = Ready();
        environment.Served.Add(@"C:\inetpub\wwwroot");

        Assert.Throws<CliArgumentException>(
            () => Install(environment, o => o with { EvidencePath = @"C:\inetpub\wwwroot\WPShield\evidence" }));

        Assert.Empty(environment.Mutations);
    }

    /// <summary>
    /// The Event Log Readers step is the operator's, so the install names it - by SID, because the
    /// group's name is localized - and does not perform it.
    /// </summary>
    [Fact]
    public void TheClosingNotesNameTheEventLogReadersStepBySidAndDoNotPerformIt()
    {
        var environment = Ready();

        Install(environment);

        Assert.Contains(environment.Lines, line => line.Contains(
            @"Add-LocalGroupMember -SID S-1-5-32-573 -Member 'NT SERVICE\WPShield'", StringComparison.Ordinal));
        Assert.DoesNotContain(environment.Mutations, mutation => mutation.Contains("Group", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OptionalIisReadGrantsArePrintedBySidAndNeverApplied(bool dryRun)
    {
        var environment = Ready();

        Install(environment, options => options with { DryRun = dryRun });

        Assert.Contains(environment.Lines, line => line.Contains(
            @"([System.Security.Principal.NTAccount]'NT SERVICE\WPShield').Translate([System.Security.Principal.SecurityIdentifier]).Value", StringComparison.Ordinal));
        var printed = environment.Lines.Select(line => line.Trim()).ToArray();
        var first = Array.IndexOf(printed, IisReadGrants.Commands[0]);
        Assert.Equal(IisReadGrants.Commands, printed.Skip(first).Take(IisReadGrants.Commands.Count));
        if (dryRun)
            Assert.Empty(environment.Mutations);
        else
            Assert.Equal(3, environment.Rights.Count);
        Assert.DoesNotContain(environment.Mutations, action => action.Contains("IISLogs", StringComparison.OrdinalIgnoreCase)
            || action.Contains("inetsrv", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// The guide's copy of the block is the one an operator reads first. It named two files and not the folder for a while,
    /// and IIS never answered the service with those two alone.
    /// </summary>
    [Theory]
    [InlineData("docs/en/deployment.md")]
    [InlineData("docs/es/despliegue.md")]
    public void TheGuidesCarryTheSameGrantsTheInstallerPrints(string guide)
    {
        var text = File.ReadAllText(Path.Combine(RepositoryRoot(), guide.Replace('/', Path.DirectorySeparatorChar))).ReplaceLineEndings("\n");

        Assert.Contains(string.Join('\n', IisReadGrants.Commands), text, StringComparison.Ordinal);
    }

    // =============================================================================================
    //  Over a service that is already there.
    // =============================================================================================

    /// <summary>A disabled service refuses to start, so an install over one ended with nothing recording.</summary>
    [Theory]
    [InlineData(ServiceStartMode.Disabled, true)]
    [InlineData(ServiceStartMode.Manual, true)]
    [InlineData(ServiceStartMode.Automatic, false)]
    public void AnUpgradeMakesTheServiceStartWithWindows(ServiceStartMode before, bool set)
    {
        var environment = Ready();
        environment.ServiceInstalled = true;
        environment.StartMode = before;

        Install(environment);

        Assert.Equal(set, environment.Mutations.Contains("SetServiceStartsWithWindows"));
        Assert.Equal(set, environment.Lines.Any(line => line.Contains($"it was {before}", StringComparison.Ordinal)));
        Assert.DoesNotContain("CreateService", environment.Mutations);
        // Anything that can fail between registering the service and restricting the directories leaves them open.
        if (set)
            Assert.True(environment.Mutations.IndexOf("SetServiceStartsWithWindows") >
                environment.Mutations.FindLastIndex(m => m.StartsWith("HardenDirectory", StringComparison.Ordinal)));
    }

    [Fact]
    public void ANewServiceIsCreatedStartingWithWindows()
    {
        var environment = Ready();

        Install(environment);

        Assert.Contains("CreateService", environment.Mutations);
        Assert.DoesNotContain("SetServiceStartsWithWindows", environment.Mutations);
    }

    /// <summary>The operator's configuration names the sites and their private ports, and nothing else holds it.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AConfigurationThatIsReplacedIsKeptFirst(bool carriedByTheBuild)
    {
        var environment = Ready();
        var installed = Path.Combine(Installer.DefaultInstallPath, Installer.OverlayFileName);
        var given = carriedByTheBuild ? Path.Combine(Source, Installer.OverlayFileName) : @"C:\staging\config.json";
        environment.Files.UnionWith([installed, given]);

        Install(environment, o => o with { ConfigurationPath = carriedByTheBuild ? null : given });

        var kept = Assert.Single(environment.Mutations, m => m.StartsWith($"CopyFile:{installed}.", StringComparison.Ordinal));
        Assert.EndsWith(".bak", kept, StringComparison.Ordinal);
        Assert.True(environment.Mutations.IndexOf(kept) < environment.Mutations.IndexOf("CopyTree"));
        Assert.Contains(environment.Lines, line => line.Contains("is kept as", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void NoCopyIsKeptOfAConfigurationThatStaysOrWasNotThere(bool there, bool same)
    {
        var environment = Ready();
        var installed = Path.Combine(Installer.DefaultInstallPath, Installer.OverlayFileName);
        environment.Files.Add(@"C:\staging\config.json");
        if (there) environment.Files.Add(installed);
        if (same) environment.Same.Add((installed, @"C:\staging\config.json"));

        Install(environment, o => o with { ConfigurationPath = @"C:\staging\config.json" });

        Assert.DoesNotContain(environment.Mutations, m => m.EndsWith(".bak", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(Source)]
    [InlineData(Source + @"\installed")]
    public void ABuildIsNotInstalledIntoItself(string installPath)
    {
        var environment = Ready();

        var exception = Assert.Throws<CliArgumentException>(() => Install(environment, o => o with { InstallPath = installPath }));

        Assert.Contains("Nothing was changed", exception.Message, StringComparison.Ordinal);
        Assert.Empty(environment.Mutations);
    }

    // =============================================================================================
    //  The paths an operator types.
    // =============================================================================================

    [Fact]
    public void ATypedPathIsTheWholePathWithNothingAtTheEnd()
    {
        Assert.Equal(Path.TrimEndingDirectorySeparator(Environment.CurrentDirectory), InstallCommand.FullPath("--path", "."));
        Assert.Equal(@"C:\staging\wpshield", InstallCommand.FullPath("--path", @"C:\staging\wpshield\"));
        Assert.Equal(@"C:\staging\wpshield", InstallCommand.FullPath("--path", @"C:\staging\other\..\wpshield\\"));
        Assert.Throws<CliArgumentException>(() => InstallCommand.FullPath("--path", "C:\\a\0b"));
    }

    /// <summary>
    /// The copy used to replace the source's text inside each path. With a source ending in a separator every file landed
    /// beside the installation folder, and with "." every dot of every name was replaced.
    /// </summary>
    [Fact]
    public void EveryFileOfTheBuildLandsAtTheSamePlaceInsideTheInstallation()
    {
        var root = Directory.CreateTempSubdirectory("wpshield-copy-").FullName;
        try
        {
            var source = Directory.CreateDirectory(Path.Combine(root, "build.1")).FullName;
            var destination = Path.Combine(root, "installed");
            Directory.CreateDirectory(Path.Combine(source, "runtimes", "win.x64"));
            File.WriteAllText(Path.Combine(source, "WPShield.Gateway.exe"), "synthetic");
            File.WriteAllText(Path.Combine(source, "runtimes", "win.x64", "a.b.dll"), "synthetic");
            Directory.CreateDirectory(destination);

            new InstallEnvironment(TextWriter.Null).CopyTree(source + Path.DirectorySeparatorChar, destination);

            Assert.Equal(["WPShield.Gateway.exe", Path.Combine("runtimes", "win.x64", "a.b.dll")],
                Directory.GetFiles(destination, "*", SearchOption.AllDirectories)
                    .Select(file => Path.GetRelativePath(destination, file)).Order(StringComparer.Ordinal));
            Assert.Equal(["build.1", "installed"], Directory.GetDirectories(root).Select(Path.GetFileName).Order(StringComparer.Ordinal));
            Assert.Empty(Directory.GetFiles(root));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void TheServiceIsNotStartedUnlessAsked()
    {
        var environment = Ready();

        Install(environment);

        Assert.DoesNotContain("StartService", environment.Mutations);
    }

    /// <summary>
    /// An overlay is needed to choose site routing or collector-only operation.
    /// </summary>
    [Fact]
    public void StartIsSkippedWhenThereIsNoOperatorConfiguration()
    {
        var environment = Ready();

        Install(environment, o => o with { Start = true });

        Assert.DoesNotContain("StartService", environment.Mutations);
        Assert.Contains(environment.Lines, line => line.Contains("Evidence:CollectorOnly enabled", StringComparison.Ordinal));
    }

    [Fact]
    public void TheClosingNotesDoNotAskForAConfigurationThatWasJustInstalled()
    {
        var environment = Ready();
        environment.Files.Add(@"C:\staging\config.json");

        Install(environment, o => o with { ConfigurationPath = @"C:\staging\config.json" });

        Assert.DoesNotContain(environment.Lines, line => line.Contains("Put appsettings.Local.json in place", StringComparison.Ordinal));
        Assert.Contains(environment.Lines, line => line.Contains("Read back the site table", StringComparison.Ordinal));
    }

    // =============================================================================================
    //  Uninstall. The guard that keeps a rollback from becoming an outage.
    // =============================================================================================

    [Fact]
    public void UninstallRefusesWhileAWPShieldRewriteRuleStillExists()
    {
        var environment = Ready();
        environment.IisReadable = true;
        environment.Rules.Add("peopleworksgpt/WPShield");

        var exception = Assert.Throws<CliArgumentException>(() => Uninstall(environment));

        Assert.Contains("takes", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed", exception.Message, StringComparison.Ordinal);
        Assert.Empty(environment.Mutations);
    }

    /// <summary>
    /// Not finding a rule is not the same as there being none. An unreadable IIS refuses just as hard,
    /// because collapsing the two turns "could not check" into "checked and fine".
    /// </summary>
    [Fact]
    public void UninstallRefusesJustAsHardWhenIisCannotBeRead()
    {
        var environment = Ready();
        environment.IisReadable = false;

        var exception = Assert.Throws<CliArgumentException>(() => Uninstall(environment));

        Assert.Contains("not the same as there being none", exception.Message, StringComparison.Ordinal);
        Assert.Empty(environment.Mutations);
    }

    [Fact]
    public void UninstallProceedsWhenNothingForwardsToTheGateway()
    {
        var environment = Ready();
        environment.IisReadable = true;

        Uninstall(environment);

        Assert.Contains("DeleteService", environment.Mutations);
    }

    [Fact]
    public void ForceOverridesTheGuardAndSaysSo()
    {
        var environment = Ready();
        environment.IisReadable = true;
        environment.Rules.Add("peopleworksgpt/WPShield");

        Uninstall(environment, o => o with { Force = true });

        Assert.Contains("DeleteService", environment.Mutations);
        Assert.Contains(environment.Lines, line => line.Contains("--force was given", StringComparison.Ordinal));
    }

    /// <summary>
    /// The log is the record of what the gateway saw, and an uninstall during an incident is the
    /// worst moment to delete evidence.
    /// </summary>
    [Fact]
    public void LogsAreKeptUnlessExplicitlyAskedFor()
    {
        var environment = Ready();
        environment.IisReadable = true;
        environment.Directories.Add(@"C:\ProgramData\WPShield\logs");

        Uninstall(environment);

        Assert.DoesNotContain(@"DeleteDirectory:C:\ProgramData\WPShield\logs", environment.Mutations);
        Assert.Contains(environment.Lines, line => line.Contains("--remove-logs", StringComparison.Ordinal));
    }

    /// <summary>
    /// The evidence store outlives an uninstall, with no flag to remove it (ADR 0007, section 7), and
    /// the uninstall says so rather than leaving it to be discovered.
    /// </summary>
    [Fact]
    public void TheEvidenceStoreIsKeptOnUninstallAndTheUninstallSaysSo()
    {
        var environment = Ready();
        environment.IisReadable = true;
        environment.Directories.Add(Installer.DefaultEvidencePath);

        Uninstall(environment, o => o with { RemoveFiles = true, RemoveLogs = true });

        Assert.DoesNotContain($"DeleteDirectory:{Installer.DefaultEvidencePath}", environment.Mutations);
        Assert.Contains(environment.Lines, line =>
            line.Contains($"kept: {Installer.DefaultEvidencePath}", StringComparison.Ordinal) &&
            line.Contains("never removes the evidence store", StringComparison.Ordinal));
    }

    /// <summary>
    /// <c>--install-path</c> takes an arbitrary path, and a recursive delete pointed at the wrong one
    /// is unrecoverable.
    /// </summary>
    [Fact]
    public void UninstallRefusesToDeleteADirectoryThatIsNotAnInstallation()
    {
        var environment = Ready();
        environment.IisReadable = true;
        environment.Directories.Add(@"D:\important");

        var exception = Assert.Throws<CliArgumentException>(
            () => Uninstall(environment, o => o with { InstallPath = @"D:\important", RemoveFiles = true }));

        Assert.Contains("not a WPShield installation", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(environment.Mutations, entry => entry.StartsWith("DeleteDirectory", StringComparison.Ordinal));
    }

    [Fact]
    public void AnUninstallDryRunChangesNothing()
    {
        var environment = Ready();
        environment.IisReadable = true;

        Uninstall(environment, o => o with { DryRun = true, RemoveFiles = true, RemoveLogs = true });

        Assert.Empty(environment.Mutations);
    }

    // =============================================================================================
    //  Helpers.
    // =============================================================================================

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "WPShield.slnx"))) directory = directory.Parent;
        return directory?.FullName ?? throw new InvalidOperationException("The repository root was not found above the tests.");
    }

    private static void Install(FakeEnvironment environment, Func<InstallOptions, InstallOptions>? adjust = null)
    {
        var options = new InstallOptions { SourcePath = Source };
        new Installer(environment, adjust is null ? options : adjust(options)).Run();
    }

    private static void Uninstall(FakeEnvironment environment, Func<UninstallOptions, UninstallOptions>? adjust = null)
    {
        environment.ServiceInstalled = true;
        var options = new UninstallOptions();
        new Uninstaller(environment, adjust is null ? options : adjust(options)).Run();
    }

    private static FakeEnvironment Ready()
    {
        var environment = new FakeEnvironment();
        environment.Files.Add(Path.Combine(Source, "WPShield.Gateway.exe"));
        environment.Directories.Add(Source);
        return environment;
    }

    /// <summary>Records what would be done, in order, and does none of it.</summary>
    private sealed class FakeEnvironment : IInstallEnvironment
    {
        public bool IsElevated { get; set; } = true;
        public bool IisReadable { get; set; } = true;

        /// <summary>A fresh host has none; the uninstall tests turn it on.</summary>
        public bool ServiceInstalled { get; set; }

        public ServiceStartMode? StartMode { get; set; } = ServiceStartMode.Automatic;

        /// <summary>Pairs of files that hold the same bytes.</summary>
        public HashSet<(string, string)> Same { get; } = [];

        public List<string> Mutations { get; } = [];
        public List<string> Lines { get; } = [];
        public HashSet<string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Directories { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Served { get; } = [];
        public List<string> Rules { get; } = [];
        public Dictionary<string, FileSystemRights> Rights { get; } = new(StringComparer.OrdinalIgnoreCase);

        public bool DirectoryExists(string path) => Directories.Contains(path);
        public bool FileExists(string path) => Files.Contains(path);
        public IReadOnlyList<string> ChildDirectories(string path) => [];

        public void CreateDirectory(string path)
        {
            Mutations.Add($"CreateDirectory:{path}");
            Directories.Add(path);
        }

        public void CopyTree(string source, string destination) => Mutations.Add("CopyTree");
        public void CopyFile(string source, string destination) => Mutations.Add($"CopyFile:{destination}");
        public bool SameContents(string left, string right) => Same.Contains((left, right));
        public int CountFiles(string path) => 350;
        public void DeleteDirectory(string path) => Mutations.Add($"DeleteDirectory:{path}");
        public void SetLogDirectory(string settingsFile, string logDirectory) => Mutations.Add("SetLogDirectory");

        public bool ClearShippedSites(string installPath)
        {
            Mutations.Add("ClearShippedSites");
            if (ClearSitesFails is { } problem)
            {
                throw new CliArgumentException(problem);
            }

            return true;
        }

        public string? ClearSitesFails { get; init; }

        public void HardenDirectory(string path, FileSystemRights serviceRights, SecurityIdentifier serviceSid)
        {
            Mutations.Add($"HardenDirectory:{path}");
            Rights[path] = serviceRights;
        }

        public IReadOnlyList<string> BroadAccess(string path) => [];

        public InstalledService? QueryService(string name) =>
            ServiceInstalled ? new InstalledService("Stopped", @"NT SERVICE\WPShield", null, StartMode) : null;

        public void StopService(string name) => Mutations.Add("StopService");
        public void StartService(string name) => Mutations.Add("StartService");
        public void CreateService(string a, string b, string c, string d) => Mutations.Add("CreateService");
        public void DeleteService(string name) => Mutations.Add("DeleteService");
        public void SetServiceBinaryPath(string a, string b) => Mutations.Add("SetServiceBinaryPath");
        public void EnableServiceSid(string name) => Mutations.Add("EnableServiceSid");
        public void SetServiceIdentity(string a, string b) => Mutations.Add("SetServiceIdentity");
        public void SetServiceStartsWithWindows(string name) => Mutations.Add("SetServiceStartsWithWindows");
        public void ConfigureServiceRecovery(string name) => Mutations.Add("ConfigureServiceRecovery");

        public SecurityIdentifier ResolveServiceSid(string name) =>
            new(WellKnownSidType.LocalServiceSid, null);

        public IReadOnlyList<string> ServedDirectories() => Served;

        public (bool Readable, IReadOnlyList<string> Rules) WPShieldRewriteRules() => (IisReadable, Rules);

        public void Report(string line) => Lines.Add(line);
    }
}
