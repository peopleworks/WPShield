using WPShield.Cli;
using WPShield.Cli.Audit;
using WPShield.Cli.Preflight;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Audit;

/// <summary>
/// The posture checks, exercised without IIS.
/// </summary>
/// <remarks>
/// Each shape below is a common configuration of a shared IIS host, with placeholder names: a pool
/// running as the machine's administrator, PHP mapped for every site, site folders writable by every
/// account, and a site answering any host name from the folder that holds all the others. Together
/// they turn one compromised site into a compromised server.
/// </remarks>
public sealed class AuditRunnerTests
{
    private const string WebRoot = @"C:\inetpub\wwwroot";

    // =============================================================================================
    //  AUDIT-001 - an audit that could not look must not read as a clean one
    // =============================================================================================

    [Fact]
    public void NotElevated_IsCriticalAndMarksTheAuditIncomplete()
    {
        var report = Run(Facts(elevated: false));

        Assert.False(report.Complete);
        Assert.Contains(report.Findings, finding => finding.Id == "AUDIT-001" && finding.Severity == AuditSeverity.Critical);
        Assert.Equal(AuditCommand.ExitIncomplete, AuditCommand.ExitCode(report));
    }

    /// <summary>
    /// "Nobody could look" is not "there is nothing there". With IIS unreadable no IIS check runs at
    /// all, rather than every one of them passing over an empty list.
    /// </summary>
    [Fact]
    public void UnreadableIis_StopsBeforeAnyIisCheckCanPass()
    {
        var report = Run(Facts(iisReadable: false));

        Assert.False(report.Complete);
        Assert.All(report.Findings, finding => Assert.Equal("AUDIT-001", finding.Id));
        Assert.DoesNotContain(report.Findings, finding => finding.Severity == AuditSeverity.Pass);
    }

    [Fact]
    public void AWellBuiltServer_HasNoCriticalFindingAndExitsZero()
    {
        var report = Run(Facts(
            pools: [Pool("blog"), Pool("api")],
            sites:
            [
                Site("blog", $@"{WebRoot}\blog", pool: "blog", wordPress: true, php: true),
                Site("api", @"C:\sites\api", pool: "api")
            ]));

        Assert.True(report.Complete);
        Assert.Empty(report.Criticals);
        Assert.Empty(report.Warnings);
        Assert.Equal(AuditCommand.ExitClean, AuditCommand.ExitCode(report));
    }

    // =============================================================================================
    //  AUDIT-002 - pools with administrator rights
    // =============================================================================================

    [Fact]
    public void APoolRunningAsLocalSystem_IsCritical()
    {
        var report = Run(Facts(pools: [Pool("reports", identity: "LocalSystem")]));

        var finding = Find(report, "AUDIT-002");
        Assert.Equal(AuditSeverity.Critical, finding.Severity);
        Assert.Contains(finding.Items!, item => item.Contains("reports", StringComparison.Ordinal));
    }

    /// <summary>
    /// A pool configured with the machine's own administrator account. The finding names the sites
    /// the pool serves, because those are the sites a shell would have administrator rights from.
    /// </summary>
    [Fact]
    public void APoolRunningAsALocalAdministrator_IsCriticalAndNamesTheSitesItServes()
    {
        var report = Run(Facts(
            pools: [Pool("blog", identity: "SpecificUser", user: "synthetic-admin", administrator: true)],
            sites: [Site("blog.example", $@"{WebRoot}\blog", pool: "blog", wordPress: true)]));

        var finding = Find(report, "AUDIT-002");
        Assert.Equal(AuditSeverity.Critical, finding.Severity);
        Assert.Contains(finding.Items!, item =>
            item.Contains("synthetic-admin", StringComparison.Ordinal) &&
            item.Contains("blog.example", StringComparison.Ordinal));
        Assert.StartsWith("Change the password last. Changing it while any pool still uses the account stops those pools at their next start, and their sites return HTTP 503.", finding.Remedy, StringComparison.Ordinal);
        Assert.Contains("Each pool moved to ApplicationPoolIdentity removes one stored copy of that account's password.", finding.Remedy, StringComparison.Ordinal);
        Assert.Equal(AuditCommand.ExitCritical, AuditCommand.ExitCode(report));
    }

    [Fact]
    public void APoolRunningAsAnOrdinaryAccount_IsNotAnAdministratorFinding()
    {
        var report = Run(Facts(pools: [Pool("app", identity: "SpecificUser", user: "svc-app", administrator: false)]));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-002").Severity);
    }

    /// <summary>
    /// An account that could not be resolved is unknown, and unknown is not "no". It is reported as a
    /// warning to check by hand rather than passed.
    /// </summary>
    [Fact]
    public void AnUnresolvedPoolAccount_IsAWarningRatherThanAPass()
    {
        var report = Run(Facts(pools: [Pool("app", identity: "SpecificUser", user: "OLDDOMAIN\\gone", administrator: null)]));

        var finding = Find(report, "AUDIT-002");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Contains(finding.Items!, item => item.Contains("could not tell", StringComparison.Ordinal));
    }

    // =============================================================================================
    //  AUDIT-003 - shared built-in identities
    // =============================================================================================

    [Fact]
    public void PoolsSharingNetworkService_AreAWarning()
    {
        var report = Run(Facts(pools: [Pool("a", identity: "NetworkService"), Pool("b", identity: "NetworkService")]));

        var finding = Find(report, "AUDIT-003");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal(2, finding.Items!.Count);
    }

    // =============================================================================================
    //  AUDIT-004 - effective PHP mappings on web sites
    // =============================================================================================

    [Fact]
    public void ServerWidePhp_NamesTheSitesThatRunItWithoutWordPress()
    {
        var report = Run(Facts(
            handlers: [Php()],
            sites:
            [
                Site("blog", $@"{WebRoot}\blog", wordPress: true, php: true),
                Site("store", $@"{WebRoot}\store", wordPress: true, php: true),
                Site("help", $@"{WebRoot}\help", php: true),
                Site("api", $@"{WebRoot}\api", php: true)
            ]));

        var finding = Find(report, "AUDIT-004");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Contains(finding.Items!, item => item.Contains("help", StringComparison.Ordinal));
        Assert.Contains(finding.Items!, item => item.Contains("api", StringComparison.Ordinal));
        Assert.Contains(finding.Items!, item => item.StartsWith("Keep PHP for WordPress: blog ", StringComparison.Ordinal));
        Assert.Contains(finding.Items!, item => item.StartsWith("Keep PHP for WordPress: store ", StringComparison.Ordinal));
        Assert.Equal(["blog", "store"], Assert.IsType<string[]>(finding.Data!["sitesRunningPhpWithWordPress"]));
        Assert.Equal(["help", "api"], Assert.IsType<string[]>(finding.Data!["sitesRunningPhpWithoutWordPress"]));
    }

    [Fact]
    public void ServerWidePhp_WhereOnlyWordPressRunsIt_IsReportedButNotAWarning()
    {
        var report = Run(Facts(handlers: [Php()], sites: [Site("blog", $@"{WebRoot}\blog", wordPress: true, php: true)]));

        Assert.Equal(AuditSeverity.Info, Find(report, "AUDIT-004").Severity);
    }

    /// <summary>
    /// A site whose configuration could not be read may run PHP. It is listed as unknown and keeps the
    /// finding a warning, rather than silently dropping out of the count.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Php_WithAnUnreadableSiteConfiguration_ListsItAsUnknown(bool serverLevelPhp)
    {
        var report = Run(Facts(
            handlers: serverLevelPhp ? [Php()] : [],
            sites:
            [
                Site("blog", $@"{WebRoot}\blog", wordPress: true, php: true),
                Site("broken", $@"{WebRoot}\broken", php: null)
            ]));

        var finding = Find(report, "AUDIT-004");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Contains(finding.Items!, item => item.Contains("unknown: broken", StringComparison.Ordinal));
    }

    [Fact]
    public void PhpMappedOnlyOnWordPressSites_PassesAndStillNamesThem()
    {
        var report = Run(Facts(
            handlers: [new AuditHandler("StaticFile", "*", string.Empty)],
            sites: [Site("blog", $@"{WebRoot}\blog", wordPress: true, php: true)]));

        var finding = Find(report, "AUDIT-004");
        Assert.Equal(AuditSeverity.Pass, finding.Severity);
        Assert.Contains(finding.Items!, item => item.StartsWith("Keep PHP for WordPress: blog ", StringComparison.Ordinal));
    }

    [Fact]
    public void PhpMappedOnlyPerSite_WithoutWordPress_StillWarns()
    {
        var report = Run(Facts(sites: [Site("help.example", $@"{WebRoot}\help", php: true)]));

        var finding = Find(report, "AUDIT-004");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Contains(finding.Items!, item => item.Contains("help.example", StringComparison.Ordinal));
        Assert.Contains("by hand", finding.Remedy, StringComparison.OrdinalIgnoreCase);
        Assert.False(Assert.IsType<bool>(finding.Data!["serverLevelPhp"]));
    }

    [Fact]
    public void UnreadableServerHandlers_AreUnknownRatherThanAbsent()
    {
        var facts = Facts(sites: [Site("blog", $@"{WebRoot}\blog", wordPress: true, php: true)]) with
        {
            ServerHandlers = null
        };
        var report = Run(facts);

        var finding = Find(report, "AUDIT-004");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Null(finding.Data!["serverLevelPhp"]);
        Assert.Contains(finding.Items!, item => item.StartsWith("Keep PHP for WordPress: blog ", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SitesWithoutAnHttpBinding_AreListedTogetherAndExcludedFromPhpCounts(bool serverLevelPhp)
    {
        var report = Run(Facts(
            handlers: serverLevelPhp ? [Php()] : [],
            sites:
            [
                Site("files", @"C:\example\ftp", php: true) with { Bindings = [Ftp()] },
                Site("unbound", @"C:\example\unbound", php: null) with { Bindings = [] },
                Site("blog", $@"{WebRoot}\blog", wordPress: true, php: true) with
                {
                    Bindings = [Ftp(), new IisBinding("HTTPS", "*:443:blog.example")]
                }
            ]));

        var finding = Find(report, "AUDIT-004");
        Assert.Equal(serverLevelPhp ? AuditSeverity.Info : AuditSeverity.Pass, finding.Severity);
        Assert.Contains("Sites with no HTTP or HTTPS binding: files, unbound", finding.Items!);
        Assert.Equal(1, Assert.IsType<int>(finding.Data!["sitesRunningPhp"]));
        Assert.Empty(Assert.IsType<string[]>(finding.Data!["sitesRunningPhpWithoutWordPress"]));
        Assert.Empty(Assert.IsType<string[]>(finding.Data!["sitesWithUnreadableConfiguration"]));
    }

    // =============================================================================================
    //  AUDIT-005 - site folders every account can write into
    // =============================================================================================

    [Fact]
    public void AFolderWritableByUsers_IsCriticalAndNamesTheGroup()
    {
        var report = Run(Facts(sites: [Site("help", $@"{WebRoot}\help", writers: ["BUILTIN\\Users (S-1-5-32-545)"])]));

        var finding = Find(report, "AUDIT-005");
        Assert.Equal(AuditSeverity.Critical, finding.Severity);
        Assert.Contains(finding.Items!, item => item.Contains("S-1-5-32-545", StringComparison.Ordinal));
    }

    [Fact]
    public void UnreadableFolderPermissions_AreAWarningRatherThanAPass()
    {
        var report = Run(Facts(sites:
        [
            new AuditSite("help", "Started", $@"{WebRoot}\help", "help", [Http("*:80:help.example")],
                false, false, new FolderAccess(true, [], "Access is denied."), [])
        ]));

        Assert.Equal(AuditSeverity.Warn, Find(report, "AUDIT-005").Severity);
    }

    [Fact]
    public void AMissingFolder_IsNotReportedAsWritable()
    {
        var report = Run(Facts(sites:
        [
            new AuditSite("gone", "Stopped", @"C:\nowhere", "gone", [Http("*:80:gone.example")],
                false, false, new FolderAccess(false, []), [])
        ]));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-005").Severity);
    }

    // =============================================================================================
    //  AUDIT-006 - a catch-all site over the others
    // =============================================================================================

    /// <summary>
    /// The shape that keeps a stopped site's files reachable: <c>Default Web Site</c> bound to
    /// <c>*:80:</c>, serving <c>C:\inetpub\wwwroot</c>, which holds every other site's folder.
    /// </summary>
    [Fact]
    public void ARunningCatchAllSiteOverOtherSites_IsCritical()
    {
        var report = Run(Facts(sites:
        [
            Site("Default Web Site", WebRoot, binding: "*:80:"),
            Site("blog", $@"{WebRoot}\blog", wordPress: true),
            Site("help", $@"{WebRoot}\help")
        ]));

        var finding = Find(report, "AUDIT-006.Default Web Site");
        Assert.Equal(AuditSeverity.Critical, finding.Severity);
        Assert.Equal(2, finding.Items!.Count);
    }

    [Fact]
    public void AStoppedCatchAllSite_IsAWarningBecauseStartingItReopensEverything()
    {
        var report = Run(Facts(sites:
        [
            Site("Default Web Site", WebRoot, binding: "*:80:", state: "Stopped"),
            Site("blog", $@"{WebRoot}\blog")
        ]));

        Assert.Equal(AuditSeverity.Warn, Find(report, "AUDIT-006.Default Web Site").Severity);
    }

    /// <summary>A sibling folder whose name merely starts the same is not inside.</summary>
    [Fact]
    public void ASiblingFolderWithASharedPrefix_IsNotContained()
    {
        var report = Run(Facts(sites:
        [
            Site("Default Web Site", WebRoot, binding: "*:80:"),
            Site("other", $"{WebRoot}2")
        ]));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-006").Severity);
    }

    [Theory]
    [InlineData("*:80:portal.example")]
    [InlineData("127.0.0.1:8081:")]
    public void ASiteWithAHostNameOrOnlyALoopbackBinding_IsNotACatchAll(string binding)
    {
        var report = Run(Facts(sites:
        [
            Site("portal", WebRoot, binding: binding),
            Site("blog", $@"{WebRoot}\blog")
        ]));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-006").Severity);
    }

    // =============================================================================================
    //  AUDIT-007 - web roots overlapping FTP folders
    // =============================================================================================

    [Theory]
    [InlineData("http", false)]
    [InlineData("HTTPS", true)]
    public void WebRootInsideAnFtpFolder_WarnsAndNamesBothSites(string protocol, bool useVirtualDirectory)
    {
        const string ftpPath = @"C:\example\ftp";
        const string virtualDirectory = @"D:\example\shared";
        var parent = useVirtualDirectory ? virtualDirectory : ftpPath;
        var webPath = $@"{parent}\web";
        var report = Run(Facts(sites:
        [
            Site("files.example", ftpPath) with { Bindings = [Ftp()], FtpVirtualDirectoryPaths = [virtualDirectory] },
            Site("portal.example", webPath) with { Bindings = [new IisBinding(protocol, "*:443:portal.example")] }
        ]));

        var finding = Find(report, "AUDIT-007");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal($"Web root for portal.example  ({webPath})  is inside an FTP folder for files.example  ({parent})", Assert.Single(finding.Items!));
        Assert.Contains("application pool identity", finding.Detail, StringComparison.Ordinal);
        Assert.Contains("FTP user isolation", finding.Remedy, StringComparison.Ordinal);
        Assert.DoesNotContain("accessPolicy", finding.Remedy, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WebRootMatchingAnFtpFolder_WarnsAndNamesTheSharedFolder(bool useVirtualDirectory)
    {
        const string webPath = @"C:\example\web";
        const string ftpPath = @"C:\EXAMPLE\web\";
        var report = Run(Facts(sites:
        [
            Site("files.example", useVirtualDirectory ? @"D:\example\ftp" : ftpPath) with
            {
                Bindings = [Ftp()],
                FtpVirtualDirectoryPaths = useVirtualDirectory ? [ftpPath] : []
            },
            Site("portal.example", webPath)
        ]));

        var finding = Find(report, "AUDIT-007");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal($"Web root for portal.example  ({webPath})  shares a folder with FTP site files.example  ({ftpPath})", Assert.Single(finding.Items!));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FtpFolderInsideAWebRoot_WarnsAndNamesTheDirection(bool useVirtualDirectory)
    {
        const string webPath = @"C:\example\web";
        const string ftpPath = @"C:\example\web\incoming";
        var report = Run(Facts(sites:
        [
            Site("files.example", useVirtualDirectory ? @"D:\example\ftp" : ftpPath) with
            {
                Bindings = [Ftp()],
                FtpVirtualDirectoryPaths = useVirtualDirectory ? [ftpPath] : []
            },
            Site("portal.example", webPath)
        ]));

        var finding = Find(report, "AUDIT-007");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal($"FTP folder for files.example  ({ftpPath})  is inside the web root for portal.example  ({webPath})", Assert.Single(finding.Items!));
    }

    [Fact]
    public void AWebSiteWithAnFtpBinding_WarnsAboutItsSharedRoot()
    {
        const string path = @"C:\example\web";
        var report = Run(Facts(sites:
        [
            Site("portal.example", path) with { Bindings = [Ftp(), Http("*:80:portal.example")] }
        ]));

        var finding = Find(report, "AUDIT-007");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal($"Web root for portal.example  ({path})  shares a folder with FTP site portal.example  ({path})", Assert.Single(finding.Items!));
    }

    [Fact]
    public void WebAndFtpFoldersWithASharedPrefix_Pass()
    {
        const string ftpPath = @"C:\example\ftp";
        var report = Run(Facts(sites:
        [
            Site("files", ftpPath) with { Bindings = [Ftp()] },
            Site("web", $"{ftpPath}-other"),
            Site("other-files", $@"{ftpPath}\incoming") with { Bindings = [Ftp()] }
        ]));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-007").Severity);
    }

    [Fact]
    public void NoFtpBinding_IsInformational()
    {
        var report = Run(Facts(sites: [Site("blog", $@"{WebRoot}\blog")]));

        Assert.Equal(AuditSeverity.Info, Find(report, "AUDIT-007").Severity);
    }

    [Theory]
    [InlineData("", false, "could not determine every FTP folder for files")]
    [InlineData(@"C:\example\ftp", true, "could not determine every FTP folder for files")]
    public void UnreadableFtpPaths_WarnRatherThanPass(string path, bool virtualDirectoriesUnknown, string expected)
    {
        var report = Run(Facts(sites:
        [
            Site("files", path) with { Bindings = [Ftp()], FtpVirtualDirectoryPaths = virtualDirectoriesUnknown ? null : [] },
            Site("blog", $@"{WebRoot}\blog")
        ]));

        var finding = Find(report, "AUDIT-007");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal(expected, Assert.Single(finding.Items!));
    }

    // =============================================================================================
    //  AUDIT-008 - passwords kept or sent in a form that gives them away
    // =============================================================================================

    /// <summary>
    /// What attackers turn on after a compromise, to collect clear-text passwords at the next sign-in. Critical, and the
    /// remedy says that turning it off is not enough: every password kept while it was on is already exposed.
    /// </summary>
    [Fact]
    public void WDigestTurnedOn_IsCriticalAndTellsToChangeThePasswords()
    {
        var report = Run(Facts(windows: TestWindows.Hardened with { WDigestUseLogonCredential = RegistryNumber.Of(1) }));

        var finding = Find(report, "AUDIT-008");
        Assert.Equal(AuditSeverity.Critical, finding.Severity);
        Assert.Equal("WDigest UseLogonCredential = 1: clear-text passwords are kept in memory", Assert.Single(finding.Items!));
        Assert.Contains("change the password of every account", finding.Remedy, StringComparison.Ordinal);
        Assert.True(Assert.IsType<bool>(finding.Data!["clearTextPasswords"]));
        Assert.Equal(AuditCommand.ExitCritical, AuditCommand.ExitCode(report));
    }

    /// <summary>From Windows 8.1 and Server 2012 R2 a value that is not set keeps no clear-text password; before them it does.</summary>
    [Theory]
    [InlineData(9200, "Critical")]
    [InlineData(9600, "Pass")]
    [InlineData(TestWindows.Build, "Pass")]
    public void WDigestNotSet_FollowsTheDefaultOfTheBuild(int build, string expected)
    {
        var report = Run(Facts(windows: TestWindows.Hardened with { Build = build, WDigestUseLogonCredential = RegistryNumber.NotSet }));

        Assert.Equal(Enum.Parse<AuditSeverity>(expected), Find(report, "AUDIT-008").Severity);
    }

    [Theory]
    [InlineData(0, 3, "NoLMHash = 0: Windows stores the LM hash of every new password")]
    [InlineData(1, 2, "LmCompatibilityLevel = 2: Windows sends LM or NTLMv1 responses when it signs in to another computer")]
    [InlineData(null, 0, "LmCompatibilityLevel = 0: Windows sends LM or NTLMv1 responses when it signs in to another computer")]
    public void LmHashesAndNtlmV1_AreAWarning(int? noLmHash, int? level, string expected)
    {
        var report = Run(Facts(windows: TestWindows.Hardened with { NoLmHash = Number(noLmHash), LmCompatibilityLevel = Number(level) }));

        var finding = Find(report, "AUDIT-008");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal(expected, Assert.Single(finding.Items!));
        Assert.Contains("by hand", finding.Remedy, StringComparison.Ordinal);
    }

    /// <summary>Windows' own defaults are the strong forms: NoLMHash 1 and LmCompatibilityLevel 3 when they are not set.</summary>
    [Fact]
    public void PasswordSettingsAsInstalled_Pass()
    {
        var report = Run(Facts(windows: TestWindows.AsInstalled));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-008").Severity);
    }

    [Fact]
    public void AnUnreadablePasswordSetting_IsAWarningRatherThanAPass()
    {
        var report = Run(Facts(windows: TestWindows.Hardened with { NoLmHash = RegistryNumber.Unreadable("Access is denied.") }));

        var finding = Find(report, "AUDIT-008");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal("NoLMHash could not be read: Access is denied.", Assert.Single(finding.Items!));
        Assert.Null(finding.Data!["lmHashesStored"]);
    }

    /// <summary>Windows reads these settings as DWORDs. A string in their place is not a 0, and it is not guessed.</summary>
    [Fact]
    public void AValueThatIsNotADword_IsUnknown()
    {
        Assert.Equal(RegistryNumber.Of(1), RegistryNumber.From(1));
        Assert.Equal(RegistryNumber.NotSet, RegistryNumber.From(null));
        Assert.False(RegistryNumber.From("0").Readable);
        Assert.False(RegistryNumber.From(0L).Readable);
    }

    // =============================================================================================
    //  AUDIT-009 - old protocols the server still accepts
    // =============================================================================================

    /// <summary>
    /// Windows Server 2016 to 2025 accept TLS 1.0 and 1.1 on the server side unless told otherwise, and refuse SSL 3.0. So a
    /// server nobody configured is a warning that names both, and says the default is why.
    /// </summary>
    [Fact]
    public void ADefaultServer_AcceptsTlsOneZeroAndOneOne()
    {
        var report = Run(Facts(windows: TestWindows.AsInstalled));

        var finding = Find(report, "AUDIT-009");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal(
        [
            "TLS 1.0: Windows accepts it for https - nothing is set, so the default of this Windows applies",
            "TLS 1.1: Windows accepts it for https - nothing is set, so the default of this Windows applies"
        ], finding.Items);
        Assert.Contains("CRYPT_PROTOCOL", finding.Remedy, StringComparison.Ordinal);
        Assert.DoesNotContain("SMB", finding.Remedy, StringComparison.Ordinal);
        Assert.False(Assert.IsType<bool>(finding.Data!["ssl30"]));
    }

    [Fact]
    public void OldProtocolsTurnedOff_Pass()
    {
        var report = Run(Facts(windows: TestWindows.Hardened));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-009").Severity);
    }

    /// <summary>
    /// <c>Enabled = 0</c> turns a version off; <c>DisabledByDefault</c> other than 0 leaves it to applications that ask for it,
    /// which IIS does not. 0xFFFFFFFF, which reads as -1, is how many guides write "on".
    /// </summary>
    [Theory]
    [InlineData(0, null, true, false)]
    [InlineData(null, 1, true, false)]
    [InlineData(1, 1, true, false)]
    [InlineData(1, 0, false, true)]
    [InlineData(-1, 0, false, true)]
    [InlineData(1, null, true, true)]
    [InlineData(null, 0, true, true)]
    [InlineData(null, null, true, true)]
    [InlineData(null, null, false, false)]
    public void SchannelValues_DecideWhetherAVersionIsAccepted(int? enabled, int? disabledByDefault, bool onByDefault, bool accepted)
    {
        Assert.Equal(accepted, WindowsSecurityRules.Accepts(new(Number(enabled), Number(disabledByDefault)), onByDefault));
    }

    /// <summary>
    /// A version off by default and one value saying "on" may still be off through the value that is not set, and a build
    /// outside Microsoft's table has defaults the audit does not know. Neither is guessed.
    /// </summary>
    [Fact]
    public void ASchannelAnswerTheAuditCannotGive_IsUnknownAndAWarning()
    {
        Assert.Null(WindowsSecurityRules.Accepts(new(RegistryNumber.Of(1), RegistryNumber.NotSet), byDefault: false));
        Assert.Null(WindowsSecurityRules.Accepts(new(RegistryNumber.Unreadable("Access is denied."), RegistryNumber.NotSet), byDefault: true));

        var report = Run(Facts(windows: TestWindows.AsInstalled with { Build = WindowsSecurityRules.NewestKnownSchannelBuild + 100 }));

        var finding = Find(report, "AUDIT-009");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal("Whether the server accepts old protocols could not all be checked", finding.Title);
        Assert.Equal(3, finding.Items!.Count);
        Assert.All(finding.Items!, item => Assert.Contains("does not cover Windows build 26200", item, StringComparison.Ordinal));
        Assert.Contains("Check by hand", finding.Remedy, StringComparison.Ordinal);
    }

    /// <summary>
    /// The SMB 1 server is on when its driver is installed and not disabled, and the server service does not say SMB1 = 0.
    /// On Windows Server 2019 and later the driver is not installed unless someone adds it.
    /// </summary>
    [Theory]
    [InlineData(null, null, false)]
    [InlineData(3, null, true)]
    [InlineData(3, 1, true)]
    [InlineData(3, 0, false)]
    [InlineData(4, null, false)]
    public void Smb1_IsOnWhenItsDriverIsInstalledAndTheServerAllowsIt(int? driverStart, int? smb1, bool on)
    {
        var windows = TestWindows.Hardened with { Smb1Driver = Number(driverStart), Smb1Server = Number(smb1) };

        Assert.Equal(on, WindowsSecurityRules.Smb1ServerOn(windows));
        var finding = Find(Run(Facts(windows: windows)), "AUDIT-009");
        Assert.Equal(on ? AuditSeverity.Warn : AuditSeverity.Pass, finding.Severity);
        if (on)
        {
            Assert.Equal("SMB 1: the server is installed and on", Assert.Single(finding.Items!));
            Assert.Contains("AuditSmb1Access", finding.Remedy, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void AnUnreadableSmb1Driver_IsUnknownRatherThanNotInstalled()
    {
        var windows = TestWindows.Hardened with { Smb1Driver = RegistryNumber.Unreadable("the driver is registered without a Start value") };

        Assert.Null(WindowsSecurityRules.Smb1ServerOn(windows));
        var finding = Find(Run(Facts(windows: windows)), "AUDIT-009");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal("SMB 1: the SMB 1 server's driver could not be read: the driver is registered without a Start value", Assert.Single(finding.Items!));
    }

    // =============================================================================================
    //  AUDIT-010 - LSA protection
    // =============================================================================================

    [Theory]
    [InlineData(1, TestWindows.Build, true)]
    [InlineData(2, WindowsSecurityRules.PplWithoutFirmware, true)]
    [InlineData(null, TestWindows.Build, false)]
    [InlineData(0, TestWindows.Build, false)]
    public void LsaProtection_IsReportedAndNeverAWarningWhenItCouldBeRead(int? runAsPpl, int build, bool set)
    {
        var report = Run(Facts(windows: TestWindows.Hardened with { Build = build, RunAsPpl = Number(runAsPpl) }));

        var finding = Find(report, "AUDIT-010");
        Assert.Equal(set ? AuditSeverity.Pass : AuditSeverity.Info, finding.Severity);
        Assert.Contains("event 12 from Wininit", finding.Detail, StringComparison.Ordinal);
        Assert.Equal(set ? "LSA protection is set to start with Windows" : "LSA protection is not set to start with Windows", finding.Title);
    }

    /// <summary>Microsoft enforces RunAsPPL = 2 only from Windows 11 22H2. On Windows Server 2022 it protects nothing.</summary>
    [Fact]
    public void RunAsPplTwo_OnABuildThatDoesNotEnforceIt_IsNotProtection()
    {
        var report = Run(Facts(windows: TestWindows.Hardened with { RunAsPpl = RegistryNumber.Of(2) }));

        var finding = Find(report, "AUDIT-010");
        Assert.Equal(AuditSeverity.Info, finding.Severity);
        Assert.Equal("LSA protection is set with a value this Windows does not enforce", finding.Title);
        Assert.Equal("RunAsPPL = 2, which Windows enforces only from Windows 11 22H2 (build 22621); this is build 20348", Assert.Single(finding.Items!));
        Assert.Contains("AuditLevel to 8", finding.Remedy, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnreadableLsaSetting_IsAWarning()
    {
        var report = Run(Facts(windows: TestWindows.Hardened with { RunAsPpl = RegistryNumber.Unreadable("Access is denied.") }));

        Assert.Equal(AuditSeverity.Warn, Find(report, "AUDIT-010").Severity);
    }

    // =============================================================================================
    //  AUDIT-011 - one application pool for several sites
    // =============================================================================================

    [Fact]
    public void SitesSharingOnePool_AreAWarningThatNamesThem()
    {
        var report = Run(Facts(
            pools: [Pool("shared"), Pool("own")],
            sites:
            [
                Site("shop", @"C:\sites\shop", pool: "shared"),
                Site("forum", @"C:\sites\forum", pool: "shared"),
                Site("blog", @"C:\sites\blog", pool: "own")
            ]));

        var finding = Find(report, "AUDIT-011");
        Assert.Equal(AuditSeverity.Warn, finding.Severity);
        Assert.Equal("1 application pool(s) serve more than one site", finding.Title);
        Assert.Equal("shared  serves 2 sites: shop, forum", Assert.Single(finding.Items!));
        Assert.Equal(["shared"], (string[])finding.Data!["sharedPools"]!);
        Assert.Contains("by hand", finding.Remedy, StringComparison.Ordinal);
    }

    [Fact]
    public void EveryWebSiteWithAPoolOfItsOwn_Passes()
    {
        var report = Run(Facts(
            pools: [Pool("shop"), Pool("blog")],
            sites: [Site("shop", @"C:\sites\shop", pool: "shop"), Site("blog", @"C:\sites\blog", pool: "blog")]));

        var finding = Find(report, "AUDIT-011");
        Assert.Equal((AuditSeverity.Pass, "Every web site has an application pool of its own"), (finding.Severity, finding.Title));
    }

    /// <summary>An FTP site runs no code in its pool, so it shares nothing with a web site there.</summary>
    [Fact]
    public void AnFtpSiteInTheSamePool_IsNotSharing()
    {
        var report = Run(Facts(
            pools: [Pool("pool")],
            sites: [Site("shop", @"C:\sites\shop"), Site("files", @"C:\example\ftp") with { Bindings = [Ftp()] }]));

        Assert.Equal(AuditSeverity.Pass, Find(report, "AUDIT-011").Severity);
    }

    /// <summary>A stopped site shares the pool again the moment it starts.</summary>
    [Fact]
    public void AStoppedSite_StillSharesItsPool()
    {
        var report = Run(Facts(
            pools: [Pool("pool")],
            sites: [Site("shop", @"C:\sites\shop"), Site("old", @"C:\sites\old", state: "Stopped")]));

        Assert.Equal(AuditSeverity.Warn, Find(report, "AUDIT-011").Severity);
    }

    // =============================================================================================
    //  Seen from one site (ADR 0013, amendment 6)
    // =============================================================================================

    [Fact]
    public void SeenFromOneSite_OnlyItsOwnPoolCounts()
    {
        var facts = Facts(
            pools: [Pool("blog"), Pool("bi", identity: "LocalSystem"), Pool("legacy", identity: "NetworkService")],
            sites:
            [
                Site("blog", @"C:\sites\blog", pool: "blog"),
                Site("bi", @"C:\sites\bi", pool: "bi"),
                Site("help", @"C:\sites\help", pool: "legacy")
            ]);

        var blog = RunFrom(facts, "blog");
        Assert.Equal((AuditSeverity.Pass, "The application pool of 'blog' does not run with administrator rights"),
            (Find(blog, "AUDIT-002").Severity, Find(blog, "AUDIT-002").Title));
        Assert.Equal(AuditSeverity.Pass, Find(blog, "AUDIT-003").Severity);

        var bi = Find(RunFrom(facts, "bi"), "AUDIT-002");
        Assert.Equal((AuditSeverity.Critical, "The application pool of 'bi' runs with administrator rights"), (bi.Severity, bi.Title));
        Assert.Equal(AuditSeverity.Warn, Find(RunFrom(facts, "help"), "AUDIT-003").Severity);
    }

    /// <summary>A pool IIS does not list runs as nobody knows whom. That is unknown, never a pool that passed.</summary>
    [Fact]
    public void SeenFromOneSite_APoolIisDoesNotList_IsUnknownRatherThanClean()
    {
        var report = RunFrom(Facts(pools: [Pool("other")], sites: [Site("shop", @"C:\sites\shop", pool: "gone")]), "shop");

        foreach (var id in new[] { "AUDIT-002", "AUDIT-003", "AUDIT-011" })
        {
            var finding = Find(report, id);
            Assert.Equal(AuditSeverity.Warn, finding.Severity);
            Assert.Contains("could not be found", finding.Title, StringComparison.Ordinal);
            Assert.Contains("'gone'", finding.Detail, StringComparison.Ordinal);
            Assert.False(string.IsNullOrWhiteSpace(finding.Remedy));
        }
    }

    [Fact]
    public void SeenFromOneSite_OnlyItsOwnFolderCounts()
    {
        var facts = Facts(
            pools: [Pool("shop"), Pool("forum")],
            sites:
            [
                Site("shop", @"C:\sites\shop", pool: "shop"),
                Site("forum", @"C:\sites\forum", pool: "forum", writers: ["Everyone (S-1-1-0)"])
            ]);

        Assert.Equal((AuditSeverity.Pass, "The folder of 'shop' is not writable by every account"),
            (Find(RunFrom(facts, "shop"), "AUDIT-005").Severity, Find(RunFrom(facts, "shop"), "AUDIT-005").Title));

        var forum = Find(RunFrom(facts, "forum"), "AUDIT-005");
        Assert.Equal(AuditSeverity.Critical, forum.Severity);
        Assert.Equal("The folder of 'forum' is writable by every account on this server", forum.Title);
        Assert.Contains("forum", Assert.Single(forum.Items!), StringComparison.Ordinal);
    }

    /// <summary>
    /// A site whose folder sits under one that answers any host name is reachable through it, and stopping the site does
    /// not take its files offline. Seen from that site, the finding names the site that serves it, and lists only itself.
    /// </summary>
    [Fact]
    public void SeenFromOneSite_ACatchAllSiteOverIt_IsNamed()
    {
        var facts = Facts(
            pools: [Pool("pool")],
            sites:
            [
                Site("Default Web Site", WebRoot, binding: "*:80:"),
                Site("blog", $@"{WebRoot}\blog"),
                Site("help", $@"{WebRoot}\help")
            ]);

        var finding = Find(RunFrom(facts, "blog"), "AUDIT-006.Default Web Site");
        Assert.Equal(AuditSeverity.Critical, finding.Severity);
        Assert.Equal("'Default Web Site' answers any host name, and its folder contains the folder of 'blog'", finding.Title);
        Assert.Equal($@"blog  ({WebRoot}\blog)", Assert.Single(finding.Items!));

        var fromTheCatchAll = Find(RunFrom(facts, "Default Web Site"), "AUDIT-006.Default Web Site");
        Assert.Equal(2, fromTheCatchAll.Items!.Count);
    }

    [Fact]
    public void SeenFromOneSite_WithNoCatchAllSiteOverIt_Passes()
    {
        var facts = Facts(
            pools: [Pool("pool")],
            sites: [Site("Default Web Site", WebRoot, binding: "*:80:"), Site("blog", $@"{WebRoot}\blog"), Site("api", @"C:\sites\api")]);

        var finding = Find(RunFrom(facts, "api"), "AUDIT-006");
        Assert.Equal((AuditSeverity.Pass, "No site that answers any host name contains the folder of 'api'"), (finding.Severity, finding.Title));
    }

    [Fact]
    public void SeenFromOneSite_OnlyTheFtpOverlapsThatInvolveItCount()
    {
        var facts = Facts(
            pools: [Pool("pool")],
            sites:
            [
                Site("blog", $@"{WebRoot}\blog"),
                Site("api", @"C:\sites\api"),
                Site("files", WebRoot) with { Bindings = [Ftp()] }
            ]);

        var api = Find(RunFrom(facts, "api"), "AUDIT-007");
        Assert.Equal((AuditSeverity.Pass, "The folder of 'api' overlaps no FTP folder"), (api.Severity, api.Title));

        var blog = Find(RunFrom(facts, "blog"), "AUDIT-007");
        Assert.Equal((AuditSeverity.Warn, "Web and FTP folders overlap at 'blog'"), (blog.Severity, blog.Title));
        Assert.Contains("blog", Assert.Single(blog.Items!), StringComparison.Ordinal);

        Assert.Single(Find(RunFrom(facts, "files"), "AUDIT-007").Items!);
    }

    /// <summary>
    /// PHP mapped for the whole server and the Windows settings are the server's, and they apply to every site: seen from
    /// one site they are all still there, and every check still reports.
    /// </summary>
    [Fact]
    public void SeenFromOneSite_TheServersOwnSettingsStillApply()
    {
        var report = RunFrom(Facts(
            pools: [Pool("shop")],
            sites: [Site("shop", @"C:\sites\shop", pool: "shop", wordPress: true, php: true)],
            handlers: [Php()],
            windows: TestWindows.Hardened with { WDigestUseLogonCredential = RegistryNumber.Of(1) }), "shop");

        Assert.Equal((AuditSeverity.Info, "PHP is mapped for the whole server"), (Find(report, "AUDIT-004").Severity, Find(report, "AUDIT-004").Title));
        Assert.Equal(AuditSeverity.Critical, Find(report, "AUDIT-008").Severity);
        Assert.Equal(PostureVerdict.RequiredChecks, report.Findings.Select(finding => finding.Id[..9]).Distinct());
    }

    [Fact]
    public void SeenFromOneSite_PhpWithoutWordPress_Warns()
    {
        var finding = Find(RunFrom(Facts(pools: [Pool("pool")], sites: [Site("tools", @"C:\sites\tools", php: true)]), "tools"), "AUDIT-004");

        Assert.Equal((AuditSeverity.Warn, "PHP runs on 'tools', and there is no WordPress"), (finding.Severity, finding.Title));
        Assert.False(string.IsNullOrWhiteSpace(finding.Remedy));
    }

    [Fact]
    public void SeenFromOneSite_SharingItsPool_NamesTheOtherSites()
    {
        var facts = Facts(
            pools: [Pool("shared"), Pool("own")],
            sites:
            [
                Site("shop", @"C:\sites\shop", pool: "shared"),
                Site("forum", @"C:\sites\forum", pool: "shared"),
                Site("blog", @"C:\sites\blog", pool: "own")
            ]);

        var shop = Find(RunFrom(facts, "shop"), "AUDIT-011");
        Assert.Equal((AuditSeverity.Warn, "'shop' shares its application pool with 1 other site(s)"), (shop.Severity, shop.Title));
        Assert.Equal(@"forum  (C:\sites\forum)", Assert.Single(shop.Items!));
        Assert.Contains("'shared'", shop.Detail, StringComparison.Ordinal);

        var blog = Find(RunFrom(facts, "blog"), "AUDIT-011");
        Assert.Equal((AuditSeverity.Pass, "'blog' has an application pool of its own"), (blog.Severity, blog.Title));
    }

    /// <summary>
    /// The view from one site is the same checks over the same facts. For every site of the worst case, what it says about
    /// the site's pool, folder and own pool is what the server's audit says about that site.
    /// </summary>
    [Fact]
    public void SeenFromOneSite_TheTwoViewsAgreeAboutEverySite()
    {
        var facts = WorstCase();
        var server = Run(facts);

        foreach (var site in facts.Sites)
        {
            var view = RunFrom(facts, site.Name);

            bool Named(string id, string name) => Find(server, id).Items?.Any(item => item.StartsWith(name + "  ", StringComparison.Ordinal)) == true;
            Assert.Equal(Named("AUDIT-005", site.Name), Find(view, "AUDIT-005").Severity == AuditSeverity.Critical);

            // A pool IIS does not list is unknown from the site, and the server's audit has no line for it either.
            if (facts.Pools.All(pool => pool.Name != site.ApplicationPool))
            {
                Assert.Equal(AuditSeverity.Warn, Find(view, "AUDIT-002").Severity);
                continue;
            }

            Assert.Equal(Named("AUDIT-002", site.ApplicationPool), Find(view, "AUDIT-002").Severity == AuditSeverity.Critical);
            Assert.Equal(Named("AUDIT-003", site.ApplicationPool), Find(view, "AUDIT-003").Severity == AuditSeverity.Warn);
        }
    }

    [Fact]
    public void SeenFromOneSite_EveryWarningAndCriticalCarriesARemedyMadeByHand()
    {
        var facts = WorstCase();

        foreach (var site in facts.Sites)
        {
            var actionable = RunFrom(facts, site.Name).Findings.Where(finding => finding.Severity is AuditSeverity.Warn or AuditSeverity.Critical);

            Assert.All(actionable, finding => Assert.False(string.IsNullOrWhiteSpace(finding.Remedy), finding.Id));
            Assert.All(actionable.Where(finding => finding.Severity == AuditSeverity.Critical && finding.Id != "AUDIT-001"),
                finding => Assert.Contains("by hand", finding.Remedy, StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void NoLineOfTheJsonReportHasTwoKeysThatDifferOnlyByCase()
    {
        // PowerShell's ConvertFrom-Json refuses such a line. Seen from 'blog', the catch-all site's finding names a
        // site of its own, so the line keeps the view under a key that no finding's data uses.
        var facts = WorstCase();

        AssertReadableInPowerShell(Run(facts), seenFrom: null);
        foreach (var site in facts.Sites)
        {
            AssertReadableInPowerShell(RunFrom(facts, site.Name), site.Name);
        }

        var catchAll = Lines(RunFrom(facts, "blog"), "blog").Single(state => state.GetProperty("CheckId").GetString() == "AUDIT-006.Default Web Site");
        Assert.Equal(("blog", "Default Web Site"), (catchAll.GetProperty("SeenFrom").GetString(), catchAll.GetProperty("site").GetString()));
    }

    private static void AssertReadableInPowerShell(AuditReport report, string? seenFrom)
    {
        var lines = Lines(report, seenFrom);
        Assert.Equal(report.Findings.Count, lines.Count);

        foreach (var state in lines)
        {
            var names = state.EnumerateObject().Select(property => property.Name).ToList();
            Assert.Equal(names.Count, names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
            Assert.Equal(seenFrom, state.TryGetProperty("SeenFrom", out var view) ? view.GetString() : null);
        }
    }

    private static List<System.Text.Json.JsonElement> Lines(AuditReport report, string? seenFrom)
    {
        var path = Path.Combine(Path.GetTempPath(), $"wpshield-audit-keys-{Guid.NewGuid():N}.jsonl");

        try
        {
            AuditCommand.WriteJsonLines(report, path, TextWriter.Null, seenFrom);

            var states = new List<System.Text.Json.JsonElement>();
            foreach (var line in File.ReadAllLines(path))
            {
                using var document = System.Text.Json.JsonDocument.Parse(line);
                states.Add(document.RootElement.GetProperty("state").Clone());
            }

            return states;
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ASiteThatIsNotAmongTheFacts_IsRefused()
    {
        var facts = Facts(pools: [Pool("pool")], sites: [Site("shop", @"C:\sites\shop")]);

        Assert.Throws<ArgumentException>(() => new AuditRunner(facts, Site("elsewhere", @"C:\sites\elsewhere")));
    }

    // =============================================================================================
    //  Contracts
    // =============================================================================================

    /// <summary>
    /// Every warning and critical finding says what to do. A posture audit that reports a problem
    /// without a remedy has moved the problem rather than solved it.
    /// </summary>
    [Fact]
    public void EveryWarningAndCriticalFinding_CarriesARemedy()
    {
        var report = Run(WorstCase());

        var actionable = report.Findings
            .Where(finding => finding.Severity is AuditSeverity.Warn or AuditSeverity.Critical)
            .ToArray();

        Assert.NotEmpty(actionable);
        Assert.All(actionable, finding => Assert.False(string.IsNullOrWhiteSpace(finding.Remedy), finding.Id));
    }

    /// <summary>
    /// Every remedy is a change made by hand. The verb names the fix and never applies it, so no
    /// remedy may read as if the tool will do it.
    /// </summary>
    [Fact]
    public void EveryRemedy_IsAChangeMadeByHand()
    {
        var report = Run(WorstCase());

        Assert.All(
            report.Findings.Where(finding => finding.Severity is AuditSeverity.Critical && finding.Id != "AUDIT-001"),
            finding => Assert.Contains("by hand", finding.Remedy, StringComparison.OrdinalIgnoreCase));
    }

    // =============================================================================================
    //  Helpers
    // =============================================================================================

    private static AuditFacts WorstCase() => Facts(
        pools:
        [
            Pool("blog", identity: "SpecificUser", user: "Administrator", administrator: true),
            Pool("bi", identity: "LocalSystem"),
            Pool("legacy", identity: "NetworkService")
        ],
        handlers: [Php()],
        sites:
        [
            Site("Default Web Site", WebRoot, binding: "*:80:", writers: ["Everyone (S-1-1-0)"]),
            Site("blog", $@"{WebRoot}\blog", pool: "blog", wordPress: true, php: true, writers: ["BUILTIN\\IIS_IUSRS (S-1-5-32-568)"]),
            Site("help", $@"{WebRoot}\help", pool: "legacy", php: true),
            Site("files", @"C:\example\ftp") with { Bindings = [Ftp()], FtpVirtualDirectoryPaths = [WebRoot] }
        ],
        windows: TestWindows.AsInstalled with { WDigestUseLogonCredential = RegistryNumber.Of(1), Smb1Driver = RegistryNumber.Of(3) });

    private static AuditReport Run(AuditFacts facts) => new AuditRunner(facts).Run();

    private static AuditReport RunFrom(AuditFacts facts, string site) =>
        new AuditRunner(facts, facts.Sites.Single(candidate => candidate.Name == site)).Run();

    private static AuditFinding Find(AuditReport report, string id) =>
        Assert.Single(report.Findings, finding => finding.Id == id);

    private static AuditFacts Facts(
        IReadOnlyList<AuditPool>? pools = null,
        IReadOnlyList<AuditSite>? sites = null,
        IReadOnlyList<AuditHandler>? handlers = null,
        bool elevated = true,
        bool iisReadable = true,
        WindowsSecurity? windows = null) =>
        new(elevated, iisReadable, iisReadable ? null : "Access is denied.", pools ?? [], sites ?? [], handlers ?? [],
            windows ?? TestWindows.Hardened);

    private static RegistryNumber Number(int? value) => value is { } number ? RegistryNumber.Of(number) : RegistryNumber.NotSet;

    private static AuditPool Pool(
        string name,
        string identity = "ApplicationPoolIdentity",
        string? user = null,
        bool? administrator = null) =>
        new(name, "Started", identity, user, administrator);

    private static AuditSite Site(
        string name,
        string path,
        string pool = "pool",
        string state = "Started",
        string? binding = null,
        bool wordPress = false,
        bool? php = false,
        IReadOnlyList<string>? writers = null) =>
        new(name, state, path, pool, [Http(binding ?? $"*:80:{name.Replace(' ', '-')}.example")],
            wordPress, php, new FolderAccess(true, writers ?? []), []);

    private static IisBinding Http(string bindingInformation) => new("http", bindingInformation);

    private static IisBinding Ftp() => new("ftp", "*:21:");

    private static AuditHandler Php() =>
        new("PHP_via_FastCGI", "*.php", @"C:\Program Files\PHP\php-cgi.exe");
}
