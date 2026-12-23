namespace WPShield.Cli.Audit;

/// <summary>
/// The server posture audit, as a pure function of <see cref="AuditFacts"/>.
/// </summary>
/// <remarks>
/// <para>
/// Each check here is a way a single compromised site becomes a compromised server on a shared IIS
/// host. A web shell runs its commands as a local administrator when its pool does; writes into
/// other sites when their folders are writable by every account; executes there when PHP is mapped
/// for every site; and stays reachable after its own site is stopped when a site answering any host
/// name serves the folder that contains them all. None of those is a WordPress problem, and none of
/// them shows up in a vulnerability scan of the sites themselves.
/// </para>
/// <para>
/// <b>It reads and reports; it never repairs.</b> Every remedy is a change made by hand, one pool or
/// one site at a time, with a person looking at the site while it happens. On a host running other
/// people's applications, a posture tool that "fixed" identities or permissions would take them down.
/// </para>
/// <para>
/// <b>Seen from one site</b> (ADR 0013, amendment 6), the same checks run over the same facts and keep
/// what concerns that site: its pool, its folder, its PHP, the sites that serve its files and the FTP
/// folders it overlaps. The server's own settings stay in, because they apply to it too. There is no
/// second copy of any rule, so the two views cannot disagree about a site.
/// </para>
/// </remarks>
/// <param name="site">The one site to look from, or <see langword="null"/> for the whole server.</param>
internal sealed class AuditRunner(AuditFacts facts, AuditSite? site = null)
{
    /// <summary>How many entries a list prints before it summarises the rest.</summary>
    internal const int ListLimit = 25;

    private readonly AuditFacts _facts = facts ?? throw new ArgumentNullException(nameof(facts));

    private readonly AuditSite? _site = site is null || !facts.IisReadable || facts.Sites.Any(candidate => SameName(candidate.Name, site.Name))
        ? site
        : throw new ArgumentException("The site must be one of the sites the facts were read from.", nameof(site));

    public AuditReport Run()
    {
        var report = new AuditReport();

        if (!CheckAccess(report))
        {
            return report;
        }

        CheckAdministratorPools(report);
        CheckSharedIdentities(report);
        CheckPhpMappings(report);
        CheckWritableFolders(report);
        CheckCatchAllSites(report);
        CheckFtpRoots(report);
        CheckPasswordForms(report);
        CheckOldProtocols(report);
        CheckLsaProtection(report);
        CheckSharedPools(report);

        return report;
    }

    /// <summary>The sites a check reports on: every site, or the one this run is seen from.</summary>
    private IReadOnlyList<AuditSite> Subjects => _site is null ? _facts.Sites : [_site];

    /// <summary>The pools a check reports on: every pool, or the one the site's root application runs in.</summary>
    private IReadOnlyList<AuditPool> SubjectPools => _site is null
        ? _facts.Pools
        : [.. _facts.Pools.Where(pool => SameName(pool.Name, _site.ApplicationPool))];

    /// <summary>
    /// Seen from one site whose root application names a pool IIS does not list, or none. What that pool
    /// runs as is then unknown, and unknown is never reported as a pass.
    /// </summary>
    private bool SitePoolMissing => _site is not null && SubjectPools.Count == 0;

    private AuditFinding PoolNotFound(string id, string question) => new(
        id, AuditSeverity.Warn,
        $"The application pool of '{_site!.Name}' could not be found, so {question} is unknown",
        string.IsNullOrWhiteSpace(_site.ApplicationPool)
            ? "The site's root application names no application pool that could be read."
            : $"The site's root application runs in '{_site.ApplicationPool}', which is not among the pools IIS lists.",
        "Check by hand which application pool the site's root application uses, then run the audit again.",
        Data: AuditReport.Fields(("site", _site.Name), ("applicationPool", _site.ApplicationPool)));

    private bool IsTheSite(AuditSite candidate) => _site is not null && SameName(candidate.Name, _site.Name);

    /// <summary>IIS site and pool names are unique without regard to case.</summary>
    private static bool SameName(string? first, string? second) =>
        string.Equals(first, second, StringComparison.OrdinalIgnoreCase);

    // =============================================================================================
    //  AUDIT-001 - could the audit look at all
    // =============================================================================================

    private bool CheckAccess(AuditReport report)
    {
        if (!_facts.IsElevated)
        {
            report.Complete = false;
            report.Add(new AuditFinding(
                "AUDIT-001", AuditSeverity.Critical, "Not running as administrator",
                "Pool identities, handler mappings and folder permissions are partly or wholly unreadable, so every answer below would come out optimistic - which is the worst direction for an audit.",
                "Run this from an elevated prompt.",
                Data: AuditReport.Fields(("elevated", false))));
        }

        if (!_facts.IisReadable)
        {
            report.Complete = false;
            report.Add(new AuditFinding(
                "AUDIT-001", AuditSeverity.Critical, "The IIS configuration could not be read",
                _facts.IisUnreadableReason ?? "No reason was reported.",
                "Run elevated, and confirm IIS is installed. Nothing in this report says anything about IIS until this passes.",
                Data: AuditReport.Fields(("iisReadable", false))));

            return false;
        }

        if (_facts.IsElevated)
        {
            report.Add(new AuditFinding(
                "AUDIT-001", AuditSeverity.Pass, "Running elevated; IIS is readable",
                _site is null
                    ? $"{_facts.Sites.Count} site(s), {_facts.Pools.Count} application pool(s)."
                    : $"Seen from '{_site.Name}', one of {_facts.Sites.Count} site(s). The server's own settings are included, because they apply to this site too.",
                Data: _site is null
                    ? AuditReport.Fields(("elevated", true), ("sites", _facts.Sites.Count), ("pools", _facts.Pools.Count))
                    : AuditReport.Fields(("elevated", true), ("sites", _facts.Sites.Count), ("pools", _facts.Pools.Count), ("site", _site.Name))));
        }

        return true;
    }

    // =============================================================================================
    //  AUDIT-002 - pools that run with administrator rights
    // =============================================================================================

    private void CheckAdministratorPools(AuditReport report)
    {
        if (SitePoolMissing)
        {
            report.Add(PoolNotFound("AUDIT-002", "whether it runs with administrator rights"));
            return;
        }

        var privileged = SubjectPools
            .Where(pool =>
                IsIdentity(pool, "LocalSystem") ||
                (IsIdentity(pool, "SpecificUser") && pool.RunsAsLocalAdministrator == true))
            .ToArray();

        var unresolved = SubjectPools
            .Where(pool => IsIdentity(pool, "SpecificUser") && pool.RunsAsLocalAdministrator is null)
            .ToArray();

        if (privileged.Length == 0 && unresolved.Length == 0)
        {
            report.Add(new AuditFinding(
                "AUDIT-002", AuditSeverity.Pass,
                _site is null
                    ? "No application pool runs with administrator rights"
                    : $"The application pool of '{_site.Name}' does not run with administrator rights",
                Data: AuditReport.Fields(("privilegedPools", 0))));
            return;
        }

        var items = privileged
            .Select(pool => $"{pool.Name}  runs as {Describe(pool)}  serves {SitesOf(pool.Name)}")
            .Concat(unresolved.Select(pool =>
                $"{pool.Name}  runs as {pool.UserName} - could not tell whether that account is an administrator  serves {SitesOf(pool.Name)}"))
            .ToArray();

        report.Add(new AuditFinding(
            "AUDIT-002",
            privileged.Length > 0 ? AuditSeverity.Critical : AuditSeverity.Warn,
            (privileged.Length > 0, _site) switch
            {
                (true, null) => $"{privileged.Length} application pool(s) run with administrator rights",
                (true, { } one) => $"The application pool of '{one.Name}' runs with administrator rights",
                (false, null) => $"{unresolved.Length} application pool(s) run as an account that could not be resolved",
                (false, { } one) => $"The application pool of '{one.Name}' runs as an account that could not be resolved"
            },
            "Code that runs in one of these pools - a web shell dropped into any site they serve - runs as an administrator of this server: it can read every other site's secrets, write into every folder, create accounts and install services. A pool that runs as a named account also keeps that account's password in the IIS configuration, where any administrator can read it back in plain text.",
            "Change the password last. Changing it while any pool still uses the account stops those pools at their next start, and their sites return HTTP 503. " +
            "For an unresolved account, check by hand whether it is a member of the local Administrators group. " +
            "Move each pool to ApplicationPoolIdentity, by hand, one pool at a time, and grant read on the site's folder and write only where the application writes. " +
            "Check the site after each change. Each pool moved to ApplicationPoolIdentity removes one stored copy of that account's password. " +
            "Change the password only after every pool using that account has been moved.",
            items,
            AuditReport.Fields(
                ("privilegedPools", privileged.Select(pool => pool.Name).ToArray()),
                ("unresolvedPools", unresolved.Select(pool => pool.Name).ToArray()))));
    }

    // =============================================================================================
    //  AUDIT-003 - pools that share one built-in identity
    // =============================================================================================

    private void CheckSharedIdentities(AuditReport report)
    {
        if (SitePoolMissing)
        {
            report.Add(PoolNotFound("AUDIT-003", "whether it shares a built-in account"));
            return;
        }

        var shared = SubjectPools
            .Where(pool => IsIdentity(pool, "NetworkService") || IsIdentity(pool, "LocalService"))
            .ToArray();

        if (shared.Length == 0)
        {
            report.Add(new AuditFinding(
                "AUDIT-003", AuditSeverity.Pass,
                _site is null
                    ? "No application pool shares a built-in account"
                    : $"The application pool of '{_site.Name}' does not share a built-in account",
                Data: AuditReport.Fields(("sharedPools", 0))));
            return;
        }

        report.Add(new AuditFinding(
            "AUDIT-003", AuditSeverity.Warn,
            _site is null
                ? $"{shared.Length} application pool(s) share a built-in account"
                : $"The application pool of '{_site.Name}' shares a built-in account with every pool that runs as it",
            "Every pool running as NetworkService, or as LocalService, runs as the same identity, so no folder permission can keep one of those sites out of another's files.",
            "Move each pool to ApplicationPoolIdentity, by hand, one pool at a time, and check the site after each change.",
            [.. shared.Select(pool => $"{pool.Name}  runs as {pool.IdentityType}  serves {SitesOf(pool.Name)}")],
            AuditReport.Fields(("sharedPools", shared.Select(pool => pool.Name).ToArray()))));
    }

    // =============================================================================================
    //  AUDIT-004 - effective PHP mappings on web sites
    // =============================================================================================

    private void CheckPhpMappings(AuditReport report)
    {
        var php = _facts.ServerHandlers?.Where(AuditPrimitives.IsPhpHandler).ToArray();
        var serverLevelPhp = php?.Length > 0;
        var webSites = Subjects.Where(site => site.HasWebBinding).ToArray();
        var nonWebSites = Subjects.Where(site => !site.HasWebBinding).Select(site => site.Name).ToArray();
        var running = webSites.Where(site => site.ExecutesPhp == true).ToArray();
        var withWordPress = running.Where(site => site.LooksLikeWordPress).ToArray();
        var withoutWordPress = running.Where(site => !site.LooksLikeWordPress).ToArray();
        var unknown = webSites.Where(site => site.ExecutesPhp is null).ToArray();

        var items = new List<string>();
        if (nonWebSites.Length > 0)
        {
            items.Add($"Sites with no HTTP or HTTPS binding: {string.Join(", ", nonWebSites)}");
        }

        items.AddRange(withWordPress.Select(site => $"Keep PHP for WordPress: {site.Name}  ({site.PhysicalPath})"));
        items.AddRange(unknown.Select(site => $"could not read this site's configuration, so whether PHP runs here is unknown: {site.Name}  ({site.PhysicalPath})"));
        items.AddRange(withoutWordPress.Select(site => $"PHP runs here, and there is no WordPress: {site.Name}  ({site.PhysicalPath})"));
        items.AddRange((php ?? []).Select(handler => $"handler {handler.Name}  {handler.Path}  -> {handler.ScriptProcessor}"));

        var severity = withoutWordPress.Length > 0 || unknown.Length > 0 || php is null
            ? AuditSeverity.Warn
            : serverLevelPhp ? AuditSeverity.Info : AuditSeverity.Pass;
        var title = php is null ? "Server-level handler mappings could not be read"
            : serverLevelPhp ? "PHP is mapped for the whole server"
            : _site is not null ? OneSitePhpTitle(_site, webSites.Length > 0, withoutWordPress.Length > 0, unknown.Length > 0, withWordPress.Length > 0)
            : withoutWordPress.Length > 0 ? "PHP is mapped on sites without WordPress"
            : unknown.Length > 0 ? "PHP mappings could not be checked on every web site"
            : "PHP is not mapped at the server level and no web site without WordPress runs PHP";
        var remedy = php is null
            ? "Check the server-level handlers by hand, then rerun the audit before changing any mappings."
            : serverLevelPhp
                ? "Map PHP only on the sites that need it. By hand, add or verify a site-level handler on each site that needs PHP, including the WordPress sites listed, and check each site before removing the server-level handler."
                : "Review each site listed as running PHP without WordPress by hand. Remove its site-level PHP handler if the site does not need PHP.";
        if (unknown.Length > 0)
        {
            remedy = "Check the effective handlers of the sites marked unknown by hand before changing any mappings. " + remedy;
        }

        report.Add(new AuditFinding(
            "AUDIT-004",
            severity,
            title,
            _site is null
                ? $"PHP is mapped on {running.Length} HTTP/HTTPS site(s), including {withoutWordPress.Length} with no WordPress detected. Handler configuration is unknown on {unknown.Length} HTTP/HTTPS site(s). An effective PHP mapping can execute PHP files in the site's folder."
                : "An effective PHP mapping can execute any PHP file in the site's folder, including one somebody else put there." +
                  (serverLevelPhp ? " PHP is mapped at the server level, so this site inherits it unless its own configuration removes it." : string.Empty),
            severity == AuditSeverity.Pass ? string.Empty : remedy,
            items,
            AuditReport.Fields(
                ("serverLevelPhp", php is null ? (bool?)null : serverLevelPhp),
                ("sitesRunningPhp", running.Length),
                ("sitesRunningPhpWithoutWordPress", withoutWordPress.Select(site => site.Name).ToArray()),
                ("sitesWithUnreadableConfiguration", unknown.Select(site => site.Name).ToArray()),
                ("sitesRunningPhpWithWordPress", withWordPress.Select(site => site.Name).ToArray()),
                ("sitesWithoutWebBindings", nonWebSites))));
    }

    /// <summary>The title of AUDIT-004 seen from one site, when PHP is not mapped at the server level.</summary>
    private static string OneSitePhpTitle(AuditSite site, bool web, bool withoutWordPress, bool unknown, bool wordPress) =>
        !web ? $"'{site.Name}' has no HTTP or HTTPS binding, and PHP is not mapped at the server level"
        : withoutWordPress ? $"PHP runs on '{site.Name}', and there is no WordPress"
        : unknown ? $"Whether PHP runs on '{site.Name}' could not be read"
        : wordPress ? $"PHP runs on '{site.Name}' for WordPress, and is not mapped at the server level"
        : $"PHP does not run on '{site.Name}', and is not mapped at the server level";

    // =============================================================================================
    //  AUDIT-005 - site folders every account can write into
    // =============================================================================================

    private void CheckWritableFolders(AuditReport report)
    {
        var writable = Subjects
            .Where(site => site.Root.Exists && site.Root.BroadWriters.Count > 0)
            .ToArray();

        var unreadable = Subjects
            .Where(site => site.Root.Exists && site.Root.Problem is not null)
            .ToArray();

        if (writable.Length == 0 && unreadable.Length == 0)
        {
            report.Add(new AuditFinding(
                "AUDIT-005", AuditSeverity.Pass,
                _site is null ? "No site folder is writable by every account" : $"The folder of '{_site.Name}' is not writable by every account",
                Data: AuditReport.Fields(("writableSiteFolders", 0))));
            return;
        }

        var items = writable
            .Select(site => $"{site.Name}  ({site.PhysicalPath})  writable by {string.Join(", ", site.Root.BroadWriters)}")
            .Concat(unreadable.Select(site => $"{site.Name}  ({site.PhysicalPath})  permissions could not be read: {site.Root.Problem}"))
            .ToArray();

        report.Add(new AuditFinding(
            "AUDIT-005",
            writable.Length > 0 ? AuditSeverity.Critical : AuditSeverity.Warn,
            (writable.Length > 0, _site) switch
            {
                (true, null) => $"{writable.Length} site folder(s) are writable by every account on this server",
                (true, { } one) => $"The folder of '{one.Name}' is writable by every account on this server",
                (false, null) => $"The permissions on {unreadable.Length} site folder(s) could not be read",
                (false, { } one) => $"The permissions on the folder of '{one.Name}' could not be read"
            },
            "Every application pool identity is a member of Users and IIS_IUSRS while it runs. A folder those groups can write into is a folder every other site's code can write into - which is how a shell in one site becomes a shell in another.",
            "Replace the permissions on each site folder, by hand: remove write for Everyone, Users, Authenticated Users and IIS_IUSRS, give the site's own pool identity read, and give it write only on the folders its application writes to. Check the site after each folder.",
            items,
            AuditReport.Fields(
                ("writableSiteFolders", writable.Select(site => site.Name).ToArray()),
                ("unreadableSiteFolders", unreadable.Select(site => site.Name).ToArray()))));
    }

    // =============================================================================================
    //  AUDIT-006 - a site that answers any host name and serves other sites' folders
    // =============================================================================================

    private void CheckCatchAllSites(AuditReport report)
    {
        var found = false;

        foreach (var site in _facts.Sites)
        {
            if (!AnswersAnyHostName(site))
            {
                continue;
            }

            var contained = _facts.Sites
                .Where(other => !ReferenceEquals(other, site) && AuditPrimitives.IsInside(site.PhysicalPath, other.PhysicalPath))
                .ToArray();

            // Seen from one site: every site it contains when it is the one that answers any host name, and only
            // itself when another such site contains it.
            var aboutAnother = _site is not null && !IsTheSite(site);
            if (aboutAnother)
            {
                contained = [.. contained.Where(IsTheSite)];
            }

            if (contained.Length == 0)
            {
                continue;
            }

            found = true;
            var running = string.Equals(site.State, "Started", StringComparison.OrdinalIgnoreCase);

            report.Add(new AuditFinding(
                $"AUDIT-006.{site.Name}",
                running ? AuditSeverity.Critical : AuditSeverity.Warn,
                aboutAnother
                    ? $"'{site.Name}' answers any host name, and its folder contains the folder of '{_site!.Name}'"
                    : $"'{site.Name}' answers any host name, and its folder contains {contained.Length} other site(s)",
                (running
                    ? "Any request to this server's address reaches this site, and every file below its folder is reachable through it - including the folders of the sites listed. Stopping one of those sites does not take its files off the internet while this one runs."
                    : "This site is stopped, so nothing is reachable through it today. The moment it starts, every file below its folder - including the folders of the sites listed - is reachable at this server's address.") +
                $" Its folder is {site.PhysicalPath}.",
                "Give this site a folder of its own that contains no other site, or remove its binding that has no host name. By hand.",
                [.. contained.Select(other => $"{other.Name}  ({other.PhysicalPath})")],
                AuditReport.Fields(
                    ("site", site.Name),
                    ("state", site.State),
                    ("containedSites", contained.Select(other => other.Name).ToArray()))));
        }

        if (!found)
        {
            report.Add(new AuditFinding(
                "AUDIT-006", AuditSeverity.Pass,
                _site is null ? "No site that answers any host name contains another site's folder"
                : AnswersAnyHostName(_site) ? $"'{_site.Name}' answers any host name, but its folder contains no other site, and no such site contains it"
                : $"No site that answers any host name contains the folder of '{_site.Name}'"));
        }
    }

    // =============================================================================================
    //  AUDIT-007 - web roots overlapping FTP folders
    // =============================================================================================

    private void CheckFtpRoots(AuditReport report)
    {
        var ftpSites = _facts.Sites.Where(site => site.HasFtpBinding).ToArray();
        if (ftpSites.Length == 0)
        {
            report.Add(new AuditFinding("AUDIT-007", AuditSeverity.Info, "No IIS site has an FTP binding"));
            return;
        }

        var webSites = _facts.Sites.Where(site => site.HasWebBinding).ToArray();
        var ftpPaths = ftpSites.SelectMany(site => (site.FtpVirtualDirectoryPaths ?? [])
            .Prepend(site.PhysicalPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(path => (site.Name, Path: path))).ToArray();
        var items = new List<string>();
        foreach (var web in webSites)
        {
            foreach (var (ftpSite, ftpPath) in ftpPaths)
            {
                // Seen from one site, a pair counts when the site is on either side of it.
                if (_site is not null && !IsTheSite(web) && !SameName(ftpSite, _site.Name))
                {
                    continue;
                }

                if (AuditPrimitives.IsInside(ftpPath, web.PhysicalPath))
                {
                    items.Add($"Web root for {web.Name}  ({web.PhysicalPath})  is inside an FTP folder for {ftpSite}  ({ftpPath})");
                }
                else if (AuditPrimitives.IsInside(web.PhysicalPath, ftpPath))
                {
                    items.Add($"FTP folder for {ftpSite}  ({ftpPath})  is inside the web root for {web.Name}  ({web.PhysicalPath})");
                }
                else if (AuditPrimitives.IsSameFolder(web.PhysicalPath, ftpPath))
                {
                    items.Add($"Web root for {web.Name}  ({web.PhysicalPath})  shares a folder with FTP site {ftpSite}  ({ftpPath})");
                }
            }
        }

        var hasOverlap = items.Count > 0;
        var unreadable = ftpSites.Where(site => site.FtpVirtualDirectoryPaths is null ||
                                              site.FtpVirtualDirectoryPaths.Any(string.IsNullOrWhiteSpace) ||
                                              string.IsNullOrWhiteSpace(site.PhysicalPath));
        if (webSites.Length > 0)
        {
            // An FTP site whose folders are unknown may overlap any web root, and a web root that is unknown may overlap
            // any FTP folder: seen from one site, either concerns it when it is on the other side, or is the site.
            items.AddRange(unreadable
                .Where(site => _site is null || _site.HasWebBinding || IsTheSite(site))
                .Select(site => $"could not determine every FTP folder for {site.Name}"));
            items.AddRange(webSites.Where(site => string.IsNullOrWhiteSpace(site.PhysicalPath))
                .Where(site => _site is null || _site.HasFtpBinding || IsTheSite(site))
                .Select(site => $"could not determine the web root for {site.Name}"));
        }

        if (items.Count == 0)
        {
            report.Add(new AuditFinding(
                "AUDIT-007", AuditSeverity.Pass,
                _site is null ? "No HTTP/HTTPS site root overlaps an FTP folder"
                : _site.HasWebBinding || !_site.HasFtpBinding ? $"The folder of '{_site.Name}' overlaps no FTP folder"
                : $"The FTP folders of '{_site.Name}' overlap no web root"));
            return;
        }

        report.Add(new AuditFinding(
            "AUDIT-007",
            AuditSeverity.Warn,
            (hasOverlap, _site) switch
            {
                (true, null) => "HTTP/HTTPS site roots overlap FTP folders",
                (true, { } one) => $"Web and FTP folders overlap at '{one.Name}'",
                (false, null) => "FTP and web folders could not all be checked for overlap",
                (false, { } one) => $"Whether '{one.Name}' overlaps web or FTP folders could not all be checked"
            },
            "An FTP account may be able to write files that IIS serves or executes. IIS can execute them as the site's application pool identity, which may have administrator rights.",
            "Separate the web and FTP folders so they do not overlap, or confirm by hand that FTP user isolation keeps every FTP account out of the served folder. Check any unknown paths by hand.",
            items));
    }

    // =============================================================================================
    //  AUDIT-008 - passwords kept or sent in a form that gives them away (ADR 0013, amendment 5)
    // =============================================================================================

    private void CheckPasswordForms(AuditReport report)
    {
        var windows = _facts.Windows;
        var clearText = WindowsSecurityRules.ClearTextPasswords(windows);
        var lmHashes = WindowsSecurityRules.StoresLmHashes(windows);
        var ntlmV1 = WindowsSecurityRules.SendsLmOrNtlmV1(windows);
        var data = AuditReport.Fields(
            ("build", windows.Build),
            ("wdigestUseLogonCredential", windows.WDigestUseLogonCredential.Value),
            ("noLmHash", windows.NoLmHash.Value),
            ("lmCompatibilityLevel", windows.LmCompatibilityLevel.Value),
            ("clearTextPasswords", clearText),
            ("lmHashesStored", lmHashes),
            ("sendsLmOrNtlmV1", ntlmV1));

        var items = new List<string>();
        var remedies = new List<string>();
        if (clearText == true)
        {
            items.Add(windows.WDigestUseLogonCredential.Value is null
                ? $"WDigest UseLogonCredential is not set, and on Windows build {windows.Build} that keeps clear-text passwords in memory"
                : $"{windows.WDigestUseLogonCredential.Describe("WDigest UseLogonCredential")}: clear-text passwords are kept in memory");
            remedies.Add(@"Set UseLogonCredential to 0 under HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest, by hand. Few applications still need it and attackers turn it on after a compromise, so find out who did, and change the password of every account that signed in to this server while it was on: each one was kept in clear text.");
        }

        if (lmHashes == true)
        {
            items.Add($"{windows.NoLmHash.Describe("NoLMHash")}: Windows stores the LM hash of every new password");
            remedies.Add(@"Set NoLMHash to 1 under HKLM\SYSTEM\CurrentControlSet\Control\Lsa, by hand. An LM hash already stored goes away only when its password is changed.");
        }

        if (ntlmV1 == true)
        {
            items.Add($"{windows.LmCompatibilityLevel.Describe("LmCompatibilityLevel")}: Windows sends LM or NTLMv1 responses when it signs in to another computer");
            remedies.Add(@"Set LmCompatibilityLevel to 5 under HKLM\SYSTEM\CurrentControlSet\Control\Lsa, by hand, after checking that no old device or application still needs LM or NTLMv1. 5 is what Microsoft's security baselines set; 3, the default, is the least that sends NTLMv2 only.");
        }

        var unknown = new[]
        {
            (clearText, windows.WDigestUseLogonCredential, "WDigest UseLogonCredential"),
            (lmHashes, windows.NoLmHash, "NoLMHash"),
            (ntlmV1, windows.LmCompatibilityLevel, "LmCompatibilityLevel")
        }.Where(setting => setting.Item1 is null).Select(setting => setting.Item2.Describe(setting.Item3)).ToArray();
        items.AddRange(unknown);
        if (unknown.Length > 0)
        {
            remedies.Add("Check by hand, in an administrator's regedit, the settings the audit could not read, and rerun it.");
        }

        if (items.Count == 0)
        {
            report.Add(new AuditFinding(
                "AUDIT-008", AuditSeverity.Pass, "Windows keeps and sends passwords only in their strong forms",
                "WDigest keeps no clear-text password, no LM hash is stored, and Windows sends NTLMv2 only.",
                Data: data));
            return;
        }

        var weak = clearText == true || lmHashes == true || ntlmV1 == true;
        var detail = new List<string>();
        if (clearText == true)
        {
            detail.Add("Code that runs as an administrator - a web shell in a pool with administrator rights, for one - reads what Windows keeps in memory, and with WDigest on that includes the clear-text password of every account that signs in while it is on. Attackers turn it on after a compromise to collect them at the next sign-in.");
        }

        if (lmHashes == true || ntlmV1 == true)
        {
            detail.Add("An LM hash, or an LM or NTLMv1 response taken off the network, is cracked in minutes.");
        }

        if (unknown.Length > 0)
        {
            detail.Add("A setting that could not be read is not a strong one: the audit cannot say what Windows does with it.");
        }

        report.Add(new AuditFinding(
            "AUDIT-008",
            clearText == true ? AuditSeverity.Critical : AuditSeverity.Warn,
            clearText == true ? "Windows keeps the password of everyone who signs in, in clear text in memory"
                : weak ? "Windows keeps or sends passwords in a form that can be cracked"
                : "Some of the settings that decide how Windows keeps passwords could not be read",
            string.Join(" ", detail),
            string.Join(" ", remedies),
            items,
            data));
    }

    // =============================================================================================
    //  AUDIT-009 - old protocols the server still accepts (ADR 0013, amendment 5)
    // =============================================================================================

    private void CheckOldProtocols(AuditReport report)
    {
        var windows = _facts.Windows;
        var smb1 = WindowsSecurityRules.Smb1ServerOn(windows);
        var ssl30 = WindowsSecurityRules.AcceptsSsl30(windows);
        var tls10 = WindowsSecurityRules.AcceptsTls10(windows);
        var tls11 = WindowsSecurityRules.AcceptsTls11(windows);
        var data = AuditReport.Fields(
            ("build", windows.Build),
            ("smb1Server", smb1),
            ("ssl30", ssl30),
            ("tls10", tls10),
            ("tls11", tls11));

        var items = new List<string>();
        if (smb1 == true)
        {
            items.Add("SMB 1: the server is installed and on");
        }
        else if (smb1 is null)
        {
            items.Add("SMB 1: " + (windows.Smb1Driver.Readable
                ? windows.Smb1Server.Describe("the SMB1 value of the server service")
                : windows.Smb1Driver.Describe("the SMB 1 server's driver")));
        }

        foreach (var (name, protocol, accepted) in new[]
                 {
                     ("SSL 3.0", windows.Ssl30, ssl30),
                     ("TLS 1.0", windows.Tls10, tls10),
                     ("TLS 1.1", windows.Tls11, tls11)
                 })
        {
            if (accepted == false)
            {
                continue;
            }

            items.Add(accepted == true
                ? protocol.Enabled.Value is null && protocol.DisabledByDefault.Value is null
                    ? $"{name}: Windows accepts it for https - nothing is set, so the default of this Windows applies"
                    : $"{name}: Windows accepts it for https ({protocol.Enabled.Describe("Enabled")}, {protocol.DisabledByDefault.Describe("DisabledByDefault")})"
                : !protocol.Enabled.Readable || !protocol.DisabledByDefault.Readable
                    ? $"{name}: {(protocol.Enabled.Readable ? protocol.DisabledByDefault.Describe("DisabledByDefault") : protocol.Enabled.Describe("Enabled"))}"
                : protocol.Enabled.Value is null && protocol.DisabledByDefault.Value is null
                    ? $"{name}: nothing is set, and Microsoft's table of defaults does not cover Windows build {windows.Build}"
                    : $"{name}: {protocol.Enabled.Describe("Enabled")}, {protocol.DisabledByDefault.Describe("DisabledByDefault")} - whether Windows accepts it depends on the value that is not set");
        }

        if (items.Count == 0)
        {
            report.Add(new AuditFinding(
                "AUDIT-009", AuditSeverity.Pass, "The server accepts none of SMB 1, SSL 3.0, TLS 1.0 and TLS 1.1",
                Data: data));
            return;
        }

        var accepts = smb1 == true || ssl30 == true || tls10 == true || tls11 == true;
        var remedies = new List<string>();
        if (smb1 == true)
        {
            remedies.Add("Find out who still uses SMB 1 before removing it: old printers, scanners and storage often do. Set-SmbServerConfiguration -AuditSmb1Access $true makes Windows write event 3000 in Microsoft-Windows-SMBServer/Audit for each client that uses it. Then remove it by hand - the FS-SMB1 feature - and restart Windows.");
        }

        if (ssl30 == true || tls10 == true || tls11 == true)
        {
            remedies.Add(@"Find out who still uses the old versions before turning them off: for a week, log the CRYPT_PROTOCOL server variable as a custom field of each site's IIS log. Then, by hand, set Enabled to 0 under HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\<version>\Server and restart Windows, which reads these keys only when it starts.");
        }

        if (smb1 is null || ssl30 is null || tls10 is null || tls11 is null)
        {
            remedies.Add("Check by hand what the audit could not tell - Get-SmbServerConfiguration shows SMB 1 - and rerun the audit.");
        }

        var detail = new List<string>();
        if (smb1 is not false)
        {
            detail.Add("SMB 1 is the protocol the worms of 2017 spread through, and Microsoft has deprecated it.");
        }

        if (ssl30 is not false || tls10 is not false || tls11 is not false)
        {
            detail.Add("SSL 3.0, TLS 1.0 and TLS 1.1 have known attacks and no current browser needs them: what still uses them is an old client, and that is what turning them off can break. " +
                       "This reads what Windows allows when it starts; IIS can also turn TLS 1.0 and 1.1 off for a single https binding.");
        }

        detail.Add("It reads what the server accepts, not who can reach it: a firewall rule that closes a port does not turn a protocol off.");

        report.Add(new AuditFinding(
            "AUDIT-009",
            AuditSeverity.Warn,
            accepts ? "The server still accepts old protocols" : "Whether the server accepts old protocols could not all be checked",
            string.Join(" ", detail),
            string.Join(" ", remedies),
            items,
            data));
    }

    // =============================================================================================
    //  AUDIT-010 - whether the process that holds the passwords is protected (ADR 0013, amendment 5)
    // =============================================================================================

    private void CheckLsaProtection(AuditReport report)
    {
        var windows = _facts.Windows;
        var protectedLsa = WindowsSecurityRules.LsaProtected(windows);
        var data = AuditReport.Fields(("build", windows.Build), ("runAsPpl", windows.RunAsPpl.Value), ("lsaProtected", protectedLsa));
        var unenforced = windows.RunAsPpl is { Value: 2 } && protectedLsa == false;
        var item = unenforced
            ? $"RunAsPPL = 2, which Windows enforces only from Windows 11 22H2 (build {WindowsSecurityRules.PplWithoutFirmware}); this is build {windows.Build}"
            : windows.RunAsPpl.Describe("RunAsPPL");
        const string Detail =
            "With LSA protection, code that runs as an administrator cannot read the memory of the process that holds the passwords unless it is signed for it, which stops the commonest way passwords are taken from a compromised server. Without it, any code with administrator rights can. " +
            "This reads the setting Windows applies when it starts: one made since the last restart is not in force yet, and event 12 from Wininit in the System log says whether LSASS runs protected now.";

        if (protectedLsa == true)
        {
            report.Add(new AuditFinding(
                "AUDIT-010", AuditSeverity.Pass, "LSA protection is set to start with Windows", Detail, Items: [item], Data: data));
            return;
        }

        report.Add(new AuditFinding(
            "AUDIT-010",
            protectedLsa is null ? AuditSeverity.Warn : AuditSeverity.Info,
            protectedLsa is null ? "Whether LSA protection is set could not be read"
                : unenforced ? "LSA protection is set with a value this Windows does not enforce"
                : "LSA protection is not set to start with Windows",
            Detail,
            "Test it first in audit mode: set AuditLevel to 8 under HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\LSASS.exe, restart, and read events 3065 and 3066 in Microsoft-Windows-CodeIntegrity/Operational, which name each plug-in or driver that would stop loading. " +
            @"Then, by hand, set RunAsPPL to 1 under HKLM\SYSTEM\CurrentControlSet\Control\Lsa and restart Windows. On a computer with UEFI and Secure Boot, 1 also keeps the setting in a firmware variable, so turning it off later takes more than the registry.",
            [item],
            data));
    }

    // =============================================================================================
    //  AUDIT-011 - one application pool for several sites (ADR 0013, amendment 6)
    // =============================================================================================

    /// <remarks>
    /// The pool of a site is the pool of its root application, the one <see cref="AuditSite.ApplicationPool"/>
    /// names. Only sites with an HTTP or HTTPS binding count, because an FTP site runs no code in its pool; a
    /// stopped site counts, because it shares the pool again the moment it starts.
    /// </remarks>
    private void CheckSharedPools(AuditReport report)
    {
        if (SitePoolMissing)
        {
            report.Add(PoolNotFound("AUDIT-011", "whether other sites share it"));
            return;
        }

        const string Detail =
            "Sites in one application pool run as one identity, in the same worker processes. Code that runs in one of them - a web shell dropped into any of them - can read and change the files of the others, and no folder permission can keep them apart.";
        const string Remedy =
            "Give each site an application pool of its own, by hand, one site at a time: create a pool that runs as ApplicationPoolIdentity, give the new pool's identity read on the site's folder and write only where the application writes, move the site's root application into the pool, and check the site after each move.";

        var shared = _facts.Sites
            .Where(site => site.HasWebBinding && !string.IsNullOrWhiteSpace(site.ApplicationPool))
            .GroupBy(site => site.ApplicationPool, StringComparer.OrdinalIgnoreCase)
            .Where(group => group.Count() > 1)
            .ToArray();

        if (_site is not null)
        {
            var others = _site.HasWebBinding
                ? shared.FirstOrDefault(group => SameName(group.Key, _site.ApplicationPool))?.Where(other => !IsTheSite(other)).ToArray() ?? []
                : [];

            report.Add(others.Length == 0
                ? new AuditFinding(
                    "AUDIT-011", AuditSeverity.Pass,
                    _site.HasWebBinding
                        ? $"'{_site.Name}' has an application pool of its own"
                        : $"'{_site.Name}' has no HTTP or HTTPS binding, so no code of it runs in a pool",
                    Data: AuditReport.Fields(("site", _site.Name), ("sharesPoolWith", Array.Empty<string>())))
                : new AuditFinding(
                    "AUDIT-011", AuditSeverity.Warn,
                    $"'{_site.Name}' shares its application pool with {others.Length} other site(s)",
                    $"{Detail} Its pool is '{_site.ApplicationPool}'.",
                    Remedy,
                    [.. others.Select(other => $"{other.Name}  ({other.PhysicalPath})")],
                    AuditReport.Fields(("site", _site.Name), ("sharesPoolWith", others.Select(other => other.Name).ToArray()))));
            return;
        }

        if (shared.Length == 0)
        {
            report.Add(new AuditFinding(
                "AUDIT-011", AuditSeverity.Pass, "Every web site has an application pool of its own",
                Data: AuditReport.Fields(("sharedPools", 0))));
            return;
        }

        report.Add(new AuditFinding(
            "AUDIT-011", AuditSeverity.Warn,
            $"{shared.Length} application pool(s) serve more than one site",
            Detail,
            Remedy,
            [.. shared.Select(group => $"{group.Key}  serves {group.Count()} sites: {Names([.. group.Select(site => site.Name)])}")],
            AuditReport.Fields(("sharedPools", shared.Select(group => group.Key).ToArray()))));
    }

    /// <summary>A short list of names for one line: three, and how many more.</summary>
    private static string Names(IReadOnlyList<string> names) => names.Count switch
    {
        <= 3 => string.Join(", ", names),
        _ => $"{string.Join(", ", names.Take(3))} and {names.Count - 3} more"
    };

    /// <summary>
    /// An HTTP or HTTPS binding with no host name: the site that answers requests addressed to the
    /// server's IP, or to any name that no other binding claims.
    /// </summary>
    private static bool AnswersAnyHostName(AuditSite site) =>
        site.Bindings.Any(binding =>
            AuditPrimitives.IsWebBinding(binding) &&
            string.IsNullOrEmpty(binding.HostHeader) &&
            !binding.IsLoopback);

    private static bool IsIdentity(AuditPool pool, string identity) =>
        string.Equals(pool.IdentityType, identity, StringComparison.OrdinalIgnoreCase);

    private static string Describe(AuditPool pool) =>
        IsIdentity(pool, "SpecificUser") ? $"{pool.UserName}, a local administrator" : pool.IdentityType;

    private string SitesOf(string pool)
    {
        var names = _facts.Sites
            .Where(site => string.Equals(site.ApplicationPool, pool, StringComparison.OrdinalIgnoreCase))
            .Select(site => site.Name)
            .ToArray();

        return names.Length == 0 ? "no site's root application" : Names(names);
    }
}
