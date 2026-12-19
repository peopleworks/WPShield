using System.Globalization;

namespace WPShield.Cli.Install;

/// <summary>
/// The optional commands that let the service read the IIS configuration and the logs of every site. Printed by the
/// installer and quoted by the deployment guide; <b>WPShield never runs them.</b>
/// </summary>
/// <remarks>
/// <para>
/// One place, because the two copies have to work the first time on somebody's server: a test compares the guide with this
/// list, and the installation test in CI runs exactly these lines on a disposable Windows Server.
/// </para>
/// <para>
/// <b>The folder is not optional once the files are granted.</b> IIS watches its configuration folder while it reads. With
/// the two files and not the folder, the read does not fail: it does not come back (over 100 seconds on Windows Server 2022
/// and 2025). <c>(RD)</c> alone is not enough either.
/// </para>
/// <para>
/// They work in Windows PowerShell 5.1 and in PowerShell 7, by SID, and read the site list from the file rather than through
/// the WebAdministration module, which PowerShell 7 loads in another process.
/// </para>
/// </remarks>
internal static class IisReadGrants
{
    public static IReadOnlyList<string> Commands { get; } = Array.AsReadOnly<string>(
    [
        """$wpSid = ([System.Security.Principal.NTAccount]'NT SERVICE\WPShield').Translate([System.Security.Principal.SecurityIdentifier]).Value""",
        """$wpConfig = "$env:windir\System32\inetsrv\config" """.TrimEnd(),
        """icacls $wpConfig /grant "*${wpSid}:(RX)" """.TrimEnd(),
        """icacls "$wpConfig\applicationHost.config" /grant "*${wpSid}:(R)" """.TrimEnd(),
        """icacls "$wpConfig\redirection.config" /grant "*${wpSid}:(R)" """.TrimEnd(),
        """$wpSites = ([xml](Get-Content "$wpConfig\applicationHost.config" -Raw)).configuration.'system.applicationHost'.sites""",
        """$wpDefault = if ($wpSites.siteDefaults.logFile.directory) { $wpSites.siteDefaults.logFile.directory } else { '%SystemDrive%\inetpub\logs\LogFiles' }""",
        """$wpFolders = foreach ($site in $wpSites.site) { $root = if ($site.logFile.directory) { $site.logFile.directory } else { $wpDefault }; Join-Path ([Environment]::ExpandEnvironmentVariables($root)) "W3SVC$($site.id)" }""",
        """$wpFolders | Where-Object { Test-Path $_ } | ForEach-Object { icacls $_ /grant "*${wpSid}:(OI)(CI)RX" }"""
    ]);

    /// <summary>
    /// The same lines for the log folders of these sites only, without the grants on the IIS configuration, which a service that
    /// knows the sites already has. The folders come from the configuration when the operator runs them: the only thing put into
    /// the text is site IDs, so nothing a name or a path holds can become part of a command.
    /// </summary>
    public static IReadOnlyList<string> ForSites(IEnumerable<long> sites)
    {
        var ids = string.Join(',', sites.Select(id => id.ToString(CultureInfo.InvariantCulture)));
        return
        [
            Commands[0], Commands[1], Commands[5], Commands[6],
            Commands[7].Replace("($site in $wpSites.site)", $"($site in $wpSites.site | Where-Object {{ $_.id -in {ids} }})", StringComparison.Ordinal),
            Commands[8]
        ];
    }
}
