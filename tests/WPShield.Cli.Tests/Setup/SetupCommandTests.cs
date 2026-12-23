using WPShield.Cli.Audit;
using WPShield.Cli.Preflight;
using WPShield.Cli.Tests.Audit;

namespace WPShield.Cli.Tests.Setup;

/// <summary>
/// Where <c>setup</c> decides to write, and the rule that a preview must be reachable before the
/// thing it previews.
/// </summary>
public sealed class SetupCommandTests
{
    [Fact]
    public void An_installed_gateway_decides_where_the_site_table_lives()
    {
        var report = new InstallationReport { ServiceInstalled = true, InstallDirectory = @"D:\Tools\WPShield" };

        Assert.Equal(@"D:\Tools\WPShield", SetupCommand.ResolveInstallDirectory(report, dryRun: false));
        Assert.Equal(@"D:\Tools\WPShield", SetupCommand.ResolveInstallDirectory(report, dryRun: true));
    }

    /// <summary>
    /// Found by running the verb on a machine with nothing installed: the dry run refused, which is
    /// backwards. A preview is most wanted before the install, and the installer already states the
    /// principle for its own - requiring more to read what a tool intends than to let it act makes
    /// the preview harder to reach than the thing it previews.
    /// </summary>
    [Fact]
    public void A_dry_run_works_with_nothing_installed_and_assumes_the_default_path()
    {
        var report = new InstallationReport { ServiceInstalled = false };

        Assert.Equal(
            Install.Installer.DefaultInstallPath,
            SetupCommand.ResolveInstallDirectory(report, dryRun: true));
    }

    [Fact]
    public void A_real_run_with_nothing_installed_refuses_and_points_at_the_dry_run()
    {
        var report = new InstallationReport { ServiceInstalled = false };

        var failure = Assert.Throws<CliArgumentException>(
            () => SetupCommand.ResolveInstallDirectory(report, dryRun: false));

        Assert.Contains("wpshield install --path", failure.Message);
        Assert.Contains("--dry-run", failure.Message);
    }

    /// <summary>The default an install lands on and a preview assumes must be the same string.</summary>
    [Fact]
    public void The_installer_default_and_the_preview_assumption_are_one_constant()
    {
        Assert.Equal(Install.Installer.DefaultInstallPath, new Install.InstallOptions { SourcePath = "x" }.InstallPath);
    }

    // =============================================================================================
    //  The site's audit setup ends with (ADR 0013, amendment 6).
    // =============================================================================================

    [Fact]
    public void The_site_audit_is_the_view_from_that_site_and_is_never_recorded()
    {
        using var output = new StringWriter();

        var report = SetupCommand.RunAudit(SetupSite(), () => FactsWith("example-site", "other-site"), output);

        Assert.NotNull(report);
        Assert.Contains("Site: example-site", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("one site is not a reading of the server's posture", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("'other-site'", output.ToString(), StringComparison.Ordinal);
    }

    /// <summary>
    /// Setup found the site through its own reader. When the audit's reader cannot find it, a report about the whole server
    /// would be read as one about this site: it reports nothing rather than the wrong thing.
    /// </summary>
    [Fact]
    public void A_site_the_audit_cannot_find_gets_no_report_rather_than_the_servers()
    {
        using var output = new StringWriter();

        Assert.Null(SetupCommand.RunAudit(SetupSite(), () => FactsWith("other-site"), output));
        Assert.Equal(string.Empty, output.ToString());
    }

    private static IisSite SetupSite() =>
        new("example-site", "Started", @"C:\sites\example-site", [new IisBinding("https", "*:443:example.test")], []);

    private static AuditFacts FactsWith(params string[] sites) => new(
        true, true, null,
        [.. sites.Select(name => new AuditPool(name, "Started", "ApplicationPoolIdentity", null, null))],
        [.. sites.Select(name => new AuditSite(name, "Started", $@"C:\sites\{name}", name,
            [new IisBinding("https", $"*:443:{name}.example")], LooksLikeWordPress: true, ExecutesPhp: true,
            new FolderAccess(true, []), []))],
        [], TestWindows.Hardened);
}
