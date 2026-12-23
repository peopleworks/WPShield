using System.Text.Json;
using WPShield.Cli;
using WPShield.Cli.Audit;

namespace WPShield.Cli.Tests.Audit;

/// <summary>
/// What the operator reads: the rendered report, the exit code and the JSON Lines file.
/// </summary>
public sealed class AuditCommandTests
{
    [Fact]
    public void TheReport_SaysItChangedNothing()
    {
        var text = Render(ReportWith(new AuditFinding("AUDIT-002", AuditSeverity.Pass, "No application pool runs with administrator rights")));

        Assert.Contains("read-only", text, StringComparison.Ordinal);
        Assert.Contains("Nothing on this server was changed.", text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Site names and paths come from a server that may be compromised. An escape sequence in one
    /// must not reach the terminal intact.
    /// </summary>
    [Fact]
    public void AnEscapeSequenceInASiteName_NeverReachesTheTerminal()
    {
        const string escape = "\u001b";
        var text = Render(ReportWith(new AuditFinding(
            "AUDIT-005", AuditSeverity.Critical, "1 site folder(s) are writable by every account on this server",
            Remedy: "Replace the permissions by hand.",
            Items: [$"evil{escape}[31m.example  (C:\\sites\\evil)  writable by Everyone (S-1-1-0)"])));

        Assert.DoesNotContain(escape, text, StringComparison.Ordinal);
        Assert.Contains("evil?[31m.example", text, StringComparison.Ordinal);
    }

    [Fact]
    public void ALongList_IsCutAndSaysHowManyMoreThereAre()
    {
        var items = Enumerable.Range(1, AuditRunner.ListLimit + 7).Select(index => $"site-{index}").ToArray();
        var text = Render(ReportWith(new AuditFinding(
            "AUDIT-005", AuditSeverity.Critical, "Writable folders", Remedy: "By hand.", Items: items)));

        Assert.Contains($"site-{AuditRunner.ListLimit}", text, StringComparison.Ordinal);
        Assert.DoesNotContain($"site-{AuditRunner.ListLimit + 1}", text, StringComparison.Ordinal);
        Assert.Contains("and 7 more", text, StringComparison.Ordinal);
    }

    [Fact]
    public void RemediesArePrintedTogetherAtTheEnd()
    {
        var text = Render(ReportWith(new AuditFinding(
            "AUDIT-004", AuditSeverity.Warn, "PHP is mapped for the whole server", Remedy: "Map PHP only on the sites that need it.")));

        var summary = text.IndexOf("warning(s)", StringComparison.Ordinal);
        var remedy = text.IndexOf("Map PHP only on the sites that need it.", StringComparison.Ordinal);
        Assert.True(summary >= 0 && remedy > summary);
    }

    [Fact]
    public void AnIncompleteAudit_SaysSoInsteadOfCountingFindings()
    {
        var report = ReportWith(new AuditFinding("AUDIT-001", AuditSeverity.Critical, "Not running as administrator", Remedy: "Run elevated."));
        report.Complete = false;

        Assert.Contains("INCOMPLETE", Render(report), StringComparison.Ordinal);
        Assert.Equal(AuditCommand.ExitIncomplete, AuditCommand.ExitCode(report));
    }

    [Fact]
    public void TheJsonLinesReport_UsesTheSharedEnvelope()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wpshield-audit-{Guid.NewGuid():N}.jsonl");

        try
        {
            AuditCommand.WriteJsonLines(
                ReportWith(new AuditFinding(
                    "AUDIT-002", AuditSeverity.Critical, "1 application pool(s) run with administrator rights",
                    Remedy: "By hand.", Items: ["blog  runs as Administrator"])),
                path,
                TextWriter.Null);

            using var document = JsonDocument.Parse(File.ReadAllLines(path).Single());
            var root = document.RootElement;

            Assert.Equal("Error", root.GetProperty("level").GetString());
            Assert.Equal("WPShield.Audit", root.GetProperty("category").GetString());
            Assert.Equal("AUDIT-002", root.GetProperty("state").GetProperty("CheckId").GetString());
            Assert.Equal(1, root.GetProperty("state").GetProperty("Items").GetArrayLength());
            Assert.True(root.TryGetProperty("timestamp", out _));
            Assert.True(root.TryGetProperty("message", out _));
        }
        finally
        {
            File.Delete(path);
        }
    }

    // =============================================================================================
    //  --site (ADR 0013, amendment 6)
    // =============================================================================================

    [Fact]
    public void OneSite_NamesTheSiteAndNeverAsksToRecord()
    {
        using var output = new StringWriter();

        var exit = AuditCommand.Run(CliOptions.Parse(["--site", "SHOP"]), output, () => Facts(),
            (_, _, _) => throw new InvalidOperationException("A run for one site asked to record the server's posture."), "unused.db");

        Assert.Equal(AuditCommand.ExitClean, exit);
        Assert.Contains("Site: shop ", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("'shop'", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("The summary was not recorded in WPShield's evidence store: it looked at one site", output.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--site elsewhere", "No IIS site named 'elsewhere'")]
    [InlineData("--site", "--site needs the name of one IIS site")]
    [InlineData("--site shop --store evidence.db", "--store has no use with --site")]
    public void OneSite_ThatCannotBeLookedAt_IsAnArgumentError(string arguments, string expected)
    {
        var exception = Assert.Throws<CliArgumentException>(() => AuditCommand.Run(CliOptions.Parse(arguments.Split(' ')), TextWriter.Null,
            () => Facts(), (_, _, _) => throw new InvalidOperationException("recorded"), "unused.db"));

        Assert.Contains(expected, exception.Message, StringComparison.Ordinal);
    }

    /// <summary>With IIS unreadable there is no list to find the site in: the audit says it could not look, not that the name is wrong.</summary>
    [Fact]
    public void OneSite_WhenIisCannotBeRead_IsIncompleteRatherThanAnUnknownName()
    {
        using var output = new StringWriter();

        var exit = AuditCommand.Run(CliOptions.Parse(["--site", "shop"]), output, () => Facts(readable: false),
            (_, _, _) => throw new InvalidOperationException("recorded"), "unused.db");

        Assert.Equal(AuditCommand.ExitIncomplete, exit);
        Assert.Contains("INCOMPLETE", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void OneSite_TheJsonLinesReportSaysWhichSite()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wpshield-audit-site-{Guid.NewGuid():N}.jsonl");

        try
        {
            AuditCommand.WriteJsonLines(ReportWith(new AuditFinding("AUDIT-005", AuditSeverity.Pass, "The folder of 'shop' is not writable by every account")),
                path, TextWriter.Null, "shop");

            using var document = JsonDocument.Parse(File.ReadAllLines(path).Single());
            Assert.Equal("shop", document.RootElement.GetProperty("state").GetProperty("SeenFrom").GetString());
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static AuditFacts Facts(bool readable = true) => new(
        true, readable, readable ? null : "Access is denied.",
        readable ? [new AuditPool("shop", "Started", "ApplicationPoolIdentity", null, null)] : [],
        readable
            ? [new AuditSite("shop", "Started", @"C:\sites\shop", "shop", [new Preflight.IisBinding("https", "*:443:shop.example")],
                LooksLikeWordPress: true, ExecutesPhp: true, new FolderAccess(true, []), [])]
            : [],
        [], TestWindows.Hardened);

    private static AuditReport ReportWith(params AuditFinding[] findings)
    {
        var report = new AuditReport();
        foreach (var finding in findings)
        {
            report.Add(finding);
        }

        return report;
    }

    private static string Render(AuditReport report)
    {
        using var writer = new StringWriter();
        AuditCommand.Render(report, writer);
        return writer.ToString();
    }
}
