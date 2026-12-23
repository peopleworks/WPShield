using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using WPShield.Cli.Audit;
using WPShield.Evidence;
using static WPShield.Cli.Audit.AuditText;

namespace WPShield.Cli;

/// <summary>
/// <c>wpshield audit</c> - a read-only posture audit of the IIS host: the configuration that decides
/// whether one compromised site stays one compromised site.
/// </summary>
internal static class AuditCommand
{
    public const int ExitClean = 0;
    public const int ExitIncomplete = 1;
    public const int ExitCritical = 2;

    public const string Help = """
        wpshield audit - read-only posture audit of this IIS server. Reports the configuration that
        lets one compromised site take over the rest. Changes nothing.

        Usage: wpshield audit [--site <name>] [--output report.jsonl] [--store <file>]

          --site <name>     Look from one IIS site, as IIS names it: its pool, its folder, its PHP,
                            the sites that serve its files and the FTP folders it overlaps, with the
                            server settings it runs under. 'wpshield setup' ends with this. It
                            records nothing: one site is not the server's posture.
          --output <file>   Optional JSON Lines report, in the same envelope the gateway log, the
                            preflight and the triage tool use.
          --store <file>    The evidence store the summary is recorded in. Default
                            %ProgramData%\WPShield\evidence\wpshield-evidence.db. Not with --site.

        What it checks:
          AUDIT-001   It could look: running elevated, and IIS readable. When it could not, it says
                      so rather than printing a clean report.
          AUDIT-002   Application pools that run as LocalSystem, or as an account in the local
                      Administrators group. A web shell in any of their sites runs as an
                      administrator of the server.
          AUDIT-003   Pools that share NetworkService or LocalService, so no permission can keep
                      one of their sites out of another's files.
          AUDIT-004   PHP mappings at server and site level, including the WordPress sites that
                      need to keep PHP.
          AUDIT-005   Site folders that Everyone, Users, Authenticated Users or IIS_IUSRS can write
                      into - checked by SID, so it works on a Spanish Windows too.
          AUDIT-006   A site that answers any host name while its folder contains other sites'
                      folders: stopping one of those sites does not take its files offline.
          AUDIT-007   Web roots that share a folder with FTP, contain an FTP folder, or sit inside one.
          AUDIT-008   How Windows keeps and sends passwords: WDigest clear-text passwords in memory,
                      LM hashes, LM and NTLMv1 responses. Read from the registry.
          AUDIT-009   Old protocols the server still accepts: SMB 1, SSL 3.0, TLS 1.0 and TLS 1.1.
          AUDIT-010   Whether the process that holds the passwords is protected (LSA protection).
                      A value that is not set is judged by the default of this Windows build.
          AUDIT-011   Application pools that serve more than one web site: those sites run as one
                      identity, and no folder permission can keep them out of each other's files.

        It never repairs. Every remedy it prints is a change you make by hand, one pool or one site
        at a time, looking at the site while it happens. It reads the account a pool runs as, never
        the password stored beside it.

        Its one write is to WPShield itself: a summary of the run (finding IDs, severities and counts,
        never names) is recorded in WPShield's evidence store as a posture snapshot (ADR 0013), so
        'wpshield host posture' and the command center can show the progress. That is not a change
        to this server. When the store cannot be opened, the audit still runs and says the summary
        was not recorded.

        Run it elevated. Without elevation the answers come out optimistic, and that is reported as
        AUDIT-001 rather than hidden.

        Exit codes:
          0   no critical finding
          1   it could not look: not elevated, IIS unreadable, or an argument was wrong
          2   at least one critical finding
        """;

    private static readonly string[] KnownOptions = ["--output", "--store", "--site"];

    /// <summary>
    /// Why a run seen from one site is never recorded: it would replace the server's posture with a reading that
    /// looked at a fraction of it.
    /// </summary>
    internal static readonly PostureRecord OneSite =
        new(false, "it looked at one site, and one site is not a reading of the server's posture. 'wpshield audit' without --site records one.");

    public static int Run(CliOptions arguments, TextWriter output) =>
        Run(arguments, output, AuditFactsReader.Read,
            (report, facts, path) => RecordPosture(report, facts, path, EvidenceAccess.IsElevated()), EvidenceStore.DefaultPath);

    /// <param name="record">Records the posture summary; returns <see langword="null"/> when it was recorded, or why not.</param>
    internal static int Run(CliOptions arguments, TextWriter output, Func<AuditFacts> read,
        Func<AuditReport, AuditFacts, string, string?> record, string defaultStore)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(output);

        arguments.RejectUnknown(KnownOptions);
        var siteName = SiteName(arguments);
        var store = AttacksCommand.StorePath(arguments, defaultStore);

        var facts = read();
        var site = siteName is null ? null : Resolve(facts, siteName);
        var report = new AuditRunner(facts, site).Run();

        // The site as IIS names it once it was found, and as it was asked for when IIS could not be read.
        var shown = site?.Name ?? siteName;

        // A run seen from one site never reaches the store, whatever it found.
        Render(report, output,
            siteName is not null ? OneSite
            : record(report, facts, store) is { } notRecorded ? new PostureRecord(false, notRecorded) : new PostureRecord(true, null),
            shown);

        var reportPath = arguments.Get("--output");
        if (!string.IsNullOrWhiteSpace(reportPath))
        {
            WriteJsonLines(report, reportPath, output, shown);
        }

        return ExitCode(report);
    }

    /// <summary>The site named by <c>--site</c>, or <see langword="null"/> for the whole server.</summary>
    private static string? SiteName(CliOptions arguments)
    {
        if (!arguments.Has("--site"))
        {
            return null;
        }

        var name = arguments.Get("--site")?.Trim();
        if (string.IsNullOrEmpty(name))
        {
            throw new CliArgumentException("--site needs the name of one IIS site, as IIS names it. 'wpshield preflight' lists them.");
        }

        return arguments.Has("--store")
            ? throw new CliArgumentException("--store has no use with --site: a run for one site records nothing.")
            : name;
    }

    /// <summary>
    /// The named site among those the audit read. When IIS could not be read there is nothing to find it in, and the
    /// audit says so as AUDIT-001 rather than as a name it does not know.
    /// </summary>
    internal static AuditSite? Resolve(AuditFacts facts, string siteName)
    {
        ArgumentNullException.ThrowIfNull(facts);

        if (!facts.IisReadable)
        {
            return null;
        }

        return facts.Sites.FirstOrDefault(candidate => string.Equals(candidate.Name, siteName, StringComparison.OrdinalIgnoreCase))
            ?? throw new CliArgumentException($"No IIS site named '{Printable(siteName)}'. Run 'wpshield preflight' to list them.");
    }

    internal static int ExitCode(AuditReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        if (!report.Complete)
        {
            return ExitIncomplete;
        }

        return report.Criticals.Count > 0 ? ExitCritical : ExitClean;
    }

    /// <summary>Whether the posture summary reached WPShield's evidence store, and why not.</summary>
    internal sealed record PostureRecord(bool Recorded, string? Reason);

    /// <summary>
    /// Records one posture snapshot (ADR 0013) in WPShield's own evidence store: finding IDs, severities and counts,
    /// never names. The store is opened the way a settings change opens it - never created, never migrated.
    /// </summary>
    internal static string? RecordPosture(AuditReport report, AuditFacts facts, string path, bool elevated)
    {
        // An incomplete run must not become the latest posture: it would replace a real reading with "nobody could look".
        if (!report.Complete) return "the audit could not look at everything, so its summary is not a posture reading.";
        try
        {
            using var store = EvidenceAccess.OpenForSettings(path, elevated);
            new HostFactsWriter(store).Write(Host.HostIisFacts.Posture(report, facts, "audit", DateTimeOffset.UtcNow));
            return null;
        }
        catch (EvidenceAccessException exception)
        {
            return exception.Message;
        }
        catch (Exception exception) when (exception is SqliteException or IOException or UnauthorizedAccessException)
        {
            return $"{exception.GetType().Name}: {NetworkMonitorCommand.ConsoleLabel(exception.Message)}";
        }
    }

    /// <param name="site">The site the run was seen from, or <see langword="null"/> for the whole server.</param>
    internal static void Render(AuditReport report, TextWriter output, PostureRecord? recorded = null, string? site = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(output);

        output.WriteLine();
        output.WriteLine("WPShield audit - read-only. No IIS setting, pool, permission, service or firewall rule is changed.");
        output.WriteLine($"Host: {Environment.MachineName}    {DateTimeOffset.UtcNow.ToString("u", CultureInfo.InvariantCulture)}");
        if (site is not null)
        {
            output.WriteLine($"Site: {Printable(site)}    what concerns this site, and the server settings it runs under");
        }

        output.WriteLine();

        foreach (var finding in report.Findings)
        {
            output.WriteLine($"  {Label(finding.Severity).PadRight(9)}{finding.Id}  {Printable(finding.Title)}");

            if (!string.IsNullOrWhiteSpace(finding.Detail))
            {
                output.WriteLine($"           {Printable(finding.Detail)}");
            }

            WriteItems(finding.Items, output);
        }

        output.WriteLine();
        output.WriteLine("================================================================================");
        output.WriteLine(Summary(report));
        output.WriteLine("================================================================================");

        // Every warning and critical finding carries a remedy, printed together at the end so that
        // the list of things to do can be read on its own.
        foreach (var finding in report.Findings.Where(finding =>
                     finding.Severity is AuditSeverity.Critical or AuditSeverity.Warn))
        {
            output.WriteLine($"  {finding.Id}  {Printable(finding.Title)}");
            if (!string.IsNullOrWhiteSpace(finding.Remedy))
            {
                output.WriteLine($"        {Printable(finding.Remedy)}");
            }
        }

        output.WriteLine();
        output.WriteLine("Nothing on this server was changed.");
        if (recorded is { Recorded: true })
            output.WriteLine("A summary was recorded in WPShield's evidence store (finding IDs and counts, no names).");
        else if (recorded is { Reason: { } reason })
            output.WriteLine($"The summary was not recorded in WPShield's evidence store: {Printable(reason)}");
    }

    private static string Summary(AuditReport report)
    {
        if (!report.Complete)
        {
            return " INCOMPLETE. The audit could not look at everything; the findings below say what it could not read.";
        }

        return report.Criticals.Count > 0
            ? $" {report.Criticals.Count} critical finding(s), {report.Warnings.Count} warning(s)."
            : $" No critical finding. {report.Warnings.Count} warning(s).";
    }

    private static string Label(AuditSeverity severity) => severity switch
    {
        AuditSeverity.Critical => "CRITICAL",
        AuditSeverity.Warn => "WARN",
        AuditSeverity.Info => "INFO",
        _ => "PASS"
    };

    private static void WriteItems(IReadOnlyList<string>? items, TextWriter output)
    {
        if (items is null || items.Count == 0)
        {
            return;
        }

        foreach (var item in items.Take(AuditRunner.ListLimit))
        {
            output.WriteLine($"             - {Printable(item)}");
        }

        if (items.Count > AuditRunner.ListLimit)
        {
            output.WriteLine($"             ... and {items.Count - AuditRunner.ListLimit} more (all of them are in the --output report).");
        }
    }

    /// <summary>
    /// The JSON Lines report, in the envelope the gateway log, the preflight and the triage tool share.
    /// </summary>
    /// <param name="site">The site the run was seen from: every line carries it, so a report read later says which view it is.</param>
    internal static void WriteJsonLines(AuditReport report, string path, TextWriter console, string? site = null)
    {
        try
        {
            var directory = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            using var writer = new StreamWriter(path, append: false);
            var timestamp = DateTimeOffset.UtcNow;

            foreach (var finding in report.Findings)
            {
                var state = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["CheckId"] = finding.Id,
                    ["Severity"] = finding.Severity.ToString(),
                    ["Title"] = finding.Title
                };

                // Not "Site": a finding's data has a "site" of its own, which seen from one site can be another
                // one - the catch-all site over it - and PowerShell's ConvertFrom-Json refuses keys that differ
                // only by case.
                if (site is not null) { state["SeenFrom"] = site; }
                if (!string.IsNullOrWhiteSpace(finding.Detail)) { state["Detail"] = finding.Detail; }
                if (!string.IsNullOrWhiteSpace(finding.Remedy)) { state["Remedy"] = finding.Remedy; }
                if (finding.Items is { Count: > 0 }) { state["Items"] = finding.Items; }

                if (finding.Data is not null)
                {
                    foreach (var pair in finding.Data)
                    {
                        state[pair.Key] = pair.Value;
                    }
                }

                var entry = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["timestamp"] = timestamp,
                    ["level"] = finding.Severity switch
                    {
                        AuditSeverity.Critical => "Error",
                        AuditSeverity.Warn => "Warning",
                        _ => "Information"
                    },
                    ["category"] = "WPShield.Audit",
                    ["message"] = $"{finding.Id} {finding.Title}",
                    ["state"] = state
                };

                writer.WriteLine(JsonSerializer.Serialize(entry));
            }

            console.WriteLine();
            console.WriteLine($"Report written: {Path.GetFullPath(path)}");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            console.WriteLine();
            console.WriteLine($"The report could not be written to {path}: {exception.Message}");
        }
    }
}
