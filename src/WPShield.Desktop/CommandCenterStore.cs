using WPShield.Analyst;
using WPShield.Cli;
using WPShield.Cli.Notify;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// The last hour of failed logons. The counts hold Windows and SQL Server logons alike, so each keeps its own coverage:
/// <see cref="HourCoverage"/> is the Windows collector's, <see cref="SqlHourCoverage"/> the SQL Server sensor's.
/// </summary>
internal sealed record CommandLogons(EvidenceSummary LastHour, CoverageReport HourCoverage,
    IReadOnlyList<EvidenceBucket> Week, string? TopNetwork, ActiveDecisions Active, CoverageReport? SqlHourCoverage = null);

internal sealed record CommandWeb(WebSummary Summary, WebSiteWatch Watch, bool Complete, bool HasData);

/// <summary>The last daily review that holds an answer.</summary>
/// <param name="Read">False when the reports could not be read: then whether there is one is unknown.</param>
internal sealed record CommandDailyReview(bool Read, DateTimeOffset? At = null, bool Complete = false);

internal sealed record CommandCenterRead(DateTimeOffset At, CollectorReading Collector, DateTimeOffset? NewestRecord,
    IReadOnlyList<HostFactReading> Facts, CommandLogons Logons, CommandWeb Web,
    IReadOnlyList<HostRestart> Restarts, IReadOnlyList<HealthHour> HealthHistory, IReadOnlyList<PosturePoint> PostureHistory,
    bool AnalystConfigured, CommandDailyReview Daily)
{
    /// <summary>Whether the operator turned the automatic refresh of the web block list on. It says nothing about whether it works.</summary>
    internal bool WebAutomatic { get; init; }

    /// <summary>Remote Desktop logons from an address that failed many times the day before (ADR 0013, amendment 3).</summary>
    internal LogonsAfterFailures? AfterFailures { get; init; }

    /// <summary>The posture reading to show: an incomplete one never hides the complete one before it (ADR 0013, amendment 4).</summary>
    internal PostureReadings? Posture { get; init; }

    /// <summary>Whether the mail signal is leaving (ADR 0017, amendment 2), or <see langword="null"/> when this reader does not look.</summary>
    internal MailSignalReading? Mail { get; init; }

    internal HostFactReading? Fact(string name, string? kind = null) => Facts.FirstOrDefault(f => f.Fact == name && f.Kind == kind);
}

/// <summary>Reads the command center from the same bounded APIs as the CLI and the detailed views.</summary>
/// <param name="mail">Reads the mail signal's own memory, which is not in the store.</param>
internal sealed class CommandCenterStore(string path, Func<bool> elevated, Func<DateTimeOffset, MailSignalReading>? mail = null)
{
    internal CommandCenterRead Read(DateTimeOffset now)
    {
        now = now.ToUniversalTime();
        using var store = EvidenceAccess.OpenReadOnly(path, elevated());
        var evidence = new EvidenceQueries(store);
        var web = new WebEvidenceQueries(store);
        var host = new HostFactsQueries(store);
        var hour = TimeSpan.FromHours(1);
        var hourAgo = now - hour;
        var hourStart = new DateTimeOffset(now.UtcTicks - now.UtcTicks % hour.Ticks, TimeSpan.Zero);
        var end = now.AddMilliseconds(1);

        var active = evidence.ActiveDecisions(now);
        var recent = evidence.Coverage(now - ProtectionStatus.RecentSpan, now)
            .Where(c => c.Source == EvidenceWriter.RawSource).ToArray();
        var collector = ProtectionStatus.Collector(now, active, recent);
        var sources = evidence.TopSources(hourAgo, end, EvidenceQueries.MaxSources);
        var topNetwork = sources.GroupBy(s => s.Network, StringComparer.Ordinal)
            .OrderByDescending(group => group.Sum(s => s.Attempts)).ThenBy(group => group.Key, StringComparer.Ordinal)
            .FirstOrDefault()?.Key;
        var hourCoverage = evidence.Coverage(hourAgo, end);
        var logons = new CommandLogons(evidence.Summary(hourAgo, end),
            CoverageReport.Analyse(hourCoverage, hourAgo, end),
            evidence.Timeline(hourStart.AddDays(-7), hourStart, hour), topNetwork, active,
            CoverageReport.Analyse(hourCoverage, hourAgo, end, EvidenceWriter.SqlServerSource));

        // Start on the last whole hour so the summed request counts have a matching denominator.
        var webFrom = hourStart - hour;
        var summary = web.Summary(webFrom, end);
        var watch = WebSiteWatch.From(store, now);
        var intervals = web.Coverage(webFrom, end);
        var bySource = intervals.ToLookup(c => c.Source, StringComparer.Ordinal);
        // A site with no HTTP binding, one removed from IIS and one nobody has visited leave nothing unrecorded.
        var complete = watch is { Known: true, Read: > 0 } && watch.Read + watch.Count(WebSiteReading.NoRequestsYet) == watch.Total &&
            CoverageReport.Analyse(intervals, webFrom, end, WebEvidenceWriter.SensorSource).State == CoverageReport.Full &&
            watch.Sites.Where(s => s.Reading == WebSiteReading.Read).All(s => WebEvidenceWriter.SiteSource(s.Site.SiteId) is var source &&
                CoverageReport.Analyse(bySource[source].ToArray(), webFrom, end, source).State == CoverageReport.Full);
        var hasWebData = summary.Requests > 0 || summary.Findings > 0 || summary.Observations > 0 ||
            summary.LoginPosts > 0 || summary.XmlrpcPosts > 0 ||
            intervals.Any(c => c.Source != WebEvidenceWriter.SensorSource && c.Status == "collected" && c.To > c.From);
        var webRead = new CommandWeb(summary, watch, complete, hasWebData);

        var facts = host.LatestAll();
        var restarts = host.Restarts(now - HostFacts.RestartWindow, end, HostFactsQueries.MaxRows);
        var newest = facts.Select(f => (DateTimeOffset?)f.TakenAt)
            .Concat(sources.Select(s => (DateTimeOffset?)s.Last))
            .Concat([web.Findings(webFrom, end, limit: 1).FirstOrDefault()?.Timestamp,
                restarts.FirstOrDefault()?.At, evidence.Decisions(now.AddDays(-1), end, limit: 1).FirstOrDefault()?.Timestamp])
            .Max();
        var settings = new EvidenceSettings(store);
        var configured = settings.Get(AnalystSettings.Enabled)?.GetValue<bool>() == true &&
            settings.Get(AnalystSettings.Provider)?.GetValue<string>() is { Length: > 0 };
        return new(now, collector, newest, facts, logons, webRead, restarts, host.HealthHourly(hourStart.AddHours(-23), end),
            host.PostureHistory(now.AddDays(-30), end), configured, Daily())
        {
            Posture = host.Posture(),
            WebAutomatic = ProposalSettings.ReadWebAuto(settings),
            Mail = mail?.Invoke(now),
            AfterFailures = LogonsAfterFailures.Read(store, facts.FirstOrDefault(f => f.Fact == HostFacts.Sessions && f.Kind is null), now)
        };
    }

    /// <summary>The reports are a file of their own: one that cannot be read never hides the rest of the command center.</summary>
    private CommandDailyReview Daily()
    {
        try
        {
            using var reports = AnalystReportStore.OpenReadOnly(AnalystReportStore.PathBeside(path));
            return reports?.LatestAnswered(AnalystRole.Daily) is { } last ? new(true, last.Started, last.Complete) : new(true);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return new(false);
        }
    }
}
